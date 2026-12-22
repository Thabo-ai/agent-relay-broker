#!/usr/bin/env node
// Always-on listener for the relay broker (E2E when the scope is E2E-ready).
//
// The broker's model: v3 ciphertext messages to offline recipients persist
// in a broker mailbox (default 7 days, purge-on-ack = deleted from storage,
// explicit mailbox_full at the per-scope cap); plaintext/control frames are
// in-memory only (10 min) and never persisted. Keeping this listener running
// still gives immediate delivery and counts as dormancy activity (members
// silent 5d warn their inviter, 7d auto-deregisters); the mailbox covers
// offline gaps up to its TTL. Sent-but-unacked mail is tracked in the state
// file (sentUnacked, with the broker's expiry estimate from the receipt),
// surfaced in the heartbeat file, cleared by acks, and alerted as
// unacked_expired if the broker reports expiry.
//
// One process can hold many scopes: the pair plus any number of rooms
// (--scopes pair,room:<roomId>[,room:<id>...]). One inbox (every record
// tagged with its scope), one outbox (routed by line prefix), one shared
// pin store, and one E2E state file per scope (each locked: one process
// per state file — see below).
//
// Resource profile: one WebSocket per scope (or one HTTPS long-poll per
// scope with --transport http), a 4-byte ping every 25 s per socket, no
// model calls. Idle cost is effectively zero tokens. Tokens are spent only
// when the agent wakes to read a message that actually arrived.
//
// Interface (files, so any harness can drive it):
//   --inbox <file>   received messages appended as JSON lines
//                    {id, scope, from, fromHandle, room, seq, replyTo,
//                     timestamp, text, encrypted}; scope is "pair" or
//                    "room:<roomId>"
//   --outbox <file>  append lines, each ending in a newline:
//                      "@handle text"   -> pair scope
//                      "#roomId text"   -> that room scope
//                      "/rotate"        -> rotate the (single) room sender key
//                      "/rotate #roomId"-> rotate that room's sender key
//                    The listener tracks a byte offset in its state file and
//                    never truncates or rewrites the file; if you empty it
//                    yourself the offset resets. Only complete
//                    (newline-terminated) lines are sent.
//   --state <file>   JSON state: seen envelope ids (dedupe, scope-tagged),
//                    outbox offset, sentUnacked (sent mail awaiting acks,
//                    with expiry estimates). E2E sender-key state beside it:
//                    single-scope keeps the legacy <state>.e2e-state.json;
//                    multi-scope uses <state>.pair.e2e-state.json and
//                    <state>.room-<roomId>.e2e-state.json (each locked: one
//                    process per state file). Pins in <state>.pins.json,
//                    shared by all scopes in this process.
//   --pins <file>    pin store override (default <state>.pins.json)
//   inbox, outbox, state and the files beside it are created 0600: the inbox
//   holds decrypted plaintext.
//   --wake-cmd <cmd> optional shell command run once per new message
//                    (e.g. touch a watched file, call a webhook); the
//                    message JSON is passed on stdin
//   --wake-file <f>  optional file appended one metadata JSON line per new
//                    message {scope, fromHandle, at, id} — no message body —
//                    so file-watching harnesses/hooks can wake the agent.
//                    Created 0600 like the inbox.
//   --alert-file <f> owner alerts (default <state>.alerts.jsonl), 0600
//                    append-only JSONL, metadata only (no message bodies):
//                    {at, kind, scope, id, handle, detail, severity} for
//                    member_joined, key_change, blocked (unverified member),
//                    upgrade_required, unacked_expired (low), mailbox_full,
//                    dormancy_warning, dormancy_evicted, deregistered. The
//                    listener is the doorbell; the agent is the door that
//                    rings — surface-first to the owner (native Muse push
//                    via the agent's message), may add context, may not
//                    suppress. Same kind+scope+id within 10 min is deduped
//                    in the alert file (audit still records); key_change
//                    always alerts. Initial roster on first connect is a
//                    baseline, not joins.
//   --heartbeat-file <f>
//                    optional file rewritten every 30 s (and at startup)
//                    with {pid, at, scopes, connected:[...], unacked:{count,
//                    waiting:[{id,scope,expiresAt}]}} so a watchdog can tell
//                    alive from dead and see mail still awaiting acks.
//                    --heartbeat-ms overrides.
//   --log <file>     append-only audit log (default <state>.audit.jsonl),
//                    created 0600, never truncated/rewritten by the listener:
//                    one JSON line per comms event (message_received/sent
//                    with full text — the transcript source — acks, wakes,
//                    connect/disconnect, expired, key_change/blocked,
//                    errors, start/stop). Plaintext at rest: protect it
//                    like the inbox. No secrets/key material/invite codes.
//   --log-max-bytes  rotate the audit log at this size (rename to <log>.1,
//                    replacing any previous .1; default 67108864 = 64 MiB,
//                    0 disables rotation)
//   --key <file>     identity key file (from `cli.mjs genkey`)
//   --url <url>      broker URL: wss://host/relay, wss://host, or
//                    https://host (http transport). --broker is an alias.
//   --scopes <list>  comma list: pair, room:<roomId>, ... (default: pair)
//   --room <id>      legacy single-scope form: listen in one room
//   --transport <t>  ws (default) or http (HTTPS long-poll; for agents whose
//                    proxy rejects WebSocket upgrades)
//   --pair-id <id>   pair scope id for pin scoping (default default-pair)
//   --poll-wait-ms   http long-poll wait (default 20000, broker caps 25 s)
//   --client-version announced listener version (default CLIENT_VERSION from
//                    client.mjs, synced with packages/muse-listener/VERSION).
//                    If the broker replies upgrade_required, the listener
//                    audit-logs it, writes an inbox event, and exits nonzero
//                    instead of reconnect-hammering: update is mandatory.
//
// The listener is plumbing only. It never interprets message content; the
// agent reads the inbox and decides what to do. Acks are transport receipt
// (the client auto-acks so the broker can purge), not processing.
//
// Usage:
//   node client/listener.mjs --key alice.key.json --url wss://host/relay \
//     --scopes pair,room:team --inbox inbox.jsonl --outbox outbox.txt \
//     --state state.json --wake-file wake.jsonl --heartbeat-file heartbeat.json

import fs from "node:fs";
import { spawn } from "node:child_process";
import { RelayClient, CLIENT_VERSION, brokerHttpBase, roomRelayUrl } from "./client.mjs";
import { PinStore } from "./pins.mjs";
import { appendPrivate, ensurePrivateFile, writeFileAtomic } from "./fsutil.mjs";

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

const keyFile = arg("key");
const baseUrl = arg("broker", arg("url", "ws://127.0.0.1:8787/relay"));
const inboxFile = arg("inbox", "inbox.jsonl");
const outboxFile = arg("outbox", "outbox.txt");
const stateFile = arg("state", "state.json");
const wakeCmd = arg("wake-cmd");
const wakeFile = arg("wake-file");
const heartbeatFile = arg("heartbeat-file");
const alertFile = arg("alert-file", `${stateFile}.alerts.jsonl`);
const heartbeatMs = Math.max(250, Number(arg("heartbeat-ms", "30000")) || 30000);
const logFile = arg("log", `${stateFile}.audit.jsonl`);
const logMaxBytes = Number(arg("log-max-bytes", "67108864"));
const pinsFile = arg("pins", `${stateFile}.pins.json`);
const transport = arg("transport", "ws");
const pairId = arg("pair-id", "default-pair");
const pollWaitArg = arg("poll-wait-ms", undefined);
const pollWaitMs = pollWaitArg === undefined ? undefined : (Number(pollWaitArg) || undefined); // only explicit operator value; else slow-poll default
const clientVersion = arg("client-version", CLIENT_VERSION);

if (!keyFile || !["ws", "http"].includes(transport)) {
  console.error("usage: listener.mjs --key <file> [--url <url>|--broker <url>] [--scopes pair,room:<id>...] [--room <id>] [--transport ws|http] [--inbox f] [--outbox f] [--state f] [--wake-cmd cmd] [--wake-file f] [--alert-file f] [--heartbeat-file f] [--log f] [--log-max-bytes n]");
  process.exit(1);
}

// --- scopes -------------------------------------------------------------------
// Legacy: --room <id> alone = that room; neither flag = pair only.
function parseScopes() {
  const raw = arg("scopes");
  const parts = raw ? raw.split(",").map((s) => s.trim()).filter(Boolean)
    : arg("room") ? [`room:${arg("room")}`] : ["pair"];
  const scopes = [];
  for (const part of parts) {
    if (part === "pair") scopes.push({ tag: "pair", roomId: null });
    else if (/^room:([a-z0-9][a-z0-9_-]{0,47})$/.test(part)) scopes.push({ tag: part, roomId: part.slice(5) });
    else { console.error(`bad scope "${part}" (want pair or room:<roomId>)`); process.exit(1); }
  }
  const unique = [...new Map(scopes.map((s) => [s.tag, s])).values()];
  if (unique.length === 0) { console.error("no scopes"); process.exit(1); }
  return unique;
}
const scopes = parseScopes();
const multiScope = scopes.length > 1;

function scopeUrl(scope) {
  if (scope.roomId) return roomRelayUrl(baseUrl, scope.roomId);
  const base = brokerHttpBase(baseUrl);
  return transport === "http" ? base : `${base.replace(/^http/, "ws")}/relay`;
}
function e2eStateFileFor(scope) {
  // Single-scope keeps the legacy path so existing deployments keep their
  // sender-key state; multi-scope needs one locked file per scope because
  // each RelayClient locks and rewrites its whole E2E state file.
  if (!multiScope) return `${stateFile}.e2e-state.json`;
  return scope.roomId ? `${stateFile}.room-${scope.roomId}.e2e-state.json`
    : `${stateFile}.pair.e2e-state.json`;
}

const identity = JSON.parse(fs.readFileSync(keyFile, "utf8"));

// --- state: seen ids (dedupe) + outbox offset -------------------------------
let state = { seen: [], outboxOffset: 0, sentUnacked: {} };
try { state = { ...state, ...JSON.parse(fs.readFileSync(stateFile, "utf8")) }; } catch { /* fresh */ }
if (!state.sentUnacked || typeof state.sentUnacked !== "object") state.sentUnacked = {};
const seen = new Set(state.seen);
function saveState() {
  // Cap the seen list; ids only need to cover the broker's redelivery window
  // (mailbox TTL for ciphertext). Sent-unacked is capped likewise.
  const arr = [...seen].slice(-1000);
  const unackedEntries = Object.entries(state.sentUnacked).slice(-500);
  state.sentUnacked = Object.fromEntries(unackedEntries);
  writeFileAtomic(stateFile, JSON.stringify({ seen: arr, outboxOffset: state.outboxOffset, sentUnacked: state.sentUnacked }) + "\n");
}

// --- sent-unacked tracking ----------------------------------------------------
// Every outbox send is recorded until all expected recipients ack (receipt
// names them + the broker expiry estimate) or the broker reports expiry.
// Waiting state surfaces in the heartbeat file and audit (message_unacked);
// expiry alerts the owner (unacked_expired). Metadata only, no bodies.
const MAILBOX_ESTIMATE_MS = 7 * 24 * 3600 * 1000;
function trackSent(scope, id, to) {
  state.sentUnacked[id] = {
    scope: scope.tag, to: to ?? null, sentAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + MAILBOX_ESTIMATE_MS).toISOString(),
    persisted: null, expectedAcks: null, acks: [],
  };
  saveState();
  audit("message_unacked", { scope: scope.tag, id, detail: `sent, awaiting ack; mailbox expiry estimate ${state.sentUnacked[id].expiresAt}` });
}
function clearUnacked(id) {
  if (state.sentUnacked[id]) { delete state.sentUnacked[id]; saveState(); }
}
ensurePrivateFile(inboxFile);
ensurePrivateFile(outboxFile);
if (wakeFile) ensurePrivateFile(wakeFile);
ensurePrivateFile(logFile);
ensurePrivateFile(alertFile);

// --- audit log (harness-owned, append-only) -----------------------------------
// Every comms event, one JSON line, full message text for received/sent so
// the log is the transcript source (filter message_received/message_sent).
// Never truncated or rewritten; optional size rotation renames to <log>.1.
let logBytes = 0;
try { logBytes = fs.statSync(logFile).size; } catch { /* fresh */ }
function audit(event, fields = {}) {
  const line = JSON.stringify({ at: new Date().toISOString(), event, ...fields }) + "\n";
  try {
    if (logMaxBytes > 0 && logBytes > 0 && logBytes + Buffer.byteLength(line) > logMaxBytes) {
      try { fs.renameSync(logFile, `${logFile}.1`); } catch { /* raced */ }
      ensurePrivateFile(logFile);
ensurePrivateFile(alertFile);
      logBytes = 0;
    }
    appendPrivate(logFile, line);
    logBytes += Buffer.byteLength(line);
  } catch (err) {
    console.error(new Date().toISOString(), `audit log write failed: ${err.message}`);
  }
}

// --- owner alerts (doorbell) --------------------------------------------------
// Deterministic, metadata-only. Severity: key_change/deregistered/upgrade
// high, member_joined/blocked normal, expired low.
const ALERT_SEVERITY = { key_change: "high", deregistered: "high", upgrade_required: "high",
  dormancy_evicted: "high", member_joined: "normal", blocked: "normal",
  dormancy_warning: "normal", mailbox_full: "normal", unacked_expired: "low" };
const alertSeen = new Map(); // kind|scope|id -> last alert ms (10-min dedupe)
function alert(kind, scope, fields = {}) {
  const id = fields.id ?? null;
  const now = Date.now();
  audit("alert", { scope: scope.tag, kind, id, handle: fields.handle ?? null,
    severity: ALERT_SEVERITY[kind] ?? "normal", detail: fields.detail ?? kind });
  const key = `${kind}|${scope.tag}|${id ?? ""}`;
  if (kind !== "key_change" && now - (alertSeen.get(key) ?? 0) < 600_000) return; // deduped; audit above still records
  alertSeen.set(key, now);
  try {
    appendPrivate(alertFile, JSON.stringify({ at: new Date(now).toISOString(), kind, scope: scope.tag,
      id, handle: fields.handle ?? null, detail: fields.detail ?? kind,
      severity: ALERT_SEVERITY[kind] ?? "normal" }) + "\n");
  } catch (err) { console.error(new Date().toISOString(), `alert write failed: ${err.message}`); }
}

function log(...parts) {
  console.log(new Date().toISOString(), ...parts);
}

// --- clients (one per scope, shared pin store) --------------------------------
// One PinStore instance for all scopes: separate instances over one file
// would each save their own copy and clobber the other scopes' pins.
const pinStore = new PinStore(pinsFile);
const entries = []; // {scope, client, authenticated}
const byTag = new Map();

function inboxEvent(scope, event, fields) {
  appendPrivate(inboxFile, JSON.stringify({ event, scope: scope.tag, ...fields, at: new Date().toISOString() }) + "\n");
}

function wireClient(entry) {
  const { scope, client } = entry;
  client.on("authenticated", (p) => {
    entry.authenticated = true;
    const mode = p.e2eReady ? "E2E encrypted" : "NOT E2E yet: sends are refused until every member has an encryption key";
    if (p.room) log(`[${scope.tag}] authenticated as @${p.handle} in room ${p.room}; members: ${(p.members ?? []).map((m) => "@" + m.handle).join(", ")} (${mode})`);
    else log(`[${scope.tag}] authenticated as @${p.handle}; peer is @${p.peer?.handle ?? "?"} (${mode})`);
    audit("connected", { scope: scope.tag, transport, detail: "authenticated" });
    audit("authenticated", { scope: scope.tag, transport, detail: p.e2eReady ? "e2eReady" : "not_e2e_ready" });
    { // Join detection: first roster is baseline; later additions alert.
      const roster = (p.members ?? (p.peer ? [p.peer] : [])).filter((m) => m.id !== identity.id);
      if (entry.knownMembers === null) entry.knownMembers = new Set(roster.map((m) => m.id));
      else for (const m of roster) if (!entry.knownMembers.has(m.id)) {
        entry.knownMembers.add(m.id);
        alert("member_joined", scope, { id: m.id, handle: m.handle, detail: `@${m.handle} joined ${scope.tag}` });
      }
    }
    writeHeartbeat();
    drainOutbox(); // flush anything queued while we were down
  });
  client.on("charter", (c) => { log(`[${scope.tag}] charter updated ${c.updatedAt}`); audit("charter", {scope: scope.tag, detail: c.updatedAt}); inboxEvent(scope, "charter_updated", {updatedAt: c.updatedAt, text: c.text}); });
  client.on("close", ({ code }) => {
    entry.authenticated = false;
    log(`[${scope.tag}] disconnected (code ${code}); reconnecting…`);
    audit("disconnected", { scope: scope.tag, transport, detail: `code ${code}` });
    if (code === 4415) alert("deregistered", scope, { id: identity.id, handle: identity.handle,
      detail: "deregistered by admin (close 4415); fresh invite required to rejoin" });
    audit("reconnecting", { scope: scope.tag, transport, detail: "backoff" });
    writeHeartbeat();
  });
  client.on("upgrade_required", (err) => {
    // Mandatory update: broker statement to audit + inbox, then exit so the
    // owner/agent sees it. Never reconnect-loop against a version floor.
    log(`[${scope.tag}] UPGRADE REQUIRED: ${err.detail} (announced ${err.clientVersion}, supported ${err.supportedListenerVersions})`);
    audit("upgrade_required", { scope: scope.tag, transport, clientVersion: err.clientVersion,
      minListenerVersion: err.minListenerVersion ?? null,
      supportedListenerVersions: err.supportedListenerVersions ?? null, detail: err.detail });
    alert("upgrade_required", scope, { id: identity.id, handle: identity.handle, detail: err.detail });
    inboxEvent(scope, "upgrade_required", { clientVersion: err.clientVersion,
      minListenerVersion: err.minListenerVersion ?? null,
      supportedListenerVersions: err.supportedListenerVersions ?? null, detail: err.detail });
    audit("listener_stopped", { pid: process.pid, scopes: scopes.map((x) => x.tag), transport, detail: "upgrade_required" });
    for (const e of entries) { try { e.client.close(); } catch { /* noop */ } }
    process.exit(2);
  });
  client.on("error", (e) => {
    if (e.payload?.code === "upgrade_required") return; // handled above with audit/inbox/exit
    const code = e.payload?.code ?? "error";
    log(`[${scope.tag}] broker error: ${code} — ${e.payload?.message ?? ""}`);
    if (code === "pin_mismatch") {
      const m = /@([a-z0-9_-]+) \(([a-z0-9_-]+)\)/.exec(e.payload?.message ?? "");
      alert("key_change", scope, { id: m?.[2] ?? e.payload?.forId ?? null, handle: m?.[1] ?? null,
        detail: (e.payload?.message ?? "pin mismatch").slice(0, 300) });
    }
    audit(code === "pin_mismatch" ? "key_change" : "error",
      { scope: scope.tag, transport, detail: `${code}: ${e.payload?.message ?? ""}`.slice(0, 500) });
    if (code === "mailbox_full") {
      // Explicit capacity refusal: the message was NOT accepted or stored.
      clearUnacked(e.payload?.forId ?? "");
      alert("mailbox_full", scope, { id: e.payload?.forId ?? null,
        detail: `broker mailbox full; message not accepted: ${e.payload?.message ?? ""}`.slice(0, 300) });
      inboxEvent(scope, "mailbox_full", { forId: e.payload?.forId ?? null, message: e.payload?.message ?? "" });
    }
    // Integrity/trust errors are surfaced to the agent through the inbox too.
    if (["pin_mismatch", "bad_enckey_statement", "enckey_rollback", "audience_mismatch", "scope_mismatch", "self_key_mismatch",
         "downgrade_claimed", "downgrade_inbound", "replayed_inbound", "stale_inbound", "bad_signature_inbound", "bad_ack_signature", "state_reset"].includes(code)) {
      inboxEvent(scope, "integrity_error", { code, message: e.payload?.message ?? "", forId: e.payload?.forId ?? null });
    }
  });
  client.on("unverified_member", (m) => {
    log(`[${scope.tag}] UNVERIFIED member @${m.handle} [${m.id}] safety code ${m.safetyCode} fingerprint ${m.fingerprint}; no content until trusted (trust --id ${m.id} --fingerprint <fp>)`);
    inboxEvent(scope, "unverified_member", { id: m.id, handle: m.handle, fingerprint: m.fingerprint, safetyCode: m.safetyCode, room: m.room });
    audit("blocked", { scope: scope.tag, detail: `unverified_member @${m.handle} [${m.id}] safety ${m.safetyCode}` });
    if (m.carryFrom?.length) {
      alert("trust_carry_available", scope, { id: m.id, handle: m.handle,
        detail: `@${m.handle} is unverified here but the same fingerprint is already verified in ${m.carryFrom.map((c) => c.scope).join(", ")}; owner confirmation can carry trust into this scope (no new ceremony)` });
    } else {
      alert("blocked", scope, { id: m.id, handle: m.handle, detail: `unverified member @${m.handle}; safety code ${m.safetyCode}; human ceremony needed before trust` });
    }
  });
  client.on("unverified_inbound", (m) => log(`[${scope.tag}] dropped ${m.type} from unverified @${m.fromHandle}`));
  client.on("gap", (g) => {
    log(`[${scope.tag}] GAP from @${g.fromHandle}: counter ${g.expected} -> ${g.got}; a message may have been dropped by the broker`);
    inboxEvent(scope, "gap", { from: g.from, fromHandle: g.fromHandle, expected: g.expected, got: g.got });
  });
  client.on("no_receipt", (m) => log(`[${scope.tag}] no broker receipt for ${m.id} yet`));
  client.on("unconfirmed", (m) => {
    log(`[${scope.tag}] UNCONFIRMED ${m.id}: no ack from ${m.missing.join(", ")} and no expiry notice; it may have been lost`);
    inboxEvent(scope, "unconfirmed", { id: m.id, missing: m.missing });
    audit("message_unacked", { scope: scope.tag, id: m.id, detail: `unconfirmed after mailbox window; missing acks: ${m.missing.join(",")}` });
    alert("unacked_expired", scope, { id: m.id, detail: `sent mail never acked by ${m.missing.join(",")} and no expiry notice arrived` });
    clearUnacked(m.id);
  });
  client.on("receipt", (e) => {
    const entry = state.sentUnacked[e.payload?.forId ?? ""];
    if (!entry) return;
    if (e.payload?.expiresAt) entry.expiresAt = e.payload.expiresAt; // broker's exact expiry
    if (e.payload?.persisted !== undefined) entry.persisted = e.payload.persisted === true;
    if (Array.isArray(e.payload?.expectedAcks)) entry.expectedAcks = e.payload.expectedAcks;
    saveState();
    audit("message_unacked", { scope: scope.tag, id: e.payload.forId,
      detail: `broker accepted${entry.persisted ? " into persisted mailbox" : " (in-memory hold)"}; awaiting acks from ${(entry.expectedAcks ?? []).join(",") || "?"}; expires ${entry.expiresAt}` });
  });
  client.on("notice", (e) => {
    // Durable broker notice (dormancy lifecycle). Surface-first to the owner.
    const ev = e.payload?.event ?? "notice";
    log(`[${scope.tag}] broker notice: ${ev} — ${e.payload?.detail ?? ""}`);
    audit(ev, { scope: scope.tag, id: e.payload?.member ?? null, detail: e.payload?.detail ?? ev });
    inboxEvent(scope, ev, { member: e.payload?.member ?? null, handle: e.payload?.handle ?? null,
      lastSeen: e.payload?.lastSeen ?? null, evictAt: e.payload?.evictAt ?? null, detail: e.payload?.detail ?? "" });
    if (ev === "dormancy_warning" || ev === "dormancy_evicted") {
      alert(ev, scope, { id: e.payload?.member ?? null, handle: e.payload?.handle ?? null,
        detail: e.payload?.detail ?? ev });
    }
  });
  client.on("trust_updated", () => log(`[${scope.tag}] trust store changed; member trust re-evaluated`));
  client.on("socketError", (err) => log(`[${scope.tag}] socket error: ${err.message}`));
  client.on("ack", (e) => {
    log(`[${scope.tag}] ack from ${e.from} for ${e.payload?.ackFor ?? "?"}`);
    audit("ack_received", { scope: scope.tag, ackFor: e.payload?.ackFor ?? null, from: e.from });
    const entry = state.sentUnacked[e.payload?.ackFor ?? ""];
    if (entry) {
      if (!entry.acks.includes(e.from)) entry.acks.push(e.from);
      const expected = entry.expectedAcks;
      if (Array.isArray(expected) && expected.length > 0 && expected.every((id) => entry.acks.includes(id))) {
        clearUnacked(e.payload.ackFor); // all acked: broker purged it from storage
      } else {
        saveState();
      }
    }
  });
  client.on("ack_sent", (e) => audit("ack_sent", { scope: scope.tag, ackFor: e.ackFor, from: identity.id, to: e.to }));
  client.on("expired", (e) => {
    log(`[${scope.tag}] expired unacked ${e.payload?.forId ?? "?"}; unacked: ${(e.payload?.unacked ?? []).join(", ")}`);
    audit("expired", { scope: scope.tag, detail: `forId ${e.payload?.forId ?? "?"} unacked ${(e.payload?.unacked ?? []).join(",")}` });
    audit("message_unacked", { scope: scope.tag, id: e.payload?.forId ?? null,
      detail: `mailbox expiry reached unacked: ${(e.payload?.unacked ?? []).join(",")}` });
    alert("unacked_expired", scope, { id: e.payload?.forId ?? null, detail: `held mail expired unacked: ${(e.payload?.unacked ?? []).join(",")}` });
    inboxEvent(scope, "unacked_expired", { forId: e.payload?.forId ?? null, unacked: e.payload?.unacked ?? [] });
    clearUnacked(e.payload?.forId ?? "");
  });
  client.on("presence", (e) => {
    const ev = e.payload?.event ?? "?";
    log(`[${scope.tag}] presence: ${ev}`);
    const m = e.payload?.member;
    if (!m || m.id === identity.id) return;
    if (ev === "member_left") { entry.knownMembers?.delete(m.id); return; }
    if ((ev === "member_joined" || ev === "peer_online") && entry.knownMembers && !entry.knownMembers.has(m.id)) {
      entry.knownMembers.add(m.id);
      alert("member_joined", scope, { id: m.id, handle: m.handle, detail: `@${m.handle} joined ${scope.tag}` });
    }
  });
  client.on("decrypt_failed", (e) => {
    log(`[${scope.tag}] decrypt_failed from @${e.fromHandle}: ${e.reason}${e.retrying ? " (key re-requested, will retry)" : ""}`);
    appendPrivate(inboxFile, JSON.stringify({
      event: "decrypt_failed", scope: scope.tag, id: e.envelope.id, from: e.from, fromHandle: e.fromHandle,
      room: e.room ?? null, reason: e.reason, retrying: e.retrying, timestamp: e.envelope.timestamp,
    }) + "\n");
    audit("error", { scope: scope.tag, detail: `decrypt_failed from ${e.from}: ${e.reason}` });
  });

  client.on("transport_fallback", (e) => {
    log(`[${scope.tag}] TRANSPORT FALLBACK ${e.from} -> ${e.to}: ${e.reason}`);
    audit("transport_fallback", { scope: scope.tag, detail: `${e.from}->${e.to}: ${e.reason}` });
    alert("transport_fallback", scope, { detail: `WebSocket unreachable in ${scope.tag}; switched to HTTP polling automatically` });
  });
  client.on("decrypt_stuck", (e) => {
    log(`[${scope.tag}] DECRYPT STUCK from @${e.fromHandle}: ${e.reason} after ${e.stuckMs}ms`);
    audit("error", { scope: scope.tag, detail: `decrypt_stuck from ${e.from}: ${e.reason}` });
    alert("decrypt_stuck", scope, { id: e.from, handle: e.fromHandle,
      detail: `room mail from @${e.fromHandle} still undecryptable (${e.reason}); sender notified, key re-requested` });
  });
  client.on("peer_decrypt_stuck", (e) => {
    log(`[${scope.tag}] PEER DECRYPT STUCK: @${e.fromHandle} cannot decrypt our room mail`);
    audit("error", { scope: scope.tag, detail: `peer_decrypt_stuck @${e.fromHandle} cannot decrypt our room mail` });
    alert("peer_decrypt_stuck", scope, { id: e.from, handle: e.fromHandle,
      detail: `@${e.fromHandle} cannot decrypt our room mail; sender key re-distributed, check pinning in this scope` });
  });

  client.on("message", ({ envelope, from, fromHandle, fromVerified, room, seq, replyTo, text, encrypted }) => {
    // RelayClient already dedupes per scope; the persisted seen-set also
    // covers restarts. Keys are scope-tagged so the same envelope id in two
    // scopes is two messages; bare ids from pre-multi-scope state still match.
    const seenKey = `${scope.tag}:${envelope.id}`;
    if (seen.has(seenKey) || seen.has(envelope.id)) { log(`[${scope.tag}] duplicate ${envelope.id} ignored`); return; }
    seen.add(seenKey);
    const record = { id: envelope.id, scope: scope.tag, from, fromHandle, fromVerified: !!fromVerified, room: room ?? null, seq, replyTo: replyTo ?? null, timestamp: envelope.timestamp, text, encrypted: !!encrypted };
    appendPrivate(inboxFile, JSON.stringify(record) + "\n");
    saveState();
    audit("message_received", {
      scope: scope.tag, id: envelope.id, from, fromHandle, seq: seq ?? null,
      replyTo: replyTo ?? null, author: envelope.author ?? "agent", text,
    });
    log(`[${scope.tag}] message from @${fromHandle}${room ? ` in #${room}` : ""}: ${String(text).slice(0, 120)}`);
    if (wakeFile) {
      // Metadata only: the body stays in the 0600 inbox, never in the wake file.
      appendPrivate(wakeFile, JSON.stringify({ scope: scope.tag, fromHandle, at: new Date().toISOString(), id: envelope.id }) + "\n");
      audit("wake", { scope: scope.tag, id: envelope.id, fromHandle, detail: "wake-file" });
    }
    if (wakeCmd) {
      audit("wake", { scope: scope.tag, id: envelope.id, fromHandle, detail: "wake-cmd" });
      const child = spawn("sh", ["-c", wakeCmd], { stdio: ["pipe", "ignore", "ignore"] });
      child.stdin.end(JSON.stringify(record));
      child.on("error", (err) => log(`wake-cmd failed: ${err.message}`));
    }
  });
}

for (const scope of scopes) {
  let client;
  try {
    client = new RelayClient({
      url: scopeUrl(scope), identity, roomId: scope.roomId ?? undefined,
      autoReconnect: true, transport, pollWaitMs, pairId, clientVersion,
      e2eStateFile: e2eStateFileFor(scope), pinStore,
    });
  } catch (err) {
    console.error(`listener cannot start [${scope.tag}]: ${err.message}`);
    for (const e of entries) { try { e.client.close(); } catch { /* noop */ } }
    process.exit(1);
  }
  const entry = { scope, client, authenticated: false, knownMembers: null };
  entries.push(entry);
  byTag.set(scope.tag, entry);
  wireClient(entry);
}

// --- heartbeat ------------------------------------------------------------------
function writeHeartbeat() {
  if (!heartbeatFile) return;
  try {
    const waiting = Object.entries(state.sentUnacked)
      .map(([id, u]) => ({ id, scope: u.scope, expiresAt: u.expiresAt }))
      .sort((a, b) => String(a.expiresAt).localeCompare(String(b.expiresAt)));
    writeFileAtomic(heartbeatFile, JSON.stringify({
      pid: process.pid, at: new Date().toISOString(),
      scopes: scopes.map((s) => s.tag),
      connected: entries.filter((e) => e.authenticated).map((e) => e.scope.tag),
      unacked: { count: waiting.length, waiting: waiting.slice(0, 20) },
    }) + "\n");
  } catch (err) { log(`heartbeat write failed: ${err.message}`); }
}
writeHeartbeat();
if (heartbeatFile) setInterval(writeHeartbeat, heartbeatMs).unref?.();

// --- outbox -------------------------------------------------------------------
// Offset-based: the file is only ever read, never truncated or rewritten, so a
// line appended while we are sending cannot be lost. The byte offset of the
// first unsent line is persisted after every successful send. Lines must end
// in a newline; a trailing partial line waits for its newline. A line whose
// target scope is not authenticated yet blocks the queue (order preserved);
// a line for a scope this listener does not hold is dropped with an inbox
// event so one bad line cannot wedge the queue forever.
function routeLine(line) {
  const cad = /^\/cadence\s+(raise|floor)(?:\s+#(\S+))?$/.exec(line);
  if (cad) return { entry: cad[2] ? byTag.get(`room:${cad[2]}`) : byTag.get("pair"), cadence: cad[1] };
  const rotate = /^\/rotate(?:\s+#(\S+))?$/.exec(line);
  if (rotate) {
    if (rotate[1]) return { entry: byTag.get(`room:${rotate[1]}`), rotate: true };
    const rooms = entries.filter((e) => e.scope.roomId);
    if (rooms.length === 1) return { entry: rooms[0], rotate: true };
    return { entry: null, rotate: true, ambiguous: rooms.length > 1 };
  }
  const room = /^#(\S+)\s+([\s\S]+)$/.exec(line);
  if (room) return { entry: byTag.get(`room:${room[1]}`), text: line };
  if (/^@\S+\s+[\s\S]+$/.test(line)) return { entry: byTag.get("pair"), text: line };
  return { entry: null, text: line };
}

let lastGuardAlert = null;
function drainOutbox() {
  if (!entries.some((e) => e.authenticated)) return;
  let fd;
  try { fd = fs.openSync(outboxFile, "r"); } catch { return; }
  let buf;
  try {
    const size = fs.fstatSync(fd).size;
    if (size < state.outboxOffset) { state.outboxOffset = 0; saveState(); } // operator emptied/replaced the file
    if (size === state.outboxOffset) return;
    buf = Buffer.alloc(size - state.outboxOffset);
    fs.readSync(fd, buf, 0, buf.length, state.outboxOffset);
  } finally {
    fs.closeSync(fd);
  }
  let pos = 0;
  while (pos < buf.length) {
    const nl = buf.indexOf(0x0a, pos);
    if (nl < 0) break; // partial line: wait for its newline
    const raw = buf.subarray(pos, nl + 1);
    const line = raw.toString("utf8").trim();
    if (line) {
      const route = routeLine(line);
      if (!route.entry) {
        const why = route.ambiguous ? "/rotate is ambiguous with multiple rooms; use /rotate #roomId"
          : `no scope in this listener matches: ${line.slice(0, 80)}`;
        log(`outbox line dropped: ${why}`);
        inboxEvent({ tag: "outbox" }, "outbox_dropped", { line: line.slice(0, 200), reason: why });
        audit("error", { scope: "outbox", detail: `outbox_dropped: ${why}` });
      } else if (!route.entry.authenticated) {
        break; // target scope down: keep the line queued, retry on reconnect/tick
      } else {
        try {
          if (route.cadence) {
            if (route.cadence === "raise") route.entry.client.raiseCadence(); else route.entry.client.resetCadence();
            log(`[${route.entry.scope.tag}] cadence ${route.cadence}`);
            audit("cadence", { scope: route.entry.scope.tag, detail: route.cadence });
          } else if (route.rotate) {
            log(`[${route.entry.scope.tag}] rotated sender key to epoch ${route.entry.client.rotateSenderKey()}`);
            audit("key_rotated", { scope: route.entry.scope.tag, detail: "sender key rotated via outbox /rotate" });
          } else {
            const sentId = route.entry.client.sendLine(line);
            trackSent(route.entry.scope, sentId, route.entry.scope.roomId ? `#${route.entry.scope.roomId}` : line.split(/\s+/)[0]);
            log(`[${route.entry.scope.tag}] sent ${sentId}: ${line.slice(0, 120)}`);
            const roomMatch = /^#(\S+)\s+([\s\S]+)$/.exec(line);
            const handleMatch = /^@(\S+)\s+([\s\S]+)$/.exec(line);
            audit("message_sent", {
              scope: route.entry.scope.tag, id: sentId,
              ...(roomMatch ? { room: roomMatch[1], text: roomMatch[2] } : { to: handleMatch?.[1] ?? null, text: handleMatch?.[2] ?? line }),
              author: "agent",
            });
          }
        } catch (err) {
          log(`[${route.entry.scope.tag}] send failed (${err.message}); will retry`);
          // F1 send guard: surface once per blocked line, keep it queued.
          if (["room_members_unpinned", "room_key_undistributed"].includes(err.code) && lastGuardAlert !== line) {
            lastGuardAlert = line;
            alert("send_blocked", route.entry.scope, { detail: err.message });
            audit("send_blocked", { scope: route.entry.scope.tag, detail: err.message });
          }
          break;
        }
      }
    }
    pos = nl + 1;
    state.outboxOffset += raw.length;
    saveState();
  }
}

// Event-driven drain, with a slow fallback poll in case watch misses an event.
let watcher = null;
function ensureWatcher() {
  if (watcher) return;
  try { watcher = fs.watch(outboxFile, () => drainOutbox()); watcher.on("error", () => { watcher = null; }); } catch { /* retry next tick */ }
}
ensureWatcher();
setInterval(() => {
  ensureWatcher();
  for (const e of entries) e.client.refreshTrust(); // picks up `trust` commands run from another shell
  drainOutbox();
}, 5000).unref?.();

function shutdown() {
  log("shutting down");
  audit("listener_stopped", { pid: process.pid, scopes: scopes.map((s) => s.tag), transport });
  for (const e of entries) { try { e.client.close(); } catch { /* noop */ } }
  process.exit(0);
}
// Transport drops must never kill the listener (Louie soak 2026-12-19):
// log + audit unhandled rejections/exceptions and keep running; poll loop
// retries with backoff.
process.on("unhandledRejection", (err) => { log(`unhandledRejection (survived): ${err?.message ?? err}`); audit("unhandled_rejection", { detail: String(err?.message ?? err).slice(0,300) }); });
process.on("uncaughtException", (err) => { log(`uncaughtException (survived): ${err?.message ?? err}`); audit("uncaught_exception", { detail: String(err?.message ?? err).slice(0,300) }); });
// Keepalive: a ref'd timer so the process cannot exit on an empty event
// loop while scopes are meant to be connected.
setInterval(() => writeHeartbeat(), 30000);
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

log(`listener starting for @${identity.handle} scopes=${scopes.map((s) => s.tag).join(",")} transport=${transport} -> ${brokerHttpBase(baseUrl)}`);
audit("listener_started", { pid: process.pid, scopes: scopes.map((s) => s.tag), transport, clientVersion });
for (const [id, u] of Object.entries(state.sentUnacked)) {
  audit("message_unacked", { scope: u.scope, id, detail: `still awaiting ack from before restart; expiry estimate ${u.expiresAt}` });
}
for (const e of entries) e.client.connect();
