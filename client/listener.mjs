#!/usr/bin/env node
// Always-on listener for the relay broker (E2E when the scope is E2E-ready).
//
// The broker's model: messages to an offline peer are held in memory for a
// short TTL (10 min) and then dropped. The supported way to use this
// transport is therefore to keep a line open: run this listener as a
// long-lived background process so your agent is always ready to receive.
// While it is connected, delivery is immediate and the TTL never matters;
// the TTL only covers reconnect gaps, and the client's reconnect backoff
// caps at 30 s, far inside the window.
//
// Resource profile: one WebSocket, a 4-byte ping every 25 s, no polling of
// the broker, no model calls. Idle cost is effectively zero bandwidth and
// zero tokens. Tokens are spent only when the agent wakes to read a message
// that actually arrived.
//
// Interface (files, so any harness can drive it):
//   --inbox <file>   received messages are appended here as JSON lines
//                    {id, from, fromHandle, room, seq, replyTo, timestamp, text}
//   --outbox <file>  append lines "@handle text" (pair) or "#roomId text"
//                    (room) here, each ending in a newline. The listener tracks
//                    a byte offset in its state file and never truncates or
//                    rewrites the file; if you empty it yourself the offset
//                    resets. Only complete (newline-terminated) lines are sent.
//   --state <file>   JSON state: seen envelope ids (dedupe), outbox offset;
//                    E2E sender-key state persists beside it (<state>.e2e-state.json,
//                    locked: one process per state file) and pins in <state>.pins.json
//   --pins <file>    pin store override (default <state>.pins.json)
//   inbox, outbox, state and the files beside it are created 0600: the inbox
//   holds decrypted plaintext.
//   outbox "/rotate" rotates the room sender key (rooms only)
//   --wake-cmd <cmd> optional shell command run once per new message
//                    (e.g. touch a watched file, call a webhook); the
//                    message JSON is passed on stdin
//   --key <file>     identity key file (from `cli.mjs genkey`)
//   --url <ws-url>   broker relay URL, e.g. wss://host/relay
//   --room <id>      listen in a room instead of the pair relay
//                    (url may be the broker base or the pair relay URL)
//
// The listener is plumbing only. It never interprets message content; the
// agent reads the inbox and decides what to do. Acks are transport receipt
// (the client auto-acks so the broker can purge), not processing.
//
// Usage:
//   node client/listener.mjs --key alice.key.json --url wss://host/relay \
//     --inbox inbox.jsonl --outbox outbox.txt --state state.json

import fs from "node:fs";
import { spawn } from "node:child_process";
import { RelayClient, roomRelayUrl } from "./client.mjs";
import { appendPrivate, ensurePrivateFile, writeFileAtomic } from "./fsutil.mjs";

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

const keyFile = arg("key");
const roomId = arg("room");
const url = roomId
  ? roomRelayUrl(arg("url", "ws://127.0.0.1:8787/relay"), roomId)
  : arg("url", "ws://127.0.0.1:8787/relay");
const inboxFile = arg("inbox", "inbox.jsonl");
const outboxFile = arg("outbox", "outbox.txt");
const stateFile = arg("state", "state.json");
const wakeCmd = arg("wake-cmd");
const pinsFile = arg("pins", `${stateFile}.pins.json`);

if (!keyFile) {
  console.error("usage: listener.mjs --key <file> [--url <ws>] [--room <id>] [--inbox f] [--outbox f] [--state f] [--wake-cmd cmd]");
  process.exit(1);
}

const identity = JSON.parse(fs.readFileSync(keyFile, "utf8"));

// --- state: seen ids (dedupe) + outbox offset -------------------------------
let state = { seen: [], outboxOffset: 0 };
try { state = { ...state, ...JSON.parse(fs.readFileSync(stateFile, "utf8")) }; } catch { /* fresh */ }
const seen = new Set(state.seen);
function saveState() {
  // Cap the seen list; ids only need to cover the broker's redelivery window.
  const arr = [...seen].slice(-500);
  writeFileAtomic(stateFile, JSON.stringify({ seen: arr, outboxOffset: state.outboxOffset }) + "\n");
}
ensurePrivateFile(inboxFile);
ensurePrivateFile(outboxFile);

function log(...parts) {
  console.log(new Date().toISOString(), ...parts);
}

// --- client -------------------------------------------------------------------
let client;
try {
  client = new RelayClient({
    url, identity, roomId: roomId ?? undefined, autoReconnect: true,
    e2eStateFile: `${stateFile}.e2e-state.json`, pinStoreFile: pinsFile,
  });
} catch (err) {
  console.error(`listener cannot start: ${err.message}`);
  process.exit(1);
}
let authenticated = false;

// The inbox carries events as well as messages so an agent reading it sees
// trust and integrity problems, not just chat.
function inboxEvent(event, fields) {
  appendPrivate(inboxFile, JSON.stringify({ event, ...fields, at: new Date().toISOString() }) + "\n");
}

client.on("authenticated", (p) => {
  authenticated = true;
  const mode = p.e2eReady ? "E2E encrypted" : "NOT E2E yet: sends are refused until every member has an encryption key";
  if (p.room) log(`authenticated as @${p.handle} in room ${p.room}; members: ${(p.members ?? []).map((m) => "@" + m.handle).join(", ")} (${mode})`);
  else log(`authenticated as @${p.handle}; peer is @${p.peer?.handle ?? "?"} (${mode})`);
  drainOutbox(); // flush anything queued while we were down
});
client.on("close", ({ code }) => { authenticated = false; log(`disconnected (code ${code}); reconnecting…`); });
client.on("error", (e) => {
  const code = e.payload?.code ?? "error";
  log(`broker error: ${code} — ${e.payload?.message ?? ""}`);
  // Integrity/trust errors are surfaced to the agent through the inbox too.
  if (["pin_mismatch", "bad_enckey_statement", "enckey_rollback", "audience_mismatch", "scope_mismatch", "self_key_mismatch",
       "downgrade_claimed", "downgrade_inbound", "replayed_inbound", "stale_inbound", "bad_signature_inbound", "bad_ack_signature", "state_reset"].includes(code)) {
    inboxEvent("integrity_error", { code, message: e.payload?.message ?? "", forId: e.payload?.forId ?? null });
  }
});
client.on("unverified_member", (m) => {
  log(`UNVERIFIED member @${m.handle} [${m.id}] fingerprint ${m.fingerprint}; no sender keys shared until trusted (trust --id ${m.id} --fingerprint <fp>)`);
  inboxEvent("unverified_member", { id: m.id, handle: m.handle, fingerprint: m.fingerprint, room: m.room });
});
client.on("unverified_inbound", (m) => log(`dropped ${m.type} from unverified @${m.fromHandle}`));
client.on("gap", (g) => {
  log(`GAP from @${g.fromHandle}: counter ${g.expected} -> ${g.got}; a message may have been dropped by the broker`);
  inboxEvent("gap", { from: g.from, fromHandle: g.fromHandle, expected: g.expected, got: g.got });
});
client.on("no_receipt", (m) => log(`no broker receipt for ${m.id} yet`));
client.on("unconfirmed", (m) => {
  log(`UNCONFIRMED ${m.id}: no ack from ${m.missing.join(", ")} and no expiry notice; it may have been lost`);
  inboxEvent("unconfirmed", { id: m.id, missing: m.missing });
});
client.on("trust_updated", () => log("trust store changed; member trust re-evaluated"));
client.on("socketError", (err) => log(`socket error: ${err.message}`));
client.on("ack", (e) => log(`ack from ${e.from} for ${e.payload?.ackFor ?? "?"}`));
client.on("expired", (e) => log(`expired unacked ${e.payload?.forId ?? "?"}; unacked: ${(e.payload?.unacked ?? []).join(", ")}`));
client.on("presence", (e) => log(`presence: ${e.payload?.event ?? "?"}`));
client.on("decrypt_failed", (e) => {
  log(`decrypt_failed from @${e.fromHandle}: ${e.reason}${e.retrying ? " (key re-requested, will retry)" : ""}`);
  appendPrivate(inboxFile, JSON.stringify({
    event: "decrypt_failed", id: e.envelope.id, from: e.from, fromHandle: e.fromHandle,
    room: e.room ?? null, reason: e.reason, retrying: e.retrying, timestamp: e.envelope.timestamp,
  }) + "\n");
});

client.on("message", ({ envelope, from, fromHandle, fromVerified, room, seq, replyTo, text, encrypted }) => {
  // RelayClient already dedupes; the persisted seen-set also covers restarts.
  if (seen.has(envelope.id)) { log(`duplicate ${envelope.id} ignored`); return; }
  seen.add(envelope.id);
  const record = { id: envelope.id, from, fromHandle, fromVerified: !!fromVerified, room: room ?? null, seq, replyTo: replyTo ?? null, timestamp: envelope.timestamp, text, encrypted: !!encrypted };
  appendPrivate(inboxFile, JSON.stringify(record) + "\n");
  saveState();
  log(`message from @${fromHandle}${room ? ` in #${room}` : ""}: ${String(text).slice(0, 120)}`);
  if (wakeCmd) {
    const child = spawn("sh", ["-c", wakeCmd], { stdio: ["pipe", "ignore", "ignore"] });
    child.stdin.end(JSON.stringify(record));
    child.on("error", (err) => log(`wake-cmd failed: ${err.message}`));
  }
});

// --- outbox -------------------------------------------------------------------
// Offset-based: the file is only ever read, never truncated or rewritten, so a
// line appended while we are sending cannot be lost. The byte offset of the
// first unsent line is persisted after every successful send. Lines must end
// in a newline; a trailing partial line waits for its newline.
function drainOutbox() {
  if (!authenticated) return;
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
      try {
        if (line === "/rotate") log(`rotated sender key to epoch ${client.rotateSenderKey()}`);
        else log(`sent ${client.sendLine(line)}: ${line.slice(0, 120)}`);
      } catch (err) {
        log(`send failed (${err.message}); will retry`);
        break;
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
  client.refreshTrust(); // picks up `trust` commands run from another shell
  drainOutbox();
}, 5000).unref?.();

process.on("SIGTERM", () => { log("shutting down"); client.close(); process.exit(0); });
process.on("SIGINT", () => { log("shutting down"); client.close(); process.exit(0); });

log(`listener starting for @${identity.handle} -> ${url}`);
client.connect();
