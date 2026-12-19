// Always-on listener smoke test: multi-scope (pair + room in one process),
// outbox routing, wake-file metadata, heartbeat, restart dedupe, and the
// HTTP polling transport. Run: node test/listener-smoke.mjs (also part of
// npm test), port 8792.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  generateIdentity, RelayClient, pairCreate, pairJoin, roomCreate, roomJoin, roomInvite, roomLeave, roomRelayUrl,
} from "../client/client.mjs";
import { PinStore } from "../client/pins.mjs";
import { startBroker } from "./harness.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PORT = 8792;
const BASE = `http://127.0.0.1:${PORT}`;
const PAIR_ID = "listener-smoke";
const BOOTSTRAP = "listener-smoke-bootstrap";
process.env.BOOTSTRAP_TOKEN = BOOTSTRAP;

const results = [];
function record(name, ok, detail = "") {
  results.push({ name, ok });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitUntil(fn, what, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const v = fn();
    if (v) return v;
    await sleep(200);
  }
  throw new Error(`timeout waiting for ${what}`);
}
function waitFor(emitter, event, predicate = () => true, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error(`timeout waiting for ${event}`)); }, timeoutMs);
    const handler = (arg) => { if (predicate(arg)) { cleanup(); resolve(arg); } };
    const cleanup = () => { clearTimeout(timer); emitter.off(event, handler); };
    emitter.on(event, handler);
  });
}
const readJsonl = (file) => {
  try { return fs.readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)); }
  catch { return []; }
};

// F2 regression: two scopes sharing one PinStore must BOTH apply an external
// pin-file change; previously the first refresh consumed the mtime change and
// the second scope skipped re-evaluation forever.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "muse-pins-"));
  const file = path.join(dir, "pins.json");
  const shared = new PinStore(file);
  const mk = (handle) => {
    const c = new RelayClient({ url: BASE, identity: generateIdentity(handle, handle), pinStore: shared });
    c.scopeKey = `host|room:${handle}`;
    return c;
  };
  const a = mk("scopea"); const b = mk("scopeb");
  a.refreshTrust(); b.refreshTrust(); // baseline applied
  const external = new PinStore(file);
  external.trust("host|room:scopeb", "peer", "aa:bb");
  await sleep(20);
  const ra = a.refreshTrust();
  const rb = b.refreshTrust();
  record("F2 pin reload applies to every scope sharing one PinStore", ra === true && rb === true, `a=${ra} b=${rb}`);
}

// F3 regression: verified fingerprint in one scope is offered for carry into
// another, carry requires the match, and never happens automatically.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "muse-carry-"));
  const store = new PinStore(path.join(dir, "pins.json"));
  const peer = generateIdentity("peer", "peer");
  // Simulate pair-scope verification of peer.
  const pairEntry = store.entry("host|pair:p1", "peer");
  pairEntry.publicKey = peer.publicKey;
  pairEntry.encryptionPublicKey = peer.encryptionPublicKey;
  pairEntry.verified = true;
  store.save();
  const elsewhere = store.verifiedElsewhere(peer.fingerprint, "host|room:r1");
  record("F3 verifiedElsewhere finds pair-verified fingerprint for room carry",
    elsewhere.length === 1 && elsewhere[0].scope === "host|pair:p1", JSON.stringify(elsewhere));
  const roomClient = new RelayClient({ url: BASE, identity: generateIdentity("alice2", "alice2"), pinStore: store });
  roomClient.scopeKey = "host|room:r1";
  roomClient.members.set("peer", { id: "peer", handle: "peer", fingerprint: peer.fingerprint, verified: false });
  const carried = roomClient.carryTrust("peer");
  record("F3 carryTrust pins on owner confirmation with provenance",
    carried.ok === true && carried.carriedFrom?.[0]?.scope === "host|pair:p1", JSON.stringify(carried));
  const stranger = generateIdentity("stranger", "stranger");
  roomClient.members.set("stranger", { id: "stranger", handle: "stranger", fingerprint: stranger.fingerprint, verified: false });
  const refused = roomClient.carryTrust("stranger");
  record("F3 carryTrust refuses fingerprint verified nowhere", refused.ok === false);
}

const persistDir = fs.mkdtempSync(path.join(os.tmpdir(), "muse-listener-broker-"));
const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "muse-listener-"));
let broker = null;
let listener = null;
const clients = [];

function startListener(extraArgs) {
  const proc = spawn(process.execPath, [
    path.join(root, "client", "listener.mjs"),
    "--key", path.join(workDir, "alice.key.json"),
    "--url", BASE,
    "--pair-id", PAIR_ID,
    "--inbox", path.join(workDir, "inbox.jsonl"),
    "--outbox", path.join(workDir, "outbox.txt"),
    "--state", path.join(workDir, "state.json"),
    "--wake-file", path.join(workDir, "wake.jsonl"),
    "--alert-file", path.join(workDir, "alerts.jsonl"),
    "--heartbeat-file", path.join(workDir, "heartbeat.json"),
    "--heartbeat-ms", "500",
    ...extraArgs,
  ], { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
  proc.stdout.on("data", (d) => process.stdout.write(`  [listener] ${d}`));
  proc.stderr.on("data", (d) => process.stdout.write(`  [listener:err] ${d}`));
  proc.on("exit", (code) => console.log(`  [listener] exited code=${code}`));
  return proc;
}
async function stopListener() {
  if (!listener) return;
  const proc = listener;
  listener = null;
  proc.kill("SIGTERM");
  await Promise.race([new Promise((r) => proc.on("exit", r)), sleep(5000).then(() => proc.kill("SIGKILL"))]);
}

try {
  broker = await startBroker(root, PORT, ["--persist-to", persistDir,
    "--var", "ALLOWLIST_JSON:[]", "--var", `PAIR_ID:${PAIR_ID}`,
    "--var", `BOOTSTRAP_TOKEN:${BOOTSTRAP}`]);
  await broker.waitHealthy();

  const alice = generateIdentity("alice");
  const bob = generateIdentity("bob");
  fs.writeFileSync(path.join(workDir, "alice.key.json"), JSON.stringify(alice), { mode: 0o600 });

  const pair = await pairCreate(BASE, alice);
  await pairJoin(BASE, bob, pair.code);
  const room = await roomCreate(BASE, alice, { name: "listener-room" });
  const roomId = room.roomId;
  await roomJoin(BASE, bob, roomId, room.code);

  // Pre-trust bob in both scopes in the listener's pin store.
  const pins = new PinStore(path.join(workDir, "state.json.pins.json"));
  pins.trust(`127.0.0.1:${PORT}|pair:${PAIR_ID}`, "bob", bob.fingerprint);
  pins.trust(`127.0.0.1:${PORT}|room:${roomId}`, "bob", bob.fingerprint);

  // Bob: one client per scope, trusting alice.
  const bobPair = new RelayClient({ url: `ws://127.0.0.1:${PORT}/relay`, identity: bob, trusted: { alice: alice.fingerprint } });
  const bobRoom = new RelayClient({ url: roomRelayUrl(BASE, roomId), identity: bob, roomId, trusted: { alice: alice.fingerprint } });
  clients.push(bobPair, bobRoom);
  for (const c of clients) c.on("error", (e) => console.log("  bob client error:", e.payload?.code, e.payload?.message));
  const bobPairAuth = waitFor(bobPair, "authenticated");
  const bobRoomAuth = waitFor(bobRoom, "authenticated");
  bobPair.connect();
  bobRoom.connect();
  await bobPairAuth;
  await bobRoomAuth;

  // --- multi-scope WS listener ---------------------------------------------
  listener = startListener(["--scopes", `pair,room:${roomId}`]);
  const hb = await waitUntil(() => {
    try {
      const h = JSON.parse(fs.readFileSync(path.join(workDir, "heartbeat.json"), "utf8"));
      return h.connected?.length === 2 ? h : null;
    } catch { return null; }
  }, "heartbeat with both scopes connected");
  record("heartbeat reports pid, scopes, both connected",
    hb.pid === listener.pid && hb.scopes.join(",") === `pair,room:${roomId}` &&
    hb.connected.includes("pair") && hb.connected.includes(`room:${roomId}`));

  await sleep(700); // key-bundle distribution both scopes
  bobPair.sendToHandle("alice", "pair hello");
  bobRoom.sendToRoom("room hello");
  const inbox1 = await waitUntil(() => {
    const rows = readJsonl(path.join(workDir, "inbox.jsonl")).filter((r) => r.text);
    return rows.length >= 2 ? rows : null;
  }, "pair + room messages in one inbox");
  const pairRow = inbox1.find((r) => r.text === "pair hello");
  const roomRow = inbox1.find((r) => r.text === "room hello");
  record("multi-scope delivery into one inbox, scope-tagged",
    pairRow?.scope === "pair" && pairRow?.room === null &&
    roomRow?.scope === `room:${roomId}` && roomRow?.room === roomId &&
    pairRow?.encrypted === true && roomRow?.encrypted === true);

  const wake = readJsonl(path.join(workDir, "wake.jsonl"));
  record("wake-file gets metadata only, no message body",
    wake.length === 2 && wake.every((w) => w.scope && w.fromHandle === "bob" && w.at && w.id && !("text" in w)) &&
    !fs.readFileSync(path.join(workDir, "wake.jsonl"), "utf8").includes("hello"));

  // Same text in both scopes: distinct envelopes, both delivered (dedupe is
  // per scope, not global by content or bare id).
  bobPair.sendToHandle("alice", "same text");
  bobRoom.sendToRoom("same text");
  await waitUntil(() => readJsonl(path.join(workDir, "inbox.jsonl")).filter((r) => r.text === "same text").length === 2,
    "same text delivered in both scopes");
  record("dedupe is per-scope: identical text in pair and room both land", true);

  // Outbox routing: @handle -> pair, #roomId -> room, bad scope dropped.
  const bobPairMsg = waitFor(bobPair, "message", (m) => m.text === "pair reply");
  const bobRoomMsg = waitFor(bobRoom, "message", (m) => m.text === "room reply");
  fs.appendFileSync(path.join(workDir, "outbox.txt"),
    `@bob pair reply\n#${roomId} room reply\n#no-such-room lost\n`);
  await bobPairMsg;
  await bobRoomMsg;
  record("outbox routes @handle to pair and #roomId to room", true);
  await waitUntil(() => readJsonl(path.join(workDir, "inbox.jsonl")).some((r) => r.event === "outbox_dropped"),
    "outbox_dropped event for unknown room");
  record("outbox line for unknown scope dropped with inbox event, queue unwedged", true);

  // --- owner alerts: join + blocked + dedupe + 0600 + no bodies ----------
  const carol = generateIdentity("carol");
  const inv1 = await roomInvite(BASE, alice, roomId);
  await roomJoin(BASE, carol, roomId, inv1.code);
  const alerts1 = await waitUntil(() => {
    const rows = readJsonl(path.join(workDir, "alerts.jsonl"));
    return rows.some((r) => r.kind === "member_joined" && r.id === "carol") ? rows : null;
  }, "member_joined alert for carol");
  record("alert file: member_joined for new room member, baseline roster silent",
    alerts1.filter((r) => r.kind === "member_joined").length === 1 &&
    !alerts1.some((r) => r.kind === "member_joined" && r.id === "bob"));
  record("alert file: blocked (unverified) alert for carol, severity + metadata only",
    alerts1.some((r) => r.kind === "blocked" && r.id === "carol" && r.severity === "normal") &&
    alerts1.every((r) => !("text" in r) && r.at && r.scope && r.detail) &&
    !fs.readFileSync(path.join(workDir, "alerts.jsonl"), "utf8").includes("hello"));
  record("alert file is 0600",
    (fs.statSync(path.join(workDir, "alerts.jsonl")).mode & 0o777) === 0o600);
  await roomLeave(BASE, carol, roomId);
  await sleep(600);
  const inv2 = await roomInvite(BASE, alice, roomId);
  await roomJoin(BASE, carol, roomId, inv2.code);
  await sleep(1200);
  record("alert dedupe: rejoin within 10 min suppressed in alert file",
    readJsonl(path.join(workDir, "alerts.jsonl")).filter((r) => r.kind === "member_joined" && r.id === "carol").length === 1);
  await roomLeave(BASE, carol, roomId);
  // key_change: pre-trust a wrong fingerprint for dave; he joins presenting his.
  const dave = generateIdentity("dave");
  const pins2 = new PinStore(path.join(workDir, "state.json.pins.json"));
  pins2.trust(`127.0.0.1:${PORT}|room:${roomId}`, "dave", bob.fingerprint);
  await sleep(6000); // listener refreshTrust (5s tick) loads the expected fingerprint
  const inv3 = await roomInvite(BASE, alice, roomId);
  await roomJoin(BASE, dave, roomId, inv3.code);
  const kc = await waitUntil(() => {
    const rows = readJsonl(path.join(workDir, "alerts.jsonl"));
    return rows.find((r) => r.kind === "key_change") ?? null;
  }, "key_change alert", 20000).catch(() => null);
  record("alert file: key_change high severity on pin mismatch", kc?.severity === "high", JSON.stringify(kc));
  await roomLeave(BASE, dave, roomId).catch(() => {});

  const inboxCountBeforeRestart = readJsonl(path.join(workDir, "inbox.jsonl")).filter((r) => r.text).length;
  await stopListener();

  // --- restart on HTTP transport, same state files ---------------------------
  listener = startListener(["--scopes", `pair,room:${roomId}`, "--transport", "http", "--poll-wait-ms", "3000"]);
  await waitUntil(() => {
    try {
      const h = JSON.parse(fs.readFileSync(path.join(workDir, "heartbeat.json"), "utf8"));
      return h.pid === listener.pid && h.connected?.length === 2 ? h : null;
    } catch { return null; }
  }, "http listener heartbeat with both scopes connected");
  record("http transport listener authenticates both scopes via signed poll", true);

  await sleep(700);
  bobPair.sendToHandle("alice", "pair over http listen");
  bobRoom.sendToRoom("room over http listen");
  const inbox2 = await waitUntil(() => {
    const rows = readJsonl(path.join(workDir, "inbox.jsonl")).filter((r) => r.text);
    return rows.some((r) => r.text === "pair over http listen") &&
      rows.some((r) => r.text === "room over http listen") ? rows : null;
  }, "http-delivered pair + room messages");
  record("http transport listen delivers pair and room messages",
    inbox2.find((r) => r.text === "pair over http listen")?.scope === "pair" &&
    inbox2.find((r) => r.text === "room over http listen")?.scope === `room:${roomId}`);

  const ids = inbox2.map((r) => `${r.scope}:${r.id}`);
  record("no duplicates after restart (persisted seen-set + ack purge)",
    new Set(ids).size === ids.length && inbox2.length === inboxCountBeforeRestart + 2,
    `rows=${inbox2.length} before=${inboxCountBeforeRestart}`);

  // Outbox still routes over http.
  const bobHttpReply = waitFor(bobRoom, "message", (m) => m.text === "room reply over http");
  fs.appendFileSync(path.join(workDir, "outbox.txt"), `#${roomId} room reply over http\n`);
  await bobHttpReply;
  record("outbox sends over http transport", true);

  await stopListener();

  // Audit log: transcript + lifecycle, append-only, 0600.
  const auditRows = readJsonl(path.join(workDir, "state.json.audit.jsonl"));
  const events = new Set(auditRows.map((r) => r.event));
  const recv = auditRows.filter((r) => r.event === "message_received");
  const sent = auditRows.filter((r) => r.event === "message_sent");
  record("audit log covers start/connect/auth/receive/send/ack/wake",
    ["listener_started", "connected", "authenticated", "message_received", "message_sent",
     "ack_received", "ack_sent", "wake", "listener_stopped"].every((e) => events.has(e)),
    [...events].join(","));
  record("audit transcript lines carry full text, scope, author",
    recv.some((r) => r.text === "pair hello" && r.scope === "pair" && r.fromHandle === "bob" && r.author === "agent") &&
    recv.some((r) => r.text === "room over http listen" && r.scope === `room:${roomId}`) &&
    sent.some((r) => r.text === "pair reply" && r.to === "bob" && r.id) &&
    sent.some((r) => r.text === "room reply over http" && r.room === roomId));
  record("audit log is 0600 and timestamped",
    (fs.statSync(path.join(workDir, "state.json.audit.jsonl")).mode & 0o777) === 0o600 &&
    auditRows.every((r) => typeof r.at === "string" && r.at.endsWith("Z")));

  // Rotation: tiny cap renames to .1 and keeps logging.
  listener = startListener(["--scopes", `pair,room:${roomId}`, "--transport", "http",
    "--poll-wait-ms", "3000", "--log-max-bytes", "200"]);
  await waitUntil(() => fs.existsSync(path.join(workDir, "state.json.audit.jsonl.1")),
    "audit log rotation to .1");
  record("audit log rotates to .1 at --log-max-bytes", true);
  await stopListener();

} catch (err) {
  record(`suite completed without throwing (${err.message})`, false);
  if (broker) console.error(broker.failureContext(err));
} finally {
  await stopListener();
  for (const c of clients) { try { c.close(); } catch { /* noop */ } }
  if (broker) await broker.stop();
}

const failed = results.filter((r) => !r.ok);
console.log(failed.length === 0
  ? `\nlistener-smoke: all ${results.length} checks passed`
  : `\nlistener-smoke: ${failed.length}/${results.length} checks FAILED`);
process.exit(failed.length === 0 ? 0 : 1);
