// Delivery durability + dormancy smoke (sprint 7). Port 8795.
//
// Mailbox: v3 ciphertext envelopes persist in DO storage (pair + rooms)
// until acked by every recipient (purge = deleted from storage) or
// MAILBOX_TTL_MS expires; per-scope cap MAILBOX_MAX_ENVELOPES refuses with
// explicit mailbox_full; expired notices are durable (sender offline at
// expiry still gets the notice on reconnect). Restart = stop wrangler and
// start it again on the SAME --persist-to dir, so DO storage is the only
// thing that can carry state across.
//
// Dormancy: registry lastActivity (connect/poll/send/ack/heartbeat), warn
// the inviter at DORMANCY_WARN_MS, auto-deregister at DORMANCY_EVICT_MS,
// inviter extends once per episode, activity resets the clock, message
// expiry alone never evicts (griefing), a quiet poller is never evicted.
// Short overrides: warn 4s, evict 7s, mailbox 2s in the dormancy phase.
//
// Run: node test/durability.mjs   (also part of `npm test`)

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  generateIdentity, RelayClient, pairCreate, pairJoin, roomCreate, roomJoin,
  roomInvite, roomStatus, roomRelayUrl, networkTree, networkExtend,
} from "../client/client.mjs";
import { startBroker } from "./harness.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PORT = 8795;
const BASE = `http://127.0.0.1:${PORT}`;
const WS_PAIR = `ws://127.0.0.1:${PORT}/relay`;
const BOOTSTRAP = "durability-bootstrap";
const ROOM = "durability-room";
const DORM_ROOM = "dormancy-room";

const results = [];
function record(name, ok, detail = "") {
  results.push({ name, ok });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function rejects(promise, code) {
  try { await promise; return false; } catch (e) { return code ? e.code === code : true; }
}
function waitFor(emitter, event, predicate = () => true, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error(`timeout waiting for ${event}`)); }, timeoutMs);
    const handler = (arg) => { if (predicate(arg)) { cleanup(); resolve(arg); } };
    const cleanup = () => { clearTimeout(timer); emitter.off(event, handler); };
    emitter.on(event, handler);
  });
}
async function debugState(room) {
  const res = await fetch(`${BASE}/debug/state${room ? `?room=${room}` : ""}`);
  return res.json();
}
async function waitStored(room, count, timeoutMs = 6000) {
  const start = Date.now();
  let st = null;
  while (Date.now() - start < timeoutMs) {
    st = await debugState(room);
    if (st.storedPendingCount === count) return st;
    await sleep(200);
  }
  return st;
}

const persistDir = fs.mkdtempSync(path.join(os.tmpdir(), "muse-durability-"));
const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "muse-durability-state-"));
let broker = null;
const clients = [];
function track(c) { clients.push(c); c.on("error", () => {}); return c; }

async function start(vars) {
  broker = await startBroker(root, PORT, ["--persist-to", persistDir,
    "--var", "ALLOWLIST_JSON:[]", "--var", "PAIR_ID:durability",
    "--var", "DEBUG_STATE:1", "--var", `BOOTSTRAP_TOKEN:${BOOTSTRAP}`, ...vars]);
  await broker.waitHealthy();
}
async function restart(vars) {
  for (const c of clients.splice(0)) { try { c.close(); } catch { /* noop */ } }
  await broker.stop(); broker = null;
  await start(vars);
}

try {
  const alice = generateIdentity("alice");
  const bob = generateIdentity("bob");
  const carol = generateIdentity("carol");
  const fps = { alice: alice.fingerprint, bob: bob.fingerprint, carol: carol.fingerprint };
  const mkPair = (identity) => track(new RelayClient({
    url: WS_PAIR, identity, autoReconnect: false, pingMs: 0, trusted: fps,
    e2eStateFile: path.join(stateDir, `${identity.id}.pair.e2e.json`),
  }));
  const mkRoom = (identity, roomId = ROOM, extra = {}) => track(new RelayClient({
    url: roomRelayUrl(BASE, roomId), identity, roomId, autoReconnect: false, pingMs: 0,
    trusted: fps, e2eStateFile: path.join(stateDir, `${identity.id}.${roomId}.e2e.json`), ...extra,
  }));

  // --- Phase A: persisted mailbox (pair + room), cap, restart survival ------
  await start(["--var", "MAILBOX_TTL_MS:60000", "--var", "MAILBOX_MAX_ENVELOPES:3"]);
  const pair = await pairCreate(BASE, alice, { bootstrapToken: BOOTSTRAP });
  await pairJoin(BASE, bob, pair.code);
  const room = await roomCreate(BASE, alice, { roomId: ROOM, bootstrapToken: BOOTSTRAP });
  const invite2 = await roomInvite(BASE, alice, ROOM);
  await roomJoin(BASE, bob, ROOM, room.code);
  await roomJoin(BASE, carol, ROOM, invite2.code);
  record("setup: pair + room registered", true);

  const alicePair = mkPair(alice);
  await alicePair.connect();
  const receiptP = waitFor(alicePair, "receipt", (e) => e.payload?.persisted === true);
  alicePair.sendToHandle("bob", "mailbox-one");
  const receipt = await receiptP;
  record("receipt reports persisted mailbox + expiry estimate",
    typeof receipt.payload.expiresAt === "string", JSON.stringify(receipt.payload));
  let st = await debugState();
  record("v3 envelope stored while recipient offline",
    st.storedPendingCount === 1 && st.pending[0]?.persisted === true, JSON.stringify(st.pending));

  await restart(["--var", "MAILBOX_TTL_MS:60000", "--var", "MAILBOX_MAX_ENVELOPES:3"]);
  st = await debugState();
  record("persisted envelope survives broker restart (same storage dir)",
    st.storedPendingCount === 1, `stored=${st.storedPendingCount}`);

  const bobPair = mkPair(bob);
  const gotOne = waitFor(bobPair, "message", (m) => m.text === "mailbox-one");
  await bobPair.connect();
  await gotOne;
  st = await waitStored(null, 0);
  record("delivered after restart; ack deletes it from storage",
    st.storedPendingCount === 0 && st.pendingCount === 0, `stored=${st.storedPendingCount}`);

  // Alice was offline for bob's ack: the ack notice itself is durable.
  const alicePair2 = mkPair(alice);
  const ackNotice = waitFor(alicePair2, "ack", (e) => e.from === "bob");
  await alicePair2.connect();
  await ackNotice;
  record("ack notice durable across sender offline gap", true);

  // Cap: 3 stored, 4th refused mailbox_full, nothing silently dropped.
  bobPair.close();
  await sleep(300);
  for (const text of ["cap-1", "cap-2", "cap-3"]) alicePair2.sendToHandle("bob", text);
  st = await waitStored(null, 3);
  record("mailbox fills to per-scope cap", st.storedPendingCount === 3, `stored=${st.storedPendingCount}`);
  const fullP = waitFor(alicePair2, "error", (e) => e.payload?.code === "mailbox_full");
  alicePair2.sendToHandle("bob", "cap-4-overflow");
  await fullP;
  st = await debugState();
  record("over-cap send refused mailbox_full (explicit, stored count unchanged)",
    st.storedPendingCount === 3, `stored=${st.storedPendingCount}`);
  const bobPair2 = mkPair(bob);
  const capTexts = [];
  bobPair2.on("message", (m) => capTexts.push(m.text));
  await bobPair2.connect();
  st = await waitStored(null, 0);
  record("capped mail delivered + acked, storage drained, overflow never stored",
    st.storedPendingCount === 0 && capTexts.join(",") === "cap-1,cap-2,cap-3", capTexts.join(","));

  // Room: per-recipient unacked set persisted; delete only when all acked.
  const aliceRoom = mkRoom(alice);
  const bobRoom = mkRoom(bob);
  const carolRoom = mkRoom(carol);
  await Promise.all([aliceRoom.connect(), bobRoom.connect(), carolRoom.connect()]);
  await sleep(700); // sender-key distribution
  carolRoom.close();
  await sleep(300);
  const bobGotRoom = waitFor(bobRoom, "message", (m) => m.text === "room-mailbox");
  aliceRoom.sendToRoom("room-mailbox");
  await bobGotRoom;
  st = await waitStored(ROOM, 1);
  record("room envelope stays stored until every recipient acks",
    st.storedPendingCount === 1 && JSON.stringify(st.pending[0]?.unacked) === JSON.stringify(["carol"]),
    JSON.stringify(st.pending));
  await restart(["--var", "MAILBOX_TTL_MS:60000", "--var", "MAILBOX_MAX_ENVELOPES:3"]);
  st = await debugState(ROOM);
  record("room unacked set survives restart",
    st.storedPendingCount === 1 && JSON.stringify(st.pending[0]?.unacked) === JSON.stringify(["carol"]),
    JSON.stringify(st.pending));
  const aliceRoom2 = mkRoom(alice);
  const carolRoom2 = mkRoom(carol);
  const carolGot = waitFor(carolRoom2, "message", (m) => m.text === "room-mailbox");
  await aliceRoom2.connect();
  await carolRoom2.connect();
  await carolGot;
  st = await waitStored(ROOM, 0);
  record("last ack deletes room envelope from storage", st.storedPendingCount === 0);

  // --- Phase B: durable expiry notice (sender offline at expiry) ------------
  await restart(["--var", "MAILBOX_TTL_MS:2500", "--var", "MAILBOX_MAX_ENVELOPES:500"]);
  const alicePair3 = mkPair(alice);
  await alicePair3.connect();
  const expReceipt = waitFor(alicePair3, "receipt");
  const expiringId = alicePair3.sendToHandle("bob", "expires-in-mailbox");
  await expReceipt;
  alicePair3.close(); // sender offline before expiry
  await sleep(3600); // mailbox TTL 2.5s + alarm
  st = await debugState();
  record("expired envelope purged from storage by alarm",
    st.storedPendingCount === 0 && st.noticeCount >= 1, `stored=${st.storedPendingCount} notices=${st.noticeCount}`);
  const alicePair4 = mkPair(alice);
  const expiredNotice = waitFor(alicePair4, "expired", (e) => e.payload?.forId === expiringId);
  await alicePair4.connect();
  const expired = await expiredNotice;
  record("durable expired notice delivered on sender reconnect, naming unacked",
    expired.payload.unacked?.includes("bob"), JSON.stringify(expired.payload));
  const bobPair3 = mkPair(bob);
  let bobGotExpired = false;
  bobPair3.on("message", (m) => { if (m.text === "expires-in-mailbox") bobGotExpired = true; });
  await bobPair3.connect();
  await sleep(800);
  record("expired mail never delivered late", !bobGotExpired);

  // --- Phase D: dormancy (warn 4s, evict 7s, mailbox 2s) -------------------
  // Fresh subjects so the shrunken thresholds cannot evict phase A/B members
  // mid-setup (their background eviction is harmless and unasserted).
  await restart(["--var", "MAILBOX_TTL_MS:2000", "--var", "MAILBOX_MAX_ENVELOPES:500",
    "--var", "DORMANCY_WARN_MS:4000", "--var", "DORMANCY_EVICT_MS:7000"]);
  const erin = generateIdentity("erin");
  const frank = generateIdentity("frank");
  const grace = generateIdentity("grace");
  const heidi = generateIdentity("heidi");
  Object.assign(fps, { erin: erin.fingerprint, frank: frank.fingerprint, grace: grace.fingerprint, heidi: heidi.fingerprint });
  const dorm = await roomCreate(BASE, erin, { roomId: DORM_ROOM, bootstrapToken: BOOTSTRAP });
  const dormInvite2 = await roomInvite(BASE, erin, DORM_ROOM);
  const dormInvite3 = await roomInvite(BASE, erin, DORM_ROOM);
  await roomJoin(BASE, frank, DORM_ROOM, dorm.code);
  await roomJoin(BASE, grace, DORM_ROOM, dormInvite2.code);
  await roomJoin(BASE, heidi, DORM_ROOM, dormInvite3.code);

  const erinRoom = mkRoom(erin, DORM_ROOM);
  const frankRoom = mkRoom(frank, DORM_ROOM);
  const graceRoom = mkRoom(grace, DORM_ROOM);
  await Promise.all([erinRoom.connect(), frankRoom.connect(), graceRoom.connect()]);
  // Heidi: quiet member whose only activity is HTTP polling.
  const heidiPoll = track(new RelayClient({
    url: BASE, identity: heidi, roomId: DORM_ROOM, transport: "http", pollWaitMs: 1000,
    autoReconnect: false, pingMs: 0, trusted: fps,
    e2eStateFile: path.join(stateDir, "heidi.dormancy.e2e.json"),
  }));
  await heidiPoll.connect();
  await sleep(700); // sender-key distribution
  frankRoom.close();
  graceRoom.close();
  const t0 = Date.now(); // frank + grace silence starts here
  await sleep(300);

  // Griefing: mail to silent frank expires; expiry alone must not evict.
  const griefExpired = waitFor(erinRoom, "expired", (e) => e.payload?.unacked?.includes("frank"), 6000);
  erinRoom.sendToRoom("griefing-mail");
  await griefExpired;
  let tree = await networkTree(BASE, erin);
  record("message expiry does not evict before dormancy threshold (griefing)",
    tree.members.some((m) => m.id === "frank") && tree.members.some((m) => m.id === "grace"),
    JSON.stringify(tree.members.map((m) => m.id)));
  record("tree exposes lastSeen + dormancy state",
    tree.members.every((m) => typeof m.lastSeen === "string" && typeof m.dormancy === "string"),
    JSON.stringify(tree.members.find((m) => m.id === "frank")));

  // Warn at 4s: durable notice to inviter erin, delivered on reconnect.
  await sleep(Math.max(0, t0 + 4700 - Date.now()));
  erinRoom.close();
  await sleep(200);
  const erinRoom2 = mkRoom(erin, DORM_ROOM);
  const notices = [];
  erinRoom2.on("notice", (e) => notices.push(e.payload));
  await erinRoom2.connect();
  await sleep(500);
  record("dormancy warning notice delivered to inviter on reconnect",
    notices.some((n) => n.event === "dormancy_warning" && n.member === "frank") &&
    notices.some((n) => n.event === "dormancy_warning" && n.member === "grace"),
    JSON.stringify(notices.map((n) => `${n.event}:${n.member}`)));

  // Extend once: works for inviter, second refused, non-inviter refused.
  const extended = await networkExtend(BASE, erin, "frank");
  record("inviter extend once succeeds with new evict deadline",
    extended.extended === true && Date.parse(extended.evictAt) > t0 + 7000, JSON.stringify(extended));
  record("second extend in same episode refused",
    await rejects(networkExtend(BASE, erin, "frank"), "extend_already_used"));
  record("non-inviter extend refused",
    await rejects(networkExtend(BASE, frank, "grace"), "extend_denied"));

  // Evict at 7s: grace gone, extended frank stays, polling heidi stays.
  await sleep(Math.max(0, t0 + 8300 - Date.now()));
  tree = await networkTree(BASE, erin);
  const ids = tree.members.map((m) => m.id);
  record("silent member auto-deregistered at evict threshold",
    !ids.includes("grace"), ids.join(","));
  record("extended member survives original evict deadline",
    ids.includes("frank") && tree.members.find((m) => m.id === "frank")?.dormancy === "extended",
    JSON.stringify(tree.members.find((m) => m.id === "frank")));
  record("quiet member with poll activity never evicted", ids.includes("heidi"), ids.join(","));
  record("evicted member removed from room membership",
    (await roomStatus(BASE, DORM_ROOM)).memberCount === 3);
  record("evicted member cannot create room tokenless (fresh invite required)",
    await rejects(roomCreate(BASE, grace, { roomId: "grace-room" }), "bootstrap_required"));

  // Activity resets the clock + episode (extend available again).
  const frankRoom2 = mkRoom(frank, DORM_ROOM);
  await frankRoom2.connect();
  tree = await networkTree(BASE, erin);
  const frankRec = tree.members.find((m) => m.id === "frank");
  record("activity resets dormancy clock",
    frankRec?.dormancy === "active" && Date.parse(frankRec.lastSeen) > t0 + 7000,
    JSON.stringify(frankRec));
  record("extend available again after activity reset the episode",
    (await networkExtend(BASE, erin, "frank")).extended === true);

  // Fresh invite restores the evicted member.
  const rejoin = await roomInvite(BASE, erin, DORM_ROOM);
  await roomJoin(BASE, grace, DORM_ROOM, rejoin.code);
  tree = await networkTree(BASE, erin);
  record("fresh invite/handshake restores evicted member",
    tree.members.some((m) => m.id === "grace" && m.invitedBy === "erin"));

  heidiPoll.close();
  await broker.stop(); broker = null;
} catch (err) {
  record("suite completed without exception", false, broker ? broker.failureContext(err) : err.stack);
  if (broker) await broker.stop().catch(() => {});
}
const failed = results.filter((r) => !r.ok);
console.log(`\ndurability: ${results.length - failed.length}/${results.length} checks passed`);
process.exit(failed.length ? 1 : 0);
