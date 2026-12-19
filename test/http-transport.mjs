// HTTP polling transport smoke test: same envelopes/E2E/pinning over HTTPS
// long-poll for agents whose proxy rejects WebSocket upgrades.
// Run: node test/http-transport.mjs (also part of npm test), port 8791.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  generateIdentity, RelayClient, pairCreate, pairJoin, roomCreate, roomJoin,
  roomRelayUrl, httpPoll, httpSend, buildSignedEnvelope,
} from "../client/client.mjs";
import { startBroker } from "./harness.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PORT = 8791;
const BASE = `http://127.0.0.1:${PORT}`;
const BOOTSTRAP = "http-smoke-bootstrap";
process.env.BOOTSTRAP_TOKEN = BOOTSTRAP;

const results = [];
function record(name, ok, detail = "") {
  results.push({ name, ok });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function waitFor(emitter, event, predicate = () => true, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error(`timeout waiting for ${event}`)); }, timeoutMs);
    const handler = (arg) => { if (predicate(arg)) { cleanup(); resolve(arg); } };
    const cleanup = () => { clearTimeout(timer); emitter.off(event, handler); };
    emitter.on(event, handler);
  });
}
async function rejectsCode(promise, code) {
  try { await promise; return false; } catch (e) { return e.code === code; }
}

const persistDir = fs.mkdtempSync(path.join(os.tmpdir(), "muse-http-"));
let broker = null;
const clients = [];
try {
  broker = await startBroker(root, PORT, ["--persist-to", persistDir,
    "--var", "ALLOWLIST_JSON:[]", "--var", "PAIR_ID:http-smoke",
    "--var", "DEBUG_STATE:1", "--var", `BOOTSTRAP_TOKEN:${BOOTSTRAP}`]);
  await broker.waitHealthy();

  // Room: alice on WebSocket, bob on HTTP polling.
  const alice = generateIdentity("alice");
  const bob = generateIdentity("bob");
  const created = await roomCreate(BASE, alice, { name: "http-room" });
  const roomId = created.roomId;
  await roomJoin(BASE, bob, roomId, created.code);

  const aliceClient = new RelayClient({
    url: roomRelayUrl(BASE, roomId), identity: alice, roomId,
    trusted: { bob: bob.fingerprint },
  });
  const bobClient = new RelayClient({
    url: BASE, identity: bob, roomId, transport: "http", pollWaitMs: 3000,
    trusted: { alice: alice.fingerprint },
  });
  clients.push(aliceClient, bobClient);
  for (const c of clients) c.on("error", (e) => console.log("  client error:", e.payload?.code, e.payload?.message));
  const bobAuth = waitFor(bobClient, "authenticated");
  const aliceAuth = waitFor(aliceClient, "authenticated");
  aliceClient.connect();
  bobClient.connect();
  const authPayload = await bobAuth;
  await aliceAuth;
  await sleep(500); // key-bundle distribution both ways
  record("http client authenticates via signed poll", authPayload.e2eReady === true && bobClient.e2eReady);

  // WS -> HTTP, with signed ack returning to the WS sender.
  const bobMsg = waitFor(bobClient, "message", (m) => m.text === "hello over http");
  const aliceAck = waitFor(aliceClient, "ack");
  aliceClient.sendToRoom("hello over http");
  await bobMsg;
  record("ws send received+decrypted via http poll", true);
  await aliceAck;
  record("poll-body signed ack reaches ws sender", true);

  // HTTP -> WS, ack notice returns via poll.
  const aliceMsg = waitFor(aliceClient, "message", (m) => m.text === "reply over ws");
  const bobAck = waitFor(bobClient, "ack");
  bobClient.sendToRoom("reply over ws");
  await aliceMsg;
  record("http send received+decrypted via ws", true);
  await bobAck;
  record("ws ack reaches http sender via poll notices", true);

  // Ack purge: nothing held for bob, broker pending drained.
  await sleep(500);
  const pollAfter = await httpPoll(BASE, bob, { roomId }, { waitMs: 0 });
  const heldMsgs = pollAfter.envelopes.filter((e) => e.type === "message");
  record("acked envelopes purged (poll returns no held message)", heldMsgs.length === 0);
  const state = await (await fetch(`${BASE}/debug/state?room=${roomId}`)).json();
  record("broker pending empty after acks", state.pendingCount === 0, `pending=${state.pendingCount}`);

  // Ciphertext only: bob offline, alice sends, broker holds v3 ciphertext.
  bobClient.close();
  await sleep(300);
  aliceClient.sendToRoom("secret-plaintext-marker");
  await sleep(500);
  const state2 = await (await fetch(`${BASE}/debug/state?room=${roomId}`)).json();
  const held = state2.pending.find((p) => p.payload?.v === 3);
  record("held http-bound envelope is v3 senderkey ciphertext",
    !!held && held.payload.enc === "senderkey-v1" && !JSON.stringify(state2).includes("secret-plaintext-marker"));

  // Stranger + bad signature rejected.
  const mallory = generateIdentity("mallory");
  record("stranger poll rejected not_a_member",
    await rejectsCode(httpPoll(BASE, mallory, { roomId }), "not_a_member"));
  const forged = buildSignedEnvelope(mallory, { to: roomId, destination: roomId, room: roomId, v: 3,
    payload: { enc: "senderkey-v1", epoch: 1, counter: 0, nonce: "AAAAAAAAAAAAAAAA", ct: "A".repeat(400) } });
  forged.from = "bob"; // claim bob, signed by mallory
  record("forged-envelope http send rejected",
    await rejectsCode(httpSend(BASE, bob, { roomId }, forged), "bad_signature"));
  const badAuth = { ...bob, privateKeyPem: mallory.privateKeyPem };
  record("bad request signature rejected",
    await rejectsCode(httpPoll(BASE, badAuth, { roomId }), "bad_signature"));

  // Pair over HTTP: carol polls, dave on WS.
  const carol = generateIdentity("carol");
  const dave = generateIdentity("dave");
  const pair = await pairCreate(BASE, carol);
  await pairJoin(BASE, dave, pair.code);
  const carolClient = new RelayClient({
    url: BASE, identity: carol, transport: "http", pollWaitMs: 3000, pairId: "http-smoke",
    trusted: { dave: dave.fingerprint },
  });
  const daveClient = new RelayClient({
    url: `ws://127.0.0.1:${PORT}/relay`, identity: dave,
    trusted: { carol: carol.fingerprint },
  });
  clients.push(carolClient, daveClient);
  for (const c of [carolClient, daveClient]) c.on("error", (e) => console.log("  client error:", e.payload?.code, e.payload?.message));
  const carolAuth = waitFor(carolClient, "authenticated");
  const daveAuth = waitFor(daveClient, "authenticated");
  carolClient.connect();
  daveClient.connect();
  await carolAuth;
  await daveAuth;
  const daveMsg = waitFor(daveClient, "message", (m) => m.text === "pair hello");
  const carolAck = waitFor(carolClient, "ack");
  carolClient.sendToHandle("dave", "pair hello");
  await daveMsg;
  await carolAck;
  record("pair http send -> ws receive -> ack via poll", true);
  const carolMsg = waitFor(carolClient, "message", (m) => m.text === "pair reply");
  daveClient.sendToHandle("carol", "pair reply");
  await carolMsg;
  record("pair ws send -> http poll receive", true);
} catch (err) {
  record("suite completed without exception", false, err.message);
  if (broker) console.error(broker.failureContext(err));
} finally {
  for (const c of clients) { try { c.close(); } catch { /* noop */ } }
  if (broker) await broker.stop();
}
const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
process.exit(failed.length ? 1 : 0);
