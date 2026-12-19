// DEV SMOKE TEST for the E2E layer (Phase 2): HPKE pair encryption,
// per-sender room keys, broker blindness, downgrade/tamper/transplant
// rejection, late-joiner and leaver cutoffs, offline key re-request,
// padding buckets, room cap. Starts its own `wrangler dev` on port 8790.
//
// Run: node test/e2e-smoke.mjs   (also part of `npm test`)

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import crypto from "node:crypto";
import WebSocket from "ws";
import {
  generateIdentity, fingerprintIdentity, RelayClient, buildSignedEnvelope, signAuth, authChallengeString,
  pairCreate, pairJoin, pairRegisterEnckey,
  roomCreate, roomJoin, roomInvite, roomLeave, roomRemove, roomStatus, roomRegisterEnckey, roomRelayUrl, rotateEncryptionKey,
} from "../client/client.mjs";
import {
  decodePadded, encodePadded, paddedLength,
  hpkeSealWithEphemeralSecret, hpkeOpenWithRawSecret,
} from "../client/e2e.mjs";
import { startBroker } from "./harness.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PORT = 8790;
const BASE = `http://127.0.0.1:${PORT}`;
const WS_URL = `ws://127.0.0.1:${PORT}/relay`;
const ROOM = `e2e-room-${Math.random().toString(36).slice(2, 8)}`;

const results = [];
function record(name, ok, detail = "") {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function waitFor(emitter, event, predicate = () => true, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error(`timeout waiting for ${event}`)); }, timeoutMs);
    const handler = (arg) => { if (predicate(arg)) { cleanup(); resolve(arg); } };
    const cleanup = () => { clearTimeout(timer); emitter.off(event, handler); };
    emitter.on(event, handler);
  });
}

async function rejects(promise, code) {
  try { await promise; return false; } catch (e) { return code ? e.code === code : true; }
}

// --- Unit: HPKE RFC 9180 Appendix A.2.1 vector --------------------------------
{
  const h = (s) => Buffer.from(s, "hex");
  const info = h("4f6465206f6e2061204772656369616e2055726e"); // "Ode on a Grecian Urn"
  const pkR = h("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
  const skR = h("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
  const pkE = h("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
  const skE = h("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600");
  const pt = h("4265617574792069732074727574682c20747275746820626561757479");
  const aad = h("436f756e742d30"); // "Count-0"
  const { enc, ct } = hpkeSealWithEphemeralSecret({
    recipientPublicKey: pkR, ephemeralSecret: skE, ephemeralPublicKey: pkE, info, aad, plaintext: pt,
  });
  record("HPKE enc matches RFC 9180 A.2.1",
    enc.toString("hex") === "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
  record("HPKE ciphertext matches RFC 9180 A.2.1",
    ct.toString("hex") === "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28");
  const opened = hpkeOpenWithRawSecret({ enc, recipientSecret: skR, recipientPublicKey: pkR, info, aad, ct });
  record("HPKE open recovers RFC plaintext", opened.equals(pt));
}

// --- Unit: padding buckets ------------------------------------------------------
{
  const cases = [[0, 256], [100, 256], [300, 1024], [2000, 4096], [9000, 16384], [20000, 32768]];
  record("padding buckets 256/1KiB/4KiB/16KiB then 16KiB multiples",
    cases.every(([n, bucket]) => paddedLength(n) === bucket && encodePadded("x".repeat(n)).length === bucket),
    cases.map(([n]) => `${n}->${paddedLength(n)}`).join(" "));
  record("padded encode/decode roundtrip", decodePadded(encodePadded("hello padded world")) === "hello padded world");
  const id = generateIdentity("fp", "fp");
  record("fingerprint covers both keys (differs from identity-only)",
    id.fingerprint === fingerprintIdentity(id.publicKey, id.encryptionPublicKey) &&
    id.fingerprint !== fingerprintIdentity(id.publicKey));
}

const persistDir = fs.mkdtempSync(path.join(os.tmpdir(), "muse-e2e-"));
let broker = null;

try {
  broker = await startBroker(root, PORT, ["--persist-to", persistDir,
    "--var", "ALLOWLIST_JSON:[]", "--var", "PAIR_ID:e2e-smoke",
    "--var", "MESSAGE_TTL_MS:30000", "--var", "DEBUG_STATE:1",
    "--var", "ALLOW_PLAINTEXT:1", // dev opt-in so the legacy (keyless) pair phase can exist
    "--var", "MAX_ROOMS:3", "--var", "ROOM_IDLE_TTL_MS:4000",
    "--var", "ROOM_MAX_OUTSTANDING_INVITES:3", "--var", "CREATE_LIMIT_PER_IP_PER_MIN:500",]);
  await broker.waitHealthy();
  record("broker starts (e2e build)", true);

  const mkPair = (identity, opts = {}) => {
    const c = new RelayClient({ url: WS_URL, identity, autoReconnect: false, pingMs: 0, ...opts });
    c.on("error", () => {});
    return c;
  };
  // Room members must be trusted by fingerprint (obtained out of band) before keys flow.
  const roomIdentities = {};
  const mkRoom = (identity, opts = {}) => {
    roomIdentities[identity.id] = identity;
    const trusted = Object.fromEntries(Object.values(roomIdentities).map((i) => [i.id, i.fingerprint]));
    const c = new RelayClient({ url: roomRelayUrl(BASE, ROOM), identity, autoReconnect: false, pingMs: 0, trusted, ...opts });
    c.on("error", () => {});
    return c;
  };
  /** Raw relay auth as `identity` (to place frames the real client would not). */
  const rawAs = (identity, url = WS_URL) => new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const frames = [];
    const timer = setTimeout(() => reject(new Error("rawAs timeout")), 6000);
    ws.on("message", (data) => {
      const f = JSON.parse(data.toString());
      frames.push(f);
      if (f.payload?.event === "challenge") {
        ws.send(JSON.stringify({ from: identity.id, to: "broker", id: crypto.randomUUID(), timestamp: new Date().toISOString(), type: "presence",
          payload: { event: "auth", identity: identity.id, signature: signAuth(identity, authChallengeString(f.payload.aud, f.payload.scope, f.payload.nonce, identity.id)) } }));
      } else if (f.payload?.event === "authenticated") { clearTimeout(timer); resolve({ ws, frames }); }
    });
    ws.on("error", reject);
  });

  // --- Pair: legacy identity (no encryption key) starts plaintext, flips E2E --
  const alice = generateIdentity("alice", "alice");
  delete alice.encryptionPublicKey;
  delete alice.encryptionPrivateKeyPem;
  alice.fingerprint = fingerprintIdentity(alice.publicKey);
  const bob = generateIdentity("bob", "bob");
  const created = await pairCreate(BASE, alice);
  const joined = await pairJoin(BASE, bob, created.code);
  record("pair with a legacy member is not E2E-ready", joined.e2eReady === false);

  // Legacy phase only: plaintext needs the explicit dev opt-in on both clients.
  const aliceC = mkPair(alice, { allowPlaintext: true, trusted: { bob: bob.fingerprint } });
  let bobC = mkPair(bob, { allowPlaintext: true, trusted: { alice: alice.fingerprint } });
  await Promise.all([aliceC.connect(), bobC.connect()]);
  const plainGot = waitFor(bobC, "message", (m) => m.text === "plaintext era");
  aliceC.sendToHandle("bob", "plaintext era");
  const plain = await plainGot;
  record("pre-E2E pair still exchanges signed plaintext v2", plain.encrypted === false && plain.envelope.v === 2);

  const aliceReady = waitFor(aliceC, "presence", (e) => e.payload?.event === "e2e_ready");
  const bobReady = waitFor(bobC, "presence", (e) => e.payload?.event === "e2e_ready");
  const reg = await pairRegisterEnckey(BASE, alice);
  await Promise.all([aliceReady, bobReady]);
  record("signed enckey registration flips pair to E2E-required + e2e_ready presence",
    reg.e2eReady === true && aliceC.e2eReady && bobC.e2eReady);

  const pairSecret = "pair-secret-7f3a9c";
  const secretGot = waitFor(bobC, "message", (m) => m.text === pairSecret);
  const ackGot = waitFor(aliceC, "ack", (a) => a.from === "bob");
  aliceC.sendToHandle("bob", pairSecret);
  const secretMsg = await secretGot;
  record("pair E2E roundtrip (HPKE v3, decrypted by peer)",
    secretMsg.encrypted === true && secretMsg.envelope.payload.enc === "hpke-v1");
  await ackGot;
  record("recipient's ack is signed and verified by the sender (signed ack)", true);
  const secondGot = waitFor(bobC, "message", (m) => m.text === "second pair message");
  aliceC.sendToHandle("bob", "second pair message");
  const secondMsg = await secondGot;
  record("pair messages carry a signed stream epoch and consecutive counter",
    secretMsg.envelope.payload.epoch > 1e12 && secondMsg.envelope.payload.epoch === secretMsg.envelope.payload.epoch &&
    secondMsg.envelope.payload.counter === secretMsg.envelope.payload.counter + 1,
    `epoch=${secretMsg.envelope.payload.epoch} counters ${secretMsg.envelope.payload.counter},${secondMsg.envelope.payload.counter}`);
  const stateP = bobC.pairHighWater.get("alice");
  record("recipient tracks a per-sender high-water mark", stateP?.epoch === secondMsg.envelope.payload.epoch && stateP?.counter === secondMsg.envelope.payload.counter);
  record("pair ciphertext envelope contains no plaintext",
    !JSON.stringify(secretMsg.envelope).includes(pairSecret));

  // Downgrade + tamper rejected by broker.
  const downgradeP = waitFor(aliceC, "error", (e) => e.payload?.code === "e2e_required");
  aliceC.sendRaw(buildSignedEnvelope(alice, { to: "bob", destination: "bob", payload: "downgrade attempt" }));
  await downgradeP;
  record("pair plaintext downgrade rejected e2e_required", true);

  const tamperP = waitFor(aliceC, "error", (e) => e.payload?.code === "bad_signature");
  const tampered = JSON.parse(JSON.stringify(secretMsg.envelope));
  tampered.id = crypto.randomUUID();
  tampered.payload = { ...tampered.payload, ct: (tampered.payload.ct[0] === "A" ? "B" : "A") + tampered.payload.ct.slice(1) };
  aliceC.sendRaw(tampered);
  await tamperP;
  record("tampered pair ciphertext rejected bad_signature", true);

  // Broker-blind held envelope: bob offline, debug state shows shape only.
  bobC.close();
  await sleep(300);
  const heldSecret = "held-pair-secret-b21d";
  aliceC.sendToHandle("bob", heldSecret);
  await sleep(400);
  // An unsigned (forged) ack for the held message must not purge it.
  const rawBob = await rawAs(bob);
  const heldId = (await (await fetch(`${BASE}/debug/state`)).json()).pending[0].id;
  const forgedAckErr = new Promise((resolve) => rawBob.ws.on("message", (d) => { const f = JSON.parse(d.toString()); if (f.payload?.code === "bad_ack_signature") resolve(f); }));
  rawBob.ws.send(JSON.stringify({ from: "bob", to: "alice", id: crypto.randomUUID(), timestamp: new Date().toISOString(), type: "ack", payload: { ackFor: heldId } }));
  await forgedAckErr;
  const afterForged = await (await fetch(`${BASE}/debug/state`)).json();
  record("unsigned ack rejected bad_ack_signature; message stays held", afterForged.pendingCount === 1);
  rawBob.ws.close();
  await sleep(300);
  const dbgPair = await (await fetch(`${BASE}/debug/state`)).json();
  record("broker debug state holds ciphertext shape only, no plaintext",
    dbgPair.e2eReady === true && dbgPair.pendingCount === 1 &&
    dbgPair.pending[0].payload.enc === "hpke-v1" &&
    !JSON.stringify(dbgPair).includes(heldSecret));
  bobC = mkPair(bob, { allowPlaintext: true, trusted: { alice: alice.fingerprint } });
  const heldGot = waitFor(bobC, "message", (m) => m.text === heldSecret);
  await bobC.connect();
  await heldGot;
  record("held pair ciphertext delivered + decrypted on reconnect", true);
  aliceC.close();
  bobC.close();

  // --- Rooms: sender-key E2E ---------------------------------------------------
  const carol = generateIdentity("carol", "carol");
  const roomCreated = await roomCreate(BASE, alice, { roomId: ROOM });
  const bobJoined = await roomJoin(BASE, bob, ROOM, roomCreated.code);
  const invite2 = await roomInvite(BASE, alice, ROOM);
  const carolJoined = await roomJoin(BASE, carol, ROOM, invite2.code);
  record("room with full encryption-key coverage is E2E-ready at join",
    bobJoined.e2eReady === true && carolJoined.e2eReady === true &&
    carolJoined.members.every((m) => m.encryptionPublicKey));

  // The three founding members have compared fingerprints out of band.
  for (const i of [alice, bob, carol]) roomIdentities[i.id] = i;
  const aliceR = mkRoom(alice);
  const bobR = mkRoom(bob);
  let carolR = mkRoom(carol);
  await aliceR.connect();
  await bobR.connect();
  await carolR.connect();
  await sleep(600); // key distribution settles

  const roomSecret = "room-secret-91e4";
  const bobRoomGot = waitFor(bobR, "message", (m) => m.text === roomSecret);
  const carolRoomGot = waitFor(carolR, "message", (m) => m.text === roomSecret);
  aliceR.sendToRoom(roomSecret);
  const [bobRoomMsg] = await Promise.all([bobRoomGot, carolRoomGot]);
  record("room fan-out E2E roundtrip (senderkey v3)",
    bobRoomMsg.encrypted === true && bobRoomMsg.envelope.payload.enc === "senderkey-v1" &&
    !JSON.stringify(bobRoomMsg.envelope).includes(roomSecret));

  // Offline member recovers via key re-request (fresh client, no key state).
  carolR.close();
  await sleep(300);
  const offlineSecret = "offline-room-secret-55aa";
  aliceR.sendToRoom(offlineSecret);
  await sleep(400);
  const dbgRoom = await (await fetch(`${BASE}/debug/state?room=${ROOM}`)).json();
  record("room debug state holds senderkey shape only, no plaintext",
    dbgRoom.e2eReady === true && !JSON.stringify(dbgRoom).includes(offlineSecret) &&
    dbgRoom.pending.some((p) => p.payload.enc === "senderkey-v1"));
  carolR = mkRoom(carol);
  const carolRecovered = waitFor(carolR, "message", (m) => m.text === offlineSecret);
  await carolR.connect();
  await carolRecovered;
  record("offline member recovers held room message via key re-request", true);
  record("fresh client after state loss draws a time-derived epoch receivers accept (not epoch 1)",
    carolR.ownSenderKey.epoch > Date.now() - 120_000);

  // Late joiner cannot decrypt prior epoch.
  const priorSecret = "prior-epoch-secret-08cd";
  const bobPrior = waitFor(bobR, "message", (m) => m.text === priorSecret);
  aliceR.sendToRoom(priorSecret);
  const priorMsg = await bobPrior;
  const priorEpoch = priorMsg.envelope.payload.epoch;
  const dave = generateIdentity("dave", "dave");
  const invite3 = await roomInvite(BASE, alice, ROOM);
  await roomJoin(BASE, dave, ROOM, invite3.code);
  const daveR = mkRoom(dave, { decryptStuckMs: 300 });
  await daveR.connect();
  await sleep(600);
  // Unverified new member: nobody has trusted dave yet, so no sender key flows to dave.
  const unverifiedSeen = aliceR.members.get("dave")?.verified === false;
  const secretForTrusted = "unverified-dave-must-not-read-3c19";
  let daveReadEarly = false;
  daveR.on("message", (m) => { if (m.text === secretForTrusted) daveReadEarly = true; });
  const bobGotTrusted = waitFor(bobR, "message", (m) => m.text === secretForTrusted);
  // F1 send guard: default send blocks while dave is unpinned...
  let guardCode = null;
  try { aliceR.sendToRoom("must-not-send-while-unpinned"); } catch (e) { guardCode = e.code; }
  record("F1 send guard blocks room send while a member is unpinned", guardCode === "room_members_unpinned", `code=${guardCode}`);
  // ...explicit opt-in still allows excluding unverified members.
  aliceR.sendToRoom(secretForTrusted, { allowUnverifiedMembers: true });
  await bobGotTrusted;
  // F4: dave cannot decrypt (unverified, no bundle); stuck escalation fires
  // on his side and notifies alice as sender.
  const stuckP = waitFor(daveR, "decrypt_stuck", (e) => e.from === "alice");
  const peerStuckP = waitFor(aliceR, "peer_decrypt_stuck", (e) => e.from === "dave");
  await stuckP;
  record("F4 decrypt_stuck escalates on receiver after bounded wait", true);
  await peerStuckP;
  record("F4 peer_decrypt_stuck notifies sender", true);
  await sleep(500);
  record("new room member is surfaced as unverified and receives no sender key until trusted",
    unverifiedSeen && !daveReadEarly && aliceR.ownSenderKey.distributedTo.every((id) => id !== "dave"),
    `distributedTo=${aliceR.ownSenderKey.distributedTo.join(",")}`);
  // Explicit trust affordance: members record dave's fingerprint (obtained out of band).
  for (const c of [aliceR, bobR, carolR]) c.trustMember("dave", dave.fingerprint);
  await sleep(700);
  const daveGot = waitFor(daveR, "message", (m) => m.text === "after join hello");
  aliceR.sendToRoom("after join hello");
  const afterJoin = await daveGot;
  record("late joiner receives post-join traffic under rotated epoch",
    afterJoin.encrypted === true && afterJoin.envelope.payload.epoch > priorEpoch,
    `epoch ${priorEpoch} -> ${afterJoin.envelope.payload.epoch}`);
  record("late joiner holds no key for the prior epoch",
    !daveR.receivedSenderKeys.has(`alice:${priorEpoch}`));

  // Transplant: room message ciphertext replayed as a key_bundle frame.
  const transplantP = waitFor(aliceR, "error", (e) => ["bad_signature", "bad_envelope"].includes(e.payload?.code));
  const transplant = JSON.parse(JSON.stringify(afterJoin.envelope));
  transplant.id = crypto.randomUUID();
  transplant.type = "key_bundle";
  transplant.to = "bob";
  aliceR.sendRaw(transplant);
  const transplantErr = await transplantP;
  record("ciphertext transplanted to key_bundle frame rejected", true, transplantErr.payload.code);

  // Manual sender-key rotation.
  const epochBefore = bobR.ownSenderKey.epoch;
  bobR.rotateSenderKey();
  const aliceRotated = waitFor(aliceR, "message", (m) => m.text === "after manual rotate");
  bobR.sendToRoom("after manual rotate");
  await aliceRotated;
  record("manual sender-key rotation distributes + decrypts under a strictly newer epoch", bobR.ownSenderKey.epoch > epochBefore);

  // Encryption-key rotation: bob re-registers; peers re-seal; traffic flows.
  rotateEncryptionKey(bob);
  const enckeySeen = waitFor(aliceR, "presence", (e) => e.payload?.event === "enckey_updated" && e.payload?.member?.id === "bob");
  await roomRegisterEnckey(BASE, bob, ROOM);
  await enckeySeen;
  await sleep(600);
  const bobAfterEnckey = waitFor(bobR, "message", (m) => m.text === "sealed to new key");
  aliceR.sendToRoom("sealed to new key");
  await bobAfterEnckey;
  record("traffic flows after member encryption-key rotation", true);

  // Leaver cannot decrypt post-rotation traffic.
  const carolEpochsBefore = [...carolR.receivedSenderKeys.keys()].filter((k) => k.startsWith("alice:"));
  await roomLeave(BASE, carol, ROOM);
  await sleep(600); // remaining members rotate on member_left
  const postLeaveSecret = "post-leave-secret-3e77";
  const bobPostLeave = waitFor(bobR, "message", (m) => m.text === postLeaveSecret);
  aliceR.sendToRoom(postLeaveSecret);
  const postLeave = await bobPostLeave;
  record("leaver holds no key for post-rotation epoch",
    !carolR.receivedSenderKeys.has(`alice:${postLeave.envelope.payload.epoch}`) &&
    carolEpochsBefore.every((k) => k !== `alice:${postLeave.envelope.payload.epoch}`),
    `post-leave epoch ${postLeave.envelope.payload.epoch}`);

  // Creator-only member removal (F11).
  const daveRemoved = waitFor(daveR, "close", (c) => c.code === 4414);
  record("non-creator cannot remove a member", await rejects(roomRemove(BASE, bob, ROOM, "dave"), "not_creator"));
  const removed = await roomRemove(BASE, alice, ROOM, "dave");
  await daveRemoved;
  record("room creator removes a member; their socket is closed 4414", removed.removed === "dave");

  // Legacy joiner cannot downgrade an E2E room.
  const eve = generateIdentity("eve", "eve");
  delete eve.encryptionPublicKey;
  delete eve.encryptionPrivateKeyPem;
  const invite4 = await roomInvite(BASE, alice, ROOM);
  record("keyless joiner rejected from E2E room (no downgrade)",
    await rejects(roomJoin(BASE, eve, ROOM, invite4.code), "e2e_required"));

  aliceR.close();
  bobR.close();
  carolR.close();
  daveR.close();

  // --- Invite cap (ROOM_MAX_OUTSTANDING_INVITES=3) ----------------------------
  const capMints = [];
  for (let i = 0; i < 4; i++) {
    try { await roomInvite(BASE, alice, ROOM); capMints.push("ok"); } catch (e) { capMints.push(e.code); }
  }
  record("outstanding room invites are capped", capMints.includes("invite_limit") && capMints[0] === "ok", capMints.join(","));

  // --- Room cap (MAX_ROOMS=3; main room is 1) ----------------------------------
  await roomCreate(BASE, alice, { roomId: `${ROOM}-a` });
  await roomCreate(BASE, alice, { roomId: `${ROOM}-b` });
  record("room creation beyond MAX_ROOMS rejected room_limit",
    await rejects(roomCreate(BASE, alice, { roomId: `${ROOM}-c` }), "room_limit"));
  await roomLeave(BASE, alice, `${ROOM}-a`); // sole member: dissolves, frees slot
  const capC = await roomCreate(BASE, alice, { roomId: `${ROOM}-c` });
  record("dissolved room frees its cap slot", capC.roomId === `${ROOM}-c`);

  // --- Idle-room TTL (ROOM_IDLE_TTL_MS=4000): rooms nobody is connected to dissolve and free slots ---
  await sleep(7500);
  const idleStatuses = await Promise.all([ROOM, `${ROOM}-b`, `${ROOM}-c`].map((r) => roomStatus(BASE, r)));
  record("idle rooms dissolve after the idle TTL (all three slots freed)", idleStatuses.every((st) => st.exists === false), JSON.stringify(idleStatuses.map((x) => x.exists)));

  // --- Atomic reserve/create: a failed create releases only its own slot ---------
  const badSig = async (roomId) => {
    const z = generateIdentity("zed", "zed");
    const res = await fetch(`${BASE}/rooms/create`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({
      roomId, id: "zed", handle: "zed", publicKey: z.publicKey, signature: "AAAA" }) });
    return (await res.json()).error;
  };
  const badCodes = [await badSig(`${ROOM}-bad1`), await badSig(`${ROOM}-bad2`), await badSig(`${ROOM}-bad3`)];
  record("failed (bad-signature) creates reserve then release their slot", badCodes.every((c) => c === "bad_signature"), badCodes.join(","));
  const racers = ["r1", "r2", "r3", "r4"].map((n) => generateIdentity(n, n));
  const raceRoom = `${ROOM}-race`;
  const raced = await Promise.allSettled(racers.map((r) => roomCreate(BASE, r, { roomId: raceRoom })));
  const winners = raced.filter((r) => r.status === "fulfilled").length;
  const loserCodes = raced.filter((r) => r.status === "rejected").map((r) => r.reason.code);
  record("concurrent creates of one room id: exactly one wins, the rest get room_exists",
    winners === 1 && loserCodes.length === 3 && loserCodes.every((c) => c === "room_exists"), `winners=${winners} losers=${loserCodes.join(",")}`);
  // If any failed create had released the live room's slot (or a bad-sig leaked one), the cap would be mis-counted now.
  await roomCreate(BASE, alice, { roomId: `${ROOM}-f1` });
  await roomCreate(BASE, alice, { roomId: `${ROOM}-f2` });
  record("slot accounting stays exact after failures and races (cap hit at exactly MAX_ROOMS=3)",
    await rejects(roomCreate(BASE, alice, { roomId: `${ROOM}-f3` }), "room_limit"));
} catch (err) {
  record("e2e smoke harness", false, err.message);
  console.error("\n" + (broker ? broker.failureContext(err) : "(broker never started)"));
} finally {
  if (broker) await broker.stop();
  fs.rmSync(persistDir, { recursive: true, force: true });
}

const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} e2e smoke checks passed`);
process.exit(failed.length ? 1 : 0);
