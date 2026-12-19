// DEV SMOKE TEST for headless rooms + hardening pack.
// Starts its own `wrangler dev` on port 8789 with isolated storage, a short
// message TTL, a bootstrap token, and tight rate/invite limits so the
// hardening paths trip quickly.
//
// Run: node test/rooms-smoke.mjs   (also part of `npm test`)

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import WebSocket from "ws";
import {
  generateIdentity, RelayClient, buildSignedEnvelope, signAuth, authChallengeString,
  pairCreate, roomCreate, roomJoin, roomInvite, roomSetInvitePolicy, networkTree, roomLeave, roomStatus, roomRelayUrl,
} from "../client/client.mjs";
import { startBroker } from "./harness.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PORT = 8789;
const BASE = `http://127.0.0.1:${PORT}`;
const ROOM = `smoke-room-${Math.random().toString(36).slice(2, 8)}`; // unique: local DO state may persist across runs
const BOOTSTRAP = "smoke-bootstrap-token";
const TTL_MS = 3000;

const results = [];
function record(name, ok, detail = "") {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function rejects(promise, code) {
  try { await promise; return false; } catch (e) { return code ? e.code === code : true; }
}

function waitFor(emitter, event, predicate = () => true, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error(`timeout waiting for ${event}`)); }, timeoutMs);
    const handler = (arg) => { if (predicate(arg)) { cleanup(); resolve(arg); } };
    const cleanup = () => { clearTimeout(timer); emitter.off(event, handler); };
    emitter.on(event, handler);
  });
}

/**
 * Raw relay auth attempt from a chosen source IP (the broker keys throttles on
 * cf-connecting-ip; locally that header is whatever we send). `answer(challenge)`
 * returns the auth signature to send. Resolves {code|authenticated, closeCode}.
 */
function rawAuth(url, ip, id, answer) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers: { "cf-connecting-ip": ip } });
    let challenge = null;
    let result = null;
    const timer = setTimeout(() => { try { ws.terminate(); } catch { /* noop */ } reject(new Error("rawAuth timeout")); }, 6000);
    ws.on("message", (data) => {
      const f = JSON.parse(data.toString());
      if (f.type === "presence" && f.payload?.event === "challenge") {
        challenge = f.payload;
        ws.send(JSON.stringify({ from: id, to: "broker", id: crypto.randomUUID(), timestamp: new Date().toISOString(), type: "presence",
          payload: { event: "auth", identity: id, signature: answer(challenge) } }));
      } else if (f.type === "presence" && f.payload?.event === "authenticated") {
        clearTimeout(timer);
        resolve({ authenticated: true, challenge });
        ws.terminate();
      } else if (f.type === "error") {
        result = { code: f.payload?.code };
      }
    });
    ws.on("close", (code) => { clearTimeout(timer); resolve({ ...(result ?? {}), closeCode: code, challenge }); });
    ws.on("error", () => {});
  });
}

const persistDir = fs.mkdtempSync(path.join(os.tmpdir(), "muse-rooms-"));
let broker = null;

try {
  const alice = generateIdentity("alice", "alice");
  const bob = generateIdentity("bob", "bob");
  const carol = generateIdentity("carol", "carol");
  const mallory = generateIdentity("mallory", "mallory");
  const daveBobHandle = generateIdentity("dave", "bob");

  broker = await startBroker(root, PORT, ["--persist-to", persistDir,
    "--var", "ALLOWLIST_JSON:[]", "--var", "PAIR_ID:rooms-smoke",
    "--var", `MESSAGE_TTL_MS:${TTL_MS}`, "--var", `MAILBOX_TTL_MS:${TTL_MS}`, // v3 expiry alarm exercises the mailbox TTL
    "--var", "DEBUG_STATE:1",
    "--var", `BOOTSTRAP_TOKEN:${BOOTSTRAP}`,
    "--var", "RATE_LIMIT_PER_IDENTITY_PER_MIN:8",
    "--var", "INVITE_FAIL_LIMIT_PER_MIN:3",
    "--var", "AUTH_FAIL_LIMIT_PER_MIN:3",
    "--var", "CREATE_LIMIT_PER_IP_PER_MIN:6",
    "--var", "ROOM_MAX_OUTSTANDING_INVITES:50",]);

  await broker.waitHealthy();
  record("broker starts (rooms build)", true);

  // Bootstrap lock gates room creation, and is checked at the Worker edge BEFORE
  // the per-IP create throttle (CREATE_LIMIT_PER_IP_PER_MIN=6): a burst of
  // unauthorized creates must stay bootstrap_required, never trip rate_limited
  // (which would mean they reached the registry Durable Object).
  record("room-create without bootstrap token rejected",
    await rejects(roomCreate(BASE, alice, { roomId: ROOM }), "bootstrap_required"));
  const unauthCodes = [];
  for (let i = 0; i < 12; i++) {
    try { await roomCreate(BASE, alice, { roomId: `unauth-${i}-${ROOM}` }); unauthCodes.push("created"); } catch (e) { unauthCodes.push(e.code); }
  }
  record("bootstrap check precedes any Durable Object call (12 unauthorized creates: all bootstrap_required, none throttled)",
    unauthCodes.every((c) => c === "bootstrap_required"), unauthCodes.join(","));
  const unauthStatus = await roomStatus(BASE, `unauth-0-${ROOM}`);
  record("unauthorized creates left no room behind", unauthStatus.exists === false);
  const bigCreate = await fetch(`${BASE}/rooms/create`, { method: "POST", headers: { "content-type": "application/json", "x-bootstrap-token": BOOTSTRAP }, body: JSON.stringify({ pad: "x".repeat(60_000) }) });
  record("oversized room-create body rejected 413 at the edge", bigCreate.status === 413 && (await bigCreate.json()).error === "too_large");
  const created = await roomCreate(BASE, alice, { roomId: ROOM, name: "Smoke Room", bootstrapToken: BOOTSTRAP });
  record("room-create with bootstrap token returns room + invite",
    created.roomId === ROOM && typeof created.code === "string" && created.self.fingerprint === alice.fingerprint);
  record("second room-create with same id rejected",
    await rejects(roomCreate(BASE, bob, { roomId: ROOM, bootstrapToken: BOOTSTRAP }), "room_exists"));

  // Invite throttling: repeated wrong codes from one claimed id trip the limit.
  let throttleCodes = [];
  for (let i = 0; i < 4; i++) {
    try { await roomJoin(BASE, mallory, ROOM, "wrong-code"); throttleCodes.push("joined"); }
    catch (e) { throttleCodes.push(e.code); }
  }
  record("invite attempts throttled after repeated failures",
    throttleCodes.slice(0, 3).every((c) => c === "invalid_invite") && throttleCodes[3] === "rate_limited",
    throttleCodes.join(","));

  // Member mints a second invite; bob and carol join with the two codes.
  const invite2 = await roomInvite(BASE, alice, ROOM);
  const bobJoined = await roomJoin(BASE, bob, ROOM, created.code);
  record("bob joins with creator invite", bobJoined.joined === true && bobJoined.members.length === 2);
  const carolJoined = await roomJoin(BASE, carol, ROOM, invite2.code);
  record("carol joins with member-minted invite", carolJoined.joined === true && carolJoined.members.length === 3);
  // Network membership: joining made bob a member; he can create his own
  // room and invite others without the operator bootstrap token. A stranger
  // who never joined cannot.
  const bobRoom = await roomCreate(BASE, bob, { roomId: `bob-${ROOM}`, name: "Bob's Room" });
  record("network member creates own room without bootstrap token",
    bobRoom.roomId === `bob-${ROOM}` && typeof bobRoom.code === "string");
  const tree = await networkTree(BASE, bob);
  record("invite tree visible to members with lineage",
    tree.members.some((m) => m.id === "bob" && m.invitedBy === "alice") &&
    tree.members.some((m) => m.id === "alice" && m.invitedBy === null), JSON.stringify(tree.members));
  record("invite tree refused to strangers",
    await rejects(networkTree(BASE, mallory), "not_a_member"));
  await roomSetInvitePolicy(BASE, alice, ROOM, "creator");
  record("creator-only invite policy blocks member mints",
    await rejects(roomInvite(BASE, bob, ROOM), "invite_policy"));
  await roomSetInvitePolicy(BASE, alice, ROOM, "any");
  const inviteAfterPolicy = await roomInvite(BASE, bob, ROOM);
  record("policy back to any: member mints again", typeof inviteAfterPolicy.code === "string");
  record("stranger who never joined cannot create a room",
    await rejects(roomCreate(BASE, mallory, { roomId: `mallory-${ROOM}` }), "bootstrap_required"));
  record("invite code is single-use",
    await rejects(roomJoin(BASE, generateIdentity("eve", "eve"), ROOM, created.code), "invalid_invite"));

  const invite3 = await roomInvite(BASE, bob, ROOM);
  record("duplicate handle in room rejected",
    await rejects(roomJoin(BASE, daveBobHandle, ROOM, invite3.code), "identity_conflict"));
  const publicStatus = await roomStatus(BASE, ROOM);
  record("room status reports member count without member list or name",
    publicStatus.memberCount === 3 && !("name" in publicStatus) && !("members" in publicStatus) && !JSON.stringify(publicStatus).includes("Smoke Room"),
    JSON.stringify(publicStatus));

  // Members must be trusted by fingerprint (obtained out of band) before keys flow.
  const fingerprints = { alice: alice.fingerprint, bob: bob.fingerprint, carol: carol.fingerprint };
  const mk = (identity) => {
    const c = new RelayClient({ url: roomRelayUrl(BASE, ROOM), identity, autoReconnect: false, pingMs: 0, trusted: fingerprints });
    c.on("error", () => {});
    return c;
  };

  // Auth lockout isolation (AUTH_FAIL_LIMIT_PER_MIN=3, keyed by claimed id + source IP).
  const relayUrl = roomRelayUrl(BASE, ROOM);
  const bad = () => "AAAA";
  const strangerCodes = [];
  for (let i = 0; i < 5; i++) strangerCodes.push((await rawAuth(relayUrl, "10.9.9.1", "alice", bad)).code);
  record("stranger's failed auths as a known id trip the throttle for that source", strangerCodes.slice(0, 3).every((c) => c === "auth_failed") && strangerCodes[3] === "rate_limited", strangerCodes.join(","));
  const ownerElsewhere = await rawAuth(relayUrl, "10.9.9.2", "alice", (ch) => signAuth(alice, authChallengeString(ch.aud, ch.scope, ch.nonce, "alice")));
  record("owner from another address is not locked out by the stranger's failures", ownerElsewhere.authenticated === true, JSON.stringify({ ...ownerElsewhere, challenge: undefined }));
  const ownerSameIp = await rawAuth(relayUrl, "10.9.9.1", "alice", (ch) => signAuth(alice, authChallengeString(ch.aud, ch.scope, ch.nonce, "alice")));
  record("a valid owner signature is never refused, even from the throttled address", ownerSameIp.authenticated === true, JSON.stringify({ ...ownerSameIp, challenge: undefined }));
  const wrongAud = await rawAuth(relayUrl, "10.9.9.3", "alice", (ch) => signAuth(alice, authChallengeString("evil.example", ch.scope, ch.nonce, "alice")));
  record("auth signed for a different audience is rejected (audience binding)", wrongAud.code === "auth_failed", JSON.stringify(wrongAud.code));
  const wrongScope = await rawAuth(relayUrl, "10.9.9.4", "alice", (ch) => signAuth(alice, authChallengeString(ch.aud, "room:other-room", ch.nonce, "alice")));
  record("auth signed for a different scope is rejected", wrongScope.code === "auth_failed", JSON.stringify(wrongScope.code));
  const legacySig = await rawAuth(relayUrl, "10.9.9.5", "alice", (ch) => crypto.sign(null, Buffer.from(`${ch.nonce}.alice`), crypto.createPrivateKey(alice.privateKeyPem)).toString("base64url"));
  record("legacy '<nonce>.<id>' auth signature is rejected", legacySig.code === "auth_failed", JSON.stringify(legacySig.code));
  const challengeShape = ownerElsewhere.challenge;
  record("challenge names audience (broker host) and scope", challengeShape?.aud === `127.0.0.1:${PORT}` && challengeShape?.scope === `room:${ROOM}`, JSON.stringify({ aud: challengeShape?.aud, scope: challengeShape?.scope }));

  const aliceC = mk(alice);
  const aliceAuth = await aliceC.connect();
  record("alice authenticates to room with member list + public keys, E2E-ready",
    aliceAuth.room === ROOM && aliceAuth.members.length === 3 && aliceAuth.e2eReady === true &&
    aliceAuth.members.every((m) => typeof m.publicKey === "string" && typeof m.encryptionPublicKey === "string"));

  const bobOnline = waitFor(aliceC, "presence", (e) => e.payload?.event === "member_online" && e.payload?.member?.id === "bob");
  const bobC = mk(bob);
  await bobC.connect();
  await bobOnline;
  record("member_online presence delivered", true);

  const carolC = mk(carol);
  await carolC.connect();

  // Non-member cannot authenticate to the room.
  const malloryC = mk(mallory);
  let denied = false;
  malloryC.on("error", (e) => { if (e.payload?.code === "auth_failed") denied = true; });
  await malloryC.connect().catch(() => { denied = true; });
  await sleep(300);
  malloryC.close();
  record("non-member rejected from room relay", denied);

  // Fan-out: alice -> room; bob and carol receive; alice gets both acks + receipt.
  const bobGot = waitFor(bobC, "message", (m) => m.text === "hello room");
  const carolGot = waitFor(carolC, "message", (m) => m.text === "hello room");
  const receiptP = waitFor(aliceC, "receipt", (e) => e.payload?.event === "accepted");
  const ackFrom = [];
  aliceC.on("ack", (e) => ackFrom.push(e.from));
  const m1Id = aliceC.sendToRoom("hello room");
  const [m1Bob, m1Carol, receipt] = await Promise.all([bobGot, carolGot, receiptP]);
  record("room message fans out E2E-encrypted to all other members, tagged by room+sender",
    m1Bob.fromHandle === "alice" && m1Bob.room === ROOM && m1Carol.fromHandle === "alice" &&
    m1Bob.encrypted === true && m1Bob.envelope.payload.enc === "senderkey-v1");
  record("receipt carries broker sequence number", receipt.payload.forId === m1Id && Number.isInteger(receipt.payload.seq));
  await sleep(400);
  record("per-member acks forwarded to sender (purge after all ack)",
    ackFrom.includes("bob") && ackFrom.includes("carol"), ackFrom.join(","));
  const dbg = await (await fetch(`${BASE}/debug/state?room=${ROOM}`)).json();
  record("room pending empty after all members ack", dbg.pendingCount === 0, `pending=${dbg.pendingCount}`);

  // replyTo carried, sequence monotonic.
  const aliceGotReply = waitFor(aliceC, "message", (m) => m.text === "hi alice");
  bobC.sendToRoom("hi alice", { replyTo: m1Id });
  const reply = await aliceGotReply;
  record("replyTo carried through fan-out", reply.replyTo === m1Id);
  record("sequence numbers increase monotonically", reply.seq > m1Bob.seq, `${m1Bob.seq} -> ${reply.seq}`);
  await sleep(300);

  // Tampered ciphertext rejected (signature covers ciphertext), not fanned out.
  let bobSawForged = false;
  bobC.on("message", (m) => { if (m.text === "forged") bobSawForged = true; });
  const badSigP = waitFor(aliceC, "error", (e) => e.payload?.code === "bad_signature");
  const forged = JSON.parse(JSON.stringify(m1Bob.envelope));
  forged.id = crypto.randomUUID();
  forged.payload = { ...forged.payload, ct: (forged.payload.ct[0] === "A" ? "B" : "A") + forged.payload.ct.slice(1) };
  aliceC.sendRaw(forged);
  await badSigP;
  await sleep(300);
  record("tampered ciphertext rejected with bad_signature, not delivered", !bobSawForged);

  // Plaintext downgrade rejected in an E2E-required room.
  const downgradeP = waitFor(aliceC, "error", (e) => e.payload?.code === "e2e_required");
  aliceC.sendRaw(buildSignedEnvelope(alice, { to: ROOM, destination: ROOM, room: ROOM, payload: "plaintext downgrade" }));
  await downgradeP;
  record("plaintext v2 rejected with e2e_required in E2E room", true);

  // Replay of a purged envelope id rejected.
  const replayP = waitFor(aliceC, "error", (e) => e.payload?.code === "replay_rejected");
  aliceC.sendRaw(m1Bob.envelope);
  await replayP;
  record("replay of purged envelope rejected", true);

  // Offline member: held delivery + duplicate-pending idempotence.
  const bobOffline = waitFor(aliceC, "presence", (e) => e.payload?.event === "member_offline" && e.payload?.member?.id === "bob");
  bobC.close();
  await bobOffline;
  record("member_offline presence delivered", true);
  const carolHeld = waitFor(carolC, "message", (m) => m.text === "held hello");
  aliceC.sendToRoom("held hello");
  const heldMsg = await carolHeld;
  const dupReceiptP = waitFor(aliceC, "receipt", (e) => e.payload?.duplicate === true);
  aliceC.sendRaw(heldMsg.envelope); // exact resubmission while still pending for bob
  await dupReceiptP;
  record("duplicate submission while pending is idempotent (duplicate receipt)", true);

  const bob2 = mk(bob);
  let heldCount = 0;
  bob2.on("message", (m) => { if (m.text === "held hello") heldCount += 1; });
  const bob2Held = waitFor(bob2, "message", (m) => m.text === "held hello");
  await bob2.connect();
  await bob2Held;
  await sleep(400);
  record("offline member receives held message once on reconnect", heldCount === 1, `count=${heldCount}`);

  // Expiry notice names unacked recipients (alarm-driven, no traffic needed).
  carolC.close();
  await sleep(300);
  const expiredP = waitFor(aliceC, "expired", (e) => Array.isArray(e.payload?.unacked), TTL_MS + 5000);
  const expireId = aliceC.sendToRoom("will expire");
  const expired = await expiredP;
  record("expiry notice fires via alarm naming unacked member",
    expired.payload.forId === expireId && expired.payload.unacked.includes("carol"),
    JSON.stringify(expired.payload.unacked));

  // Rate limit trips for a bursting identity (limit 8/min in this server).
  const carol2 = mk(carol);
  await carol2.connect();
  const rateP = waitFor(carol2, "error", (e) => e.payload?.code === "rate_limited");
  for (let i = 0; i < 9; i++) carol2.sendToRoom(`burst ${i}`);
  await rateP;
  record("per-identity rate limit trips", true);
  await sleep(300);

  // Leave: presence to others, socket closed 4411, membership gone.
  const leftP = waitFor(aliceC, "presence", (e) => e.payload?.event === "member_left" && e.payload?.member?.id === "carol");
  const carolClosed = waitFor(carol2, "close", (c) => c.code === 4411);
  const leaveRes = await roomLeave(BASE, carol, ROOM);
  await Promise.all([leftP, carolClosed]);
  record("leave broadcasts member_left and closes leaver socket (4411)",
    leaveRes.left === true && leaveRes.memberCount === 2);
  record("room status reflects leave", (await roomStatus(BASE, ROOM)).memberCount === 2);
  const carol3 = mk(carol);
  let carolDenied = false;
  carol3.on("error", (e) => { if (e.payload?.code === "auth_failed") carolDenied = true; });
  await carol3.connect().catch(() => { carolDenied = true; });
  await sleep(300);
  carol3.close();
  record("former member can no longer authenticate", carolDenied);

  // Bootstrap lock also gates pair-create.
  record("pair-create without bootstrap token rejected",
    await rejects(pairCreate(BASE, alice), "bootstrap_required"));
  const pairCreated = await pairCreate(BASE, alice, { bootstrapToken: BOOTSTRAP });
  record("pair-create with bootstrap token succeeds", typeof pairCreated.code === "string");

  // Invite mint rate limit (5/member/min; alice already minted invite2 above).
  const mintCodes = [];
  for (let i = 0; i < 6; i++) {
    try { await roomInvite(BASE, alice, ROOM); mintCodes.push("ok"); } catch (e) { mintCodes.push(e.code); }
  }
  record("invite minting is rate limited per member", mintCodes.includes("rate_limited") && mintCodes[0] === "ok", mintCodes.join(","));

  // Per-IP create throttle (6/min): authorized creates eventually trip rate_limited.
  const createCodes = [];
  for (let i = 0; i < 8; i++) {
    try { await roomCreate(BASE, alice, { roomId: `thr-${i}-${ROOM}`, bootstrapToken: BOOTSTRAP }); createCodes.push("created"); } catch (e) { createCodes.push(e.code); }
  }
  record("pair/room creation is throttled per source IP", createCodes.includes("rate_limited") && createCodes[0] === "created", createCodes.join(","));

  aliceC.close();
  bob2.close();
  carol2.close();
} catch (err) {
  record("rooms smoke harness", false, err.message);
  console.error("\n" + (broker ? broker.failureContext(err) : "(broker never started)"));
} finally {
  if (broker) await broker.stop();
  fs.rmSync(persistDir, { recursive: true, force: true });
}

const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} rooms smoke checks passed`);
process.exit(failed.length ? 1 : 0);
