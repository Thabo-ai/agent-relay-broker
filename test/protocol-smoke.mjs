// DEV SMOKE TEST ONLY — not the hello-world example.
// The hello-world example (see README) is two real Muse agents, each running
// this connector, exchanging messages through the broker. This script merely
// checks the wire protocol locally: wrangler dev + two connector instances.
//
// Run: npm test   (or: node test/protocol-smoke.mjs)

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { generateIdentity, RelayClient, allowlistEntry, buildSignedEnvelope } from "../client/client.mjs";
import { startBroker } from "./harness.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PORT = 8787;
const BASE = `http://127.0.0.1:${PORT}`;
const WS_URL = `ws://127.0.0.1:${PORT}/relay`;
const TTL_MS = 1500;

const results = [];
function record(name, ok, detail = "") {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function waitFor(emitter, event, predicate = () => true, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error(`timeout waiting for ${event}`)); }, timeoutMs);
    const handler = (arg) => { if (predicate(arg)) { cleanup(); resolve(arg); } };
    const cleanup = () => { clearTimeout(timer); emitter.off(event, handler); };
    emitter.on(event, handler);
  });
}

async function debugState() {
  const res = await fetch(`${BASE}/debug/state`);
  if (!res.ok) throw new Error(`debug/state ${res.status}`);
  return res.json();
}

async function waitPendingZero(timeoutMs = 4000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const s = await debugState();
    if (s.pendingCount === 0) return true;
    await sleep(100);
  }
  return false;
}

const pairIdentities = {};
function makeClient(identity) {
  pairIdentities[identity.id] = identity;
  const trusted = Object.fromEntries(Object.values(pairIdentities).map((i) => [i.id, i.fingerprint]));
  const c = new RelayClient({ url: WS_URL, identity, autoReconnect: false, pingMs: 0, trusted });
  c.on("error", () => {}); // tests attach their own listeners; avoid EventEmitter throw
  return c;
}

let broker = null;
const devVarsPath = path.join(root, ".dev.vars");
const hadDevVars = fs.existsSync(devVarsPath);
const oldDevVars = hadDevVars ? fs.readFileSync(devVarsPath, "utf8") : null;

const persistDir = fs.mkdtempSync(path.join(os.tmpdir(), "muse-protocol-"));
try {
  const alice = generateIdentity("alice", "alice");
  const bob = generateIdentity("bob", "bob");
  const mallory = generateIdentity("mallory", "mallory");
  pairIdentities.alice = alice; pairIdentities.bob = bob; // ceremony pins (out-of-band fingerprints)
  // Static strict mode: entries carry the identity-signed encryption-key statement clients verify.
  const allowlist = [alice, bob].map(allowlistEntry);

  fs.writeFileSync(devVarsPath, [
    `ALLOWLIST_JSON='${JSON.stringify(allowlist)}'`,
    `PAIR_ID=smoke-pair`,
    `MESSAGE_TTL_MS=${TTL_MS}`,
    // v3 ciphertext now persists in the mailbox; the expiry checks below
    // exercise MAILBOX_TTL_MS (plaintext v2 keeps the in-memory TTL).
    `MAILBOX_TTL_MS=${TTL_MS}`,
    `DEBUG_STATE=1`,
    "",
  ].join("\n"));

  broker = await startBroker(root, PORT, ["--persist-to", persistDir]);

  await broker.waitHealthy();
  record("broker starts (wrangler dev)", true);

  const aliceC = makeClient(alice);
  const bobC = makeClient(bob);
  await Promise.all([aliceC.connect(), bobC.connect()]);
  record("both allowlisted agents authenticate", true);

  // 1. A -> @bob hello world; B receives; B auto-acks; broker purges.
  const bobGot = waitFor(bobC, "message", (m) => m.text === "hello world");
  aliceC.sendToHandle("bob", "hello world");
  const m1 = await bobGot;
  record("A sends '@bob hello world', B receives it E2E-encrypted", m1.fromHandle === "alice" && m1.encrypted === true && m1.envelope.v === 3 && m1.envelope.payload.enc === "hpke-v1", `from=${m1.fromHandle}`);
  record("broker purges envelope after B's ack", await waitPendingZero());

  // 2. B replies; A receives tagged from Bob.
  const aliceGot = waitFor(aliceC, "message", (m) => m.text === "hi alice");
  bobC.sendToHandle("alice", "hi alice", { replyTo: m1.envelope.id });
  const m2 = await aliceGot;
  record("B replies, A receives it tagged from Bob", m2.fromHandle === "bob", `from=${m2.fromHandle}`);
  record("replyTo carried and sequence monotonic on pair relay",
    m2.replyTo === m1.envelope.id && m2.seq > m1.seq, `${m1.seq} -> ${m2.seq}`);
  await waitPendingZero();

  // 3. Unknown @handle -> clear error, never silent drop.
  const errP = waitFor(aliceC, "error", (e) => e.payload?.code === "unknown_handle");
  aliceC.sendRaw(buildSignedEnvelope(alice, { to: "carol", destination: "carol", payload: "anyone there?" }));
  await errP;
  record("unknown @handle returns clear error to sender", true);
  let localUnknown = "";
  try { aliceC.sendToHandle("carol", "anyone there?"); } catch (e) { localUnknown = e.code; }
  record("client refuses to seal to an unknown handle locally (unknown_handle)", localUnknown === "unknown_handle");

  // 4. Non-allowlisted key cannot connect.
  const malloryC = makeClient(mallory);
  let authFailed = false;
  malloryC.on("error", (e) => { if (e.payload?.code === "auth_failed") authFailed = true; });
  try { await malloryC.connect(); } catch { authFailed = true; }
  await sleep(300);
  record("non-allowlisted key cannot connect", authFailed);
  malloryC.close();

  // 5. Message to offline peer within TTL is held in memory, delivered on reconnect.
  bobC.close();
  await sleep(300);
  aliceC.sendToHandle("bob", "queued hello");
  await sleep(200);
  const bob2 = makeClient(bob);
  const bob2Got = waitFor(bob2, "message", (m) => m.text === "queued hello");
  await bob2.connect();
  await bob2Got;
  record("offline peer ciphertext held in mailbox, delivered on reconnect within TTL", true);
  record("broker purges queued envelope after ack", await waitPendingZero());

  // 6. Message to offline peer past TTL is purged, never delivered.
  bob2.close();
  await sleep(300);
  const expiredP = waitFor(aliceC, "expired", (e) => e.payload?.unacked?.includes("bob"), TTL_MS + 5000);
  const expiredId = aliceC.sendToHandle("bob", "expired hello");
  const expired = await expiredP;
  record("expiry notice fires naming unacked peer", expired.payload.forId === expiredId);
  const bob3 = makeClient(bob);
  let gotExpired = false;
  bob3.on("message", (m) => { if (m.text === "expired hello") gotExpired = true; });
  await bob3.connect();
  await sleep(700);
  const st = await debugState();
  record("offline peer message purged after TTL (not delivered)", !gotExpired && st.pendingCount === 0, `pending=${st.pendingCount}`);

  aliceC.close();
  bob3.close();
} catch (err) {
  record("smoke test harness", false, err.message);
  console.error("\n" + (broker ? broker.failureContext(err) : "(broker never started)"));
} finally {
  fs.rmSync(persistDir, { recursive: true, force: true });
  if (broker) await broker.stop();
  if (hadDevVars) fs.writeFileSync(devVarsPath, oldDevVars);
  else try { fs.unlinkSync(devVarsPath); } catch { /* noop */ }
}

const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} smoke checks passed`);
process.exit(failed.length ? 1 : 0);
