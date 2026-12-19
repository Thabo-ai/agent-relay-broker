// DEV SMOKE TEST for invite-code pairing (/pair/*) and the registered-allowlist path.
// Starts its own `wrangler dev` on port 8788 with an isolated storage dir and an EMPTY
// ALLOWLIST_JSON, so it does not touch .dev.vars or .wrangler/state.
//
// Run: node test/pairing-smoke.mjs   (also part of `npm test`)

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { generateIdentity, RelayClient, pairStatus, pairCreate, pairJoin, pairReset } from "../client/client.mjs";
import { startBroker } from "./harness.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PORT = 8788;
const BASE = `http://127.0.0.1:${PORT}`;
const WS_URL = `ws://127.0.0.1:${PORT}/relay`;
const INVITE_TTL_MS = 1500;

const results = [];
function record(name, ok, detail = "") {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function rejects(promise, code) {
  try { await promise; return false; } catch (e) { return code ? e.code === code : true; }
}

function waitFor(emitter, event, predicate = () => true, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error(`timeout waiting for ${event}`)); }, timeoutMs);
    const handler = (arg) => { if (predicate(arg)) { cleanup(); resolve(arg); } };
    const cleanup = () => { clearTimeout(timer); emitter.off(event, handler); };
    emitter.on(event, handler);
  });
}

const persistDir = fs.mkdtempSync(path.join(os.tmpdir(), "muse-pairing-"));
let broker = null;

try {
  const alice = generateIdentity("alice", "alice");
  const bob = generateIdentity("bob", "bob");
  const mallory = generateIdentity("mallory", "mallory");

  broker = await startBroker(root, PORT, ["--persist-to", persistDir,
    "--var", "ALLOWLIST_JSON:[]", "--var", "PAIR_ID:pairing-smoke",
    "--var", `PAIR_INVITE_TTL_MS:${INVITE_TTL_MS}`, "--var", "DEBUG_STATE:0",]);

  await broker.waitHealthy();
  record("broker starts with empty allowlist", true);

  const rootRes = await fetch(`${BASE}/`);
  const llmsRes = await fetch(`${BASE}/llms.txt`);
  record("endpoint is opaque: / and /llms.txt return generic 404, no instructions hosted",
    rootRes.status === 404 && llmsRes.status === 404 &&
    (await rootRes.text()) === "not found" && rootRes.headers.get("x-robots-tag") === "noindex, nofollow");
  const robots = await fetch(`${BASE}/robots.txt`);
  const robotsText = await robots.text();
  record("robots.txt disallows everything", robots.ok && /User-agent: \*\s+Disallow: \/\s*$/.test(robotsText) && robots.headers.get("x-robots-tag") === "noindex, nofollow");
  const health = await (await fetch(`${BASE}/health`)).json();
  record("health is generic (no pair id, no capability hints)", health.ok === true && Object.keys(health).length === 1, JSON.stringify(health));

  let st = await pairStatus(BASE);
  record("status is empty/registered before pairing", st.state === "empty" && st.source === "registered", JSON.stringify(st));

  // Unpaired broker refuses relay connections with config_error.
  const early = new RelayClient({ url: WS_URL, identity: alice, autoReconnect: false, pingMs: 0 });
  early.on("error", () => {});
  let configError = false;
  early.on("error", (e) => { if (e.payload?.code === "config_error") configError = true; });
  await early.connect().catch(() => {});
  await sleep(300);
  early.close();
  record("unpaired broker answers config_error", configError);

  // Edge hygiene: oversized body is refused at the Worker with 413; plaintext-only registration is refused.
  const bigRes = await fetch(`${BASE}/pair/create`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ pad: "x".repeat(60_000) }) });
  const bigJson = await bigRes.json().catch(() => ({}));
  record("oversized POST body rejected 413 too_large at the edge", bigRes.status === 413 && bigJson.error === "too_large");
  record("subsequent request on the connection still works after the oversized body", (await pairStatus(BASE)).state === "empty");
  const keyless = generateIdentity("keyless", "keyless");
  delete keyless.encryptionPublicKey;
  delete keyless.encryptionPrivateKeyPem;
  record("keyless registration refused e2e_required (ALLOW_PLAINTEXT off by default)",
    await rejects(pairCreate(BASE, keyless), "e2e_required"));

  // Create + join happy path.
  const created = await pairCreate(BASE, alice);
  record("pair-create returns invite code and fingerprint", typeof created.code === "string" && created.code.length >= 20 && created.self.fingerprint === alice.fingerprint);
  st = await pairStatus(BASE);
  record("status is pending after create", st.state === "pending");
  record("second create rejected while invite pending", await rejects(pairCreate(BASE, mallory), "invite_pending"));
  record("join with wrong code rejected", await rejects(pairJoin(BASE, bob, "not-the-code"), "invalid_invite"));
  record("join with same id as creator rejected", await rejects(pairJoin(BASE, alice, created.code), "identity_conflict"));

  const joined = await pairJoin(BASE, bob, created.code);
  record("join succeeds and returns peer fingerprint", joined.paired === true && joined.peer.fingerprint === alice.fingerprint && joined.self.fingerprint === bob.fingerprint);
  record("status is paired after join", (await pairStatus(BASE)).state === "paired");
  record("invite code is single-use (rejoin rejected)", await rejects(pairJoin(BASE, mallory, created.code), "already_paired"));
  record("create rejected once paired", await rejects(pairCreate(BASE, mallory), "already_paired"));

  // Registered pair works for relay, and non-members cannot connect.
  const mk = (id) => { const c = new RelayClient({ url: WS_URL, identity: id, autoReconnect: false, pingMs: 0 }); c.on("error", () => {}); return c; };
  const aliceC = mk(alice);
  const bobC = mk(bob);
  await Promise.all([aliceC.connect(), bobC.connect()]);
  record("registered identities authenticate", true);
  const got = waitFor(bobC, "message", (m) => m.text === "hello via pairing");
  aliceC.sendToHandle("bob", "hello via pairing");
  const m = await got;
  record("message routes between self-registered agents", m.fromHandle === "alice");
  const malloryC = mk(mallory);
  let denied = false;
  malloryC.on("error", (e) => { if (e.payload?.code === "auth_failed") denied = true; });
  await malloryC.connect().catch(() => { denied = true; });
  await sleep(300);
  malloryC.close();
  record("unregistered key cannot connect", denied);

  // Reset: only a registered identity, closes sockets, allows re-pairing.
  record("reset by non-member rejected", await rejects(pairReset(BASE, mallory), "reset_denied"));
  const closed = waitFor(aliceC, "close", (c) => c.code === 4410);
  await pairReset(BASE, bob);
  await closed;
  record("reset by member succeeds and closes live sockets (4410)", (await pairStatus(BASE)).state === "empty");
  bobC.close();
  aliceC.close();

  // Invite expiry.
  const c2 = await pairCreate(BASE, alice);
  await sleep(INVITE_TTL_MS + 300);
  record("expired invite is rejected", await rejects(pairJoin(BASE, bob, c2.code), "invalid_invite"));
  record("status returns to empty after invite expiry", (await pairStatus(BASE)).state === "empty");
  const c3 = await pairCreate(BASE, bob);
  record("new invite allowed after expiry", typeof c3.code === "string");
} catch (err) {
  record("pairing smoke harness", false, err.message);
  console.error("\n" + (broker ? broker.failureContext(err) : "(broker never started)"));
} finally {
  if (broker) await broker.stop();
  fs.rmSync(persistDir, { recursive: true, force: true });
}

const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} pairing smoke checks passed`);
process.exit(failed.length ? 1 : 0);
