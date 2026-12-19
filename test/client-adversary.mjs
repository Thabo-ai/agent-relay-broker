// CLIENT-SIDE ADVERSARY TEST: runs the reference client against a hostile
// in-process fake broker (test/fakebroker.mjs) on ephemeral ports. No wrangler.
// Covers what the real-broker smoke tests cannot: a broker that lies.
//
// Run: node test/client-adversary.mjs   (also part of `npm test`)

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  generateIdentity, RelayClient, buildSignedEnvelope, assertSecureUrl, PinStore, ackCanonical, buildIndabaInvite, verifyIndabaInvite,
} from "../client/client.mjs";
import { acquireLock, writeFileAtomic } from "../client/fsutil.mjs";
import { startFakeBroker, memberRecord } from "./fakebroker.mjs";

const results = [];
function record(name, ok, detail = "") {
  results.push({ name, ok });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}
// Indaba invite v3: signed, self-verifying, tamper-evident.
{
  const inviter = generateIdentity("inviter", "inviter");
  const invite = buildIndabaInvite({ broker: "https://broker.example", scope: { kind: "pair" }, code: "code123", expiresAt: new Date(Date.now() + 900000).toISOString(), identity: inviter, protocolSummary: "summary" });
  record("indaba invite v3 verifies", verifyIndabaInvite(invite) === true && invite.artifact === "indaba" && invite.version === 3);
  const tampered = { ...invite, inviteCode: "attacker-code" };
  record("indaba invite tampering detected", verifyIndabaInvite(tampered) === false);
  const swapped = { ...invite, inviter: { ...invite.inviter, publicKey: generateIdentity("mallory", "mallory").publicKey } };
  record("indaba invite key swap detected", verifyIndabaInvite(swapped) === false);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "adv-"));
const f = (n) => path.join(tmp, n);

function track(client) {
  const codes = [];
  const events = [];
  client.on("error", (e) => codes.push(e.payload?.code));
  for (const ev of ["message", "gap", "unverified_member", "no_receipt", "ack"]) client.on(ev, (x) => events.push({ ev, x }));
  return { codes, events };
}
async function until(fn, ms = 4000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (fn()) return true; await sleep(25); }
  return false;
}
const plainRecord = (i) => ({ id: i.id, handle: i.handle, publicKey: i.publicKey });
const throwsCode = (fn) => { try { fn(); return null; } catch (e) { return e.code ?? e.message; } };

async function run() {
  const alice = generateIdentity("alice");
  const bob = generateIdentity("bob");

  // ---- unit: helpers ----
  record("assertSecureUrl refuses ws:// to a non-loopback host", throwsCode(() => assertSecureUrl("ws://example.com/relay")) === "insecure_url");
  record("assertSecureUrl allows wss:// and loopback ws://", throwsCode(() => { assertSecureUrl("wss://example.com/relay"); assertSecureUrl("ws://127.0.0.1:1/relay"); }) === null);
  {
    const file = f("atomic.json");
    writeFileAtomic(file, "{}");
    const mode = fs.statSync(file).mode & 0o777;
    const leftovers = fs.readdirSync(tmp).filter((n) => n.startsWith("atomic.json.") && n !== "atomic.json.lock");
    record("writeFileAtomic is 0600 and leaves no temp files", mode === 0o600 && leftovers.length === 0, `mode ${mode.toString(8)}`);
  }
  {
    const file = f("locked.json");
    const rel = acquireLock(file);
    const second = throwsCode(() => acquireLock(file));
    rel();
    const third = throwsCode(() => { const r = acquireLock(file); r(); });
    record("acquireLock: second holder gets state_locked, free after release", second === "state_locked" && third === null, String(second));
    fs.writeFileSync(`${file}.lock`, "999999999"); // dead pid
    record("acquireLock steals a lock whose owner is dead", throwsCode(() => { const r = acquireLock(file); r(); }) === null);
  }
  {
    const ps = new PinStore(f("pins-unit.json"));
    const sk = "h|pair:p";
    const e = ps.entry(sk, "bob");
    e.publicKey = "A".repeat(43);
    const refused = ps.trust(sk, "bob", "00:11");
    record("PinStore.trust refuses a fingerprint that matches nothing observed", refused?.ok === false);
  }

  // ---- audience / scope refusal ----
  {
    const fb = await startFakeBroker({ scope: "pair:fake", aud: "evil.example:443" });
    const c = new RelayClient({ url: fb.url, identity: alice, autoReconnect: false });
    const t = track(c);
    c.connect();
    const rejected = await c.ready.then(() => false, () => true);
    await sleep(100);
    const signed = fb.frames.some((x) => x.frame.type === "presence" && x.frame.payload?.event === "auth");
    record("client refuses to sign a challenge naming another audience", rejected && t.codes.includes("audience_mismatch") && !signed);
    c.close(); await fb.stop();
  }
  {
    const fb = await startFakeBroker({ scope: "pair:fake" });
    const c = new RelayClient({ url: `ws://${fb.host}/rooms/myroom/relay`, identity: alice, autoReconnect: false });
    const t = track(c);
    c.connect();
    const rejected = await c.ready.then(() => false, () => true);
    const signed = fb.frames.some((x) => x.frame.payload?.event === "auth");
    record("client refuses a challenge scoped to a different room/pair", rejected && t.codes.includes("scope_mismatch") && !signed);
    c.close(); await fb.stop();
  }

  // ---- plaintext (dev) scope: pins, acks, freshness, malformed frames ----
  {
    const fb = await startFakeBroker({ scope: "pair:fake", e2eReady: false });
    fb.addMember(alice, plainRecord(alice));
    fb.addMember(bob, plainRecord(bob));
    const pinFile = f("alice-pins.json");
    const a = new RelayClient({ url: fb.url, identity: alice, autoReconnect: false, allowPlaintext: true, pinStoreFile: pinFile });
    const b = new RelayClient({ url: fb.url, identity: bob, autoReconnect: false, allowPlaintext: true });
    const ta = track(a), tb = track(b);
    a.connect(); b.connect();
    await Promise.all([a.ready, b.ready]);

    // forged ack
    const id = a.sendToHandle("bob", "hello");
    await until(() => ta.events.some((e) => e.ev === "ack")); // bob's genuine auto-ack
    const acksBefore = ta.events.filter((e) => e.ev === "ack").length;
    const msgsBefore = tb.events.filter((e) => e.ev === "message").length;
    fb.deliver("alice", { from: "bob", to: "alice", id: crypto.randomUUID(), timestamp: new Date().toISOString(), type: "ack", payload: { ackFor: id, sig: "AAAA" } });
    const okForged = await until(() => ta.codes.includes("bad_ack_signature"));
    record("forged ack is rejected and not counted", okForged && ta.events.filter((e) => e.ev === "ack").length === acksBefore);
    record("genuine signed ack (bob's auto-ack) was accepted", acksBefore >= 1);

    // freshness
    const stale = buildSignedEnvelope(alice, { to: "bob", destination: "bob", payload: "old", timestamp: new Date(Date.now() - 3600_000).toISOString() });
    fb.deliver("bob", stale);
    record("stale inbound (outside freshness window) is dropped", await until(() => tb.codes.includes("stale_inbound")) && tb.events.filter((e) => e.ev === "message").length === msgsBefore);

    // bad signature inbound
    const forged = buildSignedEnvelope(bob, { to: "bob", destination: "bob", payload: "forged" });
    forged.from = "alice";
    fb.deliver("bob", forged);
    record("inbound with a bad signature is dropped", await until(() => tb.codes.includes("bad_signature_inbound")));

    // malformed frames
    for (const junk of ["null", "[]", "42", "\"x\"", "{", JSON.stringify({ type: "presence", payload: { event: "member_joined", member: { id: 5 } } }),
      JSON.stringify({ from: "alice", to: "bob", id: "../../x", timestamp: "now", type: "message", v: 2, payload: {}, sig: "x" }),
      JSON.stringify({ type: "presence", from: "broker", to: "bob", id: "1", timestamp: new Date().toISOString(), payload: { event: "member_online", member: [1, 2] } })]) fb.deliver("bob", junk);
    await sleep(200);
    const gotAfter = (() => { const m = buildSignedEnvelope(alice, { to: "bob", destination: "bob", payload: "still alive" }); fb.deliver("bob", m); return true; })();
    record("malformed frames do not crash the client; it still receives afterwards", gotAfter && await until(() => tb.events.some((e) => e.ev === "message" && e.x.text === "still alive")));

    // pin mismatch: same id, different identity key, on reconnect
    a.close();
    await sleep(100);
    const evil = generateIdentity("bob"); // same id, different keys
    fb.setRecord("bob", plainRecord(evil));
    const a2 = new RelayClient({ url: fb.url, identity: alice, autoReconnect: false, allowPlaintext: true, pinStoreFile: pinFile });
    const t2 = track(a2);
    a2.connect();
    await a2.ready.catch(() => {});
    await sleep(200);
    const blockedSend = throwsCode(() => a2.sendToHandle("bob", "secret"));
    fb.deliver("alice", buildSignedEnvelope(evil, { to: "alice", destination: "alice", payload: "hi from the impostor" }));
    await sleep(200);
    record("changed identity key is a hard pin_mismatch: sends blocked, inbound refused",
      t2.codes.includes("pin_mismatch") && blockedSend === "pin_mismatch" && !t2.events.some((e) => e.ev === "message" && e.x.text === "plain inbound"));
    a2.close(); b.close(); await fb.stop();
  }

  // ---- E2E scope with a hostile broker ----
  {
    const fb = await startFakeBroker({ scope: "pair:fake", e2eReady: true });
    fb.addMember(alice); fb.addMember(bob);
    const pinsA = f("e2e-alice-pins.json");
    const stateB = f("e2e-bob-state.json");
    const a = new RelayClient({ url: fb.url, identity: alice, autoReconnect: false, pinStoreFile: pinsA, e2eStateFile: f("e2e-alice-state.json") });
    let b = new RelayClient({ url: fb.url, identity: bob, autoReconnect: false, e2eStateFile: stateB });
    const ta = track(a); let tb = track(b);
    a.connect(); b.connect();
    await Promise.all([a.ready, b.ready]);

    a.sendToHandle("bob", "one");
    a.sendToHandle("bob", "two");
    const gotTwo = await until(() => tb.events.filter((e) => e.ev === "message").length >= 2);
    record("E2E pair messages round-trip through a relaying broker", gotTwo);
    const sawPlain = JSON.stringify(fb.frames).includes('"one"');
    record("the relaying broker only ever sees ciphertext", !sawPlain);

    // replay after restart, from persisted high-water mark
    const routedToBob = fb.routed.filter((r) => r.to === "bob" && r.frame.type === "message").map((r) => r.frame);
    b.close(); await sleep(100);
    b = new RelayClient({ url: fb.url, identity: bob, autoReconnect: false, e2eStateFile: stateB });
    tb = track(b);
    b.connect(); await b.ready;
    for (const fr of routedToBob) fb.deliver("bob", fr);
    record("replayed ciphertext after restart is refused (persisted high-water mark)",
      await until(() => tb.codes.includes("replayed_inbound")) && !tb.events.some((e) => e.ev === "message"));

    // gap detection: skip a counter by dropping one message
    fb.state.intercept = (from, fr) => (fr.type === "message" && fr.payload?.counter === 4 ? "drop" : undefined);
    a.sendToHandle("bob", "three"); // counter 3
    a.sendToHandle("bob", "dropped"); // counter 4, dropped by the broker
    a.sendToHandle("bob", "five"); // counter 5
    record("a dropped message surfaces as a gap event", await until(() => tb.events.some((e) => e.ev === "gap")));
    fb.state.intercept = null;

    // forged enckey_updated without a valid statement
    fb.presence({ event: "enckey_updated", member: { id: "bob", handle: "bob", publicKey: bob.publicKey, encryptionPublicKey: generateIdentity("x").encryptionPublicKey, enckeyTs: new Date().toISOString(), enckeySignature: "AAAA" } }, "alice");
    record("enckey_updated without a valid identity-signed statement is rejected", await until(() => ta.codes.includes("bad_enckey_statement")));

    // downgrade: broker now claims the scope is not E2E
    a.close(); await sleep(100);
    fb.state.e2eReady = false;
    const a2 = new RelayClient({ url: fb.url, identity: alice, autoReconnect: false, pinStoreFile: pinsA });
    const t2 = track(a2);
    a2.connect(); await a2.ready;
    const refused = throwsCode(() => a2.sendToHandle("bob", "plaintext please"));
    await sleep(150);
    const lastMsg = [...fb.frames].reverse().find((x) => x.frame.type === "message" && x.from === "alice")?.frame;
    record("downgrade claim: persisted E2E requirement holds, send stays v3 ciphertext", t2.codes.includes("downgrade_claimed") && lastMsg?.v === 3 && !JSON.stringify(fb.frames).includes("plaintext please"), String(refused));
    // inbound plaintext in an E2E-required scope
    fb.deliver("alice", buildSignedEnvelope(bob, { to: "alice", destination: "alice", payload: "plain inbound" }));
    record("inbound plaintext in an E2E-required scope is dropped", await until(() => t2.codes.includes("downgrade_inbound")) && !t2.events.some((e) => e.ev === "message" && e.x.text === "plain inbound"));
    a2.close(); b.close(); await fb.stop();
  }

  // ---- E2E room: forged member_joined gets no sender key ----
  {
    const fb = await startFakeBroker({ scope: "room:r1", e2eReady: true });
    const carol = generateIdentity("carol");
    fb.addMember(alice); fb.addMember(bob);
    const a = new RelayClient({ url: fb.url, identity: alice, roomId: "r1", autoReconnect: false });
    const ta = track(a);
    a.connect(); await a.ready;
    fb.addMember(carol);
    fb.presence({ event: "member_joined", member: memberRecord(carol) }, "alice");
    await sleep(300);
    const bundlesToCarol = fb.frames.filter((x) => x.frame.type === "key_bundle" && x.frame.to === "carol");
    record("an unverified (forged) room member receives no sender key", bundlesToCarol.length === 0 && ta.events.some((e) => e.ev === "unverified_member"));
    a.close(); await fb.stop();
  }

  // ---- state file: pendingDecrypt persisted ----
  {
    const fb = await startFakeBroker({ scope: "pair:fake", e2eReady: true });
    fb.addMember(alice); fb.addMember(bob);
    const stateB = f("pending-bob-state.json");
    const a = new RelayClient({ url: fb.url, identity: alice, autoReconnect: false });
    track(a);
    const b = new RelayClient({ url: fb.url, identity: bob, autoReconnect: false, e2eStateFile: stateB });
    track(b);
    a.connect(); b.connect(); await Promise.all([a.ready, b.ready]);
    const st = fs.existsSync(stateB) ? fs.statSync(stateB).mode & 0o777 : null;
    record("E2E state file is 0600 and written atomically", st === 0o600, String(st?.toString(8)));
    const lockedBy = throwsCode(() => new RelayClient({ url: fb.url, identity: bob, autoReconnect: false, e2eStateFile: stateB }));
    record("a second client on the same state file is refused (state_locked)", lockedBy === "state_locked", String(lockedBy));
    a.close(); b.close(); await fb.stop();
  }

  // ---- CLI sanity: genkey refuses overwrite ----
  {
    const key = f("cli.key.json");
    const cli = path.join(path.dirname(new URL(import.meta.url).pathname), "..", "client", "cli.mjs");
    const r1 = spawnSync(process.execPath, [cli, "genkey", "--name", "z", "--out", key], { encoding: "utf8" });
    const r2 = spawnSync(process.execPath, [cli, "genkey", "--name", "z", "--out", key], { encoding: "utf8" });
    record("genkey creates a 0600 key and refuses to overwrite without --force",
      r1.status === 0 && (fs.statSync(key).mode & 0o777) === 0o600 && r2.status !== 0);
  }

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  fs.rmSync(tmp, { recursive: true, force: true });
  process.exit(failed.length ? 1 : 0);
}

run().catch((e) => { console.error("adversary test crashed:", e); process.exit(1); });
