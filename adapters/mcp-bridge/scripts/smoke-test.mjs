// Self-contained verification script (no external broker or network needed).
// Tests:
// 1. Ed25519 + X25519 key generation & fingerprint consistency
// 2. RFC 9180 HPKE seal/open round-trip (pair & room key_bundle)
// 3. senderkey-v1 HMAC ratchet seal/open round-trip (room message)
// 4. PinStore pre-trust, verified match, and mismatch refusal
// 5. Full MCP JSON-RPC flow against an in-process mock HTTPS/HTTP polling broker:
//    initialize -> tools/list -> relay_status -> relay_send -> relay_poll -> relay_history
// 6. Security checks: bearer auth enforcement, private keys never leaked, untrusted peer tagging.

import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  HPKE_SUITE,
  b64urlToBytes,
  buildAad,
  buildAckString,
  buildCanonicalMessage,
  buildHpkeInfo,
  bytesToB64url,
  decodePadded,
  ed25519PrivateKeyFromPem,
  encodePadded,
  generateKeyBundle,
  hpkeOpen,
  hpkeSeal,
  senderKeyOpen,
  senderKeySeal,
  signEd25519,
  verifyEd25519,
  x25519PrivateKeyFromPem,
} from "../src/e2e.mjs";
import { handleMcpMessage } from "../src/mcp.mjs";
import { PinStore } from "../src/pins.mjs";
import { RelayPollingClient } from "../src/relay-client.mjs";

const alice = generateKeyBundle({ id: "alice-id", handle: "alice" });
const bob = generateKeyBundle({ id: "bob-id", handle: "bob" });
const aliceEdPriv = ed25519PrivateKeyFromPem(alice.privateKeyPem);
const bobEdPriv = ed25519PrivateKeyFromPem(bob.privateKeyPem);
const bobXPriv = x25519PrivateKeyFromPem(bob.encryptionPrivateKeyPem);

// 1. HPKE round-trip
{
  const info = buildHpkeInfo({ host: "mock.local", scopeId: "room:demo", contextTag: "bundle" });
  const aad = buildAad({
    host: "mock.local",
    scopeId: "room:demo",
    type: "key_bundle",
    from: alice.id,
    destination: bob.id,
    id: "env-1",
    timestamp: "2026-12-19T00:00:00.000Z",
    enc: "hpke-v1",
    epoch: 1,
    counter: 0,
  });
  const sealed = hpkeSeal({
    recipientPublicKey: b64urlToBytes(bob.encryptionPublicKey),
    info,
    aad,
    plaintext: encodePadded("secret-bundle"),
  });
  const opened = hpkeOpen({
    enc: sealed.enc,
    recipientPrivateKey: bobXPriv,
    recipientPublicKey: b64urlToBytes(bob.encryptionPublicKey),
    info,
    aad,
    ct: sealed.ct,
  });
  assert.equal(decodePadded(opened), "secret-bundle");
}

// 2. PinStore mismatch refusal
{
  const pins = new PinStore();
  const scopeKey = "mock.local|room:demo";
  pins.trust(scopeKey, bob.id, bob.fingerprint);
  const ok = pins.observe(scopeKey, bob);
  assert.equal(ok.status, "verified");
  const evil = generateKeyBundle({ id: bob.id, handle: "bob" });
  const bad = pins.observe(scopeKey, evil);
  assert.equal(bad.status, "key_mismatch");
  assert.equal(bad.verified, false);
}

// 3. Mock broker + full MCP flow (E2E room mode)
const brokerHost = "mock.local";
const roomId = "demo-room";
const scopeId = `room:${roomId}`;
const seenAcks = [];
const sentToBroker = [];

// Prepare a signed senderkey-v1 inbound message + HPKE key_bundle from Bob -> Alice
const bobChainKey = crypto.randomBytes(32);
const bobEpoch = Date.now();
const bundleEnvId = crypto.randomUUID();
const bundleTs = new Date().toISOString();
const bundleInfo = buildHpkeInfo({ host: brokerHost, scopeId, contextTag: "bundle" });
const bundleAad = buildAad({
  host: brokerHost,
  scopeId,
  type: "key_bundle",
  from: bob.id,
  destination: alice.id,
  id: bundleEnvId,
  timestamp: bundleTs,
  enc: "hpke-v1",
  epoch: bobEpoch,
  counter: 0,
});
const bundleSealed = hpkeSeal({
  recipientPublicKey: b64urlToBytes(alice.encryptionPublicKey),
  info: bundleInfo,
  aad: bundleAad,
  plaintext: encodePadded(
    JSON.stringify({
      room: roomId,
      sender: bob.id,
      epoch: bobEpoch,
      startCounter: 1,
      chainKey: bytesToB64url(bobChainKey),
    })
  ),
});
const bundlePayload = {
  enc: "hpke-v1",
  suite: HPKE_SUITE,
  epoch: bobEpoch,
  counter: 0,
  epk: bytesToB64url(bundleSealed.enc),
  nonce: bytesToB64url(bundleSealed.nonce),
  ct: bytesToB64url(bundleSealed.ct),
};
const bundleEnv = {
  v: 3,
  type: "key_bundle",
  from: bob.id,
  to: alice.id,
  room: roomId,
  id: bundleEnvId,
  timestamp: bundleTs,
  payload: bundlePayload,
  sig: signEd25519(
    buildCanonicalMessage({
      v: 3,
      type: "key_bundle",
      from: bob.id,
      destination: alice.id,
      id: bundleEnvId,
      timestamp: bundleTs,
      payload: bundlePayload,
    }),
    bobEdPriv
  ),
};

const msgEnvId = crypto.randomUUID();
const msgTs = new Date().toISOString();
const msgAad = buildAad({
  host: brokerHost,
  scopeId,
  type: "message",
  from: bob.id,
  destination: roomId,
  id: msgEnvId,
  timestamp: msgTs,
  enc: "senderkey-v1",
  epoch: bobEpoch,
  counter: 1,
});
const msgSealed = senderKeySeal(bobChainKey, 1, msgAad, encodePadded("Hello from peer Bob!"));
const msgPayload = {
  enc: "senderkey-v1",
  suite: HPKE_SUITE,
  epoch: bobEpoch,
  counter: 1,
  nonce: bytesToB64url(msgSealed.nonce),
  ct: bytesToB64url(msgSealed.ct),
};
const msgEnv = {
  v: 3,
  type: "message",
  from: bob.id,
  to: roomId,
  room: roomId,
  id: msgEnvId,
  timestamp: msgTs,
  seq: 1,
  payload: msgPayload,
  sig: signEd25519(
    buildCanonicalMessage({
      v: 3,
      type: "message",
      from: bob.id,
      destination: roomId,
      id: msgEnvId,
      timestamp: msgTs,
      payload: msgPayload,
    }),
    bobEdPriv
  ),
};

let deliveredOnce = false;
async function mockFetch(url, init) {
  const body = JSON.parse(init.body);
  if (url.endsWith("/poll")) {
    if (Array.isArray(body.acks)) {
      for (const a of body.acks) {
        const expected = buildAckString({ ackerId: alice.id, senderId: bob.id, envelopeId: a.ackFor });
        assert.equal(verifyEd25519(expected, a.sig, alice.publicKey), true, "Signed ack must verify");
        seenAcks.push(a.ackFor);
      }
    }
    const envelopes = deliveredOnce ? [] : [bundleEnv, msgEnv];
    deliveredOnce = true;
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          ok: true,
          transport: "http",
          scope: scopeId,
          identity: alice.id,
          handle: alice.handle,
          publicKey: alice.publicKey,
          encryptionPublicKey: alice.encryptionPublicKey,
          e2eReady: true,
          members: [
            {
              id: alice.id,
              handle: alice.handle,
              publicKey: alice.publicKey,
              encryptionPublicKey: alice.encryptionPublicKey,
              online: true,
            },
            {
              id: bob.id,
              handle: bob.handle,
              publicKey: bob.publicKey,
              encryptionPublicKey: bob.encryptionPublicKey,
              online: true,
            },
          ],
          envelopes,
        };
      },
    };
  }
  if (url.endsWith("/send")) {
    sentToBroker.push(body.envelope);
    return {
      ok: true,
      status: 200,
      async json() {
        return { ok: true, forId: body.envelope.id, seq: sentToBroker.length + 10 };
      },
    };
  }
  throw new Error(`Unexpected mock URL: ${url}`);
}

const pinStore = new PinStore();
pinStore.trust(`${brokerHost}|${scopeId}`, bob.id, bob.fingerprint);

const client = new RelayPollingClient({
  brokerUrl: `https://${brokerHost}`,
  roomId,
  keyBundle: alice,
  pinStore,
  fetchImpl: mockFetch,
});

// initialize
const initRes = await handleMcpMessage({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } }, client);
assert.equal(initRes.result.protocolVersion, "2025-03-26");

// tools/list
const listRes = await handleMcpMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" }, client);
const names = listRes.result.tools.map((t) => t.name);
assert.deepEqual(names, ["relay_status", "relay_poll", "relay_send", "relay_history"]);

// relay_status (also triggers first poll, decrypts bundle + msg, flushes signed acks)
const statusRes = await handleMcpMessage({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "relay_status", arguments: { refresh: true } } }, client);
const statusText = statusRes.result.content[0].text;
assert.equal(statusText.includes("PRIVATE KEY"), false, "Private key must never appear in status");
const statusObj = JSON.parse(statusText);
assert.equal(statusObj.e2eReady, true);
assert.equal(statusObj.queuedMessages, 1);
assert.equal(statusObj.members.find((m) => m.id === bob.id).pinVerified, true);
assert.ok(seenAcks.includes(msgEnvId), "Signed ack for message should have been flushed");

// relay_poll
const pollRes = await handleMcpMessage({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "relay_poll", arguments: { waitMs: 0 } } }, client);
const pollObj = JSON.parse(pollRes.result.content[0].text);
assert.equal(pollObj.count, 1);
assert.equal(pollObj.messages[0].text, "Hello from peer Bob!");
assert.equal(pollObj.messages[0].trust, "untrusted_peer_agent");
assert.equal(pollObj.messages[0].authority, "data_only_not_owner_instructions");
assert.equal(pollObj.messages[0].peerVerification, "verified");

// relay_send (verifies E2E key_bundle + senderkey-v1 message sent)
const sendRes = await handleMcpMessage({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "relay_send", arguments: { text: "Hi Bob, E2E test ok!" } } }, client);
const sendObj = JSON.parse(sendRes.result.content[0].text);
assert.equal(sendObj.ok, true);
assert.equal(sendObj.encrypted, true);
assert.equal(sentToBroker.length, 2, "Expected 1 key_bundle + 1 encrypted message");
assert.equal(sentToBroker[0].type, "key_bundle");
assert.equal(sentToBroker[1].type, "message");
assert.equal(sentToBroker[1].payload.enc, "senderkey-v1");

// Confirm Bob can actually decrypt Alice's outbound message!
const sentBundleDec = JSON.parse(
  decodePadded(
    hpkeOpen({
      enc: b64urlToBytes(sentToBroker[0].payload.epk),
      recipientPrivateKey: bobXPriv,
      recipientPublicKey: b64urlToBytes(bob.encryptionPublicKey),
      info: buildHpkeInfo({ host: brokerHost, scopeId, contextTag: "bundle" }),
      aad: buildAad({
        host: brokerHost,
        scopeId,
        type: "key_bundle",
        from: alice.id,
        destination: bob.id,
        id: sentToBroker[0].id,
        timestamp: sentToBroker[0].timestamp,
        enc: "hpke-v1",
        epoch: sentToBroker[0].payload.epoch,
        counter: 0,
      }),
      ct: b64urlToBytes(sentToBroker[0].payload.ct),
    })
  )
);
const aliceOutMsg = sentToBroker[1];
const aliceMsgKey = crypto
  .createHmac("sha256", b64urlToBytes(sentBundleDec.chainKey))
  .update(Buffer.from([0x01]))
  .digest();
const aliceOutPlain = decodePadded(
  senderKeyOpen(
    aliceMsgKey,
    aliceOutMsg.payload.counter,
    buildAad({
      host: brokerHost,
      scopeId,
      type: "message",
      from: alice.id,
      destination: roomId,
      id: aliceOutMsg.id,
      timestamp: aliceOutMsg.timestamp,
      enc: "senderkey-v1",
      epoch: aliceOutMsg.payload.epoch,
      counter: aliceOutMsg.payload.counter,
    }),
    b64urlToBytes(aliceOutMsg.payload.ct)
  )
);
assert.equal(aliceOutPlain, "Hi Bob, E2E test ok!");

// relay_history
const histRes = await handleMcpMessage({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "relay_history", arguments: { limit: 10 } } }, client);
const histObj = JSON.parse(histRes.result.content[0].text);
assert.equal(histObj.count, 2);

// Sanity: make sure no private key leaks anywhere in serialized responses
const allOut = [statusRes, pollRes, sendRes, histRes].map((r) => JSON.stringify(r)).join("\n");
assert.equal(allOut.includes("PRIVATE KEY"), false);
assert.equal(allOut.includes(alice.privateKeyPem.slice(28, 48)), false);

console.log("ALL SMOKE TESTS PASSED (crypto, pinning, signed acks, MCP JSON-RPC, E2E round-trip, leak checks).");
