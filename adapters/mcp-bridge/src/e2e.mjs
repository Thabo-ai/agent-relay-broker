// Client-side cryptography matching Thabo-ai/agent-relay-broker (Phase 2 E2E).
//
// - Ed25519 identity signatures (canonical envelopes, HTTP polling requests, acks, enckey statements)
// - HPKE base mode (RFC 9180): DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + ChaCha20-Poly1305
// - Room sender keys: Signal-style HMAC-SHA256 chain ratchet
// - Plaintext padding buckets: 256 / 1024 / 4096 / 16384 bytes
//
// Uses only Node.js built-in node:crypto (compatible with Node 18+ and Cloudflare Workers nodejs_compat).

import crypto from "node:crypto";

export const HPKE_SUITE = "hpke-x25519-hkdf-sha256-chacha20poly1305";
const KEM_ID = 0x0020;
const KDF_ID = 0x0001;
const AEAD_ID = 0x0003;

export const PADDING_BUCKETS = [256, 1024, 4096, 16384];

export const bytesToB64url = (buf) => Buffer.from(buf).toString("base64url");
export const b64urlToBytes = (s) => Buffer.from(s, "base64url");

export function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

/**
 * Deterministic JSON serialization used in canonical envelope signing:
 * object keys sorted recursively, undefined object values dropped, top-level undefined -> "null".
 */
export function canonicalJson(value) {
  if (value === undefined) return "null";
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",") + "]";
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",") + "}";
}

/**
 * Canonical signed message form (v2/v3):
 * JSON.stringify(["arb-msg", v, type, from, destination, id, timestamp, replyTo || "", sha256hex(canonicalJson(payload))])
 */
export function buildCanonicalMessage({ v, type, from, destination, id, timestamp, replyTo = "", payload }) {
  return JSON.stringify([
    "arb-msg",
    v,
    type,
    from,
    destination,
    id,
    timestamp,
    replyTo || "",
    sha256Hex(canonicalJson(payload)),
  ]);
}

/** Canonical HTTP polling transport auth signature string. */
export function buildHttpAuthString({ host, scope, action, id, timestampMs }) {
  return `http:v1:${host}:${scope}:${action}:${id}:${timestampMs}`;
}

/** Canonical signed ack string: ack:v1:<ackerId>:<originalSenderId>:<envelopeId> */
export function buildAckString({ ackerId, senderId, envelopeId }) {
  return `ack:v1:${ackerId}:${senderId}:${envelopeId}`;
}

/** Canonical encryption-key registration statement string. */
export function buildEnckeyStatement({ id, timestamp, encryptionPublicKey }) {
  return `enckey:v1:${id}:${timestamp}:${encryptionPublicKey}`;
}

/** Generate a fresh Ed25519 identity + X25519 encryption keypair. */
export function generateKeyBundle({ id, handle } = {}) {
  const ed = crypto.generateKeyPairSync("ed25519");
  const x = crypto.generateKeyPairSync("x25519");
  const edPub = ed.publicKey.export({ format: "jwk" }).x;
  const xPub = x.publicKey.export({ format: "jwk" }).x;
  return {
    id: id || crypto.randomUUID(),
    handle: handle || `agent-${crypto.randomBytes(3).toString("hex")}`,
    publicKey: edPub,
    privateKeyPem: ed.privateKey.export({ format: "pem", type: "pkcs8" }),
    encryptionPublicKey: xPub,
    encryptionPrivateKeyPem: x.privateKey.export({ format: "pem", type: "pkcs8" }),
    fingerprint: fingerprintIdentity(edPub, xPub),
    createdAt: new Date().toISOString(),
  };
}

/** Fingerprint covers BOTH keys: SHA-256(ed25519_pub || x25519_pub), colon hex. */
export function fingerprintIdentity(publicKeyB64url, encryptionPublicKeyB64url) {
  const parts = [b64urlToBytes(publicKeyB64url)];
  if (encryptionPublicKeyB64url) parts.push(b64urlToBytes(encryptionPublicKeyB64url));
  return sha256Hex(Buffer.concat(parts)).match(/.{2}/g).join(":");
}

export function ed25519PublicKeyFromB64url(pubB64url) {
  return crypto.createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: pubB64url },
    format: "jwk",
  });
}

export function ed25519PrivateKeyFromPem(pem) {
  return crypto.createPrivateKey({ key: pem, format: "pem", type: "pkcs8" });
}

export function x25519PublicKeyFromRaw(rawPub) {
  return crypto.createPublicKey({
    key: { kty: "OKP", crv: "X25519", x: bytesToB64url(rawPub) },
    format: "jwk",
  });
}

export function x25519PrivateKeyFromPem(pem) {
  return crypto.createPrivateKey({ key: pem, format: "pem", type: "pkcs8" });
}

export function signEd25519(message, privateKeyObject) {
  return bytesToB64url(crypto.sign(null, Buffer.from(message, "utf8"), privateKeyObject));
}

export function verifyEd25519(message, signatureB64url, publicKeyB64url) {
  try {
    const pub = ed25519PublicKeyFromB64url(publicKeyB64url);
    return crypto.verify(null, Buffer.from(message, "utf8"), pub, b64urlToBytes(signatureB64url));
  } catch {
    return false;
  }
}

// --- Plaintext Padding --------------------------------------------------------

export function paddedLength(plaintextBytes) {
  const framed = plaintextBytes + 4;
  for (const bucket of PADDING_BUCKETS) {
    if (framed <= bucket) return bucket;
  }
  return Math.ceil(framed / 16384) * 16384;
}

export function encodePadded(text) {
  const data = Buffer.from(text, "utf8");
  const out = Buffer.alloc(paddedLength(data.length));
  out.writeUInt32BE(data.length, 0);
  data.copy(out, 4);
  return out;
}

export function decodePadded(buf) {
  if (buf.length < 4) throw new Error("padded plaintext too short");
  const len = buf.readUInt32BE(0);
  if (len > buf.length - 4) throw new Error("padded plaintext length out of range");
  return buf.subarray(4, 4 + len).toString("utf8");
}

// --- HPKE (RFC 9180 Base Mode) ------------------------------------------------

function i2osp(n, w) {
  const out = Buffer.alloc(w);
  out.writeUIntBE(n, 0, w);
  return out;
}

const HPKE_SUITE_ID = Buffer.concat([
  Buffer.from("HPKE", "utf8"),
  i2osp(KEM_ID, 2),
  i2osp(KDF_ID, 2),
  i2osp(AEAD_ID, 2),
]);
const KEM_SUITE_ID = Buffer.concat([Buffer.from("KEM", "utf8"), i2osp(KEM_ID, 2)]);

function hkdfExtract(salt, ikm) {
  const key = salt.length ? salt : Buffer.alloc(32);
  return crypto.createHmac("sha256", key).update(ikm).digest();
}

function hkdfExpand(prk, info, length) {
  const out = [];
  let t = Buffer.alloc(0);
  for (let i = 1; Buffer.concat(out).length < length; i++) {
    t = crypto.createHmac("sha256", prk).update(Buffer.concat([t, info, Buffer.from([i])])).digest();
    out.push(t);
  }
  return Buffer.concat(out).subarray(0, length);
}

function labeledExtract(suiteId, salt, label, ikm) {
  return hkdfExtract(
    salt,
    Buffer.concat([Buffer.from("HPKE-v1", "utf8"), suiteId, Buffer.from(label, "utf8"), ikm])
  );
}

function labeledExpand(suiteId, prk, info, label, length) {
  return hkdfExpand(
    prk,
    Buffer.concat([i2osp(length, 2), Buffer.from("HPKE-v1", "utf8"), suiteId, Buffer.from(label, "utf8"), info]),
    length
  );
}

function dhkemExtractAndExpand(dh, kemContext) {
  const eaePrk = labeledExtract(KEM_SUITE_ID, Buffer.alloc(0), "eae_prk", dh);
  return labeledExpand(KEM_SUITE_ID, eaePrk, kemContext, "shared_secret", 32);
}

function hpkeKeySchedule(sharedSecret, info) {
  const pskIdHash = labeledExtract(HPKE_SUITE_ID, Buffer.alloc(0), "psk_id_hash", Buffer.alloc(0));
  const infoHash = labeledExtract(HPKE_SUITE_ID, Buffer.alloc(0), "info_hash", info);
  const context = Buffer.concat([Buffer.from([0x00]), pskIdHash, infoHash]); // mode_base = 0
  const secret = labeledExtract(HPKE_SUITE_ID, sharedSecret, "secret", Buffer.alloc(0));
  const key = labeledExpand(HPKE_SUITE_ID, secret, context, "key", 32);
  const baseNonce = labeledExpand(HPKE_SUITE_ID, secret, context, "base_nonce", 12);
  return { key, baseNonce };
}

function chachaSeal(key, nonce, aad, plaintext) {
  const cipher = crypto.createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

function chachaOpen(key, nonce, aad, ciphertext) {
  if (ciphertext.length < 16) throw new Error("ciphertext too short");
  const decipher = crypto.createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return Buffer.concat([decipher.update(ciphertext.subarray(0, ciphertext.length - 16)), decipher.final()]);
}

export function buildHpkeInfo({ host, scopeId, contextTag }) {
  return Buffer.from(`agent-relay-broker:hpke:v2:${host}|${scopeId}|${contextTag}`, "utf8");
}

export function buildAad({ host, scopeId, type, from, destination, id, timestamp, replyTo = "", enc, epoch, counter }) {
  return Buffer.from(
    `e2e:v2:${host}|${scopeId}:${type}:${from}:${destination}:${id}:${timestamp}:${replyTo || ""}:${enc}:${epoch}:${counter}`,
    "utf8"
  );
}

export function hpkeSeal({ recipientPublicKey, info, aad, plaintext }) {
  const eph = crypto.generateKeyPairSync("x25519");
  const enc = b64urlToBytes(eph.publicKey.export({ format: "jwk" }).x);
  const dh = crypto.diffieHellman({
    privateKey: eph.privateKey,
    publicKey: x25519PublicKeyFromRaw(recipientPublicKey),
  });
  if (dh.every((b) => b === 0)) throw new Error("HPKE DH produced all-zero secret");
  const sharedSecret = dhkemExtractAndExpand(dh, Buffer.concat([enc, recipientPublicKey]));
  const { key, baseNonce } = hpkeKeySchedule(sharedSecret, info);
  return { enc, nonce: baseNonce, ct: chachaSeal(key, baseNonce, aad, plaintext) };
}

export function hpkeOpen({ enc, recipientPrivateKey, recipientPublicKey, info, aad, ct }) {
  const dh = crypto.diffieHellman({
    privateKey: recipientPrivateKey,
    publicKey: x25519PublicKeyFromRaw(enc),
  });
  if (dh.every((b) => b === 0)) throw new Error("HPKE DH produced all-zero secret");
  const sharedSecret = dhkemExtractAndExpand(dh, Buffer.concat([enc, recipientPublicKey]));
  const { key, baseNonce } = hpkeKeySchedule(sharedSecret, info);
  return chachaOpen(key, baseNonce, aad, ct);
}

// --- Room Sender Keys (HMAC-SHA256 Ratchet) -----------------------------------

export function senderNonce(counter) {
  const nonce = Buffer.alloc(12);
  nonce.writeBigUInt64BE(BigInt(counter), 4);
  return nonce;
}

export function ratchetChain(chainKey) {
  const messageKey = crypto.createHmac("sha256", chainKey).update(Buffer.from([0x01])).digest();
  const nextChainKey = crypto.createHmac("sha256", chainKey).update(Buffer.from([0x02])).digest();
  return { messageKey, nextChainKey };
}

export function senderKeySeal(chainKey, counter, aad, plaintext) {
  const { messageKey, nextChainKey } = ratchetChain(chainKey);
  const nonce = senderNonce(counter);
  return { nonce, ct: chachaSeal(messageKey, nonce, aad, plaintext), nextChainKey };
}

export function senderKeyOpen(messageKey, counter, aad, ct) {
  return chachaOpen(messageKey, senderNonce(counter), aad, ct);
}
