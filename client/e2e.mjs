// Client-side end-to-end encryption primitives for the relay broker.
//
// HPKE base mode (RFC 9180): DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 +
// ChaCha20-Poly1305, implemented from Node's built-in primitives (X25519,
// HMAC/HKDF, ChaCha20-Poly1305) — no novel cryptography. The construction is
// validated against the RFC 9180 Appendix A.2.1 test vector in
// test/e2e-smoke.mjs. Room sender keys are Signal-style HMAC chain ratchets.
//
// The broker never imports this file and never sees plaintext or keys.

import crypto from "node:crypto";

export const HPKE_SUITE = "hpke-x25519-hkdf-sha256-chacha20poly1305";
const KEM_ID = 0x0020;
const KDF_ID = 0x0001;
const AEAD_ID = 0x0003;

const b64u = (buf) => Buffer.from(buf).toString("base64url");
const unb64u = (s) => Buffer.from(s, "base64url");

export function generateEncryptionKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const jwk = publicKey.export({ format: "jwk" });
  return {
    encryptionPublicKey: jwk.x, // raw X25519 public key, base64url
    encryptionPrivateKeyPem: privateKey.export({ format: "pem", type: "pkcs8" }),
  };
}

/** Fingerprint covers BOTH keys: SHA-256(ed25519_pub || x25519_pub), colon hex. */
export function fingerprintIdentity(publicKeyB64url, encryptionPublicKeyB64url) {
  const parts = [unb64u(publicKeyB64url)];
  if (encryptionPublicKeyB64url) parts.push(unb64u(encryptionPublicKeyB64url));
  return crypto.createHash("sha256").update(Buffer.concat(parts)).digest("hex").match(/.{2}/g).join(":");
}

// --- Safety code (words + digits ceremony presentation) ---------------------
// Human read-aloud presentation of the canonical dual-key colon-hex
// fingerprint: 3 words from fingerprint bytes 0..2 (fixed 256-word list,
// safety-code v1) + 4 digits from bytes 3..4 (uint16 mod 10000, zero-padded).
// Nominal space 256^3 x 10000 ~= 1.7e11 (~37 bits): a mismatch is obvious and
// grinding a keypair to collide a chosen code is infeasible at friends scale,
// but this is a presentation, not a credential — colon-hex stays canonical
// and wins any disagreement. Both sides must use the same word-list version
// or codes differ; the version travels in invite verification metadata.
export const SAFETY_CODE_VERSION = 1;
export const SAFETY_WORDS = [
  "otter velvet harbor cinder marble willow falcon copper",
  "meadow lantern saffron glacier walnut pebble orchard thunder",
  "quiver saddle rocket juniper cobalt harvest magnet tundra",
  "beacon cactus dolphin ember fjord garnet hammock indigo",
  "jasmine kettle lagoon mosaic nectar onyx papaya quartz",
  "raven topaz umbrella violet wagon yellow zephyr anchor",
  "biscuit canyon dagger eclipse feather goblet horizon iceberg",
  "jacket koala lemon meteor notebook ocean piano ribbon",
  "solar temple unicorn valley whisper yogurt zipper almond",
  "breeze castle desert engine forest guitar helmet island",
  "jungle kitten ladder mountain napkin octopus palace quilt",
  "river sunset turtle urban violin waterfall zebra apricot",
  "blanket compass diamond emerald fountain granite honey ivory",
  "jubilee kiwi lavender monsoon nebula olive pepper rainbow",
  "sapphire tulip voyage walrus zenith atlas birch cedar",
  "dune flint grove hazel iris jade lichen maple",
  "nutmeg opal pine rowan sorrel thistle vetch wisteria",
  "yucca zinnia acorn basil clover dahlia elder fennel",
  "ginger heather kale laurel mint nettle oregano parsley",
  "quince rosemary sage tarragon vanilla wormwood amber bronze",
  "coral denim ebony flax gold iron jasper linen",
  "mahogany nickel oak pearl ruby silver teak umber",
  "yarn zinc agate beryl citrine dolomite fluorite gypsum",
  "hematite kunzite lazuli malachite nephrite obsidian peridot rhodonite",
  "sodalite turquoise wavellite zircon alpine basin cliff delta",
  "estuary foothill gorge highland inlet jetty knoll mesa",
  "narrows oasis plateau quarry ridge summit terrace upland",
  "vale watershed arroyo badland caldera drumlin fen graben",
  "hoodoo karst levee moraine nunatak outwash pingo rift",
  "scarp talus ventifact wadi xenolith yardang zeugen badger",
  "bobcat coyote donkey elephant foxglove giraffe hedgehog impala",
  "jaguar kangaroo lemur mongoose narwhal ocelot penguin quokka",
].join(" ").split(" ");

export function safetyCode(fingerprint) {
  const hex = String(fingerprint ?? "").replace(/:/g, "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error("safetyCode: expected a 32-byte colon-hex fingerprint");
  const b = Buffer.from(hex, "hex");
  const digits = String(((b[3] << 8) | b[4]) % 10000).padStart(4, "0");
  return `${SAFETY_WORDS[b[0]]} \u2014 ${SAFETY_WORDS[b[1]]} \u2014 ${SAFETY_WORDS[b[2]]} \u2014 ${digits}`;
}

// --- Padding ------------------------------------------------------------------
// Plaintext framing: 4-byte big-endian length || UTF-8 bytes || zero padding
// to a size bucket, so envelope size leaks only the bucket.

export const PADDING_BUCKETS = [256, 1024, 4096, 16384];

export function paddedLength(plaintextBytes) {
  const framed = plaintextBytes + 4;
  for (const bucket of PADDING_BUCKETS) if (framed <= bucket) return bucket;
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

// --- HPKE (RFC 9180) ----------------------------------------------------------

function i2osp(n, w) {
  const out = Buffer.alloc(w);
  out.writeUIntBE(n, 0, w);
  return out;
}

const HPKE_SUITE_ID = Buffer.concat([
  Buffer.from("HPKE", "utf8"), i2osp(KEM_ID, 2), i2osp(KDF_ID, 2), i2osp(AEAD_ID, 2),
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
  return hkdfExtract(salt, Buffer.concat([Buffer.from("HPKE-v1", "utf8"), suiteId, Buffer.from(label, "utf8"), ikm]));
}

function labeledExpand(suiteId, prk, info, label, length) {
  return hkdfExpand(prk, Buffer.concat([
    i2osp(length, 2), Buffer.from("HPKE-v1", "utf8"), suiteId, Buffer.from(label, "utf8"), info,
  ]), length);
}

function x25519PublicKeyObject(rawPub) {
  return crypto.createPublicKey({ key: { kty: "OKP", crv: "X25519", x: b64u(rawPub) }, format: "jwk" });
}

function x25519PrivateKeyObject(rawPriv, rawPub) {
  return crypto.createPrivateKey({
    key: { kty: "OKP", crv: "X25519", x: b64u(rawPub), d: b64u(rawPriv) },
    format: "jwk",
  });
}

function rawPublicKey(keyObject) {
  return unb64u(keyObject.export({ format: "jwk" }).x);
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

/**
 * HPKE base-mode seal to a recipient X25519 public key (raw bytes).
 * `ephemeral` ({privateKey, publicKey} KeyObjects) is injectable only so the
 * RFC test vector can be reproduced; production callers omit it.
 */
export function hpkeSeal({ recipientPublicKey, info, aad, plaintext, ephemeral }) {
  const eph = ephemeral ?? crypto.generateKeyPairSync("x25519");
  const enc = rawPublicKey(eph.publicKey);
  const dh = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: x25519PublicKeyObject(recipientPublicKey) });
  if (dh.every((b) => b === 0)) throw new Error("HPKE DH produced all-zero secret");
  const sharedSecret = dhkemExtractAndExpand(dh, Buffer.concat([enc, recipientPublicKey]));
  const { key, baseNonce } = hpkeKeySchedule(sharedSecret, info);
  return { enc, nonce: baseNonce, ct: chachaSeal(key, baseNonce, aad, plaintext) };
}

/** HPKE base-mode open. recipientPrivateKey is a KeyObject; recipientPublicKey raw bytes. */
export function hpkeOpen({ enc, recipientPrivateKey, recipientPublicKey, info, aad, ct }) {
  const dh = crypto.diffieHellman({ privateKey: recipientPrivateKey, publicKey: x25519PublicKeyObject(enc) });
  if (dh.every((b) => b === 0)) throw new Error("HPKE DH produced all-zero secret");
  const sharedSecret = dhkemExtractAndExpand(dh, Buffer.concat([enc, recipientPublicKey]));
  const { key, baseNonce } = hpkeKeySchedule(sharedSecret, info);
  return chachaOpen(key, baseNonce, aad, ct);
}

/** Test-vector helper: seal with a fixed ephemeral secret (raw bytes). */
export function hpkeSealWithEphemeralSecret({ recipientPublicKey, ephemeralSecret, ephemeralPublicKey, info, aad, plaintext }) {
  return hpkeSeal({
    recipientPublicKey, info, aad, plaintext,
    ephemeral: {
      privateKey: x25519PrivateKeyObject(ephemeralSecret, ephemeralPublicKey),
      publicKey: x25519PublicKeyObject(ephemeralPublicKey),
    },
  });
}

/** Test-vector helper: open with a raw recipient secret. */
export function hpkeOpenWithRawSecret({ enc, recipientSecret, recipientPublicKey, info, aad, ct }) {
  return hpkeOpen({
    enc, info, aad, ct, recipientPublicKey,
    recipientPrivateKey: x25519PrivateKeyObject(recipientSecret, recipientPublicKey),
  });
}

// --- Room sender keys -----------------------------------------------------------
// Per-sender epoch key ratcheted per message:
//   message_key = HMAC-SHA256(chain_key, 0x01)
//   next_chain  = HMAC-SHA256(chain_key, 0x02)
// The message key is unique per counter, so the AEAD nonce is the counter.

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

/** Derive the chain key at `counter` from the epoch's initial chain key. */
export function chainKeyAt(initialChainKey, counter) {
  let chain = initialChainKey;
  for (let i = 0; i < counter; i++) chain = ratchetChain(chain).nextChainKey;
  return chain;
}

export function senderKeySeal(chainKey, counter, aad, plaintext) {
  const { messageKey, nextChainKey } = ratchetChain(chainKey);
  const nonce = senderNonce(counter);
  return { nonce, ct: chachaSeal(messageKey, nonce, aad, plaintext), nextChainKey };
}

export function senderKeyOpen(messageKey, counter, aad, ct) {
  return chachaOpen(messageKey, senderNonce(counter), aad, ct);
}

export { b64u as bytesToB64url, unb64u as b64urlToBytes };
