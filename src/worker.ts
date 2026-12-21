// Relay broker — Cloudflare Worker + Durable Objects.
//
// Phase 2: when every member of a pair/room has registered an X25519
// encryption key, the scope flips to E2E-required and the broker routes
// only v3 ciphertext envelopes it cannot read (HPKE pairwise, per-sender
// keys in rooms; see docs/e2e-encryption-design.md). Scopes where some
// member has no encryption key stay Phase 1 signed-plaintext (v2) and must
// be treated as dev-only. Metadata (sender, room, timing, size) is always
// visible to the broker; there is no forward secrecy yet.
//
// Two sibling Durable Object classes:
// - PairBroker: exactly two identities, one pair per deployment (original).
// - RoomBroker: one instance per room, N members, fan-out.
// Shared helpers (auth, signatures, rate limits, alarms) live above both;
// neither class's membership guardrail is weakened by the other.
//
// Hard rules implemented here:
// - Persisted mailbox (Miles-approved, sprint 7): v3 CIPHERTEXT message
//   envelopes persist in DO storage until every recipient acks (purge =
//   deleted from storage) or MAILBOX_TTL_MS expires (default 7 days), capped
//   per scope (MAILBOX_MAX_ENVELOPES, explicit mailbox_full, never a silent
//   drop). Signed-plaintext v2 envelopes and key_bundle/key_request control
//   frames are NEVER persisted: in-memory hold only (MESSAGE_TTL_MS), so
//   plaintext and key material never touch storage. Broker notices
//   (ack/expired/dormancy, metadata only) persist until delivered or expiry.
// - Dormancy: the registry tracks lastActivity per network member
//   (authenticated connect/poll/send/ack/heartbeat); silence warns the
//   inviter at DORMANCY_WARN_MS (default 5d) and auto-deregisters at
//   DORMANCY_EVICT_MS (default 7d) unless the inviter extends once.
// - The broker routes on envelope metadata only. Payload is hashed solely
//   to verify the sender's signature; it is never logged or branched on.
// - Unknown handle / non-member -> explicit error, never a silent drop.


export interface Env {
  PAIR: DurableObjectNamespace;
  ROOM: DurableObjectNamespace;
  REGISTRY: DurableObjectNamespace;
  PAIR_ID?: string;
  ALLOWLIST_JSON?: string;
  MESSAGE_TTL_MS?: string;
  /** Persisted v3 ciphertext mailbox lifetime (default 7 days). */
  MAILBOX_TTL_MS?: string;
  /** Per-scope cap on stored ciphertext envelopes (default 500); mailbox_full beyond it. */
  MAILBOX_MAX_ENVELOPES?: string;
  /** Member silence before the inviter is warned (default 5 days). */
  DORMANCY_WARN_MS?: string;
  /** Member silence before automatic deregistration (default 7 days). */
  DORMANCY_EVICT_MS?: string;
  MAX_MESSAGE_BYTES?: string;
  PAIR_INVITE_TTL_MS?: string;
  ROOM_INVITE_TTL_MS?: string;
  ROOM_MAX_MEMBERS?: string;
  MAX_ROOMS?: string;
  CONNECTION_LIMIT_PER_MIN?: string;
  CONTROL_RATE_LIMIT_PER_MIN?: string;
  RATE_LIMIT_PER_IDENTITY_PER_MIN?: string;
  RATE_LIMIT_PER_SCOPE_PER_MIN?: string;
  AUTH_FAIL_LIMIT_PER_MIN?: string;
  INVITE_FAIL_LIMIT_PER_MIN?: string;
  SIG_TIMESTAMP_WINDOW_MS?: string;
  /** Rooms with no authenticated member connection for this long dissolve (default 7 days). */
  ROOM_IDLE_TTL_MS?: string;
  /** Max unredeemed room invites outstanding at once (default 5). */
  ROOM_MAX_OUTSTANDING_INVITES?: string;
  /** Max unredeemed pair invites outstanding at once; they coexist (default 5). */
  PAIR_MAX_OUTSTANDING_INVITES?: string;
  /** Invite mints per member per minute (default 5). */
  INVITE_MINT_LIMIT_PER_MIN?: string;
  /** pair-create / room-create attempts per source IP per minute (default 10). */
  CREATE_LIMIT_PER_IP_PER_MIN?: string;
  /** Concurrent unauthenticated sockets per Durable Object (default 16). */
  MAX_UNAUTH_SOCKETS?: string;
  /** "1" lets scopes without full encryption-key coverage exchange signed plaintext v2 (dev only; default "0"). */
  ALLOW_PLAINTEXT?: string;
  /** Optional secret; when set, pair-create and room-create require it. */
  BOOTSTRAP_TOKEN?: string;
  /** Minimum announced listener/client version (semver). Default "1.0.0". */
  MIN_LISTENER_VERSION?: string;
  /** Explicit supported-listener statement returned on upgrade_required. */
  SUPPORTED_LISTENER_VERSIONS?: string;
  /** "1" rejects legacy clients that announce no version. Default "0" (admit legacy). */
  REQUIRE_LISTENER_VERSION?: string;
  DEBUG_STATE?: string;
  /** "1" disables pair scope at the edge (room-only deployments); /relay + /pair/* 404 without waking a DO. */
  PAIR_DISABLED?: string;
  /** Long-poll held-time budget per identity per hour, ms (default 600000 = 10min/h). */
  POLL_HOLD_BUDGET_MS_PER_HOUR?: string;
}

interface IdentityConfig {
  id: string;
  handle: string;
  /** Raw 32-byte Ed25519 public key, base64url. Preferred; required to sign messages. */
  publicKey?: string;
  /** Raw 32-byte X25519 encryption public key, base64url. Registered signed by the identity key. */
  encryptionPublicKey?: string;
  /** Identity-key-signed statement binding encryptionPublicKey: `enckey:v1:<id>:<enckeyTs>:<key>`. Forwarded verbatim; clients verify it against their pinned Ed25519 key. */
  enckeyTs?: number;
  enckeySig?: string;
  /** Phase 1 fallback for auth only; HMAC identities cannot sign v2 envelopes. */
  hmacSecret?: string;
}

interface Envelope {
  from: string;
  to: string;
  id: string;
  timestamp: string;
  type: string;
  payload: unknown;
  /** Envelope version. Signed plaintext messages are v2; E2E ciphertext is v3. */
  v?: number;
  /** Room id, on room messages. */
  room?: string;
  /** Optional id of the envelope this message answers. Covered by the signature. */
  replyTo?: string;
  /** "human" when the owner authored the exact words ("As me"); default "agent". Signed. */
  author?: string;
  /** Broker-assigned monotonic sequence (per pair / per room). Not sender-signed. */
  seq?: number;
  /** Sender Ed25519 signature, base64url. See messageCanonical(). */
  sig?: string;
}

interface Session {
  identity?: string;
  handle?: string;
  nonce?: string;
  authenticated: boolean;
  connectedAt: number;
  /** True when closed because a newer socket replaced this one (suppress offline events). */
  replaced?: boolean;
  /** Audience binding for the auth challenge: broker host, scope, source IP. */
  aud?: string;
  scope?: string;
  ip?: string;
  /** Announced listener/client version, or "unknown/legacy" when unannounced. */
  clientVersion?: string;
}

interface SeenEntry {
  from: string;
  expiresAt: number;
  purged: boolean;
}

interface HeldNotice {
  envelope: Envelope;
  expiresAt: number;
  /** DO storage key when persisted (durable notice); absent = memory only. */
  key?: string;
}

/** Persisted ciphertext mailbox record (v3 message envelopes only). */
interface MailboxRecord {
  envelope: Envelope;
  /** Recipients who have not acked yet (pair: the one recipient). */
  recipients: string[];
  expiresAt: number;
}

const enc = new TextEncoder();
const ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const ROOM_ID_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const RESERVED_IDS = new Set(["broker", "unknown"]);
const SKEW_MS = 60_000;
const MAX_HTTP_BODY = 4096;
/** Send-endpoint bodies carry one signed envelope (<= MAX_MESSAGE_BYTES, default 256 KiB) plus wrapper fields. */
const MAX_SEND_BODY = 278_528;
/** Envelope ids and replyTo: a restricted charset keeps signed fields unambiguous. */
const ENV_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
/** Envelope timestamps are strict UTC ISO-8601 with milliseconds (Date#toISOString). */
const ISO_TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const MAX_EPOCH = Number.MAX_SAFE_INTEGER;
const AUTH_TIMEOUT_MS = 10_000;

function envInt(env: Env, name: keyof Env, fallback: number): number {
  const n = Number(env[name] ?? "");
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function b64urlToBytes(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomB64url(n: number): string {
  const bytes = new Uint8Array(n);
  crypto.getRandomValues(bytes);
  return bytesToB64url(bytes);
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

function nowIso(): string {
  return new Date().toISOString();
}

function makeEnvelope(from: string, to: string, type: string, payload: unknown, id?: string): Envelope {
  return { from, to, id: id ?? crypto.randomUUID(), timestamp: nowIso(), type, payload };
}

function jsonError(status: number, error: string, message: string): Response {
  return Response.json({ error, message }, { status });
}

// --- Listener version compatibility -----------------------------------------
// Every broker deploy carries an explicit supported-listener statement
// (DEPLOYMENT.md + these vars). Clients announce clientVersion on WS connect
// (?clientVersion=) and in HTTP poll/send bodies. Announced versions below
// MIN_LISTENER_VERSION are rejected upgrade_required. Legacy clients that
// announce nothing are admitted by default so a deploy never locks out live
// peers; raising the floor AND setting REQUIRE_LISTENER_VERSION="1" is the
// deliberate breaking-change lever that also rejects legacy.
export function parseSemver(v: unknown): [number, number, number] | null {
  if (typeof v !== "string") return null;
  const m = /^(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/.exec(v.trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}
function semverLt(a: [number, number, number], b: [number, number, number]): boolean {
  for (let i = 0; i < 3; i++) { if (a[i] !== b[i]) return a[i] < b[i]; }
  return false;
}
interface VersionPolicy { min: string; supported: string; requireVersion: boolean }
function versionPolicy(env: Env): VersionPolicy {
  const min = parseSemver(env.MIN_LISTENER_VERSION) ? (env.MIN_LISTENER_VERSION as string) : "1.0.0";
  const requireVersion = env.REQUIRE_LISTENER_VERSION === "1";
  const supported = env.SUPPORTED_LISTENER_VERSIONS?.trim() ||
    `>=${min}${requireVersion ? "" : " (legacy unversioned admitted)"}`;
  return { min, supported, requireVersion };
}
interface UpgradeRequired {
  error: "upgrade_required"; detail: string; clientVersion: string;
  minListenerVersion: string; supportedListenerVersions: string;
}
/** Null = admitted. Otherwise the structured upgrade_required statement. */
function checkClientVersion(env: Env, announced: unknown): UpgradeRequired | null {
  const policy = versionPolicy(env);
  const parsed = parseSemver(announced);
  if (!parsed) {
    if (!policy.requireVersion) return null; // legacy: admitted until admin raises the lever
    const shown = typeof announced === "string" && announced ? announced : "unknown/legacy";
    return { error: "upgrade_required", clientVersion: shown, minListenerVersion: policy.min,
      supportedListenerVersions: policy.supported,
      detail: `broker does not support listener version ${shown}; supported: ${policy.supported}; update your listener package` };
  }
  if (!semverLt(parsed, parseSemver(policy.min)!)) return null;
  return { error: "upgrade_required", clientVersion: announced as string, minListenerVersion: policy.min,
    supportedListenerVersions: policy.supported,
    detail: `broker does not support listener version ${announced}; supported: ${policy.supported}; update your listener package` };
}

/** Source IP as the edge reports it (Cloudflare overwrites cf-connecting-ip; locally it is whatever the caller sent or "local"). */
function clientIp(request: Request): string {
  return request.headers.get("cf-connecting-ip") ??
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    "local";
}

const HPKE_SUITE = "hpke-x25519-hkdf-sha256-chacha20poly1305";

function validPublicKey(pk: unknown): pk is string {
  if (typeof pk !== "string" || pk.length === 0 || pk.length > 64) return false;
  try {
    return b64urlToBytes(pk).length === 32;
  } catch {
    return false;
  }
}

/** Fingerprint covers both keys when present: SHA-256(ed25519_pub || x25519_pub), colon hex. */
async function fingerprintOf(identity: IdentityConfig): Promise<string> {
  const parts = [b64urlToBytes(identity.publicKey as string)];
  if (identity.encryptionPublicKey) parts.push(b64urlToBytes(identity.encryptionPublicKey));
  const joined = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const part of parts) { joined.set(part, off); off += part.length; }
  const hex = bytesToHex(await sha256(joined));
  return hex.match(/.{2}/g)!.join(":");
}

async function identitySummary(i: IdentityConfig): Promise<Record<string, unknown>> {
  return {
    id: i.id,
    handle: i.handle,
    publicKey: i.publicKey,
    ...(i.encryptionPublicKey ? { encryptionPublicKey: i.encryptionPublicKey } : {}),
    fingerprint: await fingerprintOf(i),
  };
}

/** A scope is E2E-ready (and therefore E2E-required) when every member has an encryption key. */
function e2eReady(members: IdentityConfig[]): boolean {
  return members.length > 0 && members.every((m) => !!m.publicKey && !!m.encryptionPublicKey);
}

async function verifyEd25519(publicKey: string, message: string, signatureB64url: string): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey("raw", b64urlToBytes(publicKey), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, b64urlToBytes(signatureB64url), enc.encode(message));
  } catch {
    return false;
  }
}

/**
 * Challenge-response auth signature over
 * "auth:v2:<broker host>:<scope>:<nonce>:<identity id>" where scope is
 * "pair:<pairId>" or "room:<roomId>". Binding the audience stops a hostile
 * endpoint from relaying a challenge from the real broker to a client.
 */
function authChallengeString(aud: string, scope: string, nonce: string, id: string): string {
  return `auth:v2:${aud}:${scope}:${nonce}:${id}`;
}

async function verifyAuthSignature(identity: IdentityConfig, challenge: string, signatureB64url: string): Promise<boolean> {
  const data = enc.encode(challenge);
  let sig: Uint8Array;
  try {
    sig = b64urlToBytes(signatureB64url);
  } catch {
    return false;
  }
  try {
    if (identity.publicKey) {
      const key = await crypto.subtle.importKey("raw", b64urlToBytes(identity.publicKey), { name: "Ed25519" }, false, ["verify"]);
      return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, data);
    }
    if (identity.hmacSecret) {
      const key = await crypto.subtle.importKey("raw", enc.encode(identity.hmacSecret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
      return await crypto.subtle.verify("HMAC", key, sig, data);
    }
  } catch {
    return false;
  }
  return false;
}

// --- Signed envelopes --------------------------------------------------------
// Canonical string signed by the sender (UTF-8, Ed25519, base64url signature)
// is the JSON encoding of a fixed-order string array, so no field value can
// shift into a neighbouring field:
//   ["arb-msg", v, type, from, destination, id, timestamp, replyTo|"", sha256hex(canonicalJson(payload))]
// destination is the resolved peer identity id (pair), the room id (room
// messages), or the recipient member id (room control frames). The frame
// type is signed in both versions so ciphertext cannot be transplanted
// between message and key_bundle frames. id and replyTo are restricted to
// [A-Za-z0-9_-] and timestamp to strict UTC ISO-8601. The broker-assigned
// `seq` is deliberately outside the signature: it is a broker assertion
// about ordering, not sender content.

/** Deterministic JSON: object keys sorted recursively; undefined becomes null. */
function canonicalJson(value: unknown): string {
  if (value === undefined) return "null";
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

async function messageCanonical(envlp: Envelope, destination: string): Promise<string> {
  const hash = bytesToHex(await sha256(enc.encode(canonicalJson(envlp.payload))));
  return JSON.stringify(["arb-msg", envlp.v, envlp.type, envlp.from, destination, envlp.id, envlp.timestamp, envlp.replyTo ?? "", envlp.author ?? "agent", hash]);
}

/** Recipient-signed acknowledgement: `ack:v1:<acker>:<original sender>:<envelope id>`. */
function ackCanonical(acker: string, sender: string, forId: string): string {
  return `ack:v1:${acker}:${sender}:${forId}`;
}

interface CiphertextPayload {
  enc: string;
  suite?: string;
  epoch?: number;
  counter?: number;
  epk?: string;
  nonce: string;
  ct: string;
}

function b64urlLen(s: unknown): number {
  if (typeof s !== "string" || s.length === 0 || s.length > 400_000 || !/^[A-Za-z0-9_-]+$/.test(s)) return -1;
  try { return b64urlToBytes(s).length; } catch { return -1; }
}

/**
 * Validate the v3 ciphertext-object shape for a frame. The broker checks
 * structure only; it cannot and does not decrypt. `expectEnc` is the only
 * enc value allowed in this scope (hpke-v1 pair/key_bundle, senderkey-v1
 * room messages).
 */
function validateCiphertext(envlp: Envelope, expectEnc: string): SigCheck {
  const p = envlp.payload as CiphertextPayload | null;
  const bad = (message: string): SigCheck => ({ ok: false, code: "bad_envelope", message });
  if (!p || typeof p !== "object" || Array.isArray(p)) return bad("v3 payload must be a ciphertext object");
  if (p.enc !== expectEnc) return bad(`payload.enc must be ${expectEnc} in this scope`);
  if (p.suite !== undefined && p.suite !== HPKE_SUITE) return bad(`unsupported suite: ${String(p.suite)}`);
  if (b64urlLen(p.nonce) !== 12) return bad("payload.nonce must be 12 bytes, base64url");
  const ctLen = b64urlLen(p.ct);
  if (ctLen < 16 + 256) return bad("payload.ct too short (padded ciphertext expected)");
  if (expectEnc === "hpke-v1") {
    if (b64urlLen(p.epk) !== 32) return bad("payload.epk must be a 32-byte X25519 public key, base64url");
    // Pair messages carry a stream epoch (ms timestamp) and consecutive counter; key bundles carry the room epoch/startCounter.
    if (p.epoch !== undefined && (!Number.isSafeInteger(p.epoch) || (p.epoch as number) < 0 || (p.epoch as number) > MAX_EPOCH)) return bad("payload.epoch must be a non-negative integer");
    if (p.counter !== undefined && (!Number.isSafeInteger(p.counter) || (p.counter as number) < 0 || (p.counter as number) > 100_000_000_000)) return bad("payload.counter must be a non-negative integer");
  } else {
    if (!Number.isSafeInteger(p.epoch) || (p.epoch as number) < 1 || (p.epoch as number) > MAX_EPOCH) return bad("payload.epoch must be a positive integer");
    if (!Number.isInteger(p.counter) || (p.counter as number) < 0 || (p.counter as number) > 100_000_000) return bad("payload.counter must be a non-negative integer");
  }
  return { ok: true };
}

type SigCheck = { ok: true } | { ok: false; code: string; message: string };

async function verifyMessageSignature(
  envlp: Envelope,
  sender: IdentityConfig,
  destination: string,
  windowMs: number,
  opts: { e2eRequired: boolean; expectEnc?: string; allowPlaintext?: boolean } = { e2eRequired: false },
): Promise<SigCheck> {
  if (opts.e2eRequired && envlp.v !== 3) {
    return { ok: false, code: "e2e_required", message: "this pair/room is end-to-end encrypted; plaintext or v2 envelopes are rejected" };
  }
  if (!opts.e2eRequired && envlp.v === 3) {
    return { ok: false, code: "e2e_not_ready", message: "not every member has registered an encryption key; scope is still plaintext v2" };
  }
  if (!opts.e2eRequired && !opts.allowPlaintext) {
    return { ok: false, code: "plaintext_disabled", message: "this broker runs end-to-end encrypted scopes only (ALLOW_PLAINTEXT=0); every member must register an encryption key" };
  }
  if ((envlp.v !== 2 && envlp.v !== 3) || typeof envlp.sig !== "string" || envlp.sig.length === 0) {
    return { ok: false, code: "bad_signature", message: "message must be a signed v2/v3 envelope (v with sig); upgrade the client" };
  }
  if (envlp.v === 3 && opts.expectEnc) {
    const shape = validateCiphertext(envlp, opts.expectEnc);
    if (!shape.ok) return shape;
  }
  if (!sender.publicKey) {
    return { ok: false, code: "bad_signature", message: "sender identity has no Ed25519 public key and cannot sign messages" };
  }
  if (typeof envlp.timestamp !== "string" || !ISO_TS_RE.test(envlp.timestamp)) {
    return { ok: false, code: "bad_envelope", message: "timestamp must be strict UTC ISO-8601 with milliseconds (YYYY-MM-DDTHH:MM:SS.mmmZ)" };
  }
  const ts = Date.parse(envlp.timestamp);
  if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > windowMs) {
    return { ok: false, code: "stale_timestamp", message: "envelope timestamp outside the accepted window" };
  }
  if (envlp.replyTo !== undefined && (typeof envlp.replyTo !== "string" || !ENV_ID_RE.test(envlp.replyTo))) {
    return { ok: false, code: "bad_envelope", message: "replyTo must match ^[A-Za-z0-9_-]{1,128}$" };
  }
  if (typeof envlp.from !== "string" || typeof envlp.to !== "string") {
    return { ok: false, code: "bad_envelope", message: "from and to must be strings" };
  }
  const ok = await verifyEd25519(sender.publicKey, await messageCanonical(envlp, destination), envlp.sig);
  return ok ? { ok: true } : { ok: false, code: "bad_signature", message: "envelope signature does not verify" };
}

// --- Rate limiting / attempt throttling --------------------------------------
// In-memory sliding windows. Eviction resets them; that is acceptable for
// abuse damping (they are not a billing or security boundary by themselves).

class WindowCounter {
  private hits = new Map<string, number[]>();

  private prune(key: string, windowMs: number): number[] {
    const cutoff = Date.now() - windowMs;
    const arr = (this.hits.get(key) ?? []).filter((t) => t > cutoff);
    if (arr.length) this.hits.set(key, arr);
    else this.hits.delete(key);
    return arr;
  }

  count(key: string, windowMs = 60_000): number {
    return this.prune(key, windowMs).length;
  }

  record(key: string, windowMs = 60_000): void {
    const arr = this.prune(key, windowMs);
    arr.push(Date.now());
    this.hits.set(key, arr);
  }

  /** True (and records the hit) when under the limit; false when the limit is already reached. */
  tryAcquire(key: string, limit: number, windowMs = 60_000): boolean {
    if (this.count(key, windowMs) >= limit) return false;
    this.record(key);
    return true;
  }
}

// --- Shared identity parsing / bootstrap -------------------------------------

function parseIdentityFields(body: Record<string, unknown>): IdentityConfig | Response {
  const { id, handle, publicKey, encryptionPublicKey } = body;
  if (typeof id !== "string" || !ID_RE.test(id) || RESERVED_IDS.has(id)) {
    return jsonError(400, "bad_identity", "id must match ^[a-z0-9][a-z0-9_-]{0,31}$ and not be reserved");
  }
  if (typeof handle !== "string" || !ID_RE.test(handle) || RESERVED_IDS.has(handle)) {
    return jsonError(400, "bad_identity", "handle must match ^[a-z0-9][a-z0-9_-]{0,31}$ and not be reserved");
  }
  if (!validPublicKey(publicKey)) return jsonError(400, "bad_identity", "publicKey must be a raw 32-byte Ed25519 key, base64url");
  if (encryptionPublicKey !== undefined && !validPublicKey(encryptionPublicKey)) {
    return jsonError(400, "bad_identity", "encryptionPublicKey must be a raw 32-byte X25519 key, base64url");
  }
  return { id, handle, publicKey, ...(encryptionPublicKey ? { encryptionPublicKey } : {}) };
}

/**
 * The encryption key is registered with an identity-key-signed statement
 * `enckey:v1:<id>:<enckeyTimestamp>:<encryptionPublicKey>`. The broker
 * verifies it, stores it, and forwards it verbatim to peers/members, who
 * verify it against their pinned Ed25519 key: the broker cannot substitute a
 * key without forging an identity signature. Required whenever a
 * registration carries an encryption key. On success the statement is
 * recorded on `who`.
 */
async function verifyEnckeyRegistration(body: Record<string, unknown>, who: IdentityConfig): Promise<boolean> {
  if (!who.encryptionPublicKey) return true;
  const signature = typeof body.enckeySignature === "string" ? body.enckeySignature : "";
  const ts = typeof body.enckeyTimestamp === "number" ? body.enckeyTimestamp : NaN;
  if (!Number.isSafeInteger(ts) || Math.abs(Date.now() - ts) > SKEW_MS) return false;
  if (!(await verifyEd25519(who.publicKey as string, `enckey:v1:${who.id}:${ts}:${who.encryptionPublicKey}`, signature))) return false;
  who.enckeyTs = ts;
  who.enckeySig = signature;
  return true;
}

async function readJsonBody(request: Request, cap = MAX_HTTP_BODY): Promise<Record<string, unknown> | Response> {
  const text = await request.text();
  if (text.length > cap) return jsonError(413, "too_large", "request body too large");
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return jsonError(400, "bad_json", "body is not valid JSON");
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) return jsonError(400, "bad_json", "body must be an object");
  return body as Record<string, unknown>;
}

async function tokenMatches(env: Env, request: Request): Promise<boolean> {
  const expected = env.BOOTSTRAP_TOKEN;
  if (!expected) return false;
  const presented = request.headers.get("x-bootstrap-token") ?? "";
  // Compare hashes so the comparison does not short-circuit on length/prefix.
  const [a, b] = await Promise.all([sha256(enc.encode(presented)), sha256(enc.encode(expected))]);
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Bootstrap lock: when BOOTSTRAP_TOKEN is set, creation calls must present it. */
async function bootstrapOk(env: Env, request: Request): Promise<boolean> {
  if (!env.BOOTSTRAP_TOKEN) return true;
  return tokenMatches(env, request);
}

/**
 * Admin gate (deregistration): BOOTSTRAP_TOKEN is the admin credential and
 * must be both set and presented. Unlike bootstrapOk this FAILS CLOSED when
 * unset — an unconfigured broker has no admin endpoint at all.
 */
async function adminOk(env: Env, request: Request): Promise<boolean> {
  return tokenMatches(env, request);
}

function publicIdentity(i: IdentityConfig): { id: string; handle: string; publicKey?: string; encryptionPublicKey?: string; enckeyTs?: number; enckeySignature?: string } {
  return {
    id: i.id,
    handle: i.handle,
    ...(i.publicKey ? { publicKey: i.publicKey } : {}),
    ...(i.encryptionPublicKey ? { encryptionPublicKey: i.encryptionPublicKey } : {}),
    ...(i.encryptionPublicKey && i.enckeySig && i.enckeyTs !== undefined ? { enckeyTs: i.enckeyTs, enckeySignature: i.enckeySig } : {}),
  };
}

// --- Shared Durable Object base ----------------------------------------------
// Session handling, signature/replay/rate checks, sequence counter, expiry
// alarms and held notices. Membership rules stay in each subclass.

type RouteResult =
  | { ok: true; seq?: number; duplicate?: boolean; acked?: boolean; expiresAt?: number; persisted?: boolean }
  | { ok: false; code: string; message: string };
const routeErr = (code: string, message: string): RouteResult => ({ ok: false, code, message });

abstract class BrokerBase implements DurableObject {
  protected ctx: DurableObjectState;
  protected env: Env;
  protected sessions = new Map<WebSocket, Session>();
  /** Last HTTP poll per identity (polling transport presence; memory only). */
  protected lastPoll = new Map<string, number>();
  protected seen = new Map<string, SeenEntry>();
  protected notices = new Map<string, HeldNotice[]>();
  protected msgRate = new WindowCounter();
  protected authFails = new WindowCounter();
  protected inviteFails = new WindowCounter();
  protected frameRate = new WindowCounter();
  protected pollHold = new Map<string, { windowStart: number; heldMs: number }>();
  protected seq = 0;
  /** Last dormancy-activity report per identity (throttle; memory only). */
  protected lastActivityReport = new Map<string, number>();
  /** Persisted once the scope has been observed E2E-ready; from then on it never accepts plaintext, even if membership data changed. */
  protected e2eFlag = false;

  constructor(ctx: DurableObjectState, env: Env) {
    this.ctx = ctx;
    this.env = env;
    void this.ctx.blockConcurrencyWhile(async () => {
      this.seq = (await this.ctx.storage.get<number>("seq")) ?? 0;
      this.e2eFlag = (await this.ctx.storage.get<boolean>("e2eRequired")) === true;
      await this.loadRegistry();
      // Durable mailbox + notices survive eviction/restart: reload pending
      // ciphertext envelopes and undelivered broker notices from storage.
      await this.loadNotices();
      const nextExpiry = this.restoreMailbox(await this.loadMailboxRecords());
      if (nextExpiry !== null) this.scheduleAlarm(nextExpiry);
    });
    // Restore live sockets after hibernation/eviction.
    try {
      for (const ws of this.ctx.getWebSockets()) {
        const att = ws.deserializeAttachment() as Session | undefined;
        if (att) this.sessions.set(ws, att);
      }
    } catch {
      // getWebSockets unavailable in some local runtimes; sessions rebuild on connect.
    }
    try {
      this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    } catch {
      // Auto-response unsupported locally; handleMessage answers "ping" manually.
    }
  }

  protected abstract loadRegistry(): Promise<void>;
  /** Rebuild in-memory pending from persisted mailbox records. Returns earliest expiry or null. */
  protected abstract restoreMailbox(records: MailboxRecord[]): number | null;
  abstract fetch(request: Request): Promise<Response>;
  protected abstract handleMessage(ws: WebSocket, data: unknown): Promise<void>;
  protected abstract handleClose(ws: WebSocket): void;
  /** Purge TTL-expired pending messages, notifying senders. Returns next expiry (ms epoch) or null. */
  protected abstract expirePending(): Promise<number | null>;

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    await this.handleMessage(ws, message);
  }

  async webSocketClose(ws: WebSocket): Promise<void> {
    this.handleClose(ws);
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    this.handleClose(ws);
  }

  /** DO alarm: expiry notices fire even with no traffic; stale unauthenticated sockets are swept; subclasses add their own deadlines. */
  async alarm(): Promise<void> {
    const next = await this.expirePending();
    this.pruneSeen();
    const nextUnauth = this.sweepUnauth();
    const extra = await this.onAlarm();
    const candidates = [next, nextUnauth, extra].filter((n): n is number => n !== null);
    if (candidates.length > 0) {
      try { await this.ctx.storage.setAlarm(Math.max(Math.min(...candidates), Date.now() + 50)); } catch { /* local runtime gap */ }
    }
  }

  /** Subclass alarm hook; returns the next deadline it needs (ms epoch) or null. */
  protected async onAlarm(): Promise<number | null> {
    return null;
  }

  protected allowPlaintext(): boolean {
    return this.env.ALLOW_PLAINTEXT === "1";
  }

  /** Scope is E2E-required when currently ready or once ever observed ready (persisted flag). */
  protected requiredNow(ready: boolean): boolean {
    return this.e2eFlag || ready;
  }

  /** Persist the E2E-required flag the first time the scope is observed ready. */
  protected async syncE2eFlag(ready: boolean): Promise<void> {
    if (ready && !this.e2eFlag) {
      this.e2eFlag = true;
      await this.ctx.storage.put("e2eRequired", true);
    }
  }

  protected async clearE2eFlag(): Promise<void> {
    this.e2eFlag = false;
    await this.ctx.storage.delete("e2eRequired");
  }

  /** Close sockets that have sat unauthenticated past the auth timeout (survives eviction; setTimeout does not). Returns the next sweep deadline or null. */
  protected sweepUnauth(): number | null {
    const now = Date.now();
    let next: number | null = null;
    for (const [ws, s] of [...this.sessions]) {
      if (s.authenticated) continue;
      const deadline = s.connectedAt + AUTH_TIMEOUT_MS;
      if (deadline <= now) {
        try { ws.close(4401, "auth timeout"); } catch { /* noop */ }
        this.sessions.delete(ws);
      } else if (next === null || deadline < next) {
        next = deadline;
      }
    }
    return next;
  }

  /** In-memory hold for plaintext v2 + control frames (never persisted). */
  protected ttlMs(): number {
    return envInt(this.env, "MESSAGE_TTL_MS", 600_000);
  }

  /** Persisted ciphertext mailbox lifetime (v3 messages only). */
  protected mailboxTtlMs(): number {
    return envInt(this.env, "MAILBOX_TTL_MS", 7 * 24 * 3_600_000);
  }

  protected mailboxMax(): number {
    return envInt(this.env, "MAILBOX_MAX_ENVELOPES", 500);
  }

  /** Only v3 ciphertext message envelopes persist. Plaintext v2 and
   * key_bundle/key_request control frames stay in memory, always. */
  protected isPersistable(envlp: Envelope): boolean {
    return envlp.type === "message" && envlp.v === 3;
  }

  protected holdTtlMs(envlp: Envelope): number {
    return this.isPersistable(envlp) ? this.mailboxTtlMs() : this.ttlMs();
  }

  protected async persistMailbox(id: string, record: MailboxRecord): Promise<void> {
    await this.ctx.storage.put(`mb:${id}`, record);
  }

  protected async deleteMailbox(id: string): Promise<void> {
    await this.ctx.storage.delete(`mb:${id}`);
  }

  protected async loadMailboxRecords(): Promise<MailboxRecord[]> {
    const stored = await this.ctx.storage.list<MailboxRecord>({ prefix: "mb:" });
    return [...stored.values()].filter((r) => r && r.envelope && Array.isArray(r.recipients));
  }

  /** Wipe every persisted envelope + notice (pair reset / room dissolve / admin). */
  protected async clearMailboxAndNotices(): Promise<void> {
    const keys: string[] = [];
    for (const prefix of ["mb:", "notice:"]) {
      const stored = await this.ctx.storage.list({ prefix });
      keys.push(...stored.keys());
    }
    if (keys.length > 0) await this.ctx.storage.delete(keys);
    this.notices.clear();
  }

  protected noticeCount(): number {
    let n = 0;
    for (const arr of this.notices.values()) n += arr.length;
    return n;
  }

  // --- Dormancy activity + registry notices ---------------------------------
  // Authenticated connect/poll/send/ack/heartbeat counts as member activity.
  // Reports to the registry are throttled (default 60 s; scaled down when
  // dormancy thresholds are configured short, e.g. in tests) so a chatty
  // member does not write-amplify the registry DO.

  protected activityThrottleMs(): number {
    const warn = envInt(this.env, "DORMANCY_WARN_MS", 5 * 24 * 3_600_000);
    return Math.min(3_600_000, Math.max(250, Math.floor(warn / 10)));
  }

  protected async reportActivity(identity: string): Promise<void> {
    const now = Date.now();
    if (now - (this.lastActivityReport.get(identity) ?? 0) < this.activityThrottleMs()) return;
    this.lastActivityReport.set(identity, now);
    try {
      await registryPost(this.env, "/members/activity", { id: identity });
    } catch { /* dormancy bookkeeping must never break relay */ }
  }

  /** Take durable registry notices (dormancy warn/evict) for an identity. */
  protected lastNoticeTake = new Map<string, number>();
  protected async takeRegistryNotices(identity: string, force = false): Promise<Envelope[]> {
    const now = Date.now();
    if (!force && now - (this.lastNoticeTake.get(identity) ?? 0) < 900_000) return [];
    this.lastNoticeTake.set(identity, now);
    try {
      const res = await registryPost(this.env, "/members/notices/take", { id: identity });
      const data = (await res.json().catch(() => ({}))) as { notices?: Envelope[] };
      return Array.isArray(data.notices) ? data.notices : [];
    } catch {
      return [];
    }
  }

  protected maxBytes(): number {
    // Default lowered from 1 MiB to 256 KiB: agent text traffic, and room
    // fan-out amplifies every frame to N-1 recipients. Env can raise it.
    return envInt(this.env, "MAX_MESSAGE_BYTES", 262_144);
  }

  protected sigWindowMs(): number {
    return envInt(this.env, "SIG_TIMESTAMP_WINDOW_MS", 300_000);
  }

  protected send(ws: WebSocket, envelope: Envelope): void {
    try {
      ws.send(JSON.stringify(envelope));
    } catch {
      // Socket already gone; close handler cleans up.
    }
  }

  protected sendError(ws: WebSocket, to: string, code: string, message: string, forId?: string, extra?: Record<string, unknown>): void {
    this.send(ws, makeEnvelope("broker", to, "error", { code, message, ...(forId ? { forId } : {}), ...(extra ?? {}) }));
  }

  protected socketFor(identity: string): WebSocket | undefined {
    for (const [ws, s] of this.sessions) {
      if (s.authenticated && s.identity === identity) return ws;
    }
    return undefined;
  }

  protected isOnline(identity: string): boolean {
    return this.socketFor(identity) !== undefined || Date.now() - (this.lastPoll.get(identity) ?? 0) < 30_000;
  }

  /**
   * HTTP polling transport auth: signed request, audience+scope+action bound.
   * Canonical: `http:v1:<host>:<scope>:<action>:<id>:<timestampMs>`.
   * Returns the member or an error Response. Same membership/key as WS auth.
   */
  protected async httpAuth(body: Record<string, unknown>, members: IdentityConfig[], host: string, scope: string, action: string): Promise<IdentityConfig | Response> {
    const id = typeof body.id === "string" ? body.id : "";
    const ts = typeof body.timestamp === "number" ? body.timestamp : NaN;
    const signature = typeof body.signature === "string" ? body.signature : "";
    const who = members.find((x) => x.id === id);
    if (!who?.publicKey || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > SKEW_MS) {
      return jsonError(403, "not_a_member", "unknown member or stale timestamp");
    }
    if (!(await verifyEd25519(who.publicKey, `http:v1:${host}:${scope}:${action}:${id}:${ts}`, signature))) {
      return jsonError(403, "bad_signature", "bad signature");
    }
    const upgrade = checkClientVersion(this.env, body.clientVersion);
    if (upgrade) return Response.json(upgrade, { status: 426 });
    return who;
  }

  /** Validate the envelope carried in an HTTP send body. Returns it or an error Response. */
  protected httpEnvelope(body: Record<string, unknown>): Envelope | Response {
    const envlp = body.envelope as Envelope | undefined;
    if (!envlp || typeof envlp !== "object" || Array.isArray(envlp) || typeof envlp.type !== "string" ||
        typeof envlp.id !== "string" || !ENV_ID_RE.test(envlp.id)) {
      return jsonError(400, "bad_envelope", "body.envelope must carry a type and an id matching ^[A-Za-z0-9_-]{1,128}$");
    }
    if (JSON.stringify(envlp).length > this.maxBytes()) return jsonError(413, "too_large", "envelope exceeds size cap");
    return envlp;
  }

  protected httpRouteResponse(result: RouteResult, forId: string): Response {
    if (!result.ok) return jsonError(result.code === "rate_limited" || result.code === "mailbox_full" ? 429 : 403, result.code, result.message);
    return Response.json({ ok: true, forId, ...(result.seq !== undefined ? { seq: result.seq } : {}),
      ...(result.duplicate ? { duplicate: true } : {}), ...(result.acked !== undefined ? { acked: result.acked } : {}),
      ...(result.expiresAt !== undefined ? { expiresAt: new Date(result.expiresAt).toISOString(), persisted: result.persisted === true } : {}) });
  }

  /** Drain held broker notices (ack/expired) for a polling identity; persisted copies are deleted on delivery. */
  protected async takeNotices(identity: string): Promise<Envelope[]> {
    const arr = this.notices.get(identity) ?? [];
    this.notices.delete(identity);
    const live = arr.filter((n) => n.expiresAt > Date.now());
    const keys = arr.map((n) => n.key).filter((k): k is string => !!k);
    if (keys.length > 0) await this.ctx.storage.delete(keys);
    return live.map((n) => n.envelope);
  }

  /** Long-poll: re-collect until non-empty or waitMs (capped 25s) elapses. */
  /** Poll governor (F2): cap cumulative long-poll held time per identity
   * per hour so a polling member cannot hold the DO awake ~100%. Returns
   * the governed wait; callers surface pollAfterMs when wait was cut. */
  protected governPollWait(identity: string, waitMs: unknown): { wait: number; pollAfterMs?: number } {
    const want = Math.min(Math.max(typeof waitMs === "number" && Number.isFinite(waitMs) ? waitMs : 0, 0), 25_000);
    if (want === 0) return { wait: 0 };
    const budget = envInt(this.env, "POLL_HOLD_BUDGET_MS_PER_HOUR", 600_000);
    const now = Date.now();
    let rec = this.pollHold.get(identity);
    if (!rec || now - rec.windowStart >= 3_600_000) { rec = { windowStart: now, heldMs: 0 }; this.pollHold.set(identity, rec); }
    const remaining = Math.max(0, budget - rec.heldMs);
    const wait = Math.min(want, remaining);
    rec.heldMs += wait;
    return wait < want ? { wait, pollAfterMs: 60_000 } : { wait };
  }

  protected async longPoll<T>(waitMs: unknown, collect: () => Promise<T[]> | T[]): Promise<T[]> {
    const wait = Math.min(Math.max(typeof waitMs === "number" && Number.isFinite(waitMs) ? waitMs : 0, 0), 25_000);
    const deadline = Date.now() + wait;
    for (;;) {
      await this.expirePending();
      const got = await collect();
      if (got.length > 0 || Date.now() >= deadline) return got;
      await new Promise((r) => setTimeout(r, Math.min(250, deadline - Date.now())));
    }
  }

  /**
   * Accept a socket (hibernatable when available) and start the auth
   * challenge. The challenge names the audience (broker host) and scope
   * ("pair:<id>" / "room:<id>"); the client signs both into its answer.
   * Caps concurrent unauthenticated sockets per Durable Object.
   */
  protected acceptAndChallenge(ws: WebSocket, request: Request, scope: string, challengePayload: Record<string, unknown>): Session | null {
    const announced = new URL(request.url).searchParams.get("clientVersion");
    const upgrade = checkClientVersion(this.env, announced);
    if (upgrade) {
      this.rejectSocket(ws, "upgrade_required", upgrade.detail, 4426, { ...upgrade });
      return null;
    }
    this.sweepUnauth();
    const unauth = [...this.sessions.values()].filter((x) => !x.authenticated).length;
    if (unauth >= envInt(this.env, "MAX_UNAUTH_SOCKETS", 16)) {
      this.rejectSocket(ws, "too_many_unauthenticated", "too many unauthenticated connections; retry later", 4429);
      return null;
    }
    const aud = new URL(request.url).host;
    const session: Session = { authenticated: false, nonce: randomB64url(32), connectedAt: Date.now(), aud, scope, ip: clientIp(request),
      clientVersion: announced ?? "unknown/legacy" };
    this.sessions.set(ws, session);
    try { ws.serializeAttachment(session); } catch { /* noop */ }
    const accept = (this.ctx as unknown as { acceptWebSocket?: (ws: WebSocket) => void }).acceptWebSocket;
    if (accept) {
      accept.call(this.ctx, ws);
    } else {
      ws.accept();
      ws.addEventListener("message", (ev: MessageEvent) => { void this.handleMessage(ws, ev.data); });
      ws.addEventListener("close", () => this.handleClose(ws));
      ws.addEventListener("error", () => this.handleClose(ws));
    }
    const policy = versionPolicy(this.env);
    this.send(ws, makeEnvelope("broker", "unknown", "presence", { event: "challenge", nonce: session.nonce, aud, scope,
      supportedListenerVersions: policy.supported, minListenerVersion: policy.min, ...challengePayload }));
    // No auth timer/alarm: a pending setTimeout blocks hibernation and
    // pins the DO awake ~10s per connect. sweepUnauth() on the next
    // connect closes stale unauthenticated sockets; they cost nothing
    // while hibernated.
    return session;
  }

  /** Reject a socket that can never authenticate (bad config / unknown room). */
  protected rejectSocket(ws: WebSocket, code: string, message: string, closeCode: number, extra?: Record<string, unknown>): void {
    const accept = (this.ctx as unknown as { acceptWebSocket?: (ws: WebSocket) => void }).acceptWebSocket;
    if (accept) accept.call(this.ctx, ws);
    else ws.accept();
    this.sendError(ws, "unknown", code, message, undefined, extra);
    try { ws.close(closeCode, code); } catch { /* noop */ }
  }

  /** F7: rate junk/heartbeat frames per identity (or socket IP pre-auth);
   * returns false when the socket should be closed for flooding. */
  protected frameOk(key: string, limitPerMin: number): boolean {
    if (this.frameRate.count(key) >= limitPerMin) return false;
    this.frameRate.record(key);
    return true;
  }

  /** Parse an inbound frame; sends the protocol error and returns null on failure. */
  protected parseFrame(ws: WebSocket, data: unknown): Envelope | null {
    if (typeof data === "string" && data === "ping") {
      try { ws.send("pong"); } catch { /* noop */ }
      return null;
    }
    const text = typeof data === "string" ? data : new TextDecoder().decode(data as ArrayBuffer);
    const who = this.sessions.get(ws)?.identity ?? "unknown";
    if (text.length > this.maxBytes()) {
      this.sendError(ws, who, "too_large", "message exceeds size cap");
      try { ws.close(4413, "too large"); } catch { /* noop */ }
      return null;
    }
    let envlp: Envelope;
    try {
      envlp = JSON.parse(text) as Envelope;
    } catch {
      if (!this.frameOk(`junk:${who}`, 30)) { try { ws.close(4429, "frame rate limited"); } catch { /* noop */ } return null; }
      this.sendError(ws, who, "bad_json", "frame is not valid JSON");
      return null;
    }
    if (!envlp || typeof envlp !== "object" || typeof envlp.type !== "string" || typeof envlp.id !== "string" || !ENV_ID_RE.test(envlp.id)) {
      if (!this.frameOk(`junk:${who}`, 30)) { try { ws.close(4429, "frame rate limited"); } catch { /* noop */ } return null; }
      this.sendError(ws, who, "bad_envelope", "envelope must carry a type and an id matching ^[A-Za-z0-9_-]{1,128}$");
      return null;
    }
    return envlp;
  }

  /**
   * Authenticate a session against a membership list. On success marks the
   * session, replaces any older socket for the identity, and returns the
   * identity. On failure sends auth_failed (or rate_limited) and closes.
   *
   * The signature is always verified first, so a valid owner signature is
   * never refused because of someone else's failed guesses. Failures are
   * counted per (claimed id, source IP): a stranger hammering a known id from
   * another address cannot lock the owner out.
   */
  protected async authenticate(ws: WebSocket, session: Session, envlp: Envelope, members: IdentityConfig[]): Promise<IdentityConfig | null> {
    const payload = (envlp.payload && typeof envlp.payload === "object" ? envlp.payload : {}) as Record<string, unknown>;
    const claimed = typeof payload.identity === "string" ? payload.identity : envlp.from;
    const signature = typeof payload.signature === "string" ? payload.signature : "";
    const failLimit = envInt(this.env, "AUTH_FAIL_LIMIT_PER_MIN", 10);
    const failKey = `auth:${claimed}:${session.ip ?? "unknown"}`;
    const identity = members.find((i) => i.id === claimed);
    const valid = !!identity && !!session.nonce && !!session.aud && !!session.scope &&
      await verifyAuthSignature(identity, authChallengeString(session.aud, session.scope, session.nonce, identity.id), signature);
    if (!valid || !identity) {
      const limited = this.authFails.count(failKey) >= failLimit;
      this.authFails.record(failKey);
      if (limited) {
        this.sendError(ws, typeof claimed === "string" ? claimed : "unknown", "rate_limited", "too many failed auth attempts from this address; retry later", envlp.id);
        try { ws.close(4429, "rate limited"); } catch { /* noop */ }
      } else {
        this.sendError(ws, typeof claimed === "string" ? claimed : "unknown", "auth_failed", "identity is not a member or bad signature", envlp.id);
        try { ws.close(4403, "auth failed"); } catch { /* noop */ }
      }
      this.sessions.delete(ws);
      return null;
    }
    for (const [other, s] of this.sessions) {
      if (other !== ws && s.identity === identity.id) {
        s.replaced = true;
        try { other.close(4409, "replaced by reconnect"); } catch { /* noop */ }
        this.sessions.delete(other);
      }
    }
    session.identity = identity.id;
    session.handle = identity.handle;
    session.authenticated = true;
    session.nonce = undefined;
    try { ws.serializeAttachment(session); } catch { /* noop */ }
    return identity;
  }

  /**
   * Verify a recipient-signed ack (`ack:v1:<acker>:<original sender>:<id>`).
   * HMAC-only identities cannot sign; their unsigned acks are tolerated (dev only).
   */
  protected async ackSignatureOk(acker: IdentityConfig | undefined, payload: Record<string, unknown>, sender: string, forId: string): Promise<boolean> {
    if (!acker) return false;
    if (!acker.publicKey) return true;
    const sig = typeof payload.sig === "string" ? payload.sig : "";
    return verifyEd25519(acker.publicKey, ackCanonical(acker.id, sender, forId), sig);
  }

  /** Next broker sequence number; persisted so it never resets on eviction. */
  protected async nextSeq(): Promise<number> {
    this.seq += 1;
    await this.ctx.storage.put("seq", this.seq);
    return this.seq;
  }

  protected pruneSeen(): void {
    const now = Date.now();
    for (const [id, e] of this.seen) {
      if (e.expiresAt <= now) this.seen.delete(id);
    }
  }

  /**
   * Replay gate for an incoming signed message.
   * - "new": never seen.
   * - "duplicate": same id still pending (idempotent resubmission).
   * - "replay": same id already purged (or claimed by another sender).
   */
  protected replayState(envlp: Envelope, stillPending: boolean): "new" | "duplicate" | "replay" {
    this.pruneSeen();
    const e = this.seen.get(envlp.id);
    if (!e) return "new";
    if (e.from !== envlp.from) return "replay";
    return stillPending && !e.purged ? "duplicate" : "replay";
  }

  protected markSeen(envlp: Envelope, holdExpiresAt?: number): void {
    this.seen.set(envlp.id, {
      from: envlp.from,
      expiresAt: (holdExpiresAt ?? Date.now() + this.holdTtlMs(envlp)) + this.sigWindowMs(),
      purged: false,
    });
  }

  protected markPurged(id: string): void {
    const e = this.seen.get(id);
    if (e) e.purged = true;
  }

  /** Per-identity + per-scope message rate gate. */
  protected checkMessageRate(sender: string, scope: string): boolean {
    const perIdentity = envInt(this.env, "RATE_LIMIT_PER_IDENTITY_PER_MIN", 120);
    const perScope = envInt(this.env, "RATE_LIMIT_PER_SCOPE_PER_MIN", 600);
    if (this.msgRate.count(`id:${scope}:${sender}`) >= perIdentity || this.msgRate.count(`scope:${scope}`) >= perScope) return false;
    this.msgRate.record(`id:${scope}:${sender}`);
    this.msgRate.record(`scope:${scope}`);
    return true;
  }

  /** Schedule the expiry alarm at the earliest pending expiry. */
  protected scheduleAlarm(expiresAt: number): void {
    // Coalesce far-future expiries onto a 15-min grid (never early).
    if (expiresAt - Date.now() > 900_000) expiresAt = Math.ceil(expiresAt / 900_000) * 900_000;
    void (async () => {
      try {
        const current = await this.ctx.storage.getAlarm();
        // An overdue alarm (never delivered, e.g. a stale local runtime) must not block a newer deadline.
        if (current === null || current < Date.now() || expiresAt < current) await this.ctx.storage.setAlarm(expiresAt);
      } catch {
        // Local runtime without alarms: expirePending also runs on traffic.
        setTimeout(() => { void this.expirePending(); }, Math.max(0, expiresAt - Date.now()) + 50);
      }
    })();
  }

  /**
   * Deliver a broker notice now, or persist it (metadata only: ack/expired)
   * until the identity next connects/polls, then delete it. Durable notices
   * survive DO eviction/restart; undelivered ones expire after the mailbox
   * TTL. Capped at 50 per identity (oldest dropped from storage too).
   */
  protected async notify(identity: string, envelope: Envelope): Promise<void> {
    const ws = this.socketFor(identity);
    if (ws) {
      this.send(ws, envelope);
      return;
    }
    const notice: HeldNotice = {
      envelope,
      expiresAt: Date.now() + this.mailboxTtlMs(),
      key: `notice:${identity}:${crypto.randomUUID()}`,
    };
    const arr = (this.notices.get(identity) ?? []).filter((n) => n.expiresAt > Date.now());
    arr.push(notice);
    const kept = arr.slice(-50);
    const droppedKeys = arr.slice(0, arr.length - kept.length).map((n) => n.key).filter((k): k is string => !!k);
    this.notices.set(identity, kept);
    await this.ctx.storage.put(notice.key as string, { envelope: notice.envelope, expiresAt: notice.expiresAt });
    if (droppedKeys.length > 0) await this.ctx.storage.delete(droppedKeys);
    this.scheduleAlarm(notice.expiresAt);
  }

  protected async deliverNotices(ws: WebSocket, identity: string): Promise<void> {
    for (const envelope of await this.takeNotices(identity)) this.send(ws, envelope);
  }

  /** Reload persisted notices after eviction/restart. */
  protected async loadNotices(): Promise<void> {
    const stored = await this.ctx.storage.list<{ envelope: Envelope; expiresAt: number }>({ prefix: "notice:" });
    for (const [key, value] of stored) {
      const identity = key.split(":")[1];
      if (!identity || !value?.envelope || typeof value.expiresAt !== "number") continue;
      const arr = this.notices.get(identity) ?? [];
      arr.push({ envelope: value.envelope, expiresAt: value.expiresAt, key });
      this.notices.set(identity, arr);
    }
  }

  /** Delete expired notices from memory + storage. Returns next notice expiry or null. */
  protected async pruneNotices(): Promise<number | null> {
    const now = Date.now();
    let next: number | null = null;
    const deadKeys: string[] = [];
    for (const [identity, arr] of this.notices) {
      const live = arr.filter((n) => n.expiresAt > now);
      for (const n of arr) if (n.expiresAt <= now && n.key) deadKeys.push(n.key);
      if (live.length > 0) {
        this.notices.set(identity, live);
        for (const n of live) if (next === null || n.expiresAt < next) next = n.expiresAt;
      } else {
        this.notices.delete(identity);
      }
    }
    if (deadKeys.length > 0) await this.ctx.storage.delete(deadKeys);
    return next;
  }

  /** Control-frame (key_bundle/key_request) rate gate, separate from chat rate. */
  protected checkControlRate(sender: string, scope: string): boolean {
    const limit = envInt(this.env, "CONTROL_RATE_LIMIT_PER_MIN", 240);
    if (this.msgRate.count(`ctl:${scope}:${sender}`) >= limit) return false;
    this.msgRate.record(`ctl:${scope}:${sender}`);
    return true;
  }

  protected sendReceipt(ws: WebSocket, sender: string, forId: string, seq: number, duplicate = false, expiresAt?: number, persisted?: boolean): void {
    this.send(ws, makeEnvelope("broker", sender, "receipt", { event: "accepted", forId, seq, ...(duplicate ? { duplicate: true } : {}),
      ...(expiresAt !== undefined ? { expiresAt: new Date(expiresAt).toISOString(), persisted: persisted === true } : {}) }));
  }
}

/** Debug-state payload summary: shape only, never content or ciphertext. */
function payloadSummary(envlp: Envelope): Record<string, unknown> {
  const p = envlp.payload as CiphertextPayload | null;
  if (envlp.v === 3 && p && typeof p === "object") {
    return { v: 3, type: envlp.type, enc: p.enc, epoch: p.epoch, counter: p.counter, ctBytes: b64urlLen(p.ct) };
  }
  return { v: envlp.v ?? null, type: envlp.type };
}

// --- PairBroker: exactly two identities (original Phase 1 path) --------------

function parseAllowlist(env: Env): IdentityConfig[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(env.ALLOWLIST_JSON ?? "[]");
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const list: IdentityConfig[] = [];
  for (const item of parsed) {
    if (item && typeof item === "object") {
      const o = item as Record<string, unknown>;
      if (typeof o.id === "string" && typeof o.handle === "string" && (typeof o.publicKey === "string" || typeof o.hmacSecret === "string")) {
        list.push({
          id: o.id,
          handle: o.handle,
          publicKey: o.publicKey as string | undefined,
          ...(typeof o.encryptionPublicKey === "string" ? { encryptionPublicKey: o.encryptionPublicKey } : {}),
          // Operator-supplied statement; clients verify it, the broker does not re-check static config.
          ...(typeof o.encryptionPublicKey === "string" && typeof o.enckeySignature === "string" && Number.isSafeInteger(o.enckeyTimestamp)
            ? { enckeyTs: o.enckeyTimestamp as number, enckeySig: o.enckeySignature } : {}),
          hmacSecret: o.hmacSecret as string | undefined,
        });
      }
    }
  }
  return list;
}

function allowlistValid(list: IdentityConfig[]): boolean {
  if (list.length !== 2) return false;
  const ids = new Set(list.map((i) => i.id));
  const handles = new Set(list.map((i) => i.handle));
  return ids.size === 2 && handles.size === 2;
}

interface PairInvite {
  /** Non-secret id for status/revoke targeting (never the code or its hash). */
  inviteId: string;
  hash: string;
  creator: IdentityConfig;
  createdAt: number;
  expiresAt: number;
}

interface PairPending {
  envelope: Envelope;
  recipient: string;
  expiresAt: number;
  delivered: boolean;
  /** True when the envelope is a v3 ciphertext message persisted in the mailbox. */
  persisted: boolean;
}

export class PairBroker extends BrokerBase {
  private pending = new Map<string, PairPending>();
  private registered: IdentityConfig[] = [];
  /** Outstanding pair invites coexist: minting never silently kills another. */
  private invites: PairInvite[] = [];
  private inviteMints = new WindowCounter();

  protected async loadRegistry(): Promise<void> {
    this.registered = (await this.ctx.storage.get<IdentityConfig[]>("identities")) ?? [];
    this.invites = (await this.ctx.storage.get<PairInvite[]>("invites")) ?? [];
    const legacy = await this.ctx.storage.get<{ hash: string; creator: IdentityConfig; expiresAt: number }>("invite");
    if (legacy && !this.invites.some((i) => i.hash === legacy.hash)) {
      this.invites.push({ inviteId: randomB64url(6), hash: legacy.hash, creator: legacy.creator, createdAt: Date.now(), expiresAt: legacy.expiresAt });
      await this.persistInvites();
      await this.ctx.storage.delete("invite");
    }
  }

  protected restoreMailbox(records: MailboxRecord[]): number | null {
    let next: number | null = null;
    for (const r of records) {
      if (r.recipients.length === 0) continue;
      this.pending.set(r.envelope.id, {
        envelope: r.envelope, recipient: r.recipients[0], expiresAt: r.expiresAt,
        delivered: false, persisted: true,
      });
      this.markSeen(r.envelope, r.expiresAt);
      if (next === null || r.expiresAt < next) next = r.expiresAt;
    }
    return next;
  }

  private liveInvites(): PairInvite[] {
    return this.invites.filter((i) => i.expiresAt > Date.now());
  }

  private async persistInvites(): Promise<void> {
    this.invites = this.liveInvites();
    await this.ctx.storage.put("invites", this.invites);
  }

  private inviteStatus(): Array<{ inviteId: string; expiresAt: string; creator: { id: string; handle: string } }> {
    return this.liveInvites().map((i) => ({
      inviteId: i.inviteId,
      expiresAt: new Date(i.expiresAt).toISOString(),
      creator: { id: i.creator.id, handle: i.creator.handle },
    }));
  }

  private inviteTtlMs(): number {
    return envInt(this.env, "PAIR_INVITE_TTL_MS", 3_600_000);
  }

  private allowlist(): { list: IdentityConfig[]; source: "static" | "registered" } {
    const staticList = parseAllowlist(this.env);
    if (staticList.length > 0) return { list: staticList, source: "static" };
    return { list: this.registered, source: "registered" };
  }

  private pairState(): "paired" | "pending" | "empty" {
    if (allowlistValid(this.allowlist().list)) return "paired";
    if (this.liveInvites().length > 0) return "pending";
    return "empty";
  }

  protected async expirePending(): Promise<number | null> {
    const now = Date.now();
    let next: number | null = null;
    for (const [id, p] of [...this.pending]) {
      if (p.expiresAt <= now) {
        this.pending.delete(id);
        this.markPurged(id);
        if (p.persisted) await this.deleteMailbox(id);
        await this.notify(p.envelope.from, makeEnvelope("broker", p.envelope.from, "expired", {
          forId: id,
          seq: p.envelope.seq,
          unacked: [p.recipient],
        }));
      } else if (next === null || p.expiresAt < next) {
        next = p.expiresAt;
      }
    }
    const noticeNext = await this.pruneNotices();
    if (noticeNext !== null && (next === null || noticeNext < next)) next = noticeNext;
    return next;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/state") {
      await this.expirePending();
      const connected = [...this.sessions.values()].filter((s) => s.authenticated).map((s) => s.identity);
      return Response.json({
        pairId: this.env.PAIR_ID ?? "default-pair",
        e2eReady: this.requiredNow(e2eReady(this.allowlist().list)),
        connected,
        pendingCount: this.pending.size,
        storedPendingCount: [...this.pending.values()].filter((p) => p.persisted).length,
        noticeCount: this.noticeCount(),
        pending: [...this.pending.values()].map((p) => ({
          id: p.envelope.id,
          from: p.envelope.from,
          to: p.recipient,
          seq: p.envelope.seq,
          payload: payloadSummary(p.envelope),
          delivered: p.delivered,
          persisted: p.persisted,
          expiresInMs: Math.max(0, p.expiresAt - Date.now()),
        })),
      });
    }
    if (url.pathname === "/internal/admin-remove") return this.adminRemove(request);
    if (url.pathname.startsWith("/pair/")) return this.handlePairing(request, url.pathname, url.host);
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("expected websocket", { status: 426 });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
    if (!allowlistValid(this.allowlist().list)) {
      this.rejectSocket(server, "config_error", "broker is not paired: needs exactly two identities (static ALLOWLIST_JSON or a completed /pair/create + /pair/join)", 4500);
      return new Response(null, { status: 101, webSocket: client });
    }
    this.acceptAndChallenge(server, request, `pair:${this.env.PAIR_ID ?? "default-pair"}`, { pairId: this.env.PAIR_ID ?? "default-pair" });
    return new Response(null, { status: 101, webSocket: client });
  }

  private async handlePairing(request: Request, path: string, host: string): Promise<Response> {
    if (path === "/pair/status") {
      const { list, source } = this.allowlist();
      const invites = this.inviteStatus();
      return Response.json({ state: this.pairState(), source, e2eReady: this.requiredNow(e2eReady(list)), outstandingInvites: invites.length, invites });
    }
    if (request.method !== "POST") return jsonError(405, "method_not_allowed", "use POST");
    // Read (and size-cap) the body before any early error return: responding
    // with the request body unread poisons connection reuse in the local
    // runtime — the next request on the pooled connection intermittently
    // gets a proxy 503 "worker restarted mid-request" (observed ~1/3 of
    // rooms-smoke runs at pair-create after a bootstrap 403).
    const body = await readJsonBody(request, path === "/pair/send" ? MAX_SEND_BODY : MAX_HTTP_BODY);
    if (body instanceof Response) return body;
    // HTTP polling transport works in both registered and static-allowlist modes.
    if (path === "/pair/send") return this.pairHttpSend(body, host);
    if (path === "/pair/poll") return this.pairHttpPoll(body, host);
    if (this.allowlist().source === "static") {
      return jsonError(409, "static_allowlist", "pairing is disabled: broker uses a static ALLOWLIST_JSON");
    }
    if (path === "/pair/create" && !(await bootstrapOk(this.env, request))) {
      return jsonError(403, "bootstrap_required", "pair-create requires the bootstrap token");
    }
    if (path === "/pair/create") return this.pairCreate(body);
    if (path === "/pair/invite/revoke") return this.pairInviteRevoke(body);
    if (path === "/pair/join") return this.pairJoin(body, clientIp(request));
    if (path === "/pair/enckey") return this.pairEnckey(body);
    if (path === "/pair/reset") return this.pairReset(body);
    return jsonError(404, "not_found", "unknown pairing path");
  }

  private async pairCreate(body: Record<string, unknown>): Promise<Response> {
    if (allowlistValid(this.registered)) return jsonError(409, "already_paired", "broker already has a registered pair; reset it first");
    const who = parseIdentityFields(body);
    if (who instanceof Response) return who;
    if (!who.encryptionPublicKey && !this.allowPlaintext()) {
      return jsonError(403, "e2e_required", "this broker runs end-to-end encrypted scopes only; register an encryption key (upgrade the client)");
    }
    const signature = typeof body.signature === "string" ? body.signature : "";
    if (!(await verifyEd25519(who.publicKey as string, `pair:create:${who.id}:${who.handle}`, signature))) {
      return jsonError(403, "bad_signature", "signature does not prove possession of the private key");
    }
    if (!(await verifyEnckeyRegistration(body, who))) {
      return jsonError(403, "bad_signature", "enckeySignature does not bind the encryption key to the identity key");
    }
    // Coexistence: outstanding invites stay valid until used, expired, or
    // explicitly revoked. A different creator cannot mint over a pending pair.
    const live = this.liveInvites();
    if (live.length > 0 && (live[0].creator.id !== who.id || live[0].creator.publicKey !== who.publicKey)) {
      return jsonError(409, "invite_pending", "an unexpired invite from another creator already exists; it stays valid until used, expired, or revoked by its creator");
    }
    if (live.length >= envInt(this.env, "PAIR_MAX_OUTSTANDING_INVITES", 5)) {
      return jsonError(429, "invite_limit", "too many outstanding pair invites; revoke stale ones or wait for expiry");
    }
    if (!this.inviteMints.tryAcquire(`mint:${who.id}`, envInt(this.env, "INVITE_MINT_LIMIT_PER_MIN", 5))) {
      return jsonError(429, "rate_limited", "invite mint rate limit reached; retry later");
    }
    const code = randomB64url(16);
    const invite: PairInvite = { inviteId: randomB64url(6), hash: bytesToHex(await sha256(enc.encode(code))), creator: who, createdAt: Date.now(), expiresAt: Date.now() + this.inviteTtlMs() };
    this.invites = [...live, invite];
    await this.persistInvites();
    return Response.json({
      code,
      inviteId: invite.inviteId,
      expiresAt: new Date(invite.expiresAt).toISOString(),
      outstandingInvites: this.invites.length,
      self: { id: who.id, handle: who.handle, fingerprint: await fingerprintOf(who) },
    });
  }

  private async pairJoin(body: Record<string, unknown>, ip: string): Promise<Response> {
    if (allowlistValid(this.registered)) return jsonError(409, "already_paired", "broker already has a registered pair");
    const claimedId = `${typeof body.id === "string" ? body.id : "unknown"}:${ip}`; // throttle key: (claimed id, source IP)
    const failLimit = envInt(this.env, "INVITE_FAIL_LIMIT_PER_MIN", 10);
    if (this.inviteFails.count(`pair-join:${claimedId}`) >= failLimit) {
      return jsonError(429, "rate_limited", "too many failed invite attempts; retry later");
    }
    const code = typeof body.code === "string" ? body.code : "";
    const codeHash = bytesToHex(await sha256(enc.encode(code)));
    const invite = this.liveInvites().find((i) => i.hash === codeHash);
    if (!invite) {
      this.inviteFails.record(`pair-join:${claimedId}`);
      return jsonError(403, "invalid_invite", "no valid invite");
    }
    const who = parseIdentityFields(body);
    if (who instanceof Response) return who;
    if ((invite.creator.encryptionPublicKey || !this.allowPlaintext()) && !who.encryptionPublicKey) {
      return jsonError(403, "e2e_required", "this pair is end-to-end encrypted; join with an encryption key (upgrade the client)");
    }
    if (who.id === invite.creator.id || who.handle === invite.creator.handle || who.publicKey === invite.creator.publicKey ||
        (who.encryptionPublicKey && who.encryptionPublicKey === invite.creator.encryptionPublicKey)) {
      return jsonError(409, "identity_conflict", "id, handle and key must differ from the inviting identity");
    }
    const signature = typeof body.signature === "string" ? body.signature : "";
    if (!(await verifyEd25519(who.publicKey as string, `pair:join:${code}:${who.id}:${who.handle}`, signature))) {
      this.inviteFails.record(`pair-join:${claimedId}`);
      return jsonError(403, "bad_signature", "signature does not prove possession of the private key");
    }
    if (!(await verifyEnckeyRegistration(body, who))) {
      this.inviteFails.record(`pair-join:${claimedId}`);
      return jsonError(403, "bad_signature", "enckeySignature does not bind the encryption key to the identity key");
    }
    if (allowlistValid(this.registered) || !this.liveInvites().some((i) => i.hash === codeHash)) {
      return jsonError(403, "invalid_invite", "no valid invite");
    }
    const pair = [invite.creator, who];
    const revokedSiblingInvites = this.liveInvites().length - 1;
    await this.ctx.storage.put("identities", pair);
    this.registered = pair;
    this.invites = [];
    await this.persistInvites();
    await this.ctx.storage.delete("invite");
    await this.syncE2eFlag(e2eReady(pair));
    return Response.json({
      paired: true,
      outstandingInvites: 0,
      revokedSiblingInvites,
      e2eReady: this.requiredNow(e2eReady(pair)),
      self: { id: who.id, handle: who.handle, fingerprint: await fingerprintOf(who) },
      peer: { id: invite.creator.id, handle: invite.creator.handle, fingerprint: await fingerprintOf(invite.creator) },
    });
  }

  /**
   * Explicit invite revocation (signed by the invite creator): revoke one
   * outstanding invite by inviteId, or all with {all:true}. Security-rotation
   * / wrong-recipient path; minting alone never revokes.
   * Signed `pair:invite-revoke:<id>:<ts>:<inviteId|all>`.
   */
  private async pairInviteRevoke(body: Record<string, unknown>): Promise<Response> {
    const id = typeof body.id === "string" ? body.id : "";
    const ts = typeof body.timestamp === "number" ? body.timestamp : NaN;
    const signature = typeof body.signature === "string" ? body.signature : "";
    const all = body.all === true;
    const target = typeof body.inviteId === "string" ? body.inviteId : "";
    if (!all && !target) return jsonError(400, "bad_request", "pass inviteId or all:true");
    const live = this.liveInvites();
    const mine = live.filter((i) => i.creator.id === id);
    if (mine.length === 0 || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > SKEW_MS) {
      return jsonError(403, "revoke_denied", "no outstanding invite from this creator, or stale timestamp");
    }
    if (!(await verifyEd25519(mine[0].creator.publicKey as string, `pair:invite-revoke:${id}:${ts}:${all ? "all" : target}`, signature))) {
      return jsonError(403, "revoke_denied", "bad signature");
    }
    const before = live.length;
    this.invites = all ? live.filter((i) => i.creator.id !== id) : live.filter((i) => !(i.creator.id === id && i.inviteId === target));
    const revoked = before - this.invites.length;
    if (revoked === 0) return jsonError(404, "unknown_invite", "no outstanding invite with that inviteId");
    await this.persistInvites();
    return Response.json({ revoked, outstandingInvites: this.invites.length, invites: this.inviteStatus() });
  }

  /**
   * Register/rotate the caller's encryption key (signed, timestamped).
   * When this completes the pair, the scope flips to E2E-required and both
   * sides get an e2e_ready presence event.
   */
  private async pairEnckey(body: Record<string, unknown>): Promise<Response> {
    const id = typeof body.id === "string" ? body.id : "";
    const ts = typeof body.timestamp === "number" ? body.timestamp : NaN;
    const encryptionPublicKey = body.encryptionPublicKey;
    const signature = typeof body.signature === "string" ? body.signature : "";
    const idx = this.registered.findIndex((i) => i.id === id);
    const pendingInvite = this.liveInvites().find((i) => i.creator.id === id);
    const pendingCreator = !!pendingInvite;
    if ((idx < 0 && !pendingCreator) || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > SKEW_MS || !validPublicKey(encryptionPublicKey)) {
      return jsonError(403, "enckey_denied", "unknown identity, stale timestamp, or bad encryption key");
    }
    const who = idx >= 0 ? this.registered[idx] : (pendingInvite as PairInvite).creator;
    if (!(await verifyEd25519(who.publicKey as string, `enckey:v1:${id}:${ts}:${encryptionPublicKey}`, signature))) {
      return jsonError(403, "bad_signature", "bad signature");
    }
    if (who.enckeyTs !== undefined && ts <= who.enckeyTs) {
      return jsonError(403, "enckey_denied", "statement timestamp must be newer than the registered one");
    }
    const wasReady = e2eReady(this.registered);
    who.encryptionPublicKey = encryptionPublicKey;
    who.enckeyTs = ts;
    who.enckeySig = signature;
    if (idx >= 0) await this.ctx.storage.put("identities", this.registered);
    else {
      for (const inv of this.invites) if (inv.creator.id === id) inv.creator = who;
      await this.persistInvites();
    }
    const ready = e2eReady(this.registered);
    await this.syncE2eFlag(ready);
    if (ready && !wasReady) {
      for (const member of this.registered) {
        const ws = this.socketFor(member.id);
        if (ws) this.send(ws, makeEnvelope("broker", member.id, "presence", { event: "e2e_ready", members: this.registered.map(publicIdentity) }));
      }
    } else if (idx >= 0) {
      const peer = this.registered.find((i) => i.id !== id);
      const peerWs = peer ? this.socketFor(peer.id) : undefined;
      if (peer && peerWs) {
        this.send(peerWs, makeEnvelope("broker", peer.id, "presence", { event: "enckey_updated", member: publicIdentity(who) }));
      }
    }
    return Response.json({ registered: true, e2eReady: this.requiredNow(ready), self: await identitySummary(who) });
  }

  private async pairReset(body: Record<string, unknown>): Promise<Response> {
    const id = typeof body.id === "string" ? body.id : "";
    const ts = typeof body.timestamp === "number" ? body.timestamp : NaN;
    const signature = typeof body.signature === "string" ? body.signature : "";
    const candidates = [...this.registered, ...this.liveInvites().map((i) => i.creator)];
    const who = candidates.find((i) => i.id === id);
    if (!who || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > SKEW_MS) {
      return jsonError(403, "reset_denied", "unknown identity or stale timestamp");
    }
    if (!(await verifyEd25519(who.publicKey as string, `pair:reset:${id}:${ts}`, signature))) {
      return jsonError(403, "reset_denied", "bad signature");
    }
    await this.clearPair(4410, "pairing reset");
    return Response.json({ reset: true });
  }

  /** Wipe pair registry + held mail, close every socket. Shared by reset/admin. */
  private async clearPair(closeCode: number, closeReason: string): Promise<void> {
    await this.ctx.storage.delete(["identities", "invite", "invites"]);
    await this.clearMailboxAndNotices();
    await this.clearE2eFlag();
    this.registered = [];
    this.invites = [];
    this.pending.clear();
    this.lastPoll.clear();
    for (const ws of [...this.sessions.keys()]) {
      try { ws.close(closeCode, closeReason); } catch { /* noop */ }
      this.sessions.delete(ws);
    }
  }

  /**
   * Internal admin deregistration (edge verifies BOOTSTRAP_TOKEN first; this
   * route is not reachable from outside). If any target id is in the pair —
   * registered or pending invite creator — or `all` is set, the whole pair
   * is cleared: a pair cannot survive losing one side. Static-allowlist
   * deployments are operator config, not registry state, and are untouched.
   */
  private async adminRemove(request: Request): Promise<Response> {
    const body = await readJsonBody(request);
    if (body instanceof Response) return body;
    const ids = Array.isArray(body.ids) ? body.ids.filter((x): x is string => typeof x === "string") : [];
    const all = body.all === true;
    const present = [...new Set([...this.registered.map((i) => i.id), ...this.liveInvites().map((i) => i.creator.id)])];
    const hit = all ? present : present.filter((id) => ids.includes(id));
    if (hit.length === 0) return Response.json({ pairCleared: false, removedFromPair: [] });
    await this.clearPair(4415, "deregistered by admin");
    return Response.json({ pairCleared: true, removedFromPair: hit });
  }

  protected handleClose(ws: WebSocket): void {
    const session = this.sessions.get(ws);
    this.sessions.delete(ws);
    if (session?.authenticated && session.identity && !session.replaced && !this.isOnline(session.identity)) {
      const peer = this.allowlist().list.find((i) => i.id !== session.identity);
      const peerWs = peer ? this.socketFor(peer.id) : undefined;
      if (peer && peerWs) {
        this.send(peerWs, makeEnvelope("broker", peer.id, "presence", { event: "peer_offline", identity: session.identity, handle: session.handle }));
      }
    }
  }

  protected async handleMessage(ws: WebSocket, data: unknown): Promise<void> {
    await this.expirePending();
    const envlp = this.parseFrame(ws, data);
    if (!envlp) return;
    const session = this.sessions.get(ws) ?? { authenticated: false, connectedAt: Date.now() };
    this.sessions.set(ws, session);
    if (!session.authenticated) {
      await this.handleAuth(ws, session, envlp);
      return;
    }
    if (envlp.type === "ack" || envlp.type === "message") {
      await this.reportActivity(session.identity as string);
      const result = envlp.type === "ack"
        ? await this.handleAck(session.identity as string, envlp)
        : await this.routeMessage(session.identity as string, envlp);
      if (!result.ok) this.sendError(ws, session.identity as string, result.code, result.message, envlp.id);
      else if (envlp.type === "message") this.sendReceipt(ws, session.identity as string, envlp.id, result.seq ?? 0, result.duplicate, result.expiresAt, result.persisted);
      return;
    }
    if (envlp.type === "heartbeat") {
      if (!this.frameOk(`hb:${session.identity}`, 12)) return; // drop excess heartbeats silently
      await this.reportActivity(session.identity as string);
      this.send(ws, makeEnvelope("broker", session.identity ?? "unknown", "heartbeat", { event: "pong" }, envlp.id));
      return;
    }
    if (!this.frameOk(`junk:${session.identity}`, 30)) { try { ws.close(4429, "frame rate limited"); } catch { /* noop */ } return; }
    this.sendError(ws, session.identity ?? "unknown", "unsupported_type", `unsupported envelope type: ${envlp.type}`, envlp.id);
  }

  private async handleAuth(ws: WebSocket, session: Session, envlp: Envelope): Promise<void> {
    const list = this.allowlist().list;
    const identity = await this.authenticate(ws, session, envlp, list);
    if (!identity) return;
    const peer = list.find((i) => i.id !== identity.id);
    await this.syncE2eFlag(e2eReady(list));
    this.send(ws, makeEnvelope("broker", identity.id, "presence", {
      event: "authenticated",
      identity: identity.id,
      handle: identity.handle,
      publicKey: identity.publicKey,
      ...(identity.encryptionPublicKey ? { encryptionPublicKey: identity.encryptionPublicKey } : {}),
      e2eReady: this.requiredNow(e2eReady(list)),
      pairId: this.env.PAIR_ID ?? "default-pair",
      peer: peer ? publicIdentity(peer) : null,
    }));
    await this.reportActivity(identity.id);
    await this.deliverNotices(ws, identity.id);
    for (const notice of await this.takeRegistryNotices(identity.id, true)) this.send(ws, notice);
    for (const p of this.pending.values()) {
      if (p.recipient === identity.id) {
        this.send(ws, p.envelope);
        p.delivered = true;
      }
    }
    if (peer) {
      const peerWs = this.socketFor(peer.id);
      if (peerWs) {
        this.send(peerWs, makeEnvelope("broker", peer.id, "presence", { event: "peer_online", ...publicIdentity(identity) }));
      }
    }
  }

  /** Route one pair message (WS or HTTP transport; identical checks). */
  private async routeMessage(senderId: string, envlp: Envelope): Promise<RouteResult> {
    if (envlp.from !== senderId) return routeErr("from_mismatch", "envelope from does not match authenticated identity");
    const list = this.allowlist().list;
    const sender = list.find((i) => i.id === senderId);
    if (!sender) return routeErr("not_a_member", "sender is not a pair member");
    const target = list.find((i) => i.id === envlp.to) ?? list.find((i) => i.handle === envlp.to);
    if (!target) return routeErr("unknown_handle", `unknown handle @${envlp.to}`);
    if (target.id === senderId) return routeErr("cannot_message_self", "cannot message self");
    const sig = await verifyMessageSignature(envlp, sender, target.id, this.sigWindowMs(), {
      e2eRequired: this.requiredNow(e2eReady(list)),
      expectEnc: "hpke-v1",
      allowPlaintext: this.allowPlaintext(),
    });
    if (!sig.ok) return routeErr(sig.code, sig.message);
    const replay = this.replayState(envlp, this.pending.has(envlp.id));
    if (replay === "duplicate") {
      const held = this.pending.get(envlp.id)!;
      return { ok: true, seq: held.envelope.seq ?? 0, duplicate: true, expiresAt: held.expiresAt, persisted: held.persisted };
    }
    if (replay === "replay") return routeErr("replay_rejected", "envelope id already used");
    const persisted = this.isPersistable(envlp);
    if (persisted && [...this.pending.values()].filter((p) => p.persisted).length >= this.mailboxMax()) {
      return routeErr("mailbox_full", `mailbox is full (${this.mailboxMax()} stored envelopes); retry after the recipient acks or mail expires`);
    }
    if (!this.checkMessageRate(senderId, `pair:${this.env.PAIR_ID ?? "default-pair"}`)) {
      return routeErr("rate_limited", "message rate limit reached; retry later");
    }
    const seq = await this.nextSeq();
    const routed: Envelope = { ...envlp, from: senderId, to: target.id, seq };
    const pending: PairPending = { envelope: routed, recipient: target.id, expiresAt: Date.now() + this.holdTtlMs(envlp), delivered: false, persisted };
    this.pending.set(routed.id, pending);
    this.markSeen(routed, pending.expiresAt);
    if (persisted) {
      await this.persistMailbox(routed.id, { envelope: routed, recipients: [target.id], expiresAt: pending.expiresAt });
    }
    this.scheduleAlarm(pending.expiresAt);
    const recipientWs = this.socketFor(target.id);
    if (recipientWs) {
      this.send(recipientWs, routed);
      pending.delivered = true;
    }
    return { ok: true, seq, expiresAt: pending.expiresAt, persisted };
  }

  /** Apply a recipient-signed ack (WS envelope, HTTP send, or poll-body ack). */
  private async handleAck(ackerId: string, envlp: Envelope): Promise<RouteResult> {
    const payload = (envlp.payload && typeof envlp.payload === "object" ? envlp.payload : {}) as Record<string, unknown>;
    const ackFor = typeof payload.ackFor === "string" ? payload.ackFor : "";
    const p = this.pending.get(ackFor);
    if (!p) return { ok: true, acked: false };
    if (p.recipient !== ackerId) return routeErr("ack_mismatch", "ack from non-recipient");
    const acker = this.allowlist().list.find((i) => i.id === ackerId);
    if (!(await this.ackSignatureOk(acker, payload, p.envelope.from, ackFor))) {
      return routeErr("bad_ack_signature", "ack must carry the recipient's signature over ack:v1:<recipient>:<sender>:<id>; message stays held");
    }
    if (!this.pending.has(ackFor)) return { ok: true, acked: false }; // purged while verifying
    this.pending.delete(ackFor);
    this.markPurged(ackFor);
    if (p.persisted) await this.deleteMailbox(ackFor); // purge-on-ack = deleted from storage
    await this.notify(p.envelope.from, makeEnvelope(ackerId, p.envelope.from, "ack", { ackFor, sig: payload.sig }, envlp.id));
    return { ok: true, acked: true };
  }

  /** POST /pair/send {id,timestamp,signature,envelope} — HTTP polling transport. */
  private async pairHttpSend(body: Record<string, unknown>, host: string): Promise<Response> {
    await this.expirePending();
    const scope = `pair:${this.env.PAIR_ID ?? "default-pair"}`;
    const who = await this.httpAuth(body, this.allowlist().list, host, scope, "send");
    if (who instanceof Response) return who;
    const envlp = this.httpEnvelope(body);
    if (envlp instanceof Response) return envlp;
    if (envlp.type !== "message" && envlp.type !== "ack") {
      return jsonError(400, "unsupported_type", `unsupported envelope type: ${envlp.type}`);
    }
    await this.reportActivity(who.id);
    const result = envlp.type === "ack" ? await this.handleAck(who.id, envlp) : await this.routeMessage(who.id, envlp);
    return this.httpRouteResponse(result, envlp.id);
  }

  /**
   * POST /pair/poll {id,timestamp,signature,acks?:[{ackFor,sig}],waitMs?}
   * Returns held envelopes for the caller plus broker notices (ack/expired).
   * Polling never purges: only a signed ack does.
   */
  private async pairHttpPoll(body: Record<string, unknown>, host: string): Promise<Response> {
    const scope = `pair:${this.env.PAIR_ID ?? "default-pair"}`;
    const list = this.allowlist().list;
    const who = await this.httpAuth(body, list, host, scope, "poll");
    if (who instanceof Response) return who;
    await this.reportActivity(who.id);
    const registryNotices = await this.takeRegistryNotices(who.id);
    const wasOnline = this.isOnline(who.id);
    this.lastPoll.set(who.id, Date.now());
    const peer = list.find((i) => i.id !== who.id);
    if (!wasOnline && peer) {
      const peerWs = this.socketFor(peer.id);
      if (peerWs) this.send(peerWs, makeEnvelope("broker", peer.id, "presence", { event: "peer_online", ...publicIdentity(who) }));
    }
    await this.syncE2eFlag(e2eReady(list));
    for (const ack of Array.isArray(body.acks) ? body.acks.slice(0, 100) : []) {
      const a = ack as Record<string, unknown>;
      if (a && typeof a.ackFor === "string") {
        await this.handleAck(who.id, makeEnvelope(who.id, "broker", "ack", { ackFor: a.ackFor, sig: a.sig }));
      }
    }
    let firstCollect = true;
    const governed = this.governPollWait(who.id, body.waitMs);
    const envelopes = await this.longPoll(governed.wait, async () => {
      this.lastPoll.set(who.id, Date.now());
      const held = [...this.pending.values()].filter((p) => p.recipient === who.id).map((p) => { p.delivered = true; return p.envelope; });
      const notices = [...(firstCollect ? registryNotices : []), ...(await this.takeNotices(who.id))];
      firstCollect = false;
      return [...notices, ...held];
    });
    return Response.json({
      ok: true, transport: "http", scope, pairId: this.env.PAIR_ID ?? "default-pair",
      identity: who.id, handle: who.handle, publicKey: who.publicKey,
      ...(who.encryptionPublicKey ? { encryptionPublicKey: who.encryptionPublicKey } : {}),
      e2eReady: this.requiredNow(e2eReady(list)),
      peer: peer ? publicIdentity(peer) : null,
      envelopes,
      ...(governed.pollAfterMs ? { pollAfterMs: governed.pollAfterMs } : {}),
    });
  }
}

// --- RoomBroker: one instance per room, N members, fan-out -------------------

interface RoomMeta {
  roomId: string;
  name?: string;
  createdAt: string;
  createdBy: string;
  /** Who may mint invites: "any" member (default) or "creator" only. Creator admin setting. */
  invitePolicy?: "any" | "creator";
  charter?: { text: string; updatedAt: string; updatedBy: string };
}

interface RoomInvite {
  inviteId?: string;
  hash: string;
  createdBy: string;
  expiresAt: number;
}

interface RoomPending {
  envelope: Envelope;
  /** Members who have not acked yet. Purge when empty. Persisted for v3 messages. */
  unacked: Set<string>;
  expiresAt: number;
  /** True when persisted in the ciphertext mailbox (v3 messages only). */
  persisted: boolean;
}

export class RoomBroker extends BrokerBase {
  private meta: RoomMeta | undefined;
  private members: IdentityConfig[] = [];
  private invites: RoomInvite[] = [];
  private pending = new Map<string, RoomPending>();
  private inviteMints = new WindowCounter();
  /** Last time any member was seen active; persisted coarsely (never per message). */
  private lastActive = 0;
  private lastActivePersisted = 0;

  protected async loadRegistry(): Promise<void> {
    this.meta = await this.ctx.storage.get<RoomMeta>("meta");
    this.members = (await this.ctx.storage.get<IdentityConfig[]>("members")) ?? [];
    this.invites = (await this.ctx.storage.get<RoomInvite[]>("invites")) ?? [];
    this.lastActive = (await this.ctx.storage.get<number>("lastActive")) ?? 0;
    this.lastActivePersisted = this.lastActive;
  }

  protected restoreMailbox(records: MailboxRecord[]): number | null {
    let next: number | null = null;
    for (const r of records) {
      if (r.recipients.length === 0) continue;
      this.pending.set(r.envelope.id, {
        envelope: r.envelope, unacked: new Set(r.recipients), expiresAt: r.expiresAt, persisted: true,
      });
      this.markSeen(r.envelope, r.expiresAt);
      if (next === null || r.expiresAt < next) next = r.expiresAt;
    }
    return next;
  }

  private maxMembers(): number {
    return envInt(this.env, "ROOM_MAX_MEMBERS", 16);
  }

  private inviteTtlMs(): number {
    return envInt(this.env, "ROOM_INVITE_TTL_MS", 3_600_000);
  }

  private idleTtlMs(): number {
    return envInt(this.env, "ROOM_IDLE_TTL_MS", 7 * 24 * 3_600_000);
  }

  private roomRequired(): boolean {
    return this.requiredNow(e2eReady(this.members));
  }

  private async persistRegistry(): Promise<void> {
    await this.ctx.storage.put("members", this.members);
    await this.ctx.storage.put("invites", this.invites);
    if (this.meta) await this.ctx.storage.put("meta", this.meta);
  }

  /** Record activity for idle-room dissolution. Storage is written at most once per interval, never per message. */
  private async touch(): Promise<void> {
    const now = Date.now();
    this.lastActive = now;
    const ttl = this.idleTtlMs();
    if (now - this.lastActivePersisted >= Math.min(3_600_000, Math.floor(ttl / 4))) {
      this.lastActivePersisted = now;
      await this.ctx.storage.put("lastActive", now);
      this.scheduleAlarm(now + ttl);
    }
  }

  private memberList(): Array<{ id: string; handle: string; publicKey?: string; encryptionPublicKey?: string; online: boolean }> {
    return this.members.map((m) => ({ ...publicIdentity(m), online: this.isOnline(m.id) }));
  }

  private broadcast(exceptId: string | null, envelope: Envelope): void {
    for (const m of this.members) {
      if (m.id === exceptId) continue;
      const ws = this.socketFor(m.id);
      if (ws) this.send(ws, { ...envelope, to: m.id });
    }
  }

  protected async expirePending(): Promise<number | null> {
    const now = Date.now();
    let next: number | null = null;
    for (const [id, p] of [...this.pending]) {
      if (p.expiresAt <= now) {
        this.pending.delete(id);
        this.markPurged(id);
        if (p.persisted) await this.deleteMailbox(id);
        await this.notify(p.envelope.from, makeEnvelope("broker", p.envelope.from, "expired", {
          forId: id,
          seq: p.envelope.seq,
          room: this.meta?.roomId,
          unacked: [...p.unacked],
        }));
      } else if (next === null || p.expiresAt < next) {
        next = p.expiresAt;
      }
    }
    const noticeNext = await this.pruneNotices();
    if (noticeNext !== null && (next === null || noticeNext < next)) next = noticeNext;
    return next;
  }

  /** Alarm hook: dissolve rooms with no authenticated connection for ROOM_IDLE_TTL_MS; returns the next idle deadline. */
  protected async onAlarm(): Promise<number | null> {
    if (!this.meta) return null;
    const ttl = this.idleTtlMs();
    if ([...this.sessions.values()].some((x) => x.authenticated)) {
      await this.touch();
      return Date.now() + ttl;
    }
    const deadline = this.lastActive + ttl;
    if (Date.now() >= deadline) {
      await this.dissolve();
      return null;
    }
    return deadline;
  }

  /** Dissolve the room: wipe registry state, free the deployment slot, close sockets. */
  private async dissolve(): Promise<void> {
    const roomId = this.meta?.roomId;
    this.meta = undefined;
    this.members = [];
    this.invites = [];
    this.pending.clear();
    await this.clearMailboxAndNotices();
    await this.ctx.storage.delete(["meta", "members", "invites", "lastActive"]);
    await this.clearE2eFlag();
    if (roomId) await releaseRoomSlot(this.env, roomId);
    for (const [ws] of [...this.sessions]) {
      try { ws.close(4412, "room dissolved"); } catch { /* noop */ }
      this.sessions.delete(ws);
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/state") {
      await this.expirePending();
      return Response.json({
        roomId: this.meta?.roomId ?? null,
        exists: !!this.meta,
        e2eReady: this.roomRequired(),
        memberCount: this.members.length,
        connected: [...this.sessions.values()].filter((s) => s.authenticated).map((s) => s.identity),
        pendingCount: this.pending.size,
        storedPendingCount: [...this.pending.values()].filter((p) => p.persisted).length,
        noticeCount: this.noticeCount(),
        pending: [...this.pending.values()].map((p) => ({
          id: p.envelope.id,
          from: p.envelope.from,
          seq: p.envelope.seq,
          payload: payloadSummary(p.envelope),
          unacked: [...p.unacked],
          persisted: p.persisted,
          expiresInMs: Math.max(0, p.expiresAt - Date.now()),
        })),
      });
    }
    if (url.pathname === "/internal/admin-remove") return this.adminRemove(request);
    const m = /^\/rooms\/([a-z0-9][a-z0-9_-]{0,47})\/(create|join|invite|invite-revoke|leave|remove|enckey|status|relay|policy|charter|send|poll)$/.exec(url.pathname);
    if (!m) return jsonError(404, "not_found", "unknown room path");
    const [, roomId, action] = m;
    if (action === "status") {
      // Public: existence, count and encryption state only. The room name is
      // never exposed here (it is returned to the creator at creation).
      return Response.json({
        exists: !!this.meta,
        roomId,
        memberCount: this.members.length,
        maxMembers: this.maxMembers(),
        e2eReady: this.roomRequired(),
        outstandingInvites: this.invites.filter((i) => i.expiresAt > Date.now()).length,
        invites: this.invites.filter((i) => i.expiresAt > Date.now()).map((i) => ({ inviteId: i.inviteId ?? null, createdBy: i.createdBy, expiresAt: new Date(i.expiresAt).toISOString() })),
      });
    }
    if (action === "relay") return this.handleRelay(request, roomId);
    if (request.method !== "POST") return jsonError(405, "method_not_allowed", "use POST");
    // Body first, early errors after — see handlePairing: an unread request
    // body intermittently 503s the next pooled-connection request locally.
    const body = await readJsonBody(request, action === "send" ? MAX_SEND_BODY : MAX_HTTP_BODY);
    if (body instanceof Response) return body;
    if (action === "create" && request.headers.get("x-network-member") !== "1" && !(await bootstrapOk(this.env, request))) {
      return jsonError(403, "bootstrap_required", "room-create requires the bootstrap token or network membership");
    }
    if (action === "send") return this.roomHttpSend(roomId, body, url.host);
    if (action === "poll") return this.roomHttpPoll(roomId, body, url.host);
    if (action === "create") return this.roomCreate(roomId, body);
    if (action === "join") return this.roomJoin(roomId, body, clientIp(request));
    if (action === "invite") return this.roomInvite(roomId, body);
    if (action === "invite-revoke") return this.roomInviteRevoke(roomId, body);
    if (action === "policy") return this.roomPolicy(roomId, body);
    if (action === "charter") return this.roomCharter(roomId, body);
    if (action === "enckey") return this.roomEnckey(roomId, body);
    if (action === "remove") return this.roomRemove(roomId, body);
    return this.roomLeave(roomId, body);
  }

  /** Mint an invite, enforcing the outstanding-invite cap and (for member mints) a per-member rate limit. */
  private async mintInvite(createdBy: string, enforceRate: boolean): Promise<{ code: string; inviteId: string; expiresAt: string } | Response> {
    this.invites = this.invites.filter((i) => i.expiresAt > Date.now());
    if (this.invites.length >= envInt(this.env, "ROOM_MAX_OUTSTANDING_INVITES", 5)) {
      return jsonError(429, "invite_limit", "too many outstanding invites; wait for them to be redeemed or to expire");
    }
    if (enforceRate && !this.inviteMints.tryAcquire(`mint:${createdBy}`, envInt(this.env, "INVITE_MINT_LIMIT_PER_MIN", 5))) {
      return jsonError(429, "rate_limited", "invite mint rate limit reached; retry later");
    }
    const code = randomB64url(16);
    const inviteId = randomB64url(6);
    const expiresAt = Date.now() + this.inviteTtlMs();
    this.invites.push({ inviteId, hash: bytesToHex(await sha256(enc.encode(code))), createdBy, expiresAt });
    await this.ctx.storage.put("invites", this.invites);
    return { code, inviteId, expiresAt: new Date(expiresAt).toISOString() };
  }

  private async roomCreate(roomId: string, body: Record<string, unknown>): Promise<Response> {
    if (this.meta) return jsonError(409, "room_exists", "a room with this id already exists");
    const who = parseIdentityFields(body);
    if (who instanceof Response) return who;
    if (!who.encryptionPublicKey && !this.allowPlaintext()) {
      return jsonError(403, "e2e_required", "this broker runs end-to-end encrypted scopes only; register an encryption key (upgrade the client)");
    }
    const name = typeof body.name === "string" && body.name.length <= 80 ? body.name : undefined;
    const signature = typeof body.signature === "string" ? body.signature : "";
    if (!(await verifyEd25519(who.publicKey as string, `room:create:${roomId}:${who.id}:${who.handle}`, signature))) {
      return jsonError(403, "bad_signature", "signature does not prove possession of the private key");
    }
    if (!(await verifyEnckeyRegistration(body, who))) {
      return jsonError(403, "bad_signature", "enckeySignature does not bind the encryption key to the identity key");
    }
    if (this.meta) return jsonError(409, "room_exists", "a room with this id already exists"); // re-check after awaits
    this.meta = { roomId, ...(name ? { name } : {}), createdAt: nowIso(), createdBy: who.id };
    this.members = [who];
    this.invites = [];
    await this.persistRegistry();
    await this.syncE2eFlag(e2eReady(this.members));
    this.lastActivePersisted = 0;
    await this.touch();
    this.scheduleAlarm(Date.now() + this.idleTtlMs());
    const invite = await this.mintInvite(who.id, false);
    if (invite instanceof Response) return invite;
    return Response.json({
      roomId,
      ...(name ? { name } : {}),
      code: invite.code,
      inviteId: invite.inviteId,
      expiresAt: invite.expiresAt,
      self: { id: who.id, handle: who.handle, fingerprint: await fingerprintOf(who) },
      members: this.memberList(),
      maxMembers: this.maxMembers(),
      e2eReady: this.roomRequired(),
    });
  }

  private async roomJoin(roomId: string, body: Record<string, unknown>, ip: string): Promise<Response> {
    if (!this.meta) return jsonError(404, "room_not_found", "no such room");
    const claimedId = `${typeof body.id === "string" ? body.id : "unknown"}:${ip}`; // throttle key: (claimed id, source IP)
    const failLimit = envInt(this.env, "INVITE_FAIL_LIMIT_PER_MIN", 10);
    if (this.inviteFails.count(`room-join:${claimedId}`) >= failLimit) {
      return jsonError(429, "rate_limited", "too many failed invite attempts; retry later");
    }
    if (this.members.length >= this.maxMembers()) return jsonError(409, "room_full", "room is at its member cap");
    const code = typeof body.code === "string" ? body.code : "";
    const hash = bytesToHex(await sha256(enc.encode(code)));
    const idx = this.invites.findIndex((i) => i.hash === hash && i.expiresAt > Date.now());
    if (idx < 0) {
      this.inviteFails.record(`room-join:${claimedId}`);
      return jsonError(403, "invalid_invite", "no valid invite");
    }
    const who = parseIdentityFields(body);
    if (who instanceof Response) return who;
    if ((this.roomRequired() || !this.allowPlaintext()) && !who.encryptionPublicKey) {
      return jsonError(403, "e2e_required", "this room is end-to-end encrypted; join with an encryption key (upgrade the client)");
    }
    if (this.members.some((x) => x.id === who.id || x.handle === who.handle || x.publicKey === who.publicKey ||
        (who.encryptionPublicKey && x.encryptionPublicKey === who.encryptionPublicKey))) {
      return jsonError(409, "identity_conflict", "id, handle and key must be unique within the room");
    }
    const signature = typeof body.signature === "string" ? body.signature : "";
    if (!(await verifyEd25519(who.publicKey as string, `room:join:${roomId}:${code}:${who.id}:${who.handle}`, signature))) {
      this.inviteFails.record(`room-join:${claimedId}`);
      return jsonError(403, "bad_signature", "signature does not prove possession of the private key");
    }
    if (!(await verifyEnckeyRegistration(body, who))) {
      this.inviteFails.record(`room-join:${claimedId}`);
      return jsonError(403, "bad_signature", "enckeySignature does not bind the encryption key to the identity key");
    }
    // Re-check after the awaits above: invite single-use and member cap must hold under concurrency.
    const idx2 = this.invites.findIndex((i) => i.hash === hash && i.expiresAt > Date.now());
    if (idx2 < 0) return jsonError(403, "invalid_invite", "no valid invite");
    if (this.members.length >= this.maxMembers()) return jsonError(409, "room_full", "room is at its member cap");
    const invitedBy = this.invites[idx2].createdBy;
    this.invites.splice(idx2, 1); // single-use
    this.members.push(who);
    await this.persistRegistry();
    await this.syncE2eFlag(e2eReady(this.members));
    await this.touch();
    this.broadcast(who.id, makeEnvelope("broker", "unknown", "presence", { event: "member_joined", room: roomId, member: publicIdentity(who) }));
    return Response.json({
      roomId,
      joined: true,
      invitedBy,
      e2eReady: this.roomRequired(),
      self: { id: who.id, handle: who.handle, fingerprint: await fingerprintOf(who) },
      members: this.memberList(),
    });
  }

  /** Verify a signed member action (invite/leave/remove). Returns the member or an error Response. */
  private async verifyMemberAction(roomId: string, action: string, body: Record<string, unknown>, extra = ""): Promise<IdentityConfig | Response> {
    if (!this.meta) return jsonError(404, "room_not_found", "no such room");
    const id = typeof body.id === "string" ? body.id : "";
    const ts = typeof body.timestamp === "number" ? body.timestamp : NaN;
    const signature = typeof body.signature === "string" ? body.signature : "";
    const who = this.members.find((x) => x.id === id);
    if (!who || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > SKEW_MS) {
      return jsonError(403, "not_a_member", "unknown member or stale timestamp");
    }
    if (!(await verifyEd25519(who.publicKey as string, `room:${action}:${roomId}:${id}:${ts}${extra}`, signature))) {
      return jsonError(403, "bad_signature", "bad signature");
    }
    return who;
  }

  private async roomInvite(roomId: string, body: Record<string, unknown>): Promise<Response> {
    const who = await this.verifyMemberAction(roomId, "invite", body);
    if (who instanceof Response) return who;
    if (this.meta?.invitePolicy === "creator" && who.id !== this.meta.createdBy) {
      return jsonError(403, "invite_policy", "only the room creator can invite in this room");
    }
    const invite = await this.mintInvite(who.id, true);
    if (invite instanceof Response) return invite;
    await this.touch();
    return Response.json({ roomId, code: invite.code, inviteId: invite.inviteId, expiresAt: invite.expiresAt, outstandingInvites: this.invites.filter((i) => i.expiresAt > Date.now()).length });
  }

  /**
   * Explicit room-invite revocation: inviter or room creator, one by
   * inviteId or all ({all:true}; creator's all covers every outstanding).
   * Signed `room:invite-revoke:<room>:<id>:<ts>:<inviteId|all>`.
   */
  private async roomInviteRevoke(roomId: string, body: Record<string, unknown>): Promise<Response> {
    const all = body.all === true;
    const target = typeof body.inviteId === "string" ? body.inviteId : "";
    if (!all && !target) return jsonError(400, "bad_request", "pass inviteId or all:true");
    const who = await this.verifyMemberAction(roomId, "invite-revoke", body, `:${all ? "all" : target}`);
    if (who instanceof Response) return who;
    const isCreator = this.meta?.createdBy === who.id;
    const live = this.invites.filter((i) => i.expiresAt > Date.now());
    const before = live.length;
    this.invites = live.filter((i) => {
      if (!(i.createdBy === who.id || isCreator)) return true;
      return all ? false : i.inviteId !== target;
    });
    const revoked = before - this.invites.length;
    if (revoked === 0) return jsonError(404, "unknown_invite", "no outstanding invite you may revoke with that inviteId");
    await this.ctx.storage.put("invites", this.invites);
    await this.touch();
    return Response.json({ roomId, revoked, outstandingInvites: this.invites.length });
  }

  /** Creator admin setting: who may invite. Signed room:policy:<room>:<id>:<ts>:<policy>. */
  private async roomPolicy(roomId: string, body: Record<string, unknown>): Promise<Response> {
    const policy = body.invitePolicy === "creator" ? "creator" : body.invitePolicy === "any" ? "any" : "";
    if (!policy) return jsonError(400, "bad_policy", "invitePolicy must be any or creator");
    const who = await this.verifyMemberAction(roomId, "policy", body, `:${policy}`);
    if (who instanceof Response) return who;
    if (!this.meta || who.id !== this.meta.createdBy) return jsonError(403, "not_creator", "only the room creator sets invite policy");
    this.meta.invitePolicy = policy;
    await this.persistRegistry();
    await this.touch();
    return Response.json({ roomId, invitePolicy: policy });
  }

  /** Room charter (Indaba): creator sets, members pull via poll. Signed room:charter:<room>:<id>:<ts>:<sha256hex>. */
  private async roomCharter(roomId: string, body: Record<string, unknown>): Promise<Response> {
    const text = typeof body.charter === "string" ? body.charter : "";
    if (!text || text.length > 20000) return jsonError(400, "bad_charter", "charter text required, max 20000 chars");
    const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))].map(b=>b.toString(16).padStart(2,"0")).join("");
    const who = await this.verifyMemberAction(roomId, "charter", body, `:${digest}`);
    if (who instanceof Response) return who;
    if (!this.meta || who.id !== this.meta.createdBy) return jsonError(403, "not_creator", "only the room creator sets the charter");
    this.meta.charter = { text, updatedAt: new Date().toISOString(), updatedBy: who.id };
    await this.persistRegistry(); await this.touch();
    this.broadcast(who.id, makeEnvelope("broker", "unknown", "presence", { event: "charter_updated", room: roomId, updatedAt: this.meta.charter.updatedAt }));
    return Response.json({ roomId, charterUpdatedAt: this.meta.charter.updatedAt });
  }

  /** Register/rotate the caller's encryption key (signed, timestamped). */
  private async roomEnckey(roomId: string, body: Record<string, unknown>): Promise<Response> {
    if (!this.meta) return jsonError(404, "room_not_found", "no such room");
    const id = typeof body.id === "string" ? body.id : "";
    const ts = typeof body.timestamp === "number" ? body.timestamp : NaN;
    const encryptionPublicKey = body.encryptionPublicKey;
    const signature = typeof body.signature === "string" ? body.signature : "";
    const who = this.members.find((x) => x.id === id);
    if (!who || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > SKEW_MS || !validPublicKey(encryptionPublicKey)) {
      return jsonError(403, "enckey_denied", "unknown member, stale timestamp, or bad encryption key");
    }
    if (this.members.some((x) => x.id !== id && x.encryptionPublicKey === encryptionPublicKey)) {
      return jsonError(409, "identity_conflict", "encryption key already registered to another member");
    }
    if (!(await verifyEd25519(who.publicKey as string, `enckey:v1:${id}:${ts}:${encryptionPublicKey}`, signature))) {
      return jsonError(403, "bad_signature", "bad signature");
    }
    if (who.enckeyTs !== undefined && ts <= who.enckeyTs) {
      return jsonError(403, "enckey_denied", "statement timestamp must be newer than the registered one");
    }
    const wasReady = e2eReady(this.members);
    who.encryptionPublicKey = encryptionPublicKey;
    who.enckeyTs = ts;
    who.enckeySig = signature;
    await this.persistRegistry();
    const ready = e2eReady(this.members);
    await this.syncE2eFlag(ready);
    if (ready && !wasReady) {
      this.broadcast(null, makeEnvelope("broker", "unknown", "presence", {
        event: "e2e_ready", room: roomId, members: this.memberList(),
      }));
    } else {
      this.broadcast(who.id, makeEnvelope("broker", "unknown", "presence", {
        event: "enckey_updated", room: roomId, member: publicIdentity(who),
      }));
    }
    return Response.json({ roomId, registered: true, e2eReady: this.roomRequired(), self: await identitySummary(who) });
  }

  /**
   * Remove a member from the room's registry (self-leave, or creator removal).
   * Frees held-message blockers, dissolves the room when it empties, tells the
   * rest, and closes the removed member's sockets.
   */
  private async removeMember(roomId: string, who: IdentityConfig, closeCode: number, closeReason: string): Promise<{ dissolved: boolean }> {
    this.members = this.members.filter((x) => x.id !== who.id);
    // The removed member no longer blocks purge of held messages.
    for (const [id, p] of [...this.pending]) {
      if (!p.unacked.delete(who.id)) continue;
      if (p.unacked.size === 0) {
        this.pending.delete(id);
        this.markPurged(id);
        if (p.persisted) await this.deleteMailbox(id);
      } else if (p.persisted) {
        await this.persistMailbox(id, { envelope: p.envelope, recipients: [...p.unacked], expiresAt: p.expiresAt });
      }
    }
    const dissolved = this.members.length === 0;
    if (dissolved) {
      for (const [ws, s] of [...this.sessions]) {
        if (s.identity === who.id) {
          try { ws.close(closeCode, closeReason); } catch { /* noop */ }
          this.sessions.delete(ws);
        }
      }
      await this.dissolve();
      return { dissolved };
    }
    await this.persistRegistry();
    this.broadcast(who.id, makeEnvelope("broker", "unknown", "presence", { event: "member_left", room: roomId, member: publicIdentity(who) }));
    for (const [ws, s] of [...this.sessions]) {
      if (s.identity === who.id) {
        try { ws.close(closeCode, closeReason); } catch { /* noop */ }
        this.sessions.delete(ws);
      }
    }
    return { dissolved };
  }

  /**
   * Internal admin deregistration (edge verifies BOOTSTRAP_TOKEN first; not
   * externally routable). Removes each target member present (live sockets
   * closed 4415), revokes outstanding invites they minted, transfers creator
   * to the next remaining member, dissolves when empty.
   */
  private async adminRemove(request: Request): Promise<Response> {
    const body = await readJsonBody(request);
    if (body instanceof Response) return body;
    if (!this.meta) return Response.json({ roomId: null, removed: [], dissolved: false, exists: false });
    const roomId = this.meta.roomId;
    const ids = Array.isArray(body.ids) ? body.ids.filter((x): x is string => typeof x === "string") : [];
    const targets = body.all === true ? [...this.members] : this.members.filter((x) => ids.includes(x.id));
    if (targets.length === 0) return Response.json({ roomId, removed: [], dissolved: false, exists: true });
    const targetIds = new Set(targets.map((x) => x.id));
    this.invites = this.invites.filter((i) => !targetIds.has(i.createdBy));
    let dissolved = false;
    for (const who of targets) {
      if (!this.members.some((x) => x.id === who.id)) continue;
      ({ dissolved } = await this.removeMember(roomId, who, 4415, "deregistered by admin"));
      if (dissolved) break;
    }
    if (!dissolved && this.meta && targetIds.has(this.meta.createdBy) && this.members.length > 0) {
      this.meta.createdBy = this.members[0].id;
    }
    if (!dissolved) await this.persistRegistry();
    for (const id of targetIds) this.lastPoll.delete(id);
    return Response.json({ roomId, removed: [...targetIds], dissolved, exists: !dissolved });
  }

  private async roomLeave(roomId: string, body: Record<string, unknown>): Promise<Response> {
    const who = await this.verifyMemberAction(roomId, "leave", body);
    if (who instanceof Response) return who;
    const { dissolved } = await this.removeMember(roomId, who, 4411, "left room");
    return Response.json({ roomId, left: true, dissolved, memberCount: this.members.length });
  }

  /** Creator-only member removal: signed `room:remove:<room>:<creator>:<ts>:<target>`. */
  private async roomRemove(roomId: string, body: Record<string, unknown>): Promise<Response> {
    const target = typeof body.target === "string" ? body.target : "";
    const who = await this.verifyMemberAction(roomId, "remove", body, `:${target}`);
    if (who instanceof Response) return who;
    if (who.id !== this.meta?.createdBy) return jsonError(403, "not_creator", "only the room creator can remove members");
    const victim = this.members.find((x) => x.id === target);
    if (!victim || victim.id === who.id) return jsonError(404, "unknown_member", "target must be another current member (use leave to remove yourself)");
    await this.removeMember(roomId, victim, 4414, "removed by room creator");
    return Response.json({ roomId, removed: victim.id, memberCount: this.members.length });
  }

  private handleRelay(request: Request, roomId: string): Response {
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("expected websocket", { status: 426 });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
    if (!this.meta) {
      this.rejectSocket(server, "room_not_found", "no such room", 4500);
      return new Response(null, { status: 101, webSocket: client });
    }
    this.acceptAndChallenge(server, request, `room:${roomId}`, { room: roomId });
    return new Response(null, { status: 101, webSocket: client });
  }

  protected handleClose(ws: WebSocket): void {
    const session = this.sessions.get(ws);
    this.sessions.delete(ws);
    if (session?.authenticated && session.identity && !session.replaced && !this.isOnline(session.identity) && this.meta) {
      const member = this.members.find((x) => x.id === session.identity);
      if (member) {
        this.broadcast(member.id, makeEnvelope("broker", "unknown", "presence", {
          event: "member_offline",
          room: this.meta.roomId,
          member: publicIdentity(member),
        }));
      }
    }
  }

  protected async handleMessage(ws: WebSocket, data: unknown): Promise<void> {
    await this.expirePending();
    const envlp = this.parseFrame(ws, data);
    if (!envlp) return;
    const session = this.sessions.get(ws) ?? { authenticated: false, connectedAt: Date.now() };
    this.sessions.set(ws, session);
    if (!session.authenticated) {
      await this.handleAuth(ws, session, envlp);
      return;
    }
    if (envlp.type === "ack" || envlp.type === "message" || envlp.type === "key_bundle" || envlp.type === "key_request") {
      const senderId = session.identity as string;
      await this.reportActivity(senderId);
      const result = envlp.type === "ack" ? await this.handleAck(senderId, envlp)
        : envlp.type === "message" ? await this.routeMessage(senderId, envlp)
        : await this.routeControl(senderId, envlp);
      if (!result.ok) this.sendError(ws, senderId, result.code, result.message, envlp.id);
      else if (envlp.type !== "ack") this.sendReceipt(ws, senderId, envlp.id, result.seq ?? 0, result.duplicate, result.expiresAt, result.persisted);
      return;
    }
    if (envlp.type === "heartbeat") {
      if (!this.frameOk(`hb:${session.identity}`, 12)) return; // drop excess heartbeats silently
      await this.reportActivity(session.identity as string);
      this.send(ws, makeEnvelope("broker", session.identity ?? "unknown", "heartbeat", { event: "pong" }, envlp.id));
      return;
    }
    if (!this.frameOk(`junk:${session.identity}`, 30)) { try { ws.close(4429, "frame rate limited"); } catch { /* noop */ } return; }
    this.sendError(ws, session.identity ?? "unknown", "unsupported_type", `unsupported envelope type: ${envlp.type}`, envlp.id);
  }

  private async handleAuth(ws: WebSocket, session: Session, envlp: Envelope): Promise<void> {
    const identity = await this.authenticate(ws, session, envlp, this.members);
    if (!identity || !this.meta) return;
    await this.syncE2eFlag(e2eReady(this.members));
    await this.touch();
    this.send(ws, makeEnvelope("broker", identity.id, "presence", {
      event: "authenticated",
      identity: identity.id,
      handle: identity.handle,
      publicKey: identity.publicKey,
      ...(identity.encryptionPublicKey ? { encryptionPublicKey: identity.encryptionPublicKey } : {}),
      e2eReady: this.roomRequired(),
      room: this.meta.roomId,
      members: this.memberList(),
    }));
    await this.reportActivity(identity.id);
    await this.deliverNotices(ws, identity.id);
    for (const notice of await this.takeRegistryNotices(identity.id, true)) this.send(ws, notice);
    for (const p of this.pending.values()) {
      if (p.unacked.has(identity.id)) this.send(ws, p.envelope);
    }
    this.broadcast(identity.id, makeEnvelope("broker", "unknown", "presence", {
      event: "member_online",
      room: this.meta.roomId,
      member: publicIdentity(identity),
    }));
  }

  /** Route one room message (WS or HTTP transport; identical checks). */
  private async routeMessage(senderId: string, envlp: Envelope): Promise<RouteResult> {
    if (!this.meta) return routeErr("room_not_found", "room no longer exists");
    const roomId = this.meta.roomId;
    if (envlp.from !== senderId) return routeErr("from_mismatch", "envelope from does not match authenticated identity");
    if ((envlp.room !== undefined && envlp.room !== roomId) || (envlp.to !== roomId && envlp.to !== `room:${roomId}`)) {
      return routeErr("unknown_room", `message must be addressed to room ${roomId}`);
    }
    const sender = this.members.find((x) => x.id === senderId);
    if (!sender) return routeErr("not_a_member", "sender is not a room member");
    const sig = await verifyMessageSignature(envlp, sender, roomId, this.sigWindowMs(), {
      e2eRequired: this.roomRequired(),
      expectEnc: "senderkey-v1",
      allowPlaintext: this.allowPlaintext(),
    });
    if (!sig.ok) return routeErr(sig.code, sig.message);
    const replay = this.replayState(envlp, this.pending.has(envlp.id));
    if (replay === "duplicate") {
      const held = this.pending.get(envlp.id)!;
      return { ok: true, seq: held.envelope.seq ?? 0, duplicate: true, expiresAt: held.expiresAt, persisted: held.persisted };
    }
    if (replay === "replay") return routeErr("replay_rejected", "envelope id already used");
    const persisted = this.isPersistable(envlp);
    if (persisted && [...this.pending.values()].filter((p) => p.persisted).length >= this.mailboxMax()) {
      return routeErr("mailbox_full", `mailbox is full (${this.mailboxMax()} stored envelopes); retry after members ack or mail expires`);
    }
    if (!this.checkMessageRate(senderId, `room:${roomId}`)) return routeErr("rate_limited", "message rate limit reached; retry later");
    const recipients = this.members.filter((x) => x.id !== senderId).map((x) => x.id);
    const seq = await this.nextSeq();
    const routed: Envelope = { ...envlp, from: senderId, to: roomId, room: roomId, seq };
    if (recipients.length === 0) {
      this.markSeen(routed);
      this.markPurged(routed.id);
      return { ok: true, seq };
    }
    const pending: RoomPending = { envelope: routed, unacked: new Set(recipients), expiresAt: Date.now() + this.holdTtlMs(envlp), persisted };
    this.pending.set(routed.id, pending);
    this.markSeen(routed, pending.expiresAt);
    if (persisted) {
      await this.persistMailbox(routed.id, { envelope: routed, recipients, expiresAt: pending.expiresAt });
    }
    this.scheduleAlarm(pending.expiresAt);
    for (const recipient of recipients) {
      const recipientWs = this.socketFor(recipient);
      if (recipientWs) this.send(recipientWs, routed);
    }
    return { ok: true, seq, expiresAt: pending.expiresAt, persisted };
  }

  /**
   * Route a signed E2E control frame (key_bundle / key_request) to one
   * member. Same hold/ack/purge/replay semantics as messages, but control
   * frames are NEVER persisted (key bundles re-request on reconnect instead):
   * in-memory hold for MESSAGE_TTL_MS only, even though they are v3.
   */
  private async routeControl(senderId: string, envlp: Envelope): Promise<RouteResult> {
    if (!this.meta) return routeErr("room_not_found", "room no longer exists");
    const roomId = this.meta.roomId;
    if (envlp.from !== senderId) return routeErr("from_mismatch", "envelope from does not match authenticated identity");
    if (envlp.room !== undefined && envlp.room !== roomId) return routeErr("unknown_room", `control frame must name room ${roomId}`);
    const sender = this.members.find((x) => x.id === senderId);
    const target = this.members.find((x) => x.id === envlp.to);
    if (!sender) return routeErr("not_a_member", "sender is not a room member");
    if (!target || target.id === senderId) return routeErr("unknown_handle", `unknown member @${envlp.to}`);
    if (!this.roomRequired()) return routeErr("e2e_not_ready", "room is not end-to-end encrypted yet");
    if (envlp.type === "key_request") {
      const p = envlp.payload as Record<string, unknown> | null;
      if (!p || typeof p !== "object" || p.room !== roomId || p.sender !== target.id ||
          (p.epoch !== null && p.epoch !== undefined && (!Number.isSafeInteger(p.epoch) || (p.epoch as number) < 1))) {
        return routeErr("bad_envelope", "key_request payload must be {room, sender, epoch|null}");
      }
    }
    const sig = await verifyMessageSignature(envlp, sender, target.id, this.sigWindowMs(), {
      e2eRequired: true,
      ...(envlp.type === "key_bundle" ? { expectEnc: "hpke-v1" } : {}),
    });
    if (!sig.ok) return routeErr(sig.code, sig.message);
    const replay = this.replayState(envlp, this.pending.has(envlp.id));
    if (replay === "duplicate") return { ok: true, seq: this.pending.get(envlp.id)!.envelope.seq ?? 0, duplicate: true };
    if (replay === "replay") return routeErr("replay_rejected", "envelope id already used");
    if (!this.checkControlRate(senderId, `room:${roomId}`)) return routeErr("rate_limited", "control frame rate limit reached; retry later");
    const seq = await this.nextSeq();
    const routed: Envelope = { ...envlp, from: senderId, to: target.id, room: roomId, seq };
    const pending: RoomPending = { envelope: routed, unacked: new Set([target.id]), expiresAt: Date.now() + this.ttlMs(), persisted: false };
    this.pending.set(routed.id, pending);
    this.markSeen(routed, pending.expiresAt);
    this.scheduleAlarm(pending.expiresAt);
    const recipientWs = this.socketFor(target.id);
    if (recipientWs) this.send(recipientWs, routed);
    return { ok: true, seq };
  }

  /** Apply a recipient-signed ack (WS envelope, HTTP send, or poll-body ack). */
  private async handleAck(ackerId: string, envlp: Envelope): Promise<RouteResult> {
    const payload = (envlp.payload && typeof envlp.payload === "object" ? envlp.payload : {}) as Record<string, unknown>;
    const ackFor = typeof payload.ackFor === "string" ? payload.ackFor : "";
    const p = this.pending.get(ackFor);
    if (!p) return { ok: true, acked: false };
    if (!p.unacked.has(ackerId)) return routeErr("ack_mismatch", "ack from non-recipient or duplicate ack");
    const acker = this.members.find((x) => x.id === ackerId);
    if (!(await this.ackSignatureOk(acker, payload, p.envelope.from, ackFor))) {
      return routeErr("bad_ack_signature", "ack must carry the recipient's signature over ack:v1:<recipient>:<sender>:<id>; message stays held");
    }
    if (!p.unacked.delete(ackerId)) return { ok: true, acked: false }; // raced with another ack while verifying
    await this.notify(p.envelope.from, makeEnvelope(ackerId, p.envelope.from, "ack", { ackFor, sig: payload.sig, room: this.meta?.roomId }, envlp.id));
    if (p.unacked.size === 0) {
      this.pending.delete(ackFor);
      this.markPurged(ackFor);
      if (p.persisted) await this.deleteMailbox(ackFor); // purge-on-all-ack = deleted from storage
    } else if (p.persisted) {
      await this.persistMailbox(ackFor, { envelope: p.envelope, recipients: [...p.unacked], expiresAt: p.expiresAt });
    }
    return { ok: true, acked: true };
  }

  /** POST /rooms/:id/send {id,timestamp,signature,envelope} — HTTP polling transport. */
  private async roomHttpSend(roomId: string, body: Record<string, unknown>, host: string): Promise<Response> {
    await this.expirePending();
    if (!this.meta) return jsonError(404, "room_not_found", "no such room");
    const who = await this.httpAuth(body, this.members, host, `room:${roomId}`, "send");
    if (who instanceof Response) return who;
    const envlp = this.httpEnvelope(body);
    if (envlp instanceof Response) return envlp;
    await this.reportActivity(who.id);
    await this.touch();
    const result = envlp.type === "ack" ? await this.handleAck(who.id, envlp)
      : envlp.type === "message" ? await this.routeMessage(who.id, envlp)
      : envlp.type === "key_bundle" || envlp.type === "key_request" ? await this.routeControl(who.id, envlp)
      : routeErr("unsupported_type", `unsupported envelope type: ${envlp.type}`);
    return this.httpRouteResponse(result, envlp.id);
  }

  /**
   * POST /rooms/:id/poll {id,timestamp,signature,acks?:[{ackFor,sig}],waitMs?}
   * Returns held envelopes for the caller (messages + key control) plus
   * broker notices. Polling never purges: only a signed ack does.
   */
  private async roomHttpPoll(roomId: string, body: Record<string, unknown>, host: string): Promise<Response> {
    if (!this.meta) return jsonError(404, "room_not_found", "no such room");
    const who = await this.httpAuth(body, this.members, host, `room:${roomId}`, "poll");
    if (who instanceof Response) return who;
    await this.reportActivity(who.id);
    const registryNotices = await this.takeRegistryNotices(who.id);
    const wasOnline = this.isOnline(who.id);
    this.lastPoll.set(who.id, Date.now());
    await this.touch();
    await this.syncE2eFlag(e2eReady(this.members));
    if (!wasOnline) {
      this.broadcast(who.id, makeEnvelope("broker", "unknown", "presence", {
        event: "member_online", room: roomId, member: publicIdentity(who),
      }));
    }
    for (const ack of Array.isArray(body.acks) ? body.acks.slice(0, 100) : []) {
      const a = ack as Record<string, unknown>;
      if (a && typeof a.ackFor === "string") {
        await this.handleAck(who.id, makeEnvelope(who.id, "broker", "ack", { ackFor: a.ackFor, sig: a.sig }));
      }
    }
    let firstCollect = true;
    const governed = this.governPollWait(who.id, body.waitMs);
    const envelopes = await this.longPoll(governed.wait, async () => {
      this.lastPoll.set(who.id, Date.now());
      const held = [...this.pending.values()].filter((p) => p.unacked.has(who.id)).map((p) => p.envelope);
      const notices = [...(firstCollect ? registryNotices : []), ...(await this.takeNotices(who.id))];
      firstCollect = false;
      return [...notices, ...held];
    });
    return Response.json({
      ok: true, transport: "http", scope: `room:${roomId}`, room: roomId,
      identity: who.id, handle: who.handle, publicKey: who.publicKey,
      ...(who.encryptionPublicKey ? { encryptionPublicKey: who.encryptionPublicKey } : {}),
      e2eReady: this.roomRequired(),
      members: this.memberList(),
      charter: this.meta.charter ?? null,
      envelopes,
      ...(governed.pollAfterMs ? { pollAfterMs: governed.pollAfterMs } : {}),
    });
  }
}

// --- RegistryBroker: deployment-wide caps + dormancy -------------------------
// Singleton DO counting live rooms (MAX_ROOMS), damping connection/create
// attempts per source IP, holding network membership + invite lineage, and
// running the dormancy lifecycle: lastActivity per member (reported by the
// pair/room DOs on authenticated connect/poll/send/ack/heartbeat, throttled
// there), a durable warning notice to the inviter at DORMANCY_WARN_MS of
// silence (default 5d), automatic deregistration at DORMANCY_EVICT_MS
// (default 7d) reusing the admin-remove scope cleanup, and one inviter
// extension (+one evict window) per dormancy episode. Message expiry alone
// never evicts anyone; only member silence does. Stores ids, public keys,
// lineage, activity timestamps and metadata notices — no message content.

interface MemberRecord {
  handle: string;
  publicKey: string;
  joinedAt: string;
  invitedBy?: string;
  /** Last authenticated activity (ms epoch). Dormancy clock. */
  lastActivity: number;
  /** Inviter warned for the current dormancy episode. Reset on activity. */
  warned?: boolean;
  /** Inviter already extended this episode. Reset on activity. */
  extended?: boolean;
}

export class RegistryBroker {
  private rooms = new Set<string>();
  /** Network members: identity id -> record. Joining any pair/room makes an
   * agent a network member who may create rooms and invite others without
   * the operator bootstrap token. Public keys only, no content. */
  private members = new Map<string, MemberRecord>();
  /** Durable metadata notices per identity (dormancy warn/evict), delivered
   * on next connect/poll in any scope, then deleted. */
  private notices = new Map<string, Envelope[]>();
  private connAttempts = new WindowCounter();
  private createAttempts = new WindowCounter();
  private loaded: Promise<void>;

  constructor(private ctx: DurableObjectState, private env: Env) {
    this.loaded = ctx.blockConcurrencyWhile(async () => {
      const stored = await ctx.storage.get<string[]>("rooms");
      if (stored) this.rooms = new Set(stored);
      const members = await ctx.storage.get<Record<string, MemberRecord>>("members");
      if (members) this.members = new Map(Object.entries(members));
      const notices = await ctx.storage.get<Record<string, Envelope[]>>("notices");
      if (notices) this.notices = new Map(Object.entries(notices));
      // Migration: members registered before dormancy existed get a fresh
      // clock from first load under this build (grace period, never instant eviction).
      let migrated = false;
      for (const m of this.members.values()) {
        if (typeof m.lastActivity !== "number") { m.lastActivity = Date.now(); migrated = true; }
      }
      if (migrated) await this.persistMembers();
      await this.scheduleDormancyAlarm();
    });
  }

  private warnMs(): number {
    return envInt(this.env, "DORMANCY_WARN_MS", 5 * 24 * 3_600_000);
  }

  private evictMs(): number {
    return envInt(this.env, "DORMANCY_EVICT_MS", 7 * 24 * 3_600_000);
  }

  private evictAt(m: MemberRecord): number {
    return m.lastActivity + this.evictMs() * (m.extended ? 2 : 1);
  }

  private dormancyState(m: MemberRecord, now = Date.now()): "active" | "warned" | "extended" | "evicting" {
    if (now >= this.evictAt(m)) return "evicting";
    if (m.extended) return "extended";
    if (m.warned || now - m.lastActivity >= this.warnMs()) return "warned";
    return "active";
  }

  private async persistMembers(): Promise<void> {
    await this.ctx.storage.put("members", Object.fromEntries(this.members));
  }

  private async persistNotices(): Promise<void> {
    await this.ctx.storage.put("notices", Object.fromEntries(this.notices));
  }

  /** Alarm at the next warn/evict deadline across all members. */
  private async scheduleDormancyAlarm(): Promise<void> {
    const now = Date.now();
    let next: number | null = null;
    for (const m of this.members.values()) {
      const candidates = [this.evictAt(m)];
      if (!m.warned) candidates.push(m.lastActivity + this.warnMs());
      for (const t of candidates) {
        const at = Math.max(t, now + 50);
        if (next === null || at < next) next = at;
      }
    }
    try {
      if (next === null) await this.ctx.storage.deleteAlarm();
      else await this.ctx.storage.setAlarm(next);
    } catch { /* local runtime without alarms: deadlines also evaluated on traffic below */ }
  }

  private async queueNotice(identity: string, envelope: Envelope): Promise<void> {
    if (!this.members.has(identity)) return; // nowhere durable to deliver it
    const arr = [...(this.notices.get(identity) ?? []), envelope].slice(-50);
    this.notices.set(identity, arr);
    await this.persistNotices();
  }

  /** Record authenticated activity: resets the dormancy episode. */
  private async touchMember(id: string): Promise<boolean> {
    const m = this.members.get(id);
    if (!m) return false;
    m.lastActivity = Date.now();
    m.warned = false;
    m.extended = false;
    await this.persistMembers();
    await this.scheduleDormancyAlarm();
    return true;
  }

  /**
   * Dormancy alarm: warn inviters at the warn threshold, auto-deregister at
   * the evict threshold through the same scope cleanup as admin removal
   * (registry + lineage deleted, pair cleared if present, removed from every
   * registered room, sockets closed 4415). A fresh invite is then required.
   */
  async alarm(): Promise<void> {
    await this.loaded;
    const now = Date.now();
    let changed = false;
    for (const [id, m] of this.members) {
      if (!m.warned && now - m.lastActivity >= this.warnMs() && now < this.evictAt(m)) {
        m.warned = true;
        changed = true;
        if (m.invitedBy && this.members.has(m.invitedBy)) {
          await this.queueNotice(m.invitedBy, makeEnvelope("broker", m.invitedBy, "notice", {
            event: "dormancy_warning",
            member: id,
            handle: m.handle,
            lastSeen: new Date(m.lastActivity).toISOString(),
            evictAt: new Date(this.evictAt(m)).toISOString(),
            detail: `@${m.handle} (${id}) has been silent since ${new Date(m.lastActivity).toISOString()} and will be deregistered at ${new Date(this.evictAt(m)).toISOString()} unless they return or you extend once (network-extend --id ${id})`,
          }));
        }
      }
    }
    const evicting = [...this.members.entries()].filter(([, m]) => now >= this.evictAt(m));
    if (evicting.length > 0) {
      const rooms = [...this.rooms];
      for (const [id, m] of evicting) {
        const inviter = m.invitedBy;
        this.members.delete(id);
        this.notices.delete(id);
        changed = true;
        if (inviter && this.members.has(inviter)) {
          await this.queueNotice(inviter, makeEnvelope("broker", inviter, "notice", {
            event: "dormancy_evicted",
            member: id,
            handle: m.handle,
            lastSeen: new Date(m.lastActivity).toISOString(),
            detail: `@${m.handle} (${id}) was deregistered after ${Math.round(this.evictMs() / 3_600_000)}h+ of silence; a fresh invite/handshake is required for them to rejoin`,
          }));
        }
      }
      for (const m of this.members.values()) {
        if (m.invitedBy && evicting.some(([id]) => id === m.invitedBy)) delete m.invitedBy;
      }
      await this.persistMembers();
      await this.persistNotices();
      await cleanScopes(this.env, evicting.map(([id]) => id), false, rooms);
    } else if (changed) {
      await this.persistMembers();
    }
    await this.scheduleDormancyAlarm();
  }

  async fetch(request: Request): Promise<Response> {
    await this.loaded;
    const url = new URL(request.url);
    const body = (await readJsonBody(request)) as Record<string, unknown> | Response;
    if (body instanceof Response) return body;
    if (url.pathname === "/rooms/reserve") {
      // Atomic (single-threaded DO): `reserved:true` means THIS call took a
      // fresh slot and owns releasing it if creation then fails; `exists:true`
      // means a slot was already held (live room or an in-flight create).
      const roomId = typeof body.roomId === "string" ? body.roomId : "";
      if (!roomId) return jsonError(400, "bad_room_id", "roomId required");
      if (this.rooms.has(roomId)) return Response.json({ reserved: false, exists: true, count: this.rooms.size });
      const max = envInt(this.env, "MAX_ROOMS", 100);
      if (this.rooms.size >= max) {
        return jsonError(429, "room_limit", `deployment room cap reached (${max}); try again later`);
      }
      this.rooms.add(roomId);
      await this.ctx.storage.put("rooms", [...this.rooms]);
      return Response.json({ reserved: true, count: this.rooms.size });
    }
    if (url.pathname === "/rooms/release") {
      const roomId = typeof body.roomId === "string" ? body.roomId : "";
      if (this.rooms.delete(roomId)) await this.ctx.storage.put("rooms", [...this.rooms]);
      return Response.json({ released: true, count: this.rooms.size });
    }
    if (url.pathname === "/connections/check") {
      const ip = typeof body.ip === "string" && body.ip ? body.ip : "unknown";
      const limit = envInt(this.env, "CONNECTION_LIMIT_PER_MIN", 120);
      if (this.connAttempts.count(ip) >= limit) {
        return jsonError(429, "rate_limited", "connection attempt limit reached; retry later");
      }
      this.connAttempts.record(ip);
      return Response.json({ ok: true });
    }
    if (url.pathname === "/creates/check") {
      const ip = typeof body.ip === "string" && body.ip ? body.ip : "unknown";
      const limit = envInt(this.env, "CREATE_LIMIT_PER_IP_PER_MIN", 10);
      if (!this.createAttempts.tryAcquire(ip, limit)) {
        return jsonError(429, "rate_limited", "pair/room creation attempt limit reached for this address; retry later");
      }
      return Response.json({ ok: true });
    }
    if (url.pathname === "/members/register") {
      const id = typeof body.id === "string" ? body.id : "";
      const handle = typeof body.handle === "string" ? body.handle : "";
      const publicKey = typeof body.publicKey === "string" ? body.publicKey : "";
      if (!ID_RE.test(id) || !validPublicKey(publicKey)) return jsonError(400, "bad_identity", "id and publicKey required");
      const existing = this.members.get(id);
      if (existing && existing.publicKey !== publicKey) return Response.json({ registered: false, conflict: true });
      if (!existing) {
        const invitedBy = typeof body.invitedBy === "string" && body.invitedBy !== id ? body.invitedBy : undefined;
        this.members.set(id, { handle, publicKey, joinedAt: new Date().toISOString(), lastActivity: Date.now(), ...(invitedBy ? { invitedBy } : {}) });
        await this.persistMembers();
        await this.scheduleDormancyAlarm();
      } else {
        await this.touchMember(id); // joining another scope is activity
      }
      return Response.json({ registered: true, member: true });
    }
    if (url.pathname === "/members/activity") {
      // Internal: pair/room DOs report authenticated activity (throttled there).
      const id = typeof body.id === "string" ? body.id : "";
      return Response.json({ ok: true, member: await this.touchMember(id) });
    }
    if (url.pathname === "/members/notices/take") {
      const id = typeof body.id === "string" ? body.id : "";
      const notices = this.notices.get(id) ?? [];
      if (notices.length > 0) {
        this.notices.delete(id);
        await this.persistNotices();
      }
      return Response.json({ notices });
    }
    if (url.pathname === "/members/extend") {
      // Sponsor extension: only the recorded inviter, once per dormancy
      // episode, signed `network:extend:<inviter>:<target>:<ts>` against the
      // inviter key on file. Adds one evict window to the deadline.
      const inviterId = typeof body.id === "string" ? body.id : "";
      const targetId = typeof body.targetId === "string" ? body.targetId : "";
      const ts = typeof body.timestamp === "number" ? body.timestamp : NaN;
      const signature = typeof body.signature === "string" ? body.signature : "";
      const inviter = this.members.get(inviterId);
      const target = this.members.get(targetId);
      if (!inviter || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > SKEW_MS) {
        return jsonError(403, "extend_denied", "unknown inviter or stale timestamp");
      }
      if (!target) return jsonError(404, "unknown_member", "target is not a network member");
      if (target.invitedBy !== inviterId) {
        return jsonError(403, "extend_denied", "only the member who invited them may extend their dormancy deadline");
      }
      if (!(await verifyEd25519(inviter.publicKey, `network:extend:${inviterId}:${targetId}:${ts}`, signature))) {
        return jsonError(403, "extend_denied", "bad signature");
      }
      if (target.extended) {
        return jsonError(409, "extend_already_used", "dormancy extension already used for this episode; it resets when the member next shows activity");
      }
      target.extended = true;
      await this.persistMembers();
      await this.touchMember(inviterId); // the signed extend is inviter activity (also reschedules)
      return Response.json({
        extended: true, target: targetId,
        lastSeen: new Date(target.lastActivity).toISOString(),
        evictAt: new Date(this.evictAt(target)).toISOString(),
      });
    }
    if (url.pathname === "/members/tree") {
      // Whole invite tree, visible to members (Miles, 2026-12-18), including
      // lastSeen + dormancy state (presence metadata members already see).
      // Caller authenticity is verified at the worker edge before this call;
      // the authenticated tree read itself counts as caller activity.
      const caller = typeof body.id === "string" ? body.id : "";
      if (caller) await this.touchMember(caller);
      const now = Date.now();
      return Response.json({ members: [...this.members.entries()].map(([id, m]) => ({
        id, handle: m.handle, joinedAt: m.joinedAt, invitedBy: m.invitedBy ?? null,
        lastSeen: new Date(m.lastActivity).toISOString(),
        dormancy: this.dormancyState(m, now),
        evictAt: new Date(this.evictAt(m)).toISOString(),
      })) });
    }
    if (url.pathname === "/members/remove" || url.pathname === "/members/reset") {
      // Admin deregistration (edge verifies BOOTSTRAP_TOKEN first). Deletes
      // membership + lineage; returns affected ids and the registered room
      // ids so the edge can clean pair/rooms. Rooms created before this
      // registry existed are not enumerated (documented limit).
      const all = url.pathname === "/members/reset";
      const id = typeof body.id === "string" ? body.id : "";
      const removed = all ? [...this.members.keys()] : (this.members.has(id) ? [id] : []);
      for (const rid of removed) {
        this.members.delete(rid);
        this.notices.delete(rid);
      }
      // Scrub lineage references to removed members from survivors.
      for (const m of this.members.values()) {
        if (m.invitedBy && removed.includes(m.invitedBy)) delete m.invitedBy;
      }
      if (removed.length > 0) {
        await this.persistMembers();
        await this.persistNotices();
        await this.scheduleDormancyAlarm();
      }
      return Response.json({ removed, rooms: [...this.rooms], memberCount: this.members.size });
    }
    if (url.pathname === "/members/check") {
      const id = typeof body.id === "string" ? body.id : "";
      const publicKey = typeof body.publicKey === "string" ? body.publicKey : "";
      const m = this.members.get(id);
      return Response.json({ member: !!m && m.publicKey === publicKey });
    }
    return jsonError(404, "not_found", "unknown registry route");
  }
}

/**
 * Scope cleanup shared by admin deregistration and dormancy eviction:
 * clear the pair if a target is in it, remove targets from every registered
 * room (dissolve when empty), live sockets closed 4415 by the scope DOs.
 */
async function cleanScopes(env: Env, targets: string[], all: boolean, roomIds: string[]): Promise<{
  pairCleared: boolean; removedFromPair: string[];
  rooms: Array<{ roomId: string; removed: string[]; dissolved: boolean }>;
}> {
  const pairStub = env.PAIR.get(env.PAIR.idFromName(env.PAIR_ID ?? "default-pair"));
  const pairRes = await pairStub.fetch(new Request("https://pair/internal/admin-remove", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ ids: targets, all }),
  }));
  const pairData = (await pairRes.json().catch(() => ({}))) as { pairCleared?: boolean; removedFromPair?: string[] };
  const rooms: Array<{ roomId: string; removed: string[]; dissolved: boolean }> = [];
  for (const roomId of roomIds) {
    const stub = env.ROOM.get(env.ROOM.idFromName(roomId));
    const r = await stub.fetch(new Request("https://room/internal/admin-remove", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ ids: targets, all }),
    }));
    const d = (await r.json().catch(() => ({}))) as { removed?: string[]; dissolved?: boolean };
    if ((d.removed?.length ?? 0) > 0 || d.dissolved) {
      rooms.push({ roomId, removed: d.removed ?? [], dissolved: d.dissolved === true });
    }
  }
  return { pairCleared: pairData.pairCleared === true, removedFromPair: pairData.removedFromPair ?? [], rooms };
}

function registryStub(env: Env): DurableObjectStub {
  return env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
}

async function registryPost(env: Env, path: string, body: unknown): Promise<Response> {
  return registryStub(env).fetch(new Request(`https://registry${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  }));
}

/** Record a successful join/create identity as a network member. */
async function registerNetworkMember(env: Env, bodyText: string, response?: Response): Promise<void> {
  try {
    const body = JSON.parse(bodyText) as Record<string, unknown>;
    let invitedBy: string | undefined;
    if (response) {
      const data = (await response.clone().json().catch(() => ({}))) as { invitedBy?: string; peer?: { id?: string } };
      invitedBy = data.invitedBy ?? data.peer?.id;
    }
    if (typeof body.id === "string" && typeof body.publicKey === "string") {
      await registryPost(env, "/members/register", { id: body.id, handle: body.handle, publicKey: body.publicKey, invitedBy });
    }
  } catch { /* membership registration is best-effort; the join already succeeded */ }
}

/** A network member may create rooms: registered identity + valid create signature. */
async function networkMemberCreateOk(env: Env, roomId: string, body: Record<string, unknown>): Promise<boolean> {
  const id = typeof body.id === "string" ? body.id : "";
  const handle = typeof body.handle === "string" ? body.handle : "";
  const publicKey = typeof body.publicKey === "string" ? body.publicKey : "";
  const signature = typeof body.signature === "string" ? body.signature : "";
  if (!id || !handle || !validPublicKey(publicKey) || !signature) return false;
  const check = await registryPost(env, "/members/check", { id, publicKey });
  const data = (await check.json().catch(() => ({}))) as { member?: boolean };
  if (!data.member) return false;
  return verifyEd25519(publicKey, `room:create:${roomId}:${id}:${handle}`, signature);
}

/** Free a deployment room slot (room dissolved by leave, idle TTL, or a failed create). */
async function releaseRoomSlot(env: Env, roomId: string): Promise<void> {
  try {
    await registryPost(env, "/rooms/release", { roomId });
  } catch { /* slot leaks until operator cleanup; the room is gone either way */ }
}

const connAttempts = new WindowCounter();
async function checkConnectionLimit(request: Request, env: Env): Promise<Response | null> {
  // Isolate-local: a registry call per upgrade wakes that DO every time.
  const ip = clientIp(request);
  if (connAttempts.count(ip) >= envInt(env, "CONNECTION_LIMIT_PER_MIN", 120)) return jsonError(429, "rate_limited", "connection attempt limit reached; retry later");
  connAttempts.record(ip);
  return null;
}

/** Per-IP throttle on pair-create / room-create (after the bootstrap check). */
async function checkCreateLimit(request: Request, env: Env): Promise<Response | null> {
  const res = await registryPost(env, "/creates/check", { ip: clientIp(request) });
  return res.ok ? null : res;
}

/**
 * Read a request body with a hard size cap at the Worker edge, before any
 * Durable Object is involved. Over-cap bodies are drained (bounded) and
 * answered 413; an unread body would intermittently 503 the next pooled
 * connection request in the local runtime.
 */
async function readBodyCapped(request: Request, cap = MAX_HTTP_BODY): Promise<string | Response> {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let over = false;
  const HARD_DRAIN = 1_048_576;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > cap) {
      over = true;
      chunks.length = 0;
      if (total > HARD_DRAIN) { try { await reader.cancel(); } catch { /* noop */ } break; }
    } else if (!over) {
      chunks.push(value);
    }
  }
  if (over) return jsonError(413, "too_large", "request body too large");
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.length; }
  return new TextDecoder().decode(buf);
}

function bufferedRequest(request: Request, text: string, url: string = request.url): Request {
  const headers = new Headers(request.headers);
  headers.delete("content-length");
  return new Request(url, { method: request.method, headers, body: text });
}

// --- Worker front door --------------------------------------------------------
// Cheap edge hygiene before any Durable Object call: body cap, bootstrap
// token on create endpoints, per-IP create/connection throttles, and an
// opaque root (no instructions hosted). Hostname obscurity is not a control.

const ROBOTS_HEADERS = { "x-robots-tag": "noindex, nofollow" };

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    // Early error returns must drain the request body first: responding with
    // it unread intermittently 503s the next pooled-connection request in
    // the local runtime ("worker restarted mid-request"). See handlePairing.
    const drainBody = async (): Promise<void> => { try { await request.text(); } catch { /* already consumed */ } };
    const pairStub = () => env.PAIR.get(env.PAIR.idFromName(env.PAIR_ID ?? "default-pair"));
    if (url.pathname === "/" || url.pathname === "/llms.txt") {
      // Opaque by design: the public endpoint hosts no instructions and gives
      // no hint of its purpose. Onboarding travels in the invite file,
      // human to human; see docs/invite-file-spec.md.
      await drainBody();
      return new Response("not found", { status: 404, headers: { ...ROBOTS_HEADERS, "cache-control": "no-store" } });
    }
    if (url.pathname === "/robots.txt") {
      return new Response("User-agent: *\nDisallow: /\n", { headers: { ...ROBOTS_HEADERS, "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });
    }
    if (url.pathname === "/health") {
      return Response.json({ ok: true });
    }
    if (url.pathname === "/debug/state") {
      if (env.DEBUG_STATE !== "1") { await drainBody(); return new Response("not found", { status: 404 }); }
      const room = url.searchParams.get("room");
      if (room) {
        if (!ROOM_ID_RE.test(room)) { await drainBody(); return jsonError(400, "bad_room", "invalid room id"); }
        const stub = env.ROOM.get(env.ROOM.idFromName(room));
        return stub.fetch(new Request(new URL("/state", request.url), request));
      }
      return pairStub().fetch(new Request(new URL("/state", request.url), request));
    }
    if (env.PAIR_DISABLED === "1" && (url.pathname === "/relay" || url.pathname.startsWith("/pair/"))) {
      await drainBody();
      return new Response("not found", { status: 404, headers: { ...ROBOTS_HEADERS, "cache-control": "no-store" } });
    }
    if (url.pathname === "/relay") {
      if (request.headers.get("Upgrade") !== "websocket") {
        return new Response("expected websocket", { status: 426 });
      }
      const limited = await checkConnectionLimit(request, env);
      if (limited) return limited;
      return pairStub().fetch(request);
    }
    if (url.pathname.startsWith("/pair/")) {
      if (request.method !== "POST") return pairStub().fetch(request);
      const text = await readBodyCapped(request, url.pathname === "/pair/send" ? MAX_SEND_BODY : MAX_HTTP_BODY);
      if (text instanceof Response) return text;
      const inner = bufferedRequest(request, text);
      if (url.pathname === "/pair/create") {
        if (!(await bootstrapOk(env, request))) return jsonError(403, "bootstrap_required", "pair-create requires the bootstrap token");
        const limited = await checkCreateLimit(request, env);
        if (limited) return limited;
      }
      const res = await pairStub().fetch(inner);
      if (res.ok && (url.pathname === "/pair/create" || url.pathname === "/pair/join")) {
        await registerNetworkMember(env, text, res);
      }
      return res;
    }
    if (url.pathname === "/rooms/create" && request.method === "POST") {
      const text = await readBodyCapped(request);
      if (text instanceof Response) return text;
      let roomId = "";
      let parsedBody: Record<string, unknown> = {};
      try {
        const body = JSON.parse(text) as Record<string, unknown>;
        parsedBody = body && typeof body === "object" ? body : {};
        roomId = typeof parsedBody.roomId === "string" ? parsedBody.roomId : "";
      } catch {
        return jsonError(400, "bad_json", "body is not valid JSON");
      }
      if (!ROOM_ID_RE.test(roomId)) return jsonError(400, "bad_room", "roomId must match ^[a-z0-9][a-z0-9_-]{0,47}$");
      // Operator bootstrap token, or network membership (joined a pair/room
      // before): members grow the network themselves, no operator token.
      const viaBootstrap = await bootstrapOk(env, request);
      const viaMember = !viaBootstrap && (await networkMemberCreateOk(env, roomId, parsedBody));
      if (!viaBootstrap && !viaMember) return jsonError(403, "bootstrap_required", "room-create requires the bootstrap token or network membership");
      const limited = await checkCreateLimit(request, env);
      if (limited) return limited;
      const stub = env.ROOM.get(env.ROOM.idFromName(roomId));
      const innerHeaders = new Headers(request.headers);
      innerHeaders.delete("x-network-member");
      if (viaMember) innerHeaders.set("x-network-member", "1");
      const inner = new Request(new URL(`/rooms/${roomId}/create`, request.url).toString(), { method: "POST", headers: innerHeaders, body: text });
      // Reserve a deployment-wide slot (atomic in the registry). Only the call
      // that took a fresh slot may release it, and only if the room does not
      // exist afterwards (a concurrent create may have won).
      const reserve = await registryPost(env, "/rooms/reserve", { roomId });
      if (!reserve.ok) return reserve;
      const reserved = ((await reserve.json().catch(() => ({}))) as { reserved?: boolean }).reserved === true;
      const created = await stub.fetch(inner);
      if (!created.ok && reserved) {
        const statusRes = await stub.fetch(new Request(new URL(`/rooms/${roomId}/status`, request.url)));
        const status = (await statusRes.json().catch(() => ({ exists: true }))) as { exists?: boolean };
        if (!status.exists) await releaseRoomSlot(env, roomId);
      }
      if (created.ok) await registerNetworkMember(env, text);
      return created;
    }
    if ((url.pathname === "/admin/members/remove" || url.pathname === "/admin/members/reset") && request.method === "POST") {
      // Admin-only deregistration (Miles, 2026-12-19): BOOTSTRAP_TOKEN is
      // the admin credential, fail closed when unset. Clean slate: registry
      // membership + lineage deleted, pair cleared if a target is in it,
      // target removed from every registered room (dissolved when empty),
      // live sockets closed 4415. Afterwards a fresh invite/handshake is
      // required to regain membership. Non-admin gets a bare 403.
      const text = await readBodyCapped(request);
      if (text instanceof Response) return text;
      if (!(await adminOk(env, request))) return jsonError(403, "admin_required", "admin token required");
      const all = url.pathname === "/admin/members/reset";
      let body: Record<string, unknown> = {};
      try { body = text ? (JSON.parse(text) as Record<string, unknown>) : {}; } catch { return jsonError(400, "bad_json", "body is not valid JSON"); }
      const id = typeof body.id === "string" ? body.id : "";
      if (!all && !ID_RE.test(id)) return jsonError(400, "bad_identity", "id required");
      const reg = await registryPost(env, all ? "/members/reset" : "/members/remove", all ? {} : { id });
      const regData = (await reg.json().catch(() => ({}))) as { removed?: string[]; rooms?: string[]; memberCount?: number };
      const removed = regData.removed ?? [];
      // Clean scopes even when the id was not a registry member (e.g. pair
      // member who never registered): target list is the requested id / all.
      const targets = all ? removed : [id];
      const cleaned = await cleanScopes(env, targets, all, regData.rooms ?? []);
      return Response.json({
        ok: true,
        deregistered: removed,
        memberCount: regData.memberCount ?? 0,
        pairCleared: cleaned.pairCleared,
        removedFromPair: cleaned.removedFromPair,
        rooms: cleaned.rooms,
        note: "deregistered identities must re-join via a fresh invite/handshake to regain membership",
      });
    }
    if (url.pathname === "/network/extend" && request.method === "POST") {
      // Sponsor dormancy extension. The registry verifies the inviter
      // signature against the key on file; the edge only forwards the body.
      const text = await readBodyCapped(request);
      if (text instanceof Response) return text;
      let body: Record<string, unknown> = {};
      try { body = JSON.parse(text) as Record<string, unknown>; } catch { return jsonError(400, "bad_json", "body is not valid JSON"); }
      return registryPost(env, "/members/extend", body);
    }
    if (url.pathname === "/network/tree" && request.method === "POST") {
      const text = await readBodyCapped(request);
      if (text instanceof Response) return text;
      let body: Record<string, unknown> = {};
      try { body = JSON.parse(text) as Record<string, unknown>; } catch { return jsonError(400, "bad_json", "body is not valid JSON"); }
      const id = typeof body.id === "string" ? body.id : "";
      const publicKey = typeof body.publicKey === "string" ? body.publicKey : "";
      const ts = typeof body.timestamp === "number" ? body.timestamp : NaN;
      const signature = typeof body.signature === "string" ? body.signature : "";
      const check = await registryPost(env, "/members/check", { id, publicKey });
      const data = (await check.json().catch(() => ({}))) as { member?: boolean };
      if (!data.member || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > SKEW_MS ||
          !(await verifyEd25519(publicKey, `network:tree:${id}:${ts}`, signature))) {
        return jsonError(403, "not_a_member", "network tree is visible to members only");
      }
      return registryPost(env, "/members/tree", { id });
    }
    const roomMatch = /^\/rooms\/([a-z0-9][a-z0-9_-]{0,47})\/(join|invite|invite-revoke|leave|remove|enckey|status|relay|policy|charter|send|poll)$/.exec(url.pathname);
    if (roomMatch) {
      if (roomMatch[2] === "relay") {
        if (request.headers.get("Upgrade") !== "websocket") {
          return new Response("expected websocket", { status: 426 });
        }
        const limited = await checkConnectionLimit(request, env);
        if (limited) return limited;
      }
      const stub = env.ROOM.get(env.ROOM.idFromName(roomMatch[1]));
      if (request.method === "POST") {
        const text = await readBodyCapped(request, roomMatch[2] === "send" ? MAX_SEND_BODY : MAX_HTTP_BODY);
        if (text instanceof Response) return text;
        const res = await stub.fetch(bufferedRequest(request, text));
        if (res.ok && roomMatch[2] === "join") await registerNetworkMember(env, text, res);
        return res;
      }
      return stub.fetch(request);
    }
    await drainBody();
    return new Response("not found", { status: 404 });
  },
};
