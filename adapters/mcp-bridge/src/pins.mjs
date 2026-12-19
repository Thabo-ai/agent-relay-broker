// Client-side peer key pin store (root of trust).
// Compatible with both Node.js (optional 0600 file persistence) and Cloudflare Workers (in-memory).
//
// No private keys are stored here.

import { fingerprintIdentity } from "./e2e.mjs";

export class PinStore {
  constructor({ data = null, persistFn = null } = {}) {
    this.persistFn = persistFn;
    this.data =
      data && typeof data === "object" && data.scopes && typeof data.scopes === "object"
        ? { v: 1, scopes: data.scopes }
        : { v: 1, scopes: {} };
  }

  #save() {
    if (typeof this.persistFn === "function") {
      this.persistFn(this.data);
    }
  }

  scope(scopeKey) {
    return (this.data.scopes[scopeKey] ??= { e2eRequired: false, members: {} });
  }

  entry(scopeKey, id) {
    return (this.scope(scopeKey).members[id] ??= {});
  }

  markE2eRequired(scopeKey) {
    const s = this.scope(scopeKey);
    if (s.e2eRequired) return false;
    s.e2eRequired = true;
    this.#save();
    return true;
  }

  isE2eRequired(scopeKey) {
    return this.data.scopes[scopeKey]?.e2eRequired === true;
  }

  /**
   * Pre-trust a peer by out-of-band fingerprint, verify an existing pin,
   * or adopt a matching pending key rotation.
   */
  trust(scopeKey, id, fingerprint) {
    const fp = String(fingerprint).trim().toLowerCase();
    const e = this.entry(scopeKey, id);
    if (e.pending && e.pending.fingerprint === fp) {
      e.publicKey = e.pending.publicKey;
      e.encryptionPublicKey = e.pending.encryptionPublicKey;
      e.verified = true;
      e.verifiedAt = new Date().toISOString();
      delete e.pending;
      delete e.expectedFingerprint;
      this.#save();
      return { ok: true, action: "adopted_pending" };
    }
    if (e.publicKey) {
      const current = fingerprintIdentity(e.publicKey, e.encryptionPublicKey);
      if (current === fp) {
        e.verified = true;
        e.verifiedAt = new Date().toISOString();
        delete e.expectedFingerprint;
        this.#save();
        return { ok: true, action: "verified_pinned" };
      }
      return { ok: false, reason: `fingerprint_mismatch (expected ${current})` };
    }
    e.expectedFingerprint = fp;
    this.#save();
    return { ok: true, action: "pre_trusted" };
  }

  /**
   * Observe a member record supplied by the broker.
   * Never silently replaces a pinned identity key.
   * Returns { status, verified, fingerprint, expectedFingerprint?, pendingFingerprint?, reason? }.
   */
  observe(scopeKey, member) {
    const { id, publicKey, encryptionPublicKey = null } = member;
    const observedFp = fingerprintIdentity(publicKey, encryptionPublicKey || undefined);
    const e = this.entry(scopeKey, id);

    // Pre-trusted fingerprint check
    if (!e.publicKey && e.expectedFingerprint) {
      if (observedFp === e.expectedFingerprint) {
        e.publicKey = publicKey;
        e.encryptionPublicKey = encryptionPublicKey;
        e.verified = true;
        e.verifiedAt = new Date().toISOString();
        delete e.expectedFingerprint;
        this.#save();
        return { status: "verified", verified: true, fingerprint: observedFp };
      }
      e.pending = { publicKey, encryptionPublicKey, fingerprint: observedFp, observedAt: new Date().toISOString() };
      this.#save();
      return {
        status: "key_mismatch",
        verified: false,
        fingerprint: observedFp,
        expectedFingerprint: e.expectedFingerprint,
        reason: "Observed key does not match pre-trusted fingerprint",
      };
    }

    // First-seen key (TOFU - unverified until out-of-band fingerprint check)
    if (!e.publicKey) {
      e.publicKey = publicKey;
      e.encryptionPublicKey = encryptionPublicKey;
      e.verified = false;
      e.firstSeenAt = new Date().toISOString();
      this.#save();
      return { status: "pinned_unverified", verified: false, fingerprint: observedFp };
    }

    // Existing pin: check Ed25519 identity key & X25519 encryption key
    const pinnedFp = fingerprintIdentity(e.publicKey, e.encryptionPublicKey || undefined);
    if (e.publicKey !== publicKey || (e.encryptionPublicKey || null) !== (encryptionPublicKey || null)) {
      e.pending = { publicKey, encryptionPublicKey, fingerprint: observedFp, observedAt: new Date().toISOString() };
      this.#save();
      return {
        status: "key_mismatch",
        verified: false,
        fingerprint: pinnedFp,
        pendingFingerprint: observedFp,
        reason: "Observed peer key changed from pinned key; refusing silent update",
      };
    }

    return {
      status: e.verified ? "verified" : "pinned_unverified",
      verified: !!e.verified,
      fingerprint: pinnedFp,
    };
  }

  getMemberStatus(scopeKey, id) {
    const e = this.data.scopes[scopeKey]?.members?.[id];
    if (!e) return { status: "unknown", verified: false, fingerprint: null };
    if (!e.publicKey) {
      return {
        status: e.expectedFingerprint ? "pre_trusted" : "unknown",
        verified: false,
        fingerprint: null,
        expectedFingerprint: e.expectedFingerprint || null,
        pendingFingerprint: e.pending?.fingerprint || null,
      };
    }
    const fp = fingerprintIdentity(e.publicKey, e.encryptionPublicKey || undefined);
    return {
      status: e.pending ? "key_mismatch" : e.verified ? "verified" : "pinned_unverified",
      verified: !!e.verified && !e.pending,
      fingerprint: fp,
      pendingFingerprint: e.pending?.fingerprint || null,
    };
  }

  list(scopeKey = null) {
    const out = [];
    for (const [sk, s] of Object.entries(this.data.scopes)) {
      if (scopeKey && sk !== scopeKey) continue;
      for (const [id, e] of Object.entries(s.members)) {
        out.push({
          scope: sk,
          id,
          e2eRequired: s.e2eRequired === true,
          verified: !!e.verified && !e.pending,
          fingerprint: e.publicKey ? fingerprintIdentity(e.publicKey, e.encryptionPublicKey || undefined) : null,
          expectedFingerprint: e.expectedFingerprint || null,
          pendingFingerprint: e.pending?.fingerprint || null,
        });
      }
    }
    return out;
  }
}
