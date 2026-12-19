// Client-side pin store: the root of key trust.
//
// The broker supplies every peer's/member's keys, so the client must not
// believe it blindly. For each (scope, member id) the store records the
// Ed25519 identity key first seen (or pre-trusted by fingerprint), the
// latest signature-verified encryption key, whether a human has verified the
// fingerprint, and any *pending* (observed-but-unaccepted) key that differs
// from the pin. A pinned identity key never changes silently: a different key
// is a hard error until an explicit `trust` action. The store also remembers,
// per scope, that the scope was once observed end-to-end encrypted so the
// client never downgrades to plaintext on the broker's say-so.
//
// scope key: "<broker host>|pair:<pairId>" or "<broker host>|room:<roomId>".
// File is JSON, 0600, written atomically. No private keys live here.

import fs from "node:fs";
import { writeFileAtomic } from "./fsutil.mjs";
import { fingerprintIdentity } from "./e2e.mjs";

export class PinStore {
  constructor(file = null) {
    this.file = file;
    this.data = { v: 1, scopes: {} };
    this.mtimeMs = 0;
    this.generation = 0; // bumped on every reload/save; each client tracks what it has applied
    this.#load();
  }

  #load() {
    if (!this.file) return;
    try {
      const st = fs.statSync(this.file);
      const raw = JSON.parse(fs.readFileSync(this.file, "utf8"));
      if (raw && typeof raw === "object" && raw.scopes && typeof raw.scopes === "object") this.data = { v: 1, scopes: raw.scopes };
      this.mtimeMs = st.mtimeMs;
      this.generation += 1;
    } catch {
      // Missing file: fresh store. An unreadable/corrupt file is NOT silently
      // replaced on read; the next save overwrites it, but only after the
      // caller has observed (and been able to report) a fresh start.
    }
  }

  /** Reload if another process (the CLI `trust` command) changed the file. Returns true when reloaded. */
  refresh() {
    if (!this.file) return false;
    try {
      const st = fs.statSync(this.file);
      if (st.mtimeMs === this.mtimeMs) return false;
      this.#load();
      return true;
    } catch {
      return false;
    }
  }

  save() {
    if (!this.file) return;
    writeFileAtomic(this.file, JSON.stringify(this.data, null, 2) + "\n");
    this.generation += 1;
    try { this.mtimeMs = fs.statSync(this.file).mtimeMs; } catch { /* noop */ }
  }

  scope(key) {
    return (this.data.scopes[key] ??= { e2eRequired: false, members: {} });
  }

  entry(scopeKey, id) {
    return (this.scope(scopeKey).members[id] ??= {});
  }

  /** Mark a scope as having been observed E2E-required. Returns true if this changed anything. */
  markE2eRequired(scopeKey) {
    const s = this.scope(scopeKey);
    if (s.e2eRequired) return false;
    s.e2eRequired = true;
    this.save();
    return true;
  }

  isE2eRequired(scopeKey) {
    return this.data.scopes[scopeKey]?.e2eRequired === true;
  }

  /**
   * Explicit human trust action. `fingerprint` is what the owner obtained out
   * of band (SHA-256 over identity key || encryption key, colon hex).
   * - matches a pending (changed) key  -> adopt it as the pin and verify
   * - matches the currently pinned key -> mark verified
   * - nothing observed yet             -> pre-trust: verified on first sight if it matches
   * - observed keys exist but none match -> refuse (returns {ok:false})
   */
  trust(scopeKey, id, fingerprint) {
    const fp = String(fingerprint).trim().toLowerCase();
    const e = this.entry(scopeKey, id);
    if (e.pending && e.pending.fingerprint === fp) {
      e.publicKey = e.pending.publicKey;
      e.encryptionPublicKey = e.pending.encryptionPublicKey;
      e.enckeyTs = e.pending.enckeyTs;
      e.verified = true;
      e.verifiedAt = new Date().toISOString();
      delete e.pending;
      delete e.expectedFingerprint;
      this.save();
      return { ok: true, action: "adopted_pending" };
    }
    if (e.publicKey) {
      const current = fingerprintIdentity(e.publicKey, e.encryptionPublicKey);
      if (current === fp) {
        e.verified = true;
        e.verifiedAt = new Date().toISOString();
        delete e.expectedFingerprint;
        this.save();
        return { ok: true, action: "verified_pinned" };
      }
      return { ok: false, reason: `fingerprint does not match the pinned key (${current}) or any pending key; refusing` };
    }
    e.expectedFingerprint = fp;
    this.save();
    return { ok: true, action: "pre_trusted" };
  }

  /**
   * F3 cross-scope carry: scopes (other than excludeScopeKey) where this exact
   * fingerprint is already human-verified. Identity match only; carrying the
   * trust into a new scope still needs an explicit owner confirmation.
   */
  verifiedElsewhere(fingerprint, excludeScopeKey = null) {
    const fp = String(fingerprint).trim().toLowerCase();
    const out = [];
    for (const [sk, scope] of Object.entries(this.data.scopes)) {
      if (sk === excludeScopeKey) continue;
      for (const [id, e] of Object.entries(scope.members)) {
        if (e.verified && e.publicKey && fingerprintIdentity(e.publicKey, e.encryptionPublicKey) === fp) {
          out.push({ scope: sk, id });
        }
      }
    }
    return out;
  }

  /** Flat list for the `pins` CLI command. */
  list(scopeKey = null) {
    const out = [];
    for (const [sk, s] of Object.entries(this.data.scopes)) {
      if (scopeKey && sk !== scopeKey) continue;
      for (const [id, e] of Object.entries(s.members)) {
        out.push({
          scope: sk, id, e2eRequired: s.e2eRequired === true,
          verified: !!e.verified,
          fingerprint: e.publicKey ? fingerprintIdentity(e.publicKey, e.encryptionPublicKey) : null,
          expectedFingerprint: e.expectedFingerprint ?? null,
          pendingFingerprint: e.pending?.fingerprint ?? null,
        });
      }
    }
    return out;
  }
}
