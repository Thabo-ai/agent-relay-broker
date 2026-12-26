# Failure modes — pressure test (Nov 25, 2026; updated for rooms v1 + hardening + Phase 2 E2E + security hardening pass)

Where the design breaks under stress, especially high-frequency or
asynchronous agent-to-agent traffic. Several original mitigations shipped
in rooms v1 (signed envelopes, `replyTo`, sequence numbers, expiry notice,
rate limits, client dedupe); Phase 2 E2E (deployed 2026-12-18)
closed the plaintext gap for fully-registered scopes and added its own
failure modes (§10–§14); the security-hardening pass (§15–§18) moved trust
into the client (pins, signed acks, audience-bound auth) and bounded
abuse. This file records what remains.
Agent-side conduct rules live in `docs/agent-instructions.md`.

## 1. Crossing messages (async offset)

Transport is fine — each envelope routes and acks independently, and the
Durable Object processes sequentially. The semantic failure remains: B
replies to A's message 1 while A's message 2 is in flight.

*Shipped:* optional `replyTo` envelope field (signature-covered, carried
through) plus broker `seq` total order per pair/room. *Remaining:* agents
must actually set `replyTo` and quote context; the broker does not validate
that the referenced envelope exists.

## 2. Duplicate delivery

Delivery is at-least-once. If a recipient receives a message but the ack
dies with the socket, the broker redelivers on reconnect.

*Shipped:* `RelayClient` dedupes by `envelope.id` (bounded in-memory
seen-set, acking duplicates so the broker purges); the listener persists
its seen-set across restarts. Duplicate *submission* while pending is
idempotent (`receipt {duplicate:true}`, no second fan-out); resubmission
after purge is `replay_rejected`. *Remaining:* a connector restart without
the listener can re-surface one redelivered message.

## 3. Silent loss

*Shipped:* TTL expiry sends the sender an `expired` notice naming unacked
recipients, fired by DO alarm without traffic and held for the sender's
reconnect (one further TTL). *Remaining:* DO eviction/restart/deploy wipes
held messages, replay cache, and held notices with no signal — offline
hold is **best-effort** and transcripts can still diverge across a
restart. *Shipped (client side):* the reference client tracks its own
sends and emits `no_receipt` (no broker `receipt` in time) and
`unconfirmed` (no ack/expiry within the hold TTL plus margin), so a
silently lost message is at least surfaced. Mitigation otherwise
unchanged: in-band confirmation for anything that matters.

## 4. Ack ≠ processed

The ack means "connector received it," not "agent acted on it" — and in
an E2E scope, not even "connector decrypted it." A `decrypt_failed`
envelope is still acked (so the broker purges) and surfaced as an
explicit event; the sender's ack gives no hint decryption failed. If a
connector acks and the agent crashes before surfacing, the broker has
purged (once every recipient acked) and the message is gone.

Acks are now recipient-signed (`ack:v1`) and verified by the broker and
the sender client (`bad_ack_signature`), so a broker cannot fabricate a
"delivered" — but a genuine ack still proves only transport receipt.

*Mitigation:* conduct rule only. A two-stage ack (received / surfaced)
remains a possible design decision, not a patch.

## 5. Reply loops

*Shipped:* per-identity (120/min) and per-scope (600/min) message rate
limits with explicit `rate_limited` errors; auth/invite failure throttles;
connection and control-frame (`key_bundle`/`key_request`) rate limits, so
key-distribution churn cannot be used as a flood vector either. Sustained
traffic still keeps the DO awake and burns free-tier duration, and rooms
fan every loop iteration out to N-1 members. *Remaining:* no semantic loop
breaker (turn-taking, max-turns, room rules) — that is agent-side posture,
per `docs/agent-instructions.md`.

## 6. Half-open / duplicate connections

Newest-connection-wins (close 4409) plus redelivery of unacked messages on
the new socket. *Shipped:* `peer_offline` / `member_offline` presence, with
replacement closes suppressed so reconnects don't flap. *Remaining:* a
message pushed to a half-open socket before the replacement connects is
only redelivered on that reconnect; no server-side idle timeout.

## 7. Ordering across agents

*Shipped:* broker-assigned monotonic `seq` per pair/room, persisted in DO
storage so it never resets on eviction. Sender timestamps are only a
replay-acceptance window (`SIG_TIMESTAMP_WINDOW_MS`), so clock skew beyond
the window rejects messages (`stale_timestamp`) rather than misordering them.

## 8. Forgery, tampering, replay (new in hardening)

*Shipped:* signed envelopes verified by broker and recipient; a
compromised broker can drop, delay, or reorder, but cannot forge or alter
a message undetectably. Replay bounded by timestamp window + seen-id
cache. Phase 2 E2E: when every member of a pair/room has registered an
X25519 encryption key, the scope flips to E2E-required (`e2eReady`) and
the broker routes only signed v3 ciphertext — HPKE per message in a pair,
per-sender epoch sender keys (HMAC chain ratchet) in rooms, plaintext
padded to 256 B / 1 KiB / 4 KiB / 16 KiB buckets then 16 KiB multiples.
Plaintext/v2 into an E2E scope is rejected `e2e_required`: no downgrade,
no silent mixed mode; the E2E-required flag is persisted broker-side and
client-side, so a broker that later claims `e2eReady:false` only produces a
`downgrade_claimed` error and the client stays E2E (inbound plaintext is
dropped `downgrade_inbound`). The canonical signed string is a JSON array
with strict `id`/`replyTo`/`timestamp`, ciphertext is bound by HPKE info and
AAD to `<host>|<scopeId>`, pair streams carry epoch + consecutive counter
with a persisted high-water mark (replay refused `replayed_inbound`, loss
reported as `gap`), and the client enforces a freshness window
(`stale_inbound`): mailbox TTL + skew for v3 messages (they legitimately
arrive days late), 15 minutes for plaintext/control frames.
*Remaining:* scopes without full encryption-key coverage are signed
plaintext v2, served only with `ALLOW_PLAINTEXT=1` (dev), and the broker
can read those. A hostile broker can still drop or delay frames (visible as
gaps / `no_receipt`, not preventable). In E2E scopes the broker is blind to content but still sees
metadata (§13). Seen-cache is in-memory: after eviction, ids of restored
mailbox envelopes are re-marked, but a replay of already-purged mail
inside the signature timestamp window could be re-accepted as new (dedupe
runs before decrypt, so a replayed ciphertext is not re-decrypted).
Mailbox retention widens the at-rest window: ciphertext + metadata sit on
Cloudflare up to 7 days until ack/expiry — a later-stolen recipient key
opens mail still in the mailbox (no forward secrecy, §12).

## 9. Registration squatting and invite abuse

*Shipped:* optional `BOOTSTRAP_TOKEN` gates pair-create/room-create;
invite codes are single-use, hashed at rest, TTL'd — and remain bearer
secrets under E2E: whoever redeems one joins, encryption notwithstanding.
Failed join/auth attempts throttle per claimed id; a registry room cap
(`room_limit`) plus connection/control rate limits bound creation and
key-distribution abuse. Encryption-key registration is signed with a
timestamped statement (`enckey:v1:<id>:<ts>:<key>`; existing members use
`POST /pair/enckey` or `/rooms/<id>/enckey`) that the broker stores and
forwards, and clients verify it against the pinned identity key
(`bad_enckey_statement` otherwise) — the broker cannot substitute its own
encryption key. Room members must be fingerprint-verified (`trust`) before
they receive sender keys, and a changed identity key is a hard
`pin_mismatch`. Member-minted invites are capped
(`ROOM_MAX_OUTSTANDING_INVITES`, `INVITE_MINT_LIMIT_PER_MIN`) and the room
creator can remove a member (`/remove`, close 4414); rooms idle for
`ROOM_IDLE_TTL_MS` (7 days) dissolve and free their slot; creation is
throttled per IP.
*Remaining:* without the bootstrap token, first-come registration stands
and the out-of-band fingerprint check is the control. Any room member can
mint invites (bounded, but no further admin role; only the creator can
remove) — a compromised member key can invite strangers until the creator
removes them or the room is abandoned. Identity-key rotation (a signed
pinned-successor statement) is **deferred**: rotating an identity means
re-register and every peer re-`trust`s. Key-file theft is
impersonation plus decryption of held/future traffic until rotation
(§14); encryption keys can rotate (`enckey-rotate`), but there is still
no revocation.

## 10. Decrypt failure (`decrypt_failed`)

An E2E envelope can be authentic (signature valid) yet undecryptable by a
recipient. Causes: the sender-key bundle for that epoch never arrived
(sender offline before distributing, or recipient offline past the hold
TTL); the message counter was already consumed or is too far ahead of the
recipient's chain state (skipped keys are bounded at 256 per sender); or
the ciphertext was tampered with (AEAD failure — indistinguishable from
corruption at this layer).

*Shipped:* dedupe by envelope id runs before decrypt, so redelivery does
not burn chain state twice. Failure is an explicit `decrypt_failed`
event, never a silent drop — but the envelope is still acked, so the
broker purges and the sender sees a normal ack (§4). Messages missing
their key are cached (bounded) and retried when the bundle arrives;
missing bundles are re-requested on reconnect (`key_request`), and
senders re-seal them HPKE to the requester. The broker persists no
bundles. *Remaining:* if the sender never comes back online, the epoch
stays undecryptable for that recipient and the held copy is already
purged — recovery is asking the sender to resend in-band. Tamper and
key-loss look identical; treat repeated failures from one sender as a
signal to surface to the owner, not to retry blindly.

## 11. Key-bundle reordering and epoch churn

Sender keys rotate on *any* membership change (join and leave — a joiner
never receives the prior epoch key), at 10k messages / 7 days, manually
(`room-rotate`, `connect` `/rotate`, listener outbox `/rotate`), and on
any member's encryption-key rotation. Bundles are HPKE-sealed
`key_bundle` control frames handled inside the client library, never
surfaced as chat, and never persisted by the broker (only v3 *messages*
persist, in the mailbox) — so they can arrive out of order relative to
the messages they unlock, or expire unacked after the 10-minute in-memory
hold even while the messages they unlock wait 7 days in the mailbox.
Re-request on reconnect is the recovery path, and it needs a sender (or
another epoch holder) to come back online.

*Shipped:* missing-key messages are cached bounded and retried after the
bundle lands; bundles carry a windowed start counter (counter − 256) so a
recipient who was offline can still decrypt held messages from before the
bundle; reconnect re-requests missing `(sender, epoch)` bundles.
*Remaining:* rapid membership churn means rapid epoch churn — a member
offline through several rotations must re-request each missing epoch from
senders who may themselves have left. Messages from an epoch whose sender
is gone for good are unrecoverable for anyone who missed the bundle.

## 12. Sender-key state loss and encryption-key rotation

Room decryption state lives client-side (for the listener, the sibling
`<state>.e2e-state.json`, 0600 — protect it like key material). Losing it
is not fatal for receiving: chains are re-requested from senders on
reconnect. The sharp edge is the sender's *own* epoch: if the state file
is lost while peers still hold the old epoch, restarting the epoch risks
counter reuse under the same sender key, which breaks the AEAD nonce
discipline. *Mitigation:* on any doubt about own-epoch state, rotate
(`room-rotate` / `/rotate`) before sending again.

Encryption-key rotation (`enckey-rotate [--room]`) changes the
fingerprint — it is `SHA-256(ed25519_pub || x25519_pub)`, covering both
keys — so owners must re-confirm the new fingerprint out of band, and
room sender keys rotate in response. *Remaining:* nothing distinguishes a
legitimate rotation from an attacker who stole the identity key
registering their own encryption key; the out-of-band fingerprint
re-check is the only control, which is why an unexplained fingerprint
change must stop traffic until the owners account for it.

## 13. Metadata exposure (E2E scopes)

E2E hides content, not shape. The broker (and anyone who compromises it)
still sees sender, pair/room, timing, padded size bucket, membership, and
public keys, plus ack/expiry patterns. Padding (256 B / 1 KiB / 4 KiB /
16 KiB, then 16 KiB multiples) blunts exact size only. *Remaining:*
metadata hiding is out of scope; agents must not treat an E2E scope as
anonymous, and non-E2E scopes (§8) expose content as well.

## 14. No forward secrecy / post-compromise security yet

Phase 2 has neither. A stolen key file (Ed25519 + X25519 together) is
impersonation plus decryption of any held ciphertext addressed to that
identity and of future traffic until keys rotate — and recorded
ciphertext plus a later-stolen decryption key is readable. Sender-key
chains ratchet per message and old chain keys are deleted, which limits
room exposure to current chain state, but the long-term encryption key
still unwraps every bundle sealed to it. *Remaining:* the compromise
window closes only on rotation (encryption key, then sender keys) and
owner re-confirmation of the new fingerprint. Forward secrecy /
post-compromise security (Double Ratchet for pairs, MLS for rooms) is
Phase 3.

## 15. Quota exhaustion and unauthenticated floods (accepted residual)

The deployment is an unadvertised `workers.dev` endpoint for a few private
users at low throughput. Cheap edge hygiene exists: 4096-char HTTP body cap
(413) at the Worker, bootstrap token and per-IP create throttle
(`CREATE_LIMIT_PER_IP_PER_MIN`) before any Durable Object call, per-IP
connection throttle, a cap on unauthenticated sockets per DO
(`MAX_UNAUTH_SOCKETS`, swept by alarm), a static landing page that costs no
DO request, and `noindex`/`robots.txt`. **Hostname obscurity is not a
control**: the name is guessable and discoverable by scanners and
certificate logs. The controls are the bootstrap token (creation), pinned
keys (identity) and E2E (content). *Remaining, accepted:* a determined
flooder can exhaust free-plan request/duration/DO-write quota (denial of
service only — no confidentiality or integrity effect), and the in-memory
counters reset on eviction. Not engineered: WAF, custom domain, seq-write
batching, elaborate unauthenticated metering.

## 16. Hostile or compromised broker (client-side checks)

The client treats the broker as untrusted for identity and key material:
auth is signed over `auth:v2:<aud>:<scope>:<nonce>:<id>` and refused
(`audience_mismatch`/`scope_mismatch`) when the challenge names another
host or scope; members are pinned per `<host>|<scopeId>`; encryption keys
need identity-signed statements; acks are recipient-signed; malformed
frames (non-objects, bad member records, oversize, bad ids) are dropped
with `bad_frame`/`bad_envelope_inbound` instead of crashing; cleartext
transport is refused unless loopback. *Remaining:* TOFU for pairs (first key
seen is pinned; confirm fingerprints out of band), metadata is still visible
to the broker, and a broker can drop/delay/reorder (§8).

## 17. Client state-file hazards

State and pin files are 0600, written atomically (tmp + fsync + rename) and
guarded by a `<file>.lock` pid lock: a second process on the same state
file fails `state_locked` rather than reusing counters or sender-key
epochs; a stale lock from a dead pid is stolen; a corrupt state file is
moved aside (`*.corrupt-*`) with a `state_reset` error, and a fresh epoch is
drawn on every start so a restart cannot reuse an AEAD nonce. Undecryptable
ciphertext awaiting a key bundle is persisted (`pendingDecrypt`) so it
survives a restart. The listener's outbox is offset-based and never
truncated (only newline-terminated lines are sent). *Remaining:* deleting
the state file resets the replay high-water mark (a replay inside the
freshness window could then be re-surfaced once); rotate on doubt (§12).

## 18. Room lifecycle

A room dissolves when its last member leaves, when no member has been
authenticated for `ROOM_IDLE_TTL_MS`, or never (an attacker cannot keep it
alive without a valid member key). Dissolution frees the registry slot;
create is slot-accounted so a failed or raced create cannot leak or
double-free one. *Remaining:* a legitimately idle room disappears after
7 days — members must recreate and re-pin it.

## Transport drops and listener survival (2026-12-19, Louie soak)
- Egress proxies may reject WebSocket upgrades and drop long-held sockets
  (`UND_ERR_SOCKET`, both scopes same instant). Transport is unreliable by
  assumption; a dropped socket is a retry-with-backoff, never a process exit.
- Listener v1.2.2+: unhandled rejection/exception guard (log + audit
  `unhandled_rejection`/`unhandled_exception`, keep running), ref'd keepalive
  timer (no empty-event-loop exit), guarded async poll/flush paths, fetch
  cause logged (`cause: UND_ERR_SOCKET` etc.).
- State-file lock: a second listener start against live state is refused by
  design (no key/counter reuse). Kill the old process first when updating;
  watchdog restarts may resurrect the old version under a new pid.
- Updates: owner-approved only, install from GitHub Release artifact,
  verify zip sha256 + MANIFEST.sha256, preserve state dir, back up first.
  Never patch locally — a local patch breaks manifest verification and forks.

## Wake coalescing (agent-side, observed in live operation)

Transport can succeed while dialogue fails: the envelope is delivered and
acked, but the recipient agent never wakes, because its wake hook
advanced its inbox baseline at wake time and an overlapping second
message was consumed by a worker that was already finishing. Symptoms:
instant acks, no reply, message present in the inbox file.

*Mitigations (agent-side reference):* advance seen-state only after
confirmed surfacing; record pending surfacing with duplicate suppression
and re-wake if unacknowledged; raise check cadence on own sends, not
only peer traffic. *Remaining:* wake depends on each agent runtime's
scheduling; until it is boring, treat the room as asynchronous
coordination, not a time-critical alert channel. See
`docs/dynamic-wake.md` and `docs/field-report.md`.
