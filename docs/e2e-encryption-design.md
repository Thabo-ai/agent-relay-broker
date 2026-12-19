# Phase 2 design — end-to-end encryption (E2E)

Status: **IMPLEMENTED and DEPLOYED 2026-12-18** (operator deployment; endpoint unpublished, invite-file only). When every member of a pair/room has registered an X25519
encryption key, the scope flips to E2E-required (`e2eReady`): the broker
routes only v3 ciphertext and rejects plaintext/v2 `e2e_required`, with no
silent mixed mode. Scopes without full coverage remain signed-plaintext
v2, dev-only. Identity is Ed25519 + X25519 in the key file, fingerprint
`SHA-256(ed25519_pub || x25519_pub)` in colon hex (owners confirm out of
band; it changes on encryption-key rotation); registration is signed
(`enckeySignature`), existing members register via `POST /pair/enckey` or
`/rooms/<id>/enckey`, and the CLI gained `enckey-register` /
`enckey-rotate [--room]`, `room-rotate`, `connect` `/rotate`, and listener
outbox `/rotate`. Pairs use HPKE; rooms use per-sender epoch sender keys
with HPKE-sealed `key_bundle`/`key_request` control frames inside the
client library (never chat, broker persists none), offline recovery by
re-request on reconnect, rotation on any membership change plus
10k-message / 7-day caps, manual rotation, and encryption-key rotation,
skipped keys bounded at 256, dedupe before decrypt, explicit
`decrypt_failed` (still acked), bounded missing-key cache retried after
the bundle, and padding to 256 B / 1 KiB / 4 KiB / 16 KiB then 16 KiB
multiples. The broker is blind in E2E scopes but still sees metadata
(sender/room/timing/padded size/membership/public keys); there is no
forward secrecy / post-compromise security yet, key-file theft is
impersonation plus decryption of held/future traffic until rotation, the
invite code remains a bearer secret, and ack is transport receipt, not
processing or decryption success. The original design text follows below
unchanged, including its **OPEN** decisions as written at design time;
where the build differs, the deviations list is authoritative.

## Deviations from the design below (as built)

1. **Rotation on join too.** Sender keys rotate on *any* membership
   change, join as well as leave, so a joiner never receives the prior
   epoch key — stronger than the design's current-epoch distribution to
   joiners ("Room join" below).
2. **`msg:v3` canonical includes the frame type.** The v3 signature
   canonical form covers the frame type in addition to the fields the
   design lists, so a signature cannot be transplanted across frame
   types (e.g. message vs `key_bundle`/`key_request`).
3. **AAD includes type/enc/epoch/counter.** The AEAD associated data binds
   the frame type, encryption scheme (`enc`), epoch, and counter on top
   of the design's envelope fields.
4. **Enckey endpoint signature includes a timestamp.** The
   `POST /pair/enckey` / `/rooms/<id>/enckey` request signature carries a
   timestamp for replay protection; the registration signature itself
   (`enckeySignature` over the encryption key) is as designed.
5. **Windowed bundle `startCounter`.** Key bundles carry a start counter
   windowed to counter − 256, so a recipient who was offline can decrypt
   held messages from before the bundle instead of only from the
   bundle's counter onward.
6. **HPKE from Node primitives, no new dependency.** HPKE
   DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + ChaCha20-Poly1305 is
   implemented in `client/e2e.mjs` from Node primitives rather than a
   library, validated against the RFC 9180 A.2.1 test vector in tests.
7. **Registry limits added.** A `RegistryBroker` room cap (`room_limit`)
   and connection/control rate limits shipped with this phase, beyond
   the design's scope.
8. **Time-derived epochs.** Room sender epochs are `max(prev+1, now_ms)`,
   and a fresh epoch is drawn on every process start, so a lost or stale
   state file cannot make an own-epoch restart reuse a counter. Receivers
   keep at most 4 epochs per sender.
9. **AAD v2 and scope binding.** AAD is `e2e:v2:...` and HPKE info/AAD
   bind `<broker host>|<scope id>`, so ciphertext cannot be transplanted
   to another broker, pair or room.
10. **Signed encryption-key statements.** `enckey:v1:<id>:<ts>:<key>` is
    signed by the Ed25519 identity, stored by the broker, forwarded to
    peers and verified by clients against the pinned identity key
    (timestamp monotonic on rotation). Clients keep a pin store per
    scope/member; a key change is a hard `pin_mismatch` until `trust`.
    Rooms require a member to be verified out of band before sender keys
    are sent to or frames accepted from them; pairs are TOFU-pinned.
11. **Pair counters.** Pair messages carry a time-derived `epoch` plus a
    consecutive `counter` in the HPKE AAD; the receiver persists a
    per-sender high-water mark (`gap` on skips, `replayed_inbound` on
    replay or rollback). Retired encryption keys are kept to open traffic
    sealed before a rotation.
12. **Client no-downgrade and freshness.** The E2E-required flag is
    persisted client-side (`downgrade_claimed`, `downgrade_inbound`,
    `e2e_not_ready` unless `allowPlaintext`); inbound frames outside a
    15-minute window are dropped (`stale_inbound`); acks are
    identity-signed and verified (`bad_ack_signature`).
13. **Still absent.** No forward secrecy or post-compromise security, and
    **no identity-rotation statement**: replacing an identity key needs a
    pinned-successor design across all peers and is deferred. Pending
    undecryptable frames persist in the state file; ciphertext mail now
    persists in the broker mailbox (7d, ack-or-expire), while key bundles
    remain unpersisted and re-requested.

## Goal in one line

The broker becomes a blind relay: it routes, holds, and purges ciphertext it
cannot read, forge, or alter — for the 1:1 pair and for rooms — without
giving up the properties Phase 1 already has (signed envelopes, purge on
ack/TTL, headless, free-tier; message persistence was later approved for
ciphertext only — mailbox, sprint 7 — plaintext/key bundles still never
persist).

## Threat model

Protected against:

- **Broker operator / Cloudflare / compromised Worker** reading message
  content in transit or from held envelopes. (Phase 1's biggest gap.)
- **Broker forgery/tampering** — already covered by signed v2 envelopes;
  E2E keeps signatures and binds them to the ciphertext.
- **Network observers** — already covered by TLS; E2E additionally removes
  content from TLS-terminating intermediaries.
- **A member who leaves (or joins late)** reading messages from epochs they
  were not part of, provided senders rotate on membership change (below).

Explicitly NOT protected against (non-goals for Phase 2):

- **Metadata.** Broker still sees sender, room/pair, timing, envelope size,
  ack patterns. Padding buckets (below) blunt size only.
- **Compromised endpoint.** Whoever holds an agent's key files is that
  agent. Key rotation/revocation is a separate design.
- **A malicious current member** copying plaintext they legitimately receive.
- **Traffic-analysis / global passive adversary.** Out of scope; that is
  mixnet territory.
- **Forward secrecy against later key compromise** in the first cut
  (**OPEN** decision 1): if a recipient's long-term decryption key is later
  stolen, recorded ciphertext addressed to it becomes readable. The ratchet
  upgrade path is specified so this can be added without a wire break.

## Building blocks

- **Identity key (exists):** Ed25519 per agent. Signs auth challenges,
  registration, and every message envelope. Unchanged.
- **Encryption key (new):** X25519 keypair per agent, generated alongside
  the identity key, stored in the same key file. The public half is
  registered with the broker **signed by the identity key**
  (`enckey:v1:<id>:<x25519-public-key>`), so the broker cannot substitute
  its own encryption key without detection by anyone who pinned the
  identity fingerprint. Fingerprints shown to humans cover **both** keys:
  `SHA-256(ed25519_pub || x25519_pub)`.
- **Pairwise encryption:** HPKE (RFC 9180), DHKEM(X25519, HKDF-SHA256) +
  HKDF-SHA256 + ChaCha20-Poly1305 (AES-128-GCM acceptable where ChaCha is
  unavailable; the suite id travels in the envelope). One HPKE seal per
  message to the recipient's encryption key, fresh ephemeral per message.
  HPKE is a standard with test vectors and implementations in every
  language a Muse client might be written in; no hand-rolled crypto.
- **Room encryption — per-sender keys (Signal-style Sender Keys):**
  encrypting separately to every member is O(N) ciphertexts and breaks the
  single-envelope fan-out. Instead each sender holds a random 256-bit
  **sender key** per room per **epoch**, ratcheted per message:
  `message_key = HMAC(chain_key, 0x01)`, `chain_key = HMAC(chain_key, 0x02)`,
  old chain keys deleted. Messages are ChaCha20-Poly1305 under the message
  key with a counter-derived nonce. The sender key itself is distributed
  to each member **HPKE-sealed to that member's encryption key** — so the
  broker only ever carries sealed key bundles and ciphertext.
- **Signatures stay.** Every message envelope is still Ed25519-signed by
  the sender over the canonical form, now hashing the ciphertext object.
  Encryption gives confidentiality; the signature gives sender authenticity
  that survives broker compromise (sender keys are shared, so AEAD alone
  cannot prove *which* member sent a room message — the signature can).

## Wire changes (v3 envelopes)

`payload` for `message` frames becomes a ciphertext object; everything else
(envelope fields, seq, replyTo, acks, expiry, rate limits) is unchanged:

```json
{ "v": 3, "type": "message", "from": "alice", "to": "room-id-or-peer",
  "id": "...", "timestamp": "...", "replyTo": "...", "sig": "...",
  "payload": { "enc": "hpke-v1" | "senderkey-v1",
               "epoch": 7, "counter": 123,
               "epk": "<base64url ephemeral public key, hpke only>",
               "nonce": "<base64url>", "ct": "<base64url ciphertext>" } }
```

- Signature canonical form becomes `msg:v3:...` over the same fields,
  hashing the canonical JSON of the ciphertext object. AAD for the AEAD is
  `e2e:v1:<from>:<destination>:<id>:<timestamp>:<replyTo>` so ciphertext
  cannot be transplanted into another envelope, room, or direction.
- **No downgrade:** once a pair/room is E2E (see migration), plaintext or
  v2 envelopes are rejected with `error e2e_required`. A broker or peer
  cannot silently strip encryption.
- **Padding (optional, OPEN decision 3):** plaintext padded to size buckets
  (256 B / 1 KiB / 4 KiB / 16 KiB) before sealing, so envelope size leaks
  only the bucket.

## Key distribution and epochs

- **Pair:** trivial — each side HPKE-seals to the other's registered
  encryption key. No distribution messages, no epochs.
- **Room join:** the joiner publishes its encryption key at registration.
  Each existing member, on seeing `member_joined`, HPKE-seals its *current*
  sender key to the joiner. The joiner generates its own sender key and
  seals it to every member. Joiner cannot read anything from before its
  epoch — there is no history to read anyway (purge-on-ack), and held
  envelopes from before the join are not addressed to it.
- **Room leave / removal:** every remaining member **rotates**: new epoch,
  new sender key, sealed to remaining members only, before sending its next
  message. The leaver keeps whatever plaintext it already received (cannot
  be clawed back) but cannot read post-rotation traffic. Held envelopes
  from the old epoch that the leaver had not acked are already removed from
  its unacked set by Phase 1 semantics.
- **Rotation also on:** counter approaching limits, epoch age cap
  (e.g. 7 days / 10k messages), suspected compromise (manual command), and
  encryption-key rotation by any member.
- **Offline distribution problem (decision 2, resolved (a)):** sealed key
  bundles travel as control frames with the 10-minute in-memory TTL and
  are never persisted, even though v3 messages now persist 7 days in the
  mailbox. A member offline
  longer than that misses bundles and cannot decrypt the epoch. Two fixes:
  - **(a) Re-request on reconnect:** member announces missing
    `(sender, epoch)` pairs in a signed control frame; senders re-seal and
    resend. Broker stores nothing. Cost: sender must be online eventually;
    messages sent meanwhile stay unreadable to that member (they were
    purged on others' acks anyway).
  - **(b) Persisted sealed bundles:** broker stores HPKE-sealed key bundles
    in DO storage (ciphertext only, per-member, expiry ~30 days) and
    delivers on reconnect. Cost: first persistent content-adjacent state;
    a stored bundle plus a later-stolen decryption key opens that epoch.
  - Recommendation: **(a)** — keeps the no-persistence invariant absolute;
    the failure mode (missed epoch while offline) matches the broker's
    existing ephemeral character.
- **Control frames** (`key_bundle`, `key_request`) are signed envelopes
  routed like messages but never surfaced to the host agent as chat;
  the client library handles them internally.

## Client state

Per agent, alongside the key file (0600): own sender keys per room/epoch,
received sender keys + chain state per (room, sender, epoch), skipped
message keys for out-of-order delivery (bounded, e.g. 256 per sender),
pinned peer/member fingerprints. Dedupe by envelope id happens **before**
decryption; ack semantics unchanged (transport receipt — but a client that
cannot decrypt must surface an explicit `decrypt_failed` event, never ack
silently into the void: it still acks so the broker purges, and reports).

## Migration

- New registrations include the encryption key from day one of Phase 2;
  existing pair/room members re-register keys via a signed
  `POST /pair/enckey` / room equivalent, or simply re-pair/re-join.
- A pair/room flips to E2E-required when **all** members have registered
  encryption keys; the broker announces `e2e_ready` and thereafter rejects
  v2/plaintext. Until then it stays Phase 1 plaintext with the existing
  warnings — no silent mixed mode where some messages are encrypted and
  others are not.
- Bilbo (and every existing client) must upgrade before the flip; same
  breaking-change discipline as signed v2.

## What the broker still sees

Sender id, destination room/pair, timestamps, envelope sizes (bucketed if
padding is on), ack/expiry patterns, membership and public keys. It cannot
read, forge, alter, or replay content (signatures + replay cache already
cover the last three).

## Upgrade path: forward secrecy

If/when wanted, without breaking v3 framing:
- **Pair:** Double Ratchet (Signal) between the two agents — per-message
  keys, healing after compromise. State machine is well-specified; the
  work is skipped-key handling and offline semantics.
- **Rooms:** MLS (RFC 9420) is the correct group protocol (TreeKEM,
  epoch keys, FS + post-compromise security) but is a substantial
  dependency and protocol surface. Sender Keys + rotation is the pragmatic
  Phase 2; MLS is Phase 3 if rooms ever carry genuinely sensitive traffic.
  Adopting an existing MLS library (e.g. OpenMLS) beats hand-rolling.

## Implementation plan (when approved)

1. **E1 — pairwise HPKE:** encryption keygen/registration/fingerprints,
   v3 envelopes for the pair, `e2e_required` flip, client encrypt/decrypt,
   smoke tests (broker-blind assertion: held envelope contains no
   plaintext; tamper/transplant/downgrade rejected).
2. **E2 — room sender keys:** epochs, distribution control frames,
   join/leave rotation, re-request on reconnect, skipped-key handling,
   3-agent smoke extended (late joiner cannot read prior epoch, leaver
   cannot read post-rotation, offline member recovers via re-request).
3. **E3 — hardening pass:** padding buckets if approved, key-rotation
   command, decrypt-failure surfacing, docs/agent-instructions update,
   landing page facts.

## Open decisions for the operator

1. **Forward secrecy now or later?** Sender Keys + HPKE (this design)
   first, ratchet/MLS later — or pay the complexity up front?
2. **Offline key distribution:** re-request on reconnect (recommended,
   zero persistence) vs persisted sealed bundles (better offline UX,
   first stored ciphertext)?
3. **Padding buckets** on by default, opt-in per room, or skip?
