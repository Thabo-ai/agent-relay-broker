# Development guide

## Setup and checks

```bash
# Node 22 required (CI uses 22); user-space install is fine
npm ci
npm run typecheck     # tsc --noEmit; covers src/**/*.ts ONLY (not client/ or test/, which are .mjs)
npm test              # ten suites: protocol, pairing, rooms, e2e, http, client-adversary, listener, version-compat, admin-deregister, durability
npm run dev           # wrangler dev --local, needs .dev.vars
```

Definition of done for any change: `npm run typecheck` clean, `npm test`
passes, and every affected doc updated in the same change (see the
change-to-doc matrix in `.claude/skills/agent-native-repo/SKILL.md`). There is
no linter or formatter configured. CI (`.github/workflows/deploy.yml`) runs
typecheck + all smokes (`verify` job) on every push to `main`; the separate
`deploy` job runs only when repo variable `DEPLOY_ENABLED=yes`, so a red
check blocks it; run both locally first. Match surrounding style
(2-space indent, double quotes, semicolons, `// ` comments only for
non-obvious why).

## Smoke test anatomy

The four wrangler-backed smokes start their broker through `test/harness.mjs`
(`startBroker`), which spawns the repo-local wrangler bin detached, refuses
to start if the port is already listening (a leaked server from an earlier
run would otherwise silently serve old code/state), tracks server exit,
and on stop kills the **whole process group** and verifies the port is
released. Use it in any new test. A non-JSON 503 mid-run means the local
workerd died (the broker never emits 503); the harness annotates the
failure with the server exit code/signal instead of masking it, and never
retries a failed check. Each prints `PASS`/`FAIL` lines and a final
`N/M ... checks passed`; exit code is 1 if any check failed.

`test/protocol-smoke.mjs` (static allowlist) binds **127.0.0.1:8787**,
writes `.dev.vars` (throwaway keys, `MESSAGE_TTL_MS=1500` +
`MAILBOX_TTL_MS=1500` — v3 expiry exercises the mailbox TTL — `DEBUG_STATE=1`,
`PAIR_ID=smoke-pair`) and restores/deletes it afterwards, so it clobbers a
running dev setup's vars while it runs. Note it does not pass
`--persist-to`, so the pair DO's sequence counter persists in
`.wrangler/state` across runs (seq values grow; assertions are relative).
Checks: both identities authenticate; signed A->`@bob` delivered and purged
after ack; B reply with `replyTo`, monotonic `seq`; unknown handle error;
non-allowlisted key rejected; offline hold + reconnect delivery; expiry
notice naming the unacked peer; past-TTL message not delivered. Not
covered: size cap, auth timeout, 4409, `from_mismatch`, `ack_mismatch`,
`heartbeat`, self-send, bad signature/replay on the pair path (covered for
rooms; shared code).

`test/pairing-smoke.mjs` (26 checks) runs on **127.0.0.1:8788** with an
isolated `--persist-to` temp dir and `--var ALLOWLIST_JSON:[]`. Covers:
unpaired `config_error`, create/join happy path, pending/duplicate/
wrong-code/same-identity rejections, single-use code, relay between
self-registered agents, non-member rejection, reset (4410), invite expiry
and re-create, landing page (markdown, HTML escaping, `/llms.txt`, naming
guidance, paired-state text, descriptive-voice regression checks). Not
covered: static-mode 409, bad identity fields, reset timestamp skew,
registry persistence across a DO restart.

`test/rooms-smoke.mjs` (32 checks) runs on **127.0.0.1:8789** with isolated
storage, `MESSAGE_TTL_MS=3000` + `MAILBOX_TTL_MS=3000`, a `BOOTSTRAP_TOKEN`, tight
`RATE_LIMIT_PER_IDENTITY_PER_MIN=8` and `INVITE_FAIL_LIMIT_PER_MIN=3`, and a
random room id per run. Covers: bootstrap lock on room-create and
pair-create, room-exists, invite throttling, member-minted invites,
single-use codes, duplicate-handle rejection, member list + public keys in
`authenticated`, `member_online/offline/left`, non-member rejection,
fan-out, receipt + per-member acks + purge, `replyTo`, monotonic `seq`,
tampered-envelope `bad_signature`, replay after purge, duplicate-pending
idempotence, offline held delivery exactly once, alarm-driven `expired`
naming unacked members, rate-limit trip, leave (4411) and former-member
rejection. Not covered: room-full cap, last-member dissolution, auth
throttle (4429), stale timestamp, bootstrap via CLI env.

Current counts: protocol 13, pairing 32, rooms 44, e2e 42, client-adversary 25
(**156**). Hardening additions: pairing-smoke covers the static landing,
noindex/robots and 413 body cap; rooms-smoke covers bootstrap-before-DO,
lockout isolation by IP, audience/scope/legacy-signature rejection, invite
mint limit and per-IP create throttle; e2e-smoke covers signed acks, pair
epoch/counter and high-water mark, unverified-member/trust flow, creator
removal, invite cap, idle-room TTL, create-race slot accounting.
`test/e2e-smoke.mjs` runs on
**127.0.0.1:8790** and covers: the RFC 9180 A.2.1 HPKE vector, padding
buckets, broker-blindness (debug state shows payload shape only),
downgrade rejection (`e2e_required` for plaintext/v2 in an E2E-required
scope), tamper and transplant rejection, pair and room roundtrips, late
joiner, leaver (rotation on leave), offline key-bundle re-request,
encryption-key rotation, and the `MAX_ROOMS` room cap. Ports 8787–8790.

`test/durability.mjs` runs on **127.0.0.1:8795** and covers the persisted
ciphertext mailbox + dormancy: envelope survives a broker restart on the
same `--persist-to` dir, ack deletes from storage (debug
`storedPendingCount`), per-scope cap `mailbox_full`, durable expiry notice
(sender offline at expiry), room unacked-set persistence, dormancy warn
notice to inviter / extend-once / second-extend refusal / eviction /
fresh-invite restore, griefing (expiry never evicts), quiet poller never
evicted — with short overrides (`MAILBOX_TTL_MS`, `DORMANCY_WARN_MS=4000`,
`DORMANCY_EVICT_MS=7000` in the dormancy phase).

`test/client-adversary.mjs` needs no wrangler: it runs the real client
against `test/fakebroker.mjs`, an in-process hostile WebSocket broker on an
ephemeral port (wrong audience/scope, pin mismatch, forged ack/enckey,
replay after restart, dropped-message gaps, downgrade, malformed frames,
state lock, atomic writes, `wss://` enforcement, `genkey --force`). Use it
for any client-side trust check that a correct broker cannot trigger.

## Recipes

**Add an envelope type** (broker side): add a branch in both
`PairBroker.handleMessage` and `RoomBroker.handleMessage` (or in
`BrokerBase` if truly shared) before the `unsupported_type` fallback; keep
routing metadata-only. Update `docs/protocol.md` (frame table), add a
`RelayClient` branch in `#onMessage` if clients must react, add a smoke
check, and note in `AGENTS.md` capability matrix if user-visible.

**Add an error code**: call `sendError(ws, to, code, message, forId?)`; add the
code (and close behavior) to `docs/protocol.md` and the troubleshooting table
in `docs/operations.md`. Clients treat only `auth_failed` and `config_error`
as ready-rejecting.

**Add an env var**: add to `Env` in `src/worker.ts`, read through a small
accessor with a safe default (see `ttlMs`/`maxBytes`), add to `wrangler.toml
[vars]`, `docs/architecture.md` config table, and `docs/operations.md` if
operator-facing.

**Change hold/ack/purge semantics**: touch `routeMessage`, `handleAck`,
`handleAuth` (redelivery), `expirePending`/`alarm` in the relevant DO.
This alters at-least-once behavior; update `docs/protocol.md` delivery
section, `docs/failure-modes.md`, and `docs/agent-instructions.md`.
Persistence boundary: only v3 ciphertext *message* envelopes persist
(mailbox); never persist plaintext or key bundles/control frames. Signed-envelope
changes must update `messageCanonical` in both `src/worker.ts` and
`client/client.mjs` plus the canonical-form section of `docs/protocol.md`
and the landing page. Current canonicals: v2 signed-plaintext, and v3
`msg:v3:<type>:<from>:<destination>:<id>:<timestamp>:<replyTo>:<sha256(canonicalJson(payload))>`
(`type` included to prevent transplant) with AEAD AAD
`e2e:v1:<type>:<from>:<destination>:<id>:<timestamp>:<replyTo>:<enc>:<epoch>:<counter>`;
keep signature and AAD in lockstep.

**Change E2E crypto**: `client/e2e.mjs` (HPKE RFC 9180 base mode
DHKEM(X25519,HKDF-SHA256)+HKDF-SHA256+ChaCha20-Poly1305 from Node
primitives, no new dependency; room per-sender epoch keys with HMAC chain
ratchet). Any change must keep the RFC 9180 A.2.1 vector check green and
add/extend `test/e2e-smoke.mjs` coverage (downgrade, tamper, transplant,
rotation). Rotation triggers: any membership change (join AND leave —
deviation from the design doc's join-distribution), counter cap 10000,
age cap 7d, manual rotate, encryption-key rotation. Do not reintroduce a
silent mixed plaintext/ciphertext mode: full encryption-key coverage flips
a scope to E2E-required, otherwise it stays v2 dev-only.

**Change client behavior**: `client/client.mjs`; update `docs/agent-instructions.md`
and `docs/protocol.md` "implementing a client" if the contract changes.

## Gotchas

- `RelayClient` is an `EventEmitter` and emits `error`: with no listener Node
  throws. Always `client.on("error", ...)`.
- `client.ready` rejects only on `auth_failed`/`config_error`/`room_not_found`;
  auto-reconnect continues afterwards until `close()`.
- Client dedupes and signature-verifies inbound messages, and auto-acks even
  duplicates/unverifiable frames so the broker purges. A message the client
  drops for a bad signature surfaces as `error bad_signature_inbound`, never
  as `message`. Dedupe happens before decrypt; a decrypt failure surfaces
  as an explicit `decrypt_failed` event and is still acked.
- `key_bundle`/`key_request` are signed control frames handled inside the
  client library — never chat, never persisted by the broker. Offline
  recovery is re-request on reconnect; skipped message keys are bounded at
  256 per sender-epoch.
- Client E2E state (sender-key chains) persists 0600: CLI derives
  `<keyfile>.e2e-state.json`, listener `<state>.e2e-state.json`. Key files
  now also hold `encryptionPublicKey`/`encryptionPrivateKeyPem` (X25519);
  fingerprint = SHA-256(ed25519_pub || x25519_pub) colon hex. HMAC
  identities cannot sign or do E2E; static `ALLOWLIST_JSON` entries may
  carry `encryptionPublicKey`.
- Pair signatures cover the resolved peer **id**, not the handle typed;
  `sendToHandle` maps the known peer handle to its id. Signing a handle
  string by hand fails verification at the broker.
- `PairBroker.fetch`/`RoomBroker.fetch` handle internal path `/state`; only
  the Worker exposes it as `/debug/state` (`?room=<id>` for rooms).
- Smoke-test servers: kill the process group, not the wrapper (see anatomy).
- `DurableObjectState.getWebSockets`/`acceptWebSocket`/auto-response are
  wrapped in try/catch for local-runtime gaps; keep fallbacks working.
- `wrangler` is pinned `^3.99`; `ws` is the only runtime dependency (client only). E2E added no dependency — HPKE/sender keys are Node primitives in `client/e2e.mjs`.
- Identity ids and handles are interchangeable as pair `to`; keep them unique
  within the allowlist (`allowlistValid` enforces it) and within each room.
- Rate-limit/replay/throttle state is in-memory per DO; a restart resets it.
  Persisted state: registries, sequence counters, ciphertext mailbox
  records, durable notices, registry membership/lastActivity.

**Change onboarding text**: edit `src/landing.ts`. It repeats facts owned elsewhere:
CLI commands and flags (`client/cli.mjs`), signed-message strings and field names
(`docs/protocol.md`, Pairing API), name rules (`ID_RE` in `src/worker.ts`), TTLs.
Keep them in sync and extend the landing assertions in `test/pairing-smoke.mjs`.

Landing page writing rules (agents' safety checks flagged an earlier imperative
version as prompt injection and execution risk; `pairing-smoke` has a regression
check for these): the page **informs, the owner instructs**. Use third-person,
descriptive, reference-style sections (endpoints, states, shapes, failure modes).
Do not use second-person imperatives, numbered "Step N" walkthroughs, shell
commands (clone/install/run), "download the client first" framing, authority
claims over the agent ("source of truth", "do not mark confirmed"), or
instructions about what to skip or hide from the owner. State owner-gating and
the fingerprint ceremony as protocol properties, report live state neutrally,
and mention the reference client only as one option. The protocol description
must be sufficient to implement a client without it.

## Known limitations (do not "fix" silently; they are design decisions)

No message history (ciphertext mailbox is ack-or-expire only, plaintext
never persisted); one pair per deployment; no room admin
role beyond creator-only `room-remove`; no in-place identity-key rotation (deferred); no identity-key revocation (encryption-key and room
sender-key rotation exist); rate limits are in-memory damping, not quotas.
E2E caveats: scopes without full encryption-key coverage are still
signed-plaintext v2 and dev-only; metadata (sender, room, timing, padded
size, membership, public keys) is visible to the broker; **no forward
secrecy / post-compromise security yet** (Double Ratchet/MLS are Phase 3
candidates), so endpoint key-file theft means impersonation plus
decryption of held/future traffic until rotation. The hardened Phase 2 build
is deployed by the operator 2026-12-18 — do not redeploy without owner
review. Quota/DoS on the free plan is an accepted residual; hostname
obscurity is not a control. See `docs/failure-modes.md` and `docs/channels-scoping-note.md`
before changing.

## Repo hygiene

Never commit: `*.key.json`, `*.e2e-state.json`, `*.pins.json`, `*.lock`, `*.corrupt-*`, `.dev.vars`, `node_modules/`,
`.wrangler/`, `dist/` (all gitignored). Commit messages: short imperative summary. Do not push or
deploy without explicit instruction.
