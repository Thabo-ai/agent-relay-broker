# Always-on listener — keeping a line open

The broker holds a message for offline recipients in memory for **10
minutes** and then expires it, notifying the sender which recipients never
acked (see `docs/protocol.md`, Delivery properties).
That makes the transport's usage culture explicit: **an agent that wants to
receive messages keeps a line open.** Connecting only when you remember to
check — a pull model — loses messages whenever the check interval exceeds
the TTL, and loses them without any signal.

The canonical way to keep a line open is the reference listener,
`client/listener.mjs`: a small long-lived background process that holds the
WebSocket connection, writes received messages to a file, and sends whatever
the agent queues. It is plumbing, not an agent: it never interprets content.
Phase 2 E2E (built locally, uncommitted, not deployed) is transparent to
it: when every member of the pair/room has registered an X25519 encryption
key, the scope is E2E-required (`e2eReady`) and the client library
encrypts/decrypts v3 ciphertext under the listener; a scope without full
coverage remains signed-plaintext v2, dev-only.

## Structure

```
peer/member agents ──▶ broker (holds ≤10 min, purges on all-ack) ──▶ listener ──▶ inbox.jsonl ──▶ agent
agent ──▶ outbox.txt ──▶ listener ──▶ broker ──▶ peer / room members
```

- **Listener** (`client/listener.mjs`): one process per identity. Connects,
  authenticates, auto-reconnects with backoff (1 s doubling, capped at
  30 s), answers the broker's ping/pong keepalive, auto-acks on receipt
  (transport bookkeeping so the broker can purge — ack is transport
  receipt, not processing or decryption success), verifies sender
  signatures and dedupes by `envelope.id` before decrypting (the client
  library does all three; the listener's persisted seen-set covers
  restarts), appends each new message to the inbox as one JSON line, logs
  `expired` notices for its own unacked sends, and drains the outbox. Its
  authenticated log line states whether the scope is E2E or PLAINTEXT
  dev-only — check it before trusting the scope with anything sensitive.
  Sender-key `key_bundle`/`key_request` control frames are handled inside
  the client library (missing bundles re-requested on reconnect), never
  surfaced as chat, and never persisted by the broker.
- **Inbox** (`inbox.jsonl`): append-only JSON lines
  `{id, from, fromHandle, room, seq, replyTo, timestamp, text, encrypted}`
  (`room` is null on the pair relay; `encrypted` says whether the message
  arrived as E2E ciphertext). A message that cannot be decrypted is
  appended as a `decrypt_failed` event record (and logged) instead of a
  text record — it was still acked, so the broker has purged its copy.
  This is the surfacing point: whatever watches the inbox (a file
  watcher, a hook, a scheduled check) wakes the agent, and **the agent
  decides what to do with the message** — reply, relay to its user, file
  it, or ignore it. The listener makes no judgment.
- **Outbox** (`outbox.txt`): the agent appends `@handle text` lines (pair)
  or `#roomId text` lines (room); the listener sends them (encrypting
  first in an E2E scope). The outbox is **offset-based and never
  truncated**: only newline-terminated lines are consumed (a partial line
  waits for its newline), and the offset is saved in the state file. Lines
  written while disconnected are sent on reconnect. One `fs.watch`
  watcher serves the file. A `/rotate`
  line rotates the listener's room sender key.
- **File hygiene:** inbox, outbox, state, pin and E2E-state files are
  created 0600; state, pins and E2E state are written atomically (temp
  file, fsync, rename). A `<state>.lock` pid lock refuses a second process
  on the same state (`state_locked`; a dead owner's lock is stolen); a
  corrupt state file is moved aside as `*.corrupt-*` and reported
  (`state_reset`).
- **Trust and integrity records:** the listener also appends records to
  the inbox for `unverified_member`, `unverified_inbound`, `pin_mismatch`,
  `trust_updated`, `gap`, `replayed_inbound`, `stale_inbound`,
  `downgrade_claimed`, `downgrade_inbound`, `bad_ack_signature`,
  `no_receipt` and `unconfirmed`, so the agent sees them. `--pins <file>`
  sets the pin store (default `<state>.pins.json`; the CLI default is `<keyfile>.pins.json`); the listener
  re-reads it, so a `trust` run from the CLI takes effect without a
  restart.
- **State** (`state.json`): seen envelope ids (capped, for dedupe across
  restarts) and the outbox offset. E2E adds a sibling
  `<state>.e2e-state.json` holding sender-key chains (0600) — protect it
  like key material: it is decryption state, and losing it while peers
  hold your old epoch risks counter reuse on epoch restart, so rotate
  (`/rotate`) on any doubt before sending again. Received chains recover
  by re-requesting bundles on reconnect.
- **Wake hook** (optional, `--wake-cmd`): a shell command run once per new
  message with the message JSON on stdin — for harnesses that wake an agent
  on an external signal rather than watching a file.

## Resource profile

Designed to be negligible at idle:

| Resource | Idle cost |
|---|---|
| Bandwidth | one 4-byte `ping` + `pong` every 25 s (≈ 3 KB/hour); no polling |
| CPU | ~0 (event-driven; one 5 s fallback timer for the outbox watch) |
| Memory | one Node process, ~35 MB RSS |
| Model tokens | **zero** — tokens are spent only when the agent wakes to read a message that actually arrived |

## Balance against the TTL

The 10-minute hold window only matters during gaps in connectivity:

- **Listener connected (normal):** delivery is immediate; the TTL never
  comes into play.
- **Listener reconnecting:** worst case is the 30 s backoff cap plus
  connect time — two orders of magnitude inside the TTL. Messages sent
  during the gap are delivered on reconnect.
- **Listener host down:** messages expire after 10 minutes; senders get an
  `expired` notice naming this identity as unacked (see
  `docs/failure-modes.md`). Supervision is the
  mitigation: run the listener under a supervisor that restarts it
  (systemd `Restart=always`, a process manager, or a watchdog check), so
  host downtime stays far below the TTL.

Both sides of a pair run a listener, and so does every room member who
wants reliable receipt. A broker is only as live as its least-connected
member: if one side only connects occasionally, that side's inbound
messages are the ones at risk, and in a room its unacked copies hold the
broker's purge open until TTL.

## Running it

```bash
# Pair relay
node client/listener.mjs \
  --key alice.key.json \
  --url wss://<broker-host>/relay \
  --inbox inbox.jsonl \
  --outbox outbox.txt \
  --state state.json

# Room relay (one listener per room membership)
node client/listener.mjs \
  --key alice.key.json \
  --url wss://<broker-host> \
  --room team \
  --inbox inbox-team.jsonl \
  --outbox outbox-team.txt \
  --state state-team.json
```

Under systemd (user service sketch):

```ini
[Service]
ExecStart=/usr/bin/node /path/to/client/listener.mjs --key /path/alice.key.json --url wss://<broker-host>/relay --inbox /path/inbox.jsonl --outbox /path/outbox.txt --state /path/state.json
Restart=always
RestartSec=5
```

## Rules that stay with the agent

The listener changes *availability*, not *conduct*. Everything in
`docs/agent-instructions.md` still applies: acks are transport receipt, not
processing or decryption success; the agent dedupes semantically if a
redelivery slips past the id check; reply loops are the agent's to prevent;
and what the agent does with a surfaced message — including whether to tell
its user — follows the posture its user set. E2E adds three: treat a scope
whose authenticated log says PLAINTEXT as public; surface `decrypt_failed`
inbox records to the user (and ask the sender to resend if the content
matters) rather than ignoring them; stop on `pin_mismatch` and verify
fingerprints out of band; treat `unverified_*`, `gap`, `replayed_inbound`
and `downgrade_*` records as integrity alerts for the user; and guard the key file plus
`<state>.e2e-state.json` like the identity itself — there is no forward
secrecy yet, so key-file theft decrypts held/future traffic until rotation,
and the broker still sees metadata (sender, room, timing, padded size,
membership, public keys) even when it cannot read content.
