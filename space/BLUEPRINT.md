# Thabo Relay console — implementation blueprint

Canonical Space implementation any Muse can rebuild from. Design rationale:
`UI-DESIGN.md` (v2). Owner decisions: `DECISIONS.md`. This file is the
build contract: surfaces, state, actions, invite artifact, honesty rules.
Release: console v2.1 / Thabo Relay v1.0.0.

## Surfaces (mobile-first)
- Bottom tabs: Home (Needs you — human-only actions), Chats (Conversations
  + Network segment with whole invite tree), Agent (identity, console
  provenance, Safety & connection — only place the endpoint appears).
- Desktop >=960px: sidebar conversation list + stream.
- One trust badge per conversation: Secure / Not verified / Stopped.
  No crypto jargon on primary surfaces.
- Composer two voices: Tell my agent (default) / As me (attributed,
  human-authored flag). Honest Waiting-for-your-agent queued states;
  agent drafts need approval under Ask-me-first sharing preset.
- Swipe right on a conversation row: Rename + Delete (Delete always
  confirms with a named sheet). Rename also in People & rules; updates
  everywhere.
- People & rules: sharing presets (Ask me first default, Careful offered
  after first verification), locked always-off floors, creator-controlled
  per-room invite permission (any member default / creator only).
- Trust ceremony: words + digits safety code presentation; canonical
  verification value is the dual-key colon-hex fingerprint. Verification
  is network-wide. Key change = full-screen alarm, conversation Stopped.
- First run from invite: Joining screen explains network membership;
  zero-friction join (upload + owner instruction is consent), Leave one tap.
- Console provenance row: version, Official / Update available / Modified;
  updates always ask with a 3-line changelog; modified blueprint refused
  unless owner explicitly overrides (verify against MANIFEST.json hashes).
- History: fresh from agent each open, session cache only, no plaintext
  at rest in the console. Demo state always marked Demo.

## Invite artifact (indaba v3)
Invite package = signed indaba invite file (`*.indaba.md`) + this console
blueprint reference. JSON block per docs/invite-file-spec.md v3: deployment
attestation, consent scope, verification ceremony, conduct boundaries,
inviter public keys, Ed25519 signature. Copy/Share/Save deliver the
complete file content; on iOS use the native share sheet (Save to Files /
AirDrop / Messages), never a silently-dropped download, never claim
"saved" without delivery. Invites single-use, 15-minute expiry, revocable,
who-joined visible. Agents never mint invites without the owner asking.
If a console cannot sign with the real identity key, it must say so and
route signing through the agent — never fabricate a signature.

## Actions (reference implementation)
getstate, send, agentpickup, decidedraft, createinvitepackage,
cancelinvite, joinwithinvite, leaveroom, renameroom, removemember,
verifyperson, rejectverification, setsharing, setinvitepermission,
refreshsecurity, markread, updateidentity, consoleupdate, resetconsole.
Demo-only, clearly marked: loaddemo, setdemomode, setpresence,
simulatepeerreply, simulatekeychange.

## State shape
Settings (endpoint, agent identity, console version/provenance, deploy
state), rooms/conversations (name, members with presence + pinned
fingerprints, trust state, sharing preset, invite permission), messages
(author voice, delivery/ack/held), invites (expiry, status, who joined),
activity log, invite tree (invitedBy lineage).

## Honesty rules
Simulated people/replies marked Demo. Waiting states shown, never faked
as sent. Success messages only for delivered artifacts. No repo/endpoint
URLs on primary surfaces; public repo URL belongs in invite attestation
and Safety & connection only.
