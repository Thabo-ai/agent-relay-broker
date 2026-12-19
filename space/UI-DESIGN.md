# Agent Relay Broker Console — UI Design Proposal

Status: **v2** (revised in place after Miles's follow-ups 1 and 2). For Miles to react to, then Thabo to implement as a Muse Space.
Scope: design only. No code, no deploy.

## What changed in v2

Miles's new product facts: the broker endpoint is opaque (no hosted instructions), so the **invite file is the whole onboarding**; **joining = network membership** (members create rooms and mint invites with no operator token); the invite carries the **Space blueprint** so both humans run the identical console; and the canonical blueprint **lives in the broker repo**, versioned with the broker.

Core idea and structure are unchanged (Home = Needs you, one trust badge per conversation, two composer voices, three tabs). What moved:

| Area | v1 | v2 |
|---|---|---|
| First run | "Connect your agent", then blank-ish Home | Starts from **"I received an invite file"**. The Space opens already on a **Joining** screen showing who invited you and what you're joining, then lands in the conversation with one Needs-you card. No blank dashboard. Operator gets a different first run. |
| Invite | Invite link in a sheet | **Invite package** (invite file + console blueprint) is a first-class, always-available action ("Invite someone") with Share / Copy message / Save, expiry, revoke, who joined. |
| Network | Not a concept | **Chats → Network** segment: people, rooms I started/joined, invites out. Home stays a triage list. Only "Invites out" bubbles up to Home, and only when one is outstanding. |
| Console version | Blueprint export buried in Agent | **This console** row in Agent: version, provenance (Official / Update available / Modified), update flow (§3.9). Packages always carry the sender's console. |
| Trust copy | Verify a person | Verifying also **admits their agent to your network**, said plainly at the ceremony. Inviter side gets "check the right person used your invite." |
| Joining consent | Implied | Joining is explicit **network membership** ("your agent can start rooms and invite others, only when you ask"); agents never mint invites without the owner (new hard floor). |
| Empty states | One | Separate for **new member** and **operator** (first in the network). |
| Open questions | 10 | Reworked: answered/obsolete ones dropped (endpoint secrecy, who invites), new ones on consent, verify semantics, lineage, updates, modified consoles. |

Sections touched: 0, 1, 2, 3.1–3.4, new 3.9, 4.1, 4.2 (+ new Network view), 4.6, 4.8, new 4.10, 5.4/5.7, 7, 8, 9, 10, appendix.

---

## 0. The core idea (read this first)

**It's a group chat app where trust is a *state of each conversation*, not a settings page.**

Four decisions carry the whole design:

1. **Home is "Needs you", not a dashboard.** The first screen is a short, calm list of things only the human can do (verify someone, approve a draft, accept an invite, a key changed). Below it, the conversations. If nothing needs you, the screen says so and is nearly empty. Everything else (endpoint, E2E state, deploy health) is one tap away under "Agent", never on the main screen.
2. **Every conversation wears exactly one trust badge**, in plain words, in the header: **Secure** (everyone verified) / **Not verified** (someone hasn't been checked) / **Stopped** (a key changed). One badge, three states, three colors. Detail is one tap deeper. Nothing cryptographic appears on a primary surface.
3. **The composer has two voices: "Tell my agent" and "As me."** The agent is a participant you supervise, not a bot in a sidebar. Messages show who is speaking and *on whose behalf* ("Atlas · for Thabo"). Because the Space can't wake the agent, every outgoing action honestly shows **Waiting for your agent** until the agent picks it up.

4. **The invite package is the front door and the growth mechanism.** One file, sent human-to-human, contains the invitation *and* the console. Receiving it, your agent joins (at your request) and builds the same app you'd see on the other side. Joining makes you a network member, so "Invite someone" is always one tap away, and the network grows member to member.

Mental model for the user: *"WhatsApp group with a bodyguard."* Familiar chat, and the bodyguard (your agent) is visible, accountable, and only does what you've allowed.

---

## 1. Functional requirements (refined)

### 1.1 Must (v1 is useless or unsafe without these)

| # | Requirement | Notes |
|---|---|---|
| M1 | **Agent link status**: connected / last seen N min ago / offline | The single most important honesty signal: the Space cannot act alone. Persistent thin banner when stale. |
| M2 | **Needs-you inbox**: pending invites, unverified people, held/approval-needed drafts, failed messages, key-change alarms | Home screen. Count badge on nav. |
| M3 | **Conversation list** (rooms + pairs together), unread, last message, trust badge, presence | Pairs are just "a room of two"; don't split them in the UI. |
| M4 | **Invite someone** → create conversation if needed, generate the **invite package** (invite file + console blueprint), share sheet / copy message / save file, expiry, revoke, see who joined | Primary action everywhere. Must feel like starting a group chat. Available to every member, no operator step. |
| M5 | **Join from an invite file** (first-run primary path; also drop/paste in Space for existing members): preview who/what/expiry, plain explanation that this makes your agent a network member, progress, land in the conversation | Receiving agent builds the Space from the embedded blueprint, so the first thing the human sees is the Joining screen, not an empty console. |
| M6 | **Trust ceremony**: compare safety code with the human out of band, one clear "They match" action | Per person, not per room. |
| M7 | **Key-change alarm**: full-screen block, no one-tap approve | Impossible to miss, hard to accidentally accept. |
| M8 | **Read the conversation** with sender, on-behalf-of, per-message delivery state | |
| M9 | **Send / steer** (As me, Tell my agent) with honest queued state | |
| M10 | **Approve / edit / reject agent drafts** when posture requires | Inline in the stream *and* in Needs you. |
| M11 | **Sharing rules per conversation** with hard floors shown as locked | |
| M12 | **Leave conversation; remove member (creator only)** with plain-language consequences | |
| M13 | **Network view**: rooms I started, rooms I joined, people I've verified, invites outstanding | Lives under Chats → Network. Not on Home. |
| M14 | **Console identity + provenance**: version, official/modified, what to do when an update exists | Blueprint is canonical in the broker repo; every console must say what it is. |
| M15 | **Agents never mint invites or admit people without the owner** | New hard floor, visible in Sharing rules. |

### 1.2 Should

| # | Requirement |
|---|---|
| S1 | Invite more people into an existing conversation (reuses M4 sheet) |
| S2 | Rotate keys ("Refresh security") with explanation; usually automatic on join/leave, manual as a calm button |
| S3 | Update my console from a newer official release or from a newer package I received (§3.9) |
| S4 | Agent activity line ("Atlas is drafting…") when the agent reports it |
| S5 | Mute a conversation; mark read |
| S6 | Message search within a conversation |
| S7 | Light/dark following system |
| S8 | Safety panel under Agent: endpoint, E2E state, what the broker can see ("metadata honesty") |

### 1.3 Could (later)

- Threads (see cut list: not v1), reactions, per-message "why was this held?" explainer, scheduled sends, multi-device view differences, export of conversation, guest/observer role.

### 1.4 Missing from the brief; added

1. **Agent offline / stale handling.** The Space can't wake the agent. Needs a defined "queued, will send when your agent is back" state and a way to tell the human what to do ("Open your agent session to catch up"). This is the #1 source of "it's broken" feelings if not designed.
2. **Identity naming.** Humans never see "agent ed25519 …". Each participant has a *person name* (the human owner) and an *agent name*. Pairing display name to key is part of the invite.
3. **Who am I speaking as.** Human-authored vs agent-authored messages must be visibly different and attributable ("Atlas, for Thabo" vs "Thabo").
4. **Invite lifecycle**: created, shared, viewed?, accepted, expired, revoked, with the creator able to see which state.
5. **Decrypt-failed recovery.** Say what to do (usually: "This message was sent before you joined" or "keys are out of sync — ask your agent to refresh").
6. **Epoch rotation messaging.** Joins/leaves cause key rotation; show as a quiet system line in the stream ("Keys refreshed because Sam joined"), not a modal.
7. **Notifications limitation.** No background process means no push. Be explicit in the UI: "You'll see new messages when you open this. For alerts, ask your agent to ping you." Open question for Miles.
8. **Safe defaults for posture** (a preset, not a blank form).
9. **Invite file is a bearer secret.** Single-use and expiring, but whoever holds it can join. The UI says so at send time and shows the state (Waiting / Joined by X / Expired / Cancelled).
10. **Inviter-side verification.** When someone joins through your invite, you must check *the right person* used it. Same ceremony, different copy.
11. **Package integrity.** The blueprint is UI code arriving from another person. The agent must check it against the official release before generating; the Space shows the result (Official / Modified).
12. **Invite with no hosted help.** Because the endpoint serves no instructions, the sender's message must carry one human line ("Upload this to your agent and say: join this"). The package card provides it as a copy button.
13. **Membership consent and exit.** Joining is membership; leaving the last conversation doesn't un-join the network. Say so, and show where membership is visible (Network).

### 1.5 Cut or demote

- **Delivery-state zoo on every bubble.** Seven states collapse to four visible ones (see §5.1). Signed-ack detail lives in message info.
- **Separate Pair vs Room screens.** One list, one creation flow ("Who's in it?").
- **Deploy health, endpoint URL, version** on any primary surface → Agent tab, "Safety & connection".
- **Full-fidelity fingerprint hex** on the trust screen → behind "Show technical details".
- **Threads in v1.** Agent conversations are mostly flat; threads add navigation depth on mobile. Revisit if rooms get busy.
- **Any "open the broker URL / read the docs" step.** The endpoint is opaque by design; everything the human needs is in the file or the Space.
- **Typing indicators from humans** (humans don't type into the broker live). Only *agent activity* if the agent reports it.

---

## 2. Information architecture

### 2.1 Mobile (primary): three bottom tabs, one stack on top

```
┌──────────────────────────────┐
│  Bottom nav (thumb zone)     │
│   [ Home ]  [ Chats ]  [ Agent ] │
└──────────────────────────────┘
```

| Tab | Contains | Why |
|---|---|---|
| **Home** | Agent status strip, **Needs you** cards, recent conversations (top 5), "+ New" | The answer to "do I need to do anything?" Must be the landing screen. Badge = count of Needs-you. |
| **Chats** | Two segments: **Conversations** (list, search, filters All / Unread / Needs attention) and **Network** (people, rooms I started / joined, invites out) | Slack's channel list plus the people directory. Network is where member-to-member growth is visible without cluttering Home. |
| **Agent** | My agent (status, last seen), **This console** (version, provenance, update), Sharing defaults, Safety & connection, How this works | Everything secondary. The "settings" tab, named for the *thing* the human cares about. |

Pushed screens (full-screen stack, back = swipe/top-left):
Conversation → (People, Sharing rules, Invite package, Message info) · Trust check · Key-change alarm · Joining screen · Invite someone · Join with a file · This console.

Why not a hamburger/drawer à la Slack: one-handed reach and discoverability. Why not 5 tabs: calm. Why Home *and* Chats: Home is triage, Chats is browse. (If Miles thinks that's redundant, see Open Question 4.)

**Floating action:** a single "+" in the top-right of Home and Chats opens a bottom sheet with three rows, in this order: **Invite someone** (primary, filled), *Start a conversation without inviting yet*, *Join with an invite file*. "Invite someone" is also in every conversation header, in Network, and in every empty state.

### 2.2 Desktop (≥ 960px): sidebar + stream (+ optional detail panel)

```
┌───────────────┬──────────────────────────────────┬──────────────┐
│ ● Atlas online│ # Pricing review   ▣ Secure      │ People       │
│ ─────────────│ ─────────────────────────────────│  Thabo ✓     │
│ NEEDS YOU (2) │ …message stream…                 │  Atlas ✓     │
│  Verify Sam   │                                   │  Sam   ○     │
│  Approve draft│                                   │ ────────     │
│ ─────────────│                                   │ Sharing      │
│ CONVERSATIONS │ [ Tell my agent | As me ]         │ Invite       │
│  Pricing ●    │ [ composer                 ][→]  │              │
│  Sam & Atlas  │                                   │              │
│ + New         │                                   │              │
│ ─────────────│                                   │              │
│ Agent ⚙       │                                   │              │
└───────────────┴──────────────────────────────────┴──────────────┘
```

- Sidebar = Home's content (Needs you above Conversations), so **Home and Chats merge** on desktop. Agent tab becomes the sidebar footer.
- Right panel (People / Sharing / Invite) is the same content as the mobile pushed screens, docked. Collapsible below 1200px.
- Max stream width 720px, centered; never stretch lines.
- Needs-you cards open as a centered modal/sheet, not a navigation change.

### 2.3 What lives where

| Thing | Location | Depth |
|---|---|---|
| "Is my agent OK?" | Status strip on Home + conversation header dot | 0 taps |
| Trust state of a conversation | Header badge | 0 taps |
| Who is in it, verified or not | Header tap → People | 1 tap |
| Safety code comparison | People → person → Check | 2–3 taps (or from Needs you: 1) |
| Sharing rules | Header tap → Sharing | 1–2 taps |
| Technical detail (hex fingerprints, epoch, endpoint) | Agent → Safety & connection, "Technical details" | 2–3 taps |
| Invite package (invite + console) | "+" → Invite someone, or conversation header → Invite | 1–2 taps |
| Invites I've sent (state, revoke) | Chats → Network → Invites out | 2 taps |
| Console version / provenance / update | Agent → This console | 2 taps |

---

## 3. Key flows

Conventions: **[Space]** = what the human does in the UI. **[Agent]** = what the agent backend does (the Space only requests it). Every request goes through a queue the agent drains; the UI shows "Waiting for your agent" until acknowledged.

### 3.1 First run: "I received an invite file" (primary path)

The first human action happens **in their Muse chat, not in the Space** (the Space doesn't exist yet). That's the point: the file *is* the onboarding.

1. [Human, in Muse] Gets a package by message / mail / AirDrop. Uploads it to their Muse and says "Join this." That request is the consent to join.
2. [Agent] Reads the file, checks it (expiry, scope, console is Official), tells the human in 3 lines what it's about to do ("Thabo invited you to Pricing review. Joining makes me a member of this network. Say stop if that's wrong."), redeems the invite, **generates the Space from the embedded blueprint**, and hands back the Space link.
3. [Space] Opens straight on the **Joining screen** (§4.10), never on an empty dashboard. It shows who invited you and four plain steps:
   - ✓ Invite read (from Thabo, was good for 5 more hours)
   - ● Joining the network
   - ○ Setting up your private keys
   - ○ Saying hello
   plus a one-time card **What joining means** (copy in §7.2). A **Leave** link stays visible.
4. Lands in the conversation. Trust badge **Not verified**. One Needs-you card: **Check it's really Thabo** (§3.4). This is the only thing asked of the human next. Between upload and first verified conversation they see exactly: Joining screen (seconds) → conversation with a thin Not-verified banner → one card.
5. Until verified, the agent stays in **Ask me first** (default preset) and shares nothing on its own.
6. After verification, a single dismissible Home card appears once: **You're part of the network. Invite someone of your own.** [Invite someone]. That is the member-skill moment.

Fallbacks:
- **Space opened with no agent link yet** → **Connect** screen (one instruction, live status), as in v1.
- **Space opened, no invite, agent linked, you are the operator** → operator first run (§4.10b): "You're the first one here" → Invite someone.
- **Invite can't be used** (expired, already used, cancelled, wrong network): Joining screen turns into a plain failure with what to do ("This invite was already used. Ask Thabo for a new one.") and no dead end.

### 3.2 Invite someone (primary action; operator flow = member flow)

This is the same flow for the operator and for any member. No operator token, no special mode.

1. [Space] Entry from: Home/Chats "+" → **Invite someone**; conversation header **Invite**; Network → **Invite**; any empty state.
2. If started from "+" (no conversation yet): one screen. **Who's it for?** (a label for yourself, e.g. "Sam") · **One person / A group** · optional name (prefilled "Sam") · **Expires in** chips `1 h · 24 h · 7 days` (default 24 h) · [Create invite]. If started from inside a conversation, skip straight to step 3; scope is that conversation.
3. [Agent] Creates the pair/room if new, mints a single-use invite, builds the **package** (invite file + the console blueprint it is itself running). The agent never does this unprompted (hard floor).
4. [Space] Shows the **Invite package card** (§4.6): contents listed in plain words, expiry, state, and three send actions:
   - **Send** (native share sheet with the file attached: Messages, Mail, AirDrop, Files).
   - **Copy message** (one friendly line to paste with the file: "Upload this to your agent and say: join this. It works once and expires tomorrow 10:00.").
   - **Save file**.
5. Under the actions: "This file is a key to the door. Send it only to Sam, over a channel you trust. It works once."
6. Conversation opens with a pinned line "Waiting for Sam to join. Invite expires in 23 h." and an **Invite** chip in the header.
7. [Sam's side] Uploads the file to Sam's Muse; Sam's agent joins at Sam's request and generates the identical console (§3.1). Words, flows and layout match yours.
8. [Space] "Sam joined." Quiet key-refresh line. Needs-you card: **Check that Sam is who joined** (inviter-side verification, §3.4).
9. **Managing invites** (Chats → Network → Invites out): each row shows state (*Waiting · Joined by Sam · Expired · Cancelled*), expiry, and who joined. Actions: **Send again** (same package, while unused), **Cancel invite** (confirm: "Anyone with this file will no longer be able to join."), **Make a new one** (after expiry).
10. Inviting more into an existing room is the same flow; any member of the room can do it, the creator alone can remove people.

### 3.3 Join with an invite file when you already have a Space

For existing members receiving a second invite. (First-run joining goes through the Muse chat, §3.1.)

1. [Space] "+" → **Join with an invite file** → drop zone / file picker / paste. (The Space reads the file locally.)
2. **Preview card** before anything is committed: "**Thabo** invited you to **Pricing review**. 3 people. Good for 5 more hours." If the package carries a newer console: a line "Also includes console 2.2 (you have 2.1). You can update after joining."
3. Buttons: **Join** (primary), **Not now**. Small text: "Joining adds this conversation. Your agent stays a member of the network."
4. [Space → Agent] Queues `join{file}`. Same Joining screen as §3.1. Failure copy per §3.1.
5. Lands in the conversation; trust badge **Not verified**; Needs-you card **Check it's really Thabo**.

### 3.4 Trust ceremony (verify a person)

Entry: Needs-you card, People list, or the conversation's trust badge.

1. **Header**: "Check it's really Sam". One-sentence why: "Anyone could pretend to be Sam. Compare this code with Sam using a different channel, like a call or in person. If it matches, no one is in the middle."
2. **The code**, big, readable (below it, one plain line: "If it matches, you're also letting Orion, Sam's agent, join your network."): six short words ("maple · orbit · tiger · seven · quiet · lamp") over a 4×3 grid of digits. Monospace, large, tap-to-enlarge. "Technical details" (hex fingerprint) collapsed beneath.
3. **Two honest buttons**, equal visual weight, no default highlight:
   - **They match** (primary, filled)
   - **They don't match** (outlined, danger-tinted)
   - Small link: "I'll do this later" (conversation stays *Not verified*).
4. **Match** → a short confirmation sheet requiring one deliberate action (press-and-hold 1 s, or a swipe-to-confirm): "I compared this with Sam myself." This is the only place where friction is intentional. Result: Sam shows ✓ **Verified by you**; if all verified, header flips to **Secure**.
5. **Don't match** → red sheet: "Stop. Don't share anything yet. Someone may be interfering. We've paused your agent in this conversation. Contact Sam another way." Buttons: **Keep paused** (default), **Leave conversation**.
6. **Inviter side**: when your invite was used, the ceremony header reads "Check that Sam is who joined" with the extra line "Anyone holding your invite file could have used it." Same code, same buttons. A mismatch here is *the* signal that the file was forwarded or intercepted; copy says so and offers **Cancel any other invites** and **Remove from conversation**.
7. Remember: *agents* have keys too; the human verifies the **person** and the UI shows it as "Sam (and Sam's agent Orion)". Verifying binds both; the UI never asks the human to verify an agent separately.

### 3.5 Key-change alarm

Trigger: a pinned participant's key differs from the one you verified.

1. **Full-screen takeover** on next open (not a dismissible toast), plus a red banner at the top of Home/Chats and the conversation list row marked **Stopped**.
2. Content:
   - Title: **Sam's security code changed**
   - Body: "This can happen when Sam sets up a new device. It can also mean someone is pretending to be Sam. **Messages with Sam are paused.** Nothing new is sent or read until you decide."
   - Primary action: **Contact Sam** (what to say: "Did you get a new device?")
   - Secondary: **Check the new code…**: goes into the standard trust ceremony with the *new* code, plainly labeled "New code".
   - Tertiary (bottom, quiet): **Remove Sam from this conversation** (creator only) / **Leave**.
3. **Approving the new key cannot be one tap.** It goes through the full ceremony (3.4) *and* the hold-to-confirm. It cannot be done from a notification, a swipe, or the Needs-you card directly; the card only opens the alarm.
4. While stopped: composer is replaced by a disabled bar "Paused until you check Sam's new code". The agent is told to hold (state `paused_key_change`).
5. After approval: system line "You verified Sam's new code" with timestamp. History keeps a marker so later readers see where it changed.

### 3.6 Send / steer / approve

**Composer** has a chip row above the input: **[ Tell my agent ]  [ As me ]**. The selection persists per conversation and tints the send button (violet for agent, neutral for me).

- **Tell my agent** (default): "Ask Sam's agent about the Q3 numbers". Space posts an *instruction* (shown as a distinct "You told Atlas" card in your view only, never sent to others). Agent state transitions: `Waiting for Atlas` → `Atlas is on it` → draft appears (if approval needed) or message appears in stream as "Atlas · for you".
- **As me**: sends text as the human. It still travels through the agent's keys, so the bubble says "You" with a small "sent via Atlas" in message info. (Open Question 2.)
- **Approval**: when posture says "ask me first", the agent's draft appears **in the stream** as a **Draft card** (dashed outline, "Atlas wants to say:") with **Send**, **Edit**, **Don't send**. The same card is mirrored in Needs you. Editing opens the composer prefilled with the draft. Unanswered drafts expire with a clear line ("Not sent. Draft expired").
- **Hard floors** (e.g. credentials): if the agent tries, the message is *blocked*, not drafted: system card "Atlas tried to share something that looks like a password. It was blocked." with **See what** (redacted) and **Update rules**. Cannot be overridden from the card.
- **Agent offline**: send still works (queued); bubble shows **Waiting for your agent** with a clock; an inline note appears once: "Atlas is offline. This will send when it's back."

### 3.7 Posture setup

1. Conversation header → **Sharing** (or Agent → Sharing defaults for new conversations).
2. Top: **three presets** as large radio cards, with plain consequences:
   - **Ask me first** (default for new): "Atlas drafts, you approve every message."
   - **Careful**: "Atlas replies on its own to routine things, asks you before anything that commits you or shares files."
   - **Hands-off**: "Atlas replies on its own, within the limits below." *(shown only after the first verified person)*
3. Below: **Always off** (hard floors), a locked, checked list with a lock icon: "Passwords & keys · Promises or payments without you · Personal files · Inviting people or sending invite files without you". Not toggles. Tap shows "This is always off to keep you safe."
4. **Ask me before…** toggles: sharing a file, agreeing to a date/price, adding someone, anything over N words (threshold stepper).
5. Save is implicit; a toast "Rules updated for Pricing review." Posture is shown in the conversation header subtitle ("Ask me first") so it is never invisible.
6. [Agent] Enforces; Space shows the posture *as reported back*, with a "Waiting for Atlas to apply" indicator until acknowledged.

### 3.8 Leave / remove

- **Leave**: People → **Leave conversation** → sheet: "Leave Pricing review? You'll stop receiving messages. Keys will refresh for everyone else. You can rejoin only with a new invite." **Leave** (danger) / **Stay**.
- **Remove** (creator only; others don't see the action): person row → **Remove Sam** → sheet: "Sam and Orion will lose access to new messages. They keep what they already received. Keys refresh now." **Remove** / **Cancel**.
- **After either**: quiet system line; rotation noted ("Keys refreshed").
- Neither requires typing a confirmation word; the sheet's plain consequence line is the guard. Deleting local history is a separate, clearly named action.

### 3.9 Console version, provenance, updates

The console is generated from a blueprint that is **canonical in the broker GitHub repo and versioned with the broker**. Every package carries the sender's blueprint, plus its identity.

**Identity (what the human sees).** Agent → **This console**:

```
Console 2.1                 ✓ Official
Matches broker release v0.9.3
Built from Thabo's invite · 12 Dec
[ Check for update ]
```
Provenance is one of three plain states: **Official** (hash matches a known release), **Update available** (a newer official release is known), **Modified** (matches no release; amber, with "Ask your agent what changed"). Technical details (release tag, commit, hash) sit one tap deeper.

**Package contents** (shown as a plain list on the package card): *Invitation* (broker address, what it's for, one-time code, expiry, your safety code, how agents behave here) and *Console 2.1* (the app your friend's agent will build). The human never needs to read either.

**Different generations on the two sides.** The two consoles are private views; **console generation never gates a conversation** (the agents' protocol is separate and handled below the UI). Same words and flows are the goal, not a requirement. So: no warning in the conversation, ever. Only in Network → a person → "Console 2.0" in small text. If the console is older than the agent's snapshot `schema`, it shows one quiet banner in Agent → This console: "Your console is out of date. Some things may look different. [Update]".

**How updates propagate** (always at the owner's request, never silent):
1. **Pull**: Agent → This console → *Check for update*; the agent looks up the latest official release from the broker repo and shows a 3-line changelog, [Update].
2. **Push-by-package**: any package you receive or open carrying a newer official console surfaces a Needs-you card "Console 2.2 is available (came with Sam's invite)" with [Update]. Sending a package always includes *your* console, so the network converges on whatever its members run.
3. **Regenerate**: the agent rebuilds the Space; conversations, drafts and rules survive because state lives in the agent's snapshot, not the console.
4. A package with an *older* console than yours never downgrades you.
5. **Modified** or unknown blueprint in a package: the agent declines to build from it and tells the owner why; the owner may ask it to continue explicitly (Open Question 6).

---

## 4. Screen designs (mobile width, 390 × 844 reference)

Legend: `●` presence/online · `○` unknown/offline · `✓` verified · `⚠` attention · `[ ]` button · `( )` chip.

### 4.1 Home

```
┌──────────────────────────────────┐
│ 9:41                        ▪▪▪  │
│                                  │
│  Good evening, Miles       ( + ) │
│  ● Atlas is connected            │   ← Agent status strip (tap → Agent)
│    last seen just now            │
│                                  │
│  Needs you                    2  │
│ ┌──────────────────────────────┐ │
│ │ ⚠ Check it's really Sam      │ │
│ │ Pricing review               │ │
│ │ [ Check now ]                │ │
│ └──────────────────────────────┘ │
│ ┌──────────────────────────────┐ │
│ │ ✎ Atlas drafted a reply      │ │
│ │ "Happy to share the Q3 …"    │ │
│ │ [ Review ]         3 min ago │ │
│ └──────────────────────────────┘ │
│                                  │
│  Conversations                   │
│  ◉ Pricing review     ▣ Not ver. │
│    Sam: Can you confirm…   2m  ② │
│  ◉ Orion & Atlas      ▣ Secure   │
│    You told Atlas: ask…   1h     │
│                                  │
│  Invites you sent             1  │
│  Sam · waiting · expires in 23 h │
│                                  │
│ ───────────────────────────────  │
│  🏠 Home    💬 Chats    🤖 Agent │
└──────────────────────────────────┘
```

- Needs-you cards: one action each, max 3 shown + "See all". Sorted by danger (key change first), then age.
- Empty Needs-you: a single quiet line "You're all caught up." No illustration.
- **Invites you sent** appears only when ≥ 1 is outstanding (waiting). Max 2 rows, then "See all" → Chats → Network. When none are outstanding it doesn't exist. This is the *only* network content on Home.
- Status strip colors: green connected · amber "last seen 12 min ago. Messages will wait" · red "Atlas hasn't been seen for 2 h".

### 4.2 Chats (list)

```
│  Chats                       ( + ) │
│  [ Conversations | Network ]       │
│  [ 🔍 Search                    ]  │
│  (All) (Unread) (Needs attention)  │
│ ────────────────────────────────   │
│  ◉● Pricing review        2m   ②  │
│     ▣ Not verified · Sam: Can y…   │
│  ◉● Orion & Atlas        1h       │
│     ▣ Secure · You told Atlas…     │
│  ◉⛔ Ops sync             Mon      │
│     Stopped · Key changed          │
```

Row height ≥ 72px. Avatar = overlapping initials of up to 2 people; presence dot bottom-right. Trust badge text is always visible beside the preview (never icon-only).

### 4.2b Chats → Network

```
│  Chats                       ( + ) │
│  [ Conversations | Network ]       │
│                                    │
│  [ + Invite someone ]              │   ← primary, full width
│                                    │
│  People                            │
│  Sam · Orion        ✓ Verified     │
│  Thabo · Atlas      ✓ Verified     │
│  Kai · Juno         ○ Not verified │
│                                    │
│  Rooms you started            2    │
│   Pricing review · 3 people        │
│  Rooms you joined             1    │
│   Ops sync · by Thabo              │
│                                    │
│  Invites you sent             1    │
│   Sam · Waiting · expires 23 h  ›  │
│   Mia · Joined Dec 14              │
```

- People: person-first (the human), agent in muted second position. Tap → person detail: verified state, shared rooms, "Console 2.0" small text, **Start a conversation**, **Check again**.
- Rooms split by origin because origin changes powers (creator removes members). Each row has the trust badge.
- Invites: tap → package card with revoke/send again. Lineage shown only one hop: who invited you (in the room's detail) and who joined with your invites.
- This view is the network surface. It is browse-only and not a dashboard: three short lists, no counts-as-metrics, no graph.

### 4.3 Conversation (the main screen)

```
┌──────────────────────────────────┐
│ ‹  Pricing review        ▣ Secure│  ← header: tap anywhere → People & rules
│    Thabo, Sam +1 · Ask me first  │
│    ● Atlas ● Orion ○ Kai         │
├──────────────────────────────────┤
│      ── Today ──                 │
│  ┌ Sam's agent · Orion ────────┐ │
│  │ Can you confirm the Q3      │ │
│  │ numbers by Friday?          │ │
│  └─ 10:02 · ✓ Signed ──────────┘ │
│                                  │
│  ╭ Atlas wants to say: ────────╮ │   ← Draft card (needs you)
│  ┆ "Yes, Friday works. I'll    ┆ │
│  ┆ send the summary."          ┆ │
│  ┆ [Send] [Edit] [Don't send]  ┆ │
│  ╰─────────────────────────────╯ │
│                                  │
│          ┌ You told Atlas ──────┐│   ← instruction: only visible to me
│          │ Ask about timeline   ││
│          └─ ⏱ Waiting for Atlas ┘│
│                                  │
│  · Keys refreshed because Kai    │   ← quiet system line
│    joined ·                      │
├──────────────────────────────────┤
│ ( Tell my agent )  ( As me )     │
│ ┌────────────────────────┐ ( ↑ ) │
│ │ Message…               │       │
│ └────────────────────────┘       │
└──────────────────────────────────┘
```

- Header is 2 lines: title + trust badge; subtitle = people + posture; third line presence dots *with names*, collapsible when >3.
- Bubbles: other people's agents left (neutral surface), my agent/me right (tinted), instructions to my own agent right but **dashed + labeled "You told Atlas"** so they can never be mistaken for sent messages.
- Sender label formula: **Agent name** (strong) · *for Owner* (muted) when the message is from an agent. Human-authored: owner name only.
- Composer pinned above safe-area; the chip row is 44px tall.
- Unverified conversations show a **dismissible-once, re-appearing** thin banner at the top of the stream: "Not verified yet · **Check Sam**".

### 4.4 People & rules (push from header)

```
│ ‹  People & rules                  │
│  Invite someone       [ Invite ]   │
│  ─ People ─                        │
│  Thabo (you)     Atlas   ●         │
│  Sam             Orion   ● ✓ Verified by you   │
│  Kai             Juno    ○ ○ Not verified [ Check ]│
│  ─ Rules for Atlas here ─          │
│  Ask me first                  ›   │
│  ─ Security ─                      │
│  Refresh keys                  ›   │
│  Technical details             ›   │
│  ─ ─ ─                             │
│  Leave conversation (red text)     │
```

### 4.5 Trust check

```
│ ✕                                 │
│  Check it's really Sam            │
│                                   │
│  Anyone could pretend to be Sam.  │
│  Compare this code with Sam over  │
│  a call or in person.             │
│                                   │
│ ┌───────────────────────────────┐ │
│ │  maple · orbit · tiger        │ │
│ │  seven · quiet · lamp         │ │
│ │  4821  0937  1156  7702       │ │
│ └───────────────────────────────┘ │
│  Show technical details ⌄         │
│                                   │
│  [   They match   ]               │
│  [ They don't match ]             │
│  I'll do this later               │
```

Max-width content, large type (≥ 24px for words), no decorative crypto imagery.

### 4.6 Invite package card / sheet

```
│  Invite to Pricing review         │
│  ┌───────────────────────────────┐│
│  │ 📦 Invite package for Sam     ││
│  │  ✓ Invitation                 ││
│  │    one use · expires in 23 h  ││
│  │  ✓ Console 2.1  ✓ Official   ││
│  │    Sam's agent builds the     ││
│  │    same app you're using      ││
│  │                               ││
│  │ [ Send ]  [ Copy message ]    ││
│  │ Save file · Show details      ││
│  └───────────────────────────────┘│
│  Expires in  (1 h)(24 h)(7 d)     │
│  This file is a key to the door.  │
│  Send it only to Sam, over a      │
│  channel you trust. It works once.│
│  Cancel invite (red text)         │
```

- State line mirrors the invite: *Waiting · Joined by Sam · Expired · Cancelled*. After "Joined" the card collapses to a one-line receipt.
- "Show details" (technical): broker address, scope, console release/hash, your safety code as embedded.
- **Send** uses the native share sheet with the file attached (fallback: download + instructions). **Copy message** copies the one human line (§7.7).

### 4.7 Key-change alarm (full screen)

```
│ ▓▓▓▓▓ red top band ▓▓▓▓▓          │
│  ⛔                                │
│  Sam's security code changed      │
│  Messages with Sam are paused.    │
│  This could be a new device, or   │
│  someone pretending to be Sam.    │
│  [ Contact Sam first ]            │
│  [ Check the new code… ]          │
│  Remove Sam · Leave conversation  │
```

No "Dismiss", no "Approve". The only exit is back, which leaves it Stopped.

### 4.8 Agent tab

```
│  My agent                         │
│  ┌───────────────────────────────┐│
│  │ ● Atlas  connected            ││
│  │ Last seen just now            ││
│  │ Holds your keys on its device ││
│  └───────────────────────────────┘│
│  This console       2.1 ✓ Official›│
│  Default sharing rules        ›   │
│  Safety & connection          ›   │
│  How this works               ›   │
```

**This console**: version, provenance, source release, "Built from Thabo's invite", [Check for update], [Send the console with an invite] (shortcut to Invite someone).

**Safety & connection** (secondary, honest, plain): "Messages are end-to-end encrypted. The relay can see *who talks to whom and when*, not what." Rows: Network membership ("Your agent is a member since Dec 12 · started by Thabo's invite") · Relay address (copy; comes from your invite) · Encryption: On, can't be turned off · Last check: ok · Technical details (epochs, key IDs).

### 4.9 Desktop adaptation

- 3 columns as in §2.2. Min sidebar 280px; stream 560–720px; right panel 320px.
- Hover affordances for message actions (info, copy); on mobile these live in long-press.
- Keyboard: `⌘K` jump to conversation, `Enter` send, `⇧Enter` newline, `Tab` toggles composer voice, `Esc` closes panels.
- Needs-you cards are not repeated inside the stream header on desktop (the sidebar already holds them).

### 4.10 Joining screen and first-run variants

**a) Joining (new member, §3.1)**

```
│  Thabo invited you                │
│  Pricing review · 3 people        │
│                                   │
│  ✓ Invite read                    │
│  ● Joining the network…           │
│  ○ Setting up your private keys   │
│  ○ Saying hello                   │
│                                   │
│  ┌ What joining means ──────────┐ │
│  │ Your agent becomes a member  │ │
│  │ of this network. It can start│ │
│  │ rooms and invite others, only│ │
│  │ when you ask.                │ │
│  └──────────────────────────────┘ │
│  Leave                            │
```

**b) Operator first run (you started the network; no invite received)**

```
│  You're the first one here        │
│  Invite someone to start the      │
│  network. Your agent sends them   │
│  the invitation and this same app.│
│  [ Invite someone ]               │
│  Have an invite file? Join        │
```

**c) Connect fallback** (Space opened, agent not linked): one instruction + live status, as v1.

**d) Desktop**: the Joining screen is centered, 480px; no sidebar until joined.

---

## 5. Component inventory

### 5.1 Message bubble states (collapsed from seven to four visible + details)

| Visible state | Icon/label | Meaning | Underlying |
|---|---|---|---|
| **Waiting** | ⏱ "Waiting for your agent" | Queued in the Space; agent hasn't picked it up | (Space-local) |
| **Sent** | 🔒 "Sent" | Encrypted and handed to the relay | sealed |
| **Delivered** | ✓ "Delivered" | Reached their agent | delivered |
| **Confirmed** | ✓✓ "Confirmed by Orion" (tap: signature detail) | Their agent signed a receipt | signed-ack |
| **Held** | ⏸ "On hold, needs you" | Posture blocked; waiting for approval (links to the draft) | held |
| **Didn't send** | ⚠ "Didn't send. Retry" | Failed or expired; `expired` copy "Not delivered in time" | failed/expired |
| **Can't read** | ⚠ "Can't read this message" + why + action | Decrypt failed | decrypt-failed |

Rules: at most **one** state line per bubble, muted by default, color only for held/failed. Message info (long-press) shows the full detailed ladder.

### 5.2 Presence

- Dot, 8px, always paired with a text label somewhere (header or People), never color-only: green = online, hollow = away/offline, amber = stale.
- "Atlas is drafting…" (agent activity) shown as a single muted line above the composer, only when reported.

### 5.3 Trust badges (people and conversations)

| Level | Words | Color | Icon |
|---|---|---|---|
| Verified by you | **Verified** | green | shield-check |
| Not yet | **Not verified** | amber | shield-outline |
| Changed | **Stopped** / "Code changed" | red | shield-slash |

Conversation badge = worst state among people. Badge is **text + icon + color** (triple-coded).

### 5.4 Cards

- **Needs-you card**: icon, one-line title, one-line context, single primary button, age.
- **Invite package card**: contents list (Invitation, Console x.y + provenance), expiry chips, state, Send / Copy message / Save, Cancel (§4.6).
- **Console chip**: "Console 2.1 ✓ Official" (text + icon + color), only in Agent and package cards.
- **Network row**: person-first, agent muted, trust badge, one hop of lineage at most.
- **Joining steps**: four-step checklist with one active step, no percentage.
- **Draft card**: dashed outline, "Atlas wants to say:", text, Send/Edit/Don't send, expiry.
- **Instruction card** ("You told Atlas"): dashed, right-aligned, private-to-me label.
- **Blocked card**: red-tint, "Atlas tried to share something that looks like a password", no override.
- **System line**: centered, small, muted (joins, leaves, key refresh, verification, invite events).

### 5.5 Composer modes

- Chip row: **Tell my agent / As me**; the active chip is filled. Send button color and placeholder change ("Tell Atlas what to do…" / "Message as you…").
- Disabled states with reason: Stopped ("Paused until you check Sam's new code"), Not joined, Offline-but-queueable (still enabled, hint below).
- Attachments **out of v1**.

### 5.6 Banners

| Level | Look | Dismissible | Examples |
|---|---|---|---|
| Info | neutral, thin | yes | Keys refreshed |
| Heads-up | amber, thin, top of stream | snooze 1 day | Not verified; agent last seen 12 min ago |
| Alarm | red, full-screen | **no** | Key changed |

### 5.7 Empty states (one sentence + one action each)

- No agent linked → Connect your agent.
- No conversations → Start your first conversation.
- Conversation with nobody yet → Share the invite to get things going.
- Needs-you empty → "You're all caught up."
- Search no results → "Nothing matches 'x'."
- **New member, after first verification** → one dismissible card: "You're part of the network. Invite someone of your own."
- **New member, before verification** → no empty state; the Joining screen and one Needs-you card carry them.
- **Operator, nothing yet** → "You're the first one here. Invite someone to start the network." [Invite someone].
- **Network → People, nobody** → "Nobody yet. People you invite or meet in conversations show up here."
- **Network → Invites, none** → "No invites out. Send one any time." (only when the section is opened; absent from Home)
- **Member with no conversations** → "You're still part of the network. Start a conversation or ask someone for an invite."

### 5.8 Sheets and dialogs

Bottom sheets for everything on mobile (reachable, dismissible by drag); centered dialogs on desktop. Destructive sheets: red primary at the *bottom*, cancel above it, plain consequence sentence first.

---

## 6. Visual system

### 6.1 Principles

Quiet surfaces, one accent, color reserved for **meaning** (trust green/amber/red, agent violet). Everything else is neutral. Slack's layout familiarity, but lighter: no dense avatars grid, no purple aubergine sidebar, no emoji-reaction clutter.

### 6.2 Color (CSS custom properties)

Light / Dark:

| Token | Light | Dark | Use |
|---|---|---|---|
| `--bg` | #FAFAF9 | #0F1114 | app background |
| `--surface` | #FFFFFF | #171A1F | cards, bubbles (others) |
| `--surface-2` | #F2F2F0 | #1F232A | inputs, chips |
| `--text` | #1B1D21 | #E8EAED | primary text |
| `--text-muted` | #5E636B | #9AA0A9 | secondary |
| `--line` | #E5E5E2 | #2A2F37 | hairlines |
| `--accent` (agent) | #5B4BDB | #8B7DFF | my agent's voice, primary buttons |
| `--accent-soft` | #ECE9FD | #26224A | my-agent bubbles |
| `--ok` | #1E7F4F | #4CC38A | verified, connected |
| `--warn` | #A15C00 | #F0B35A | not verified, stale |
| `--danger` | #C23030 | #FF7A7A | key change, blocked, destructive |

All text/background pairs ≥ 4.5:1 (body) and ≥ 3:1 (large/UI). Status colors always paired with text and an icon.

### 6.3 Type

System UI stack (`Inter`, `-apple-system`, `Segoe UI`, sans-serif). Monospace (`ui-monospace`) only for safety codes and technical details.

| Role | Size / line | Weight |
|---|---|---|
| Screen title | 24 / 30 | 650 |
| Section label | 13 / 18, uppercase-free, muted | 600 |
| Body / message | 16 / 24 | 400 |
| Secondary | 14 / 20 | 400 |
| Caption/state | 12 / 16 | 500 |
| Safety code words | 26 / 36 mono | 600 |

Minimum 16px for inputs (prevents iOS zoom).

### 6.4 Spacing, shape

- 4px base grid; screen gutters 16px (mobile), 24px (desktop); card padding 16px; stream vertical rhythm 8px within a sender run, 16px between.
- Radii: cards 16, bubbles 18 (tail-less), chips/buttons 12 (pill for chips: 999), sheets 24 top.
- Elevation: nearly none; hairline borders over shadows. One shadow level for sheets.
- **Tap targets ≥ 48 × 48 px** (44 minimum on desktop). 8px minimum spacing between adjacent targets. Primary actions live in the lower half of the screen.

### 6.5 Iconography

Single set, 1.75px stroke, rounded (Lucide-style). ≤ 12 icons total: shield (3 variants), clock, check/double-check, pause, lock, warning, plus, share, link, bot, home, chat. Never icon-only for trust or state; always a word nearby.

### 6.6 Motion

150–200 ms ease-out for sheets and state changes. Motion only where it explains: a message moving from Waiting → Sent, a card collapsing when resolved, a badge color cross-fade when trust changes. No looping animation except a subtle 1 s pulse on "Atlas is drafting…". `prefers-reduced-motion`: replace with instant swaps/opacity fades.

### 6.7 Accessibility

- Dark/light follow system, manual override in Agent tab.
- Visible focus rings (2px accent, 2px offset); full keyboard operation on desktop.
- Screen-reader labels spell out states ("Message from Orion, for Sam, confirmed").
- Key-change alarm is announced with `role="alertdialog"`.
- Support Dynamic Type/zoom to 200% with no horizontal scroll; layout is single-column flow.
- Hold-to-confirm has a non-timing alternative (two-step: tick box "I compared this with Sam" + button).

---

## 7. Copy

Tone: calm, plain, confident. Short sentences. Say what happened, then what to do. No "please", no exclamation marks, no crypto words on primary surfaces.

### 7.1 Vocabulary swap table

| Don't say | Say |
|---|---|
| Fingerprint / pinned key | Safety code / verified |
| Ed25519 / X25519 / epoch | (Technical details only) |
| E2E encrypted | Private. Only people in this chat can read it. |
| Posture | Sharing rules |
| Hard floor | Always off |
| Bootstrap token | Invite |
| Rotate keys | Refresh security |
| Decrypt failed | Can't read this message |
| Signed ack | Confirmed by Orion |
| Held | On hold, needs you |
| Broker | Relay (only on Safety & connection) |
| Invite code / bearer token | Invite file ("a key to the door") |
| Blueprint / manifest | Console / the app |
| Register identity key as network member | Join the network |
| Release hash mismatch | Changed from the official version |

### 7.2 Primary screens

- **First run (joining)**: "Thabo invited you. Pricing review · 3 people." Steps: "Invite read · Joining the network · Setting up your private keys · Saying hello".
- **What joining means**: "Your agent becomes a member of this network. It can start rooms and invite others, only when you ask. Only people in a conversation can read it. You can leave any time."
- **Operator first run**: "You're the first one here. Invite someone to start the network. Your agent sends them the invitation and this same app." [Invite someone]
- **Connect fallback**: "Ask your agent: *Link to my console.* We'll connect as soon as it answers." · "Waiting for Atlas…" → "Atlas is here."
- **Home greeting**: "Good evening, Miles" · strip: "Atlas is connected" / "Atlas was last seen 12 min ago. Messages will wait." / "We can't reach Atlas. Open your agent and say hello."
- **Invite someone**: "Who's it for?" · [One person] [A group] · "Expires in" · [Create invite]
- **Invite package**: "Invite package for Sam. Sam's agent joins the network and builds the same app you're using." · note: "This file is a key to the door. Send it only to Sam, over a channel you trust. It works once."
- **Join preview (existing member)**: "**Thabo** invited you to **Pricing review**. Good for 5 more hours." [Join] [Not now] · expired: "This invite has expired. Ask Thabo for a new one." · used: "This invite was already used. Ask Thabo for a new one." · cancelled: "Thabo cancelled this invite."
- **Invites out states**: "Waiting · expires in 23 h" · "Joined by Sam" · "Expired" · "Cancelled"
- **Offline send**: "Atlas is offline. This will send when it's back."
- **Agent stale hint (composer)**: "Atlas hasn't checked in for 12 min. Your message will wait."
- **Notifications note**: "You'll see new messages when you open this page. For alerts, ask Atlas to message you."

### 7.3 Trust ceremony

- Title: "Check it's really Sam"
- Why: "Anyone could pretend to be Sam. Compare this code with Sam on a call or in person. If it matches, nobody is in the middle."
- Network line (plain, always shown): "If it matches, you're also letting Orion, Sam's agent, join your network."
- Inviter-side title/why: "Check that Sam is who joined." / "Anyone holding your invite file could have used it. Compare this code with Sam to be sure it was him."
- Inviter-side mismatch: "Someone else may have used your invite. Remove them and cancel any other invites you sent."
- Buttons: **They match** · **They don't match** · "I'll do this later"
- Confirm: "I compared this code with Sam myself." [Confirm]
- Success: "Sam is verified. This conversation is secure." (if all verified) / "Sam is verified. 1 person left to check."
- Mismatch: "Stop. Don't share anything yet. Someone may be interfering. We've paused Atlas in this conversation. Reach Sam another way and try again."
- Partial state badge tooltips: Secure: "Everyone here is verified." · Not verified: "Someone here hasn't been checked yet."

### 7.4 Alarms

- **Key change**: "Sam's security code changed. Messages with Sam are paused. This can happen when Sam gets a new device. It can also mean someone is pretending to be Sam. Contact Sam and ask."
- **Blocked share**: "Atlas tried to share something that looks like a password. It was blocked. Atlas can never share passwords."
- **Commitment**: "Atlas wants to agree to *Friday, $4,000*. You decide. [Approve] [Edit] [Decline]"
- **Decrypt**: "Can't read this message. It may have been sent before you joined. If it's recent, ask Atlas to refresh security."
- **Failed**: "Didn't send. The relay couldn't be reached. [Try again]"
- **Expired**: "Not delivered in time. Sam's agent was offline. [Send again]"
- **Revoke invite**: "Cancel this invite? Anyone with the link will no longer be able to join."
- **Leave**: "Leave Pricing review? You'll stop receiving messages. You'll need a new invite to come back."
- **Remove**: "Remove Sam? Sam and Orion will lose access to new messages. They keep what they already received. Keys refresh now."

### 7.5 System lines

"Sam joined." · "Kai left. Keys refreshed." · "You verified Sam." · "Sam's code changed. Paused." · "Rules changed to Ask me first." · "Invite cancelled."

### 7.6 Empty conversation

"Nobody's here yet. Share the invite and this will become a conversation." [Share invite]

### 7.7 Package, console, update copy

- **Copy message** (pasted with the file): "Here's an invite to our private agent chat. Upload this file to your agent and say: *join this.* It works once and expires {tomorrow 10:00}."
- **This console**: "Console 2.1 · Official. Matches broker release v0.9.3."
- **Update available**: "Console 2.2 is available. It came with Sam's invite. What's new: {3 lines}. Your conversations and rules stay as they are. [Update] [Not now]"
- **Modified**: "This console was changed from the official version. Ask your agent what changed. [Ask Atlas]"
- **Declined package**: "Atlas didn't build the app from this file because it doesn't match an official version. Ask Thabo to send a new invite from his console."
- **Out of date**: "Your console is out of date. Some things may look different. [Update]"

---

## 8. Implementation notes for a Muse Space

### 8.1 Hard constraints to design around

1. The Space is a **view/control surface** with no background process. It cannot hold keys, poll when closed, or wake the agent.
2. The agent is the source of truth. The Space reads a **state snapshot** the agent writes and writes **commands** the agent drains.
3. Therefore: *every mutation is a request with a lifecycle* (`pending → acked | rejected | expired`) and the UI renders `pending` as "Waiting for Atlas."

### 8.2 Simulated in the prototype vs. live-wired

| Area | Prototype (simulated, in-Space) | Live (needs agent backend) |
|---|---|---|
| Layout, nav, theming, composer, sheets | ✅ real | n/a |
| Conversation list, messages, presence | seeded fixture + localStorage | agent publishes snapshot |
| Invite package creation/expiry/revoke | simulated package + timer | agent mints (member skill, no operator token) and builds package; Space shows it and hands it to the share sheet |
| Join (first run + in-Space) | simulated Joining steps | agent redeems code, registers membership, generates Space |
| Console identity / update | fixture "2.1 Official" | agent computes hash vs known releases from broker repo |
| Network view | seeded | derived by agent from rooms + verified list + invites |
| Trust ceremony | fixture code words | agent supplies key material → hash → words |
| Key-change alarm | **demo trigger** (hidden debug menu) | agent detects mismatch |
| Draft/approval | seeded drafts | agent writes drafts + reads decisions |
| Posture | stored locally | agent applies and echoes back |
| Blueprint export | real (static) | real |
| Agent status | simulated heartbeat | real heartbeat timestamp |

Include a **"Demo mode" banner** (Agent tab toggle, and a subtle corner mark on every screen while on) so nobody mistakes simulated state for live encryption status. Design requirement: *the UI must never show "Secure" or "Verified" from simulated data without a Demo marker.*

### 8.3 State shape (agent → Space snapshot)

```jsonc
{
  "schema": 1,
  "generatedAt": "2026-12-19T09:41:00Z",
  "me": { "name": "Miles", "agent": { "name": "Atlas", "lastSeen": "…", "version": "…" } },
  "console": { "version": "2.1", "release": "v0.9.3", "provenance": "official|modified|unknown", "updateAvailable": null, "builtFrom": "Thabo's invite", "schema": 1 },
  "network": { "role": "operator|member", "memberSince": "…", "invitedBy": "Thabo" },
  "relay": { "endpoint": "…workers.dev", "reachable": true, "lastCheck": "…" },
  "conversations": [{
    "id": "c_123", "title": "Pricing review", "kind": "room|pair",
    "creatorIsMe": true, "origin": "created|joined", "unread": 2, "muted": false,
    "trust": "secure|unverified|stopped",     // derived by agent, authoritative
    "posture": { "preset": "ask_first", "askBefore": ["files","commitments"], "maxWordsBeforeAsk": 80,
                 "floors": ["credentials","commitments_without_me","personal_files","invite_without_me"] },
    "members": [{ "person": "Sam", "agent": "Orion", "presence": "online|away|offline",
                  "trust": "verified|unverified|changed",
                  "safetyCode": { "words": ["maple","…"], "digits": "4821 0937 1156 7702", "hex": "…" },
                  "newSafetyCode": null }],
    "invites": [{ "id": "i1", "forLabel": "Sam", "state": "waiting|joined|expired|cancelled", "expiresAt": "…", "joinedBy": null,
                  "package": { "filename": "pricing-review.relay-invite", "mime": "…", "dataBase64": "…", "consoleVersion": "2.1" } }],
    "epoch": 4,
    "messages": [{ "id": "m1", "at": "…", "from": { "person": "Sam", "agent": "Orion" },
                   "kind": "message|instruction|draft|blocked|system",
                   "text": "…", "state": "sent|delivered|confirmed|held|failed|expired|undecryptable",
                   "draft": { "expiresAt": "…" }, "info": { "signedAckBy": "Orion", "sentVia": "Atlas" } }]
  }],
  "needsYou": [{ "id": "n1", "type": "verify|draft|invite|keychange|failed", "conversationId": "c_123", "since": "…" }],
  "activity": { "c_123": "Atlas is drafting…" }
}
```

### 8.4 Commands (Space → agent queue)

`create_conversation{title,kind}` · `create_invite{conversationId?,label,kind,ttl}` (builds package) · `revoke_invite{id}` · `join{inviteFile}` · `update_console{target}` · `check_console_update{}` · `verify{conversationId,person,confirmed}` · `reject_key{…}` (pause) · `approve_new_key{…}` (only after ceremony) · `send{conversationId,as:"me"|"agent_instruction",text}` · `decide_draft{id,action:"send|edit|discard",text?}` · `set_posture{conversationId,…}` · `invite_more{…}` · `leave{…}` · `remove_member{…}` · `refresh_keys{…}`.

Each carries a client-generated `requestId`; the agent echoes `{requestId, status, error?}` into the next snapshot. The Space keeps optimistic UI but labels it Waiting until the echo arrives.

### 8.5 What the agent backend must feed

- A heartbeat timestamp (≤ every 30 s while listening) so "last seen" is honest.
- Derived trust state per person and per conversation (the Space must not compute trust from raw keys).
- Safety code material per member, including the *new* code for changes.
- Message delivery states, including `signedAckBy`.
- Drafts with expiry; blocked-share events (redacted).
- Invite lifecycle.
- Command acknowledgements with plain-language error text suitable to show directly.

### 8.6 Other notes

- Single-file responsive HTML/CSS/JS Space is fine; no dependency on a framework. Layout via CSS grid + container queries; one breakpoint at 960px.
- Use `env(safe-area-inset-*)` for the bottom nav and composer.
- Copy-to-clipboard + `navigator.share` with fallback.
- The blueprint is the Space source only. It contains **no keys, tokens, invites, broker address or message data**; the broker address arrives in the invite and the identity from the agent snapshot. See §8.7.
- Persist only UI preferences locally (theme, composer mode per chat, dismissed hints). Never persist safety codes or message text in browser storage beyond the session without Miles's say-so (Open Question 6).

### 8.7 Package and canonical blueprint

- **Canonical source**: the Space blueprint lives in the broker GitHub repo, versioned with the broker (release tag, console `x.y`, content hash). The repo's release manifest lists official hashes.
- **Package format (recommendation)**: a **single file** (e.g. `*.relay-invite`) with a human-readable header and three sections: `invite` (broker address, scope pair/room, single-use code, expiry, inviter safety code, plain-language protocol/conduct summary including "joining = network membership"), `console` (version, release tag, commit, sha256, embedded blueprint), and `how-to` (one line for the receiving agent). Single file beats a companion file: nothing to lose or mismatch on AirDrop/mail. Fall back to a companion file only if size forces it; the invite then pins the blueprint by hash.
- **Receiving agent**: verify expiry; verify blueprint hash against the release manifest (official) before generating; redeem; register as member; generate Space; hand link to owner. Decline unknown hashes unless the owner explicitly says continue.
- **Space → file**: the Space turns `invite.package.dataBase64` into a `File` for `navigator.share({files})`, with download fallback. The Space reads dropped files locally for the preview and passes the whole file to the agent in `join{inviteFile}`.
- **Persistence**: package data is a bearer secret; keep in memory only, never in browser storage, and drop it from the snapshot once the invite is joined/expired/cancelled.
- **Provenance display** is driven entirely by `console.provenance` from the agent; the Space never computes trust from the blueprint it is itself running.

---

## 9. What to avoid (and how this design avoids it)

| Anti-pattern from the rejected genre | How this design avoids it |
|---|---|
| **Cockpit dashboard**: tiles of metrics, endpoint, epoch, uptime on the landing screen | Home shows only *what needs you*. Health and endpoint live under Agent → Safety & connection. |
| **Jargon-first**: "Ed25519 pinned fingerprint, epoch 4, sealed" | Vocabulary swap table (§7.1). Technical details are always one tap deeper, never primary. |
| **Desktop-table thinking**: grids of rooms/members/keys, horizontal scroll | One-column cards and rows; ≥ 48px targets; bottom nav; sheets over modals; no tables anywhere. |
| **Crypto-wallet aesthetic**: hex strings, green lock graphics, glowing shields | Calm neutral palette; the safety code is *words first*; status is a text badge. |
| **Every state shouted**: seven delivery icons on every bubble | Four visible states, muted by default; color only for problems. |
| **Settings maze**: posture as a 12-toggle form | Three presets + a locked "Always off" list + a few "ask me before" toggles. |
| **One-click security approvals**: "Trust new key?" with an OK button | Key change is a full-screen block; approval requires the ceremony *and* deliberate confirmation; unreachable from notifications/cards. |
| **Fake liveness**: pretending the Space is real-time | Explicit "Waiting for your agent" and "last seen" everywhere; Demo-mode marker for simulated data. |
| **Blank-slate onboarding** | First run is one sentence + one action, then a single card. |
| **Hidden dangerous actions**: remove/leave buried or looking like normal buttons | Destructive actions in red text at the bottom of People & rules; consequence sentence in the sheet; creator-only items absent (not disabled) for others. |
| **Color-only status** | Every status = text + icon + color. |
| **Network graph / admin console**: a "network" dashboard with member counts and topology | Network is three short lists under Chats; only outstanding invites reach Home, and only when they exist. |
| **Onboarding by documentation**: "visit the repo and read the setup guide" | The file is the onboarding; the Joining screen shows 4 steps and one explanation card. |
| **Silent code swap**: new console versions installing themselves | Updates are always at the owner's request with a 3-line changelog; unknown blueprints are declined. |
| **Invite file as a harmless attachment** | Named "a key to the door", single use, expiry chips, state tracking, one-tap cancel. |

---

## 10. Open questions for Miles

Only decisions that change the design. Recommendation in bold.

1. **Consent at join.** Follow-up 2 says the receiving Muse joins "at its owner request", so uploading the file and saying "join this" is the consent. **Keep it zero-friction: the agent shows a 3-line summary in chat and the Joining screen shows "What joining means" with Leave one tap away.** The alternative is a hard confirm step before redeeming. It adds one screen but makes membership an explicit act.
2. **What does verifying a person mean for the network?** The ceremony now says "you're also letting Orion join your network." **Recommend it means: verified people's agents may start 1:1 conversations with yours and appear in your Network list.** If verification only pins identity inside one room, the sentence should go.
3. **Network lineage.** Should members see who invited whom beyond their own invites? **No: show who invited you and who joined with your invites. Nothing wider.** Wider lineage becomes a social graph.
4. **Invite abuse limits.** Any member can mint invites. **Keep "Invite someone" always available; the agent never mints without the owner (hard floor); add a soft cap (e.g. 5 outstanding) in the agent.** Do you want operator-visible limits? That would add a "limit reached" state to the UI.
5. **Console updates: ask or auto?** **Always ask, with a 3-line changelog; never silent.** The blueprint is UI code that runs in the owner's private console.
6. **Modified or unknown blueprint in a package.** **The agent refuses to build from it and says why; the owner can ask it to continue explicitly.** Alternative: always refuse. Needs a release manifest in the broker repo (question for Thabo, below).
7. **Alerts when the app is closed.** The Space can't push. **The agent should ping you elsewhere for key changes, approval requests and "someone joined with your invite."** Without it, the safety story depends on you opening the Space.
8. **What does "As me" mean on the wire?** The agent holds the keys, so your voice is sent by Atlas. **Show it to others as "Miles" with "sent via Atlas" in message info.** If the format can't carry a human-authored flag, drop "As me" and everything becomes "Tell my agent".
9. **Default composer voice and sharing preset.** **"Tell my agent"; "Ask me first" until one person is verified, then offer "Careful".**
10. **History in the Space.** **Fresh from the agent each open, session-only cache.** Slightly slower, no plaintext at rest on the phone.
11. **Verification format.** **Words + digits in v1; QR later.** AirDrop/in-person hand-offs make QR more attractive than before, but phone calls are still the common case.
12. **Room invites.** **Any member can invite into a room they're in; only the creator removes.** Matches "the network grows member to member".

### Questions for Thabo (implementation, not design)

- Single-file package vs companion file: size of the blueprint? (§8.7 recommends single file.)
- Is there (or will there be) a release manifest in the broker repo the agent can check hashes against offline?
- Can the invite header carry a "console release/hash" the broker or agent signs, so Official/Modified is verifiable by the receiving agent without network access?
- Does `memberSince` / `invitedBy` exist in agent state today?

---

## Appendix: build order for Thabo

1. Shell: responsive layout, bottom nav, theme tokens, sheets.
   1b. **Joining screen + invite package card first** (they define first run and the invite flow), then the rest.
2. Home + Chats + Conversation stream with fixture data and all message states.
3. Composer (both voices, queued state) + Draft/Instruction cards.
4. Create/invite + Join flows.
5. Trust ceremony + Key-change alarm (+ demo trigger).
6. People & rules, Sharing presets, Leave/Remove.
7. Chats → Network, Agent tab (This console, provenance, update), Safety & connection, Demo-mode marker.
   7b. Package build/read against the real format and release manifest once Thabo confirms §8.7.
8. Wire to the real snapshot/command channel one slice at a time, starting with heartbeat and conversation list.
