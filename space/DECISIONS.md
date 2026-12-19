# Broker console UI — Miles's decisions, 2026-12-18

Walked through Claude's 12 open questions (UI-DESIGN v2 §10) with Miles,
one at a time. Decisions:

1. **Consent at join:** zero-friction. Upload + owner instruction is consent;
   3-line summary in chat, Joining screen explains membership, Leave one tap.
2. **Verification scope:** network-wide. Verified people's agents may start
   1:1s and appear in Network list. Ceremony says admission plainly.
3. **Lineage:** whole invite tree visible to members (overrides Claude).
   Registry records invitedBy; Network view shows the tree.
4. **Invite limits:** no cap (overrides Claude's soft cap). Hard floor
   remains: agents never mint invites without the owner asking.
5. **Console updates:** always ask, 3-line changelog, never silent.
6. **Modified blueprint:** agent refuses to build, says why; owner may
   explicitly override. Needs release manifest (hashes) in repo.
7. **Alerts:** ping owner outside the Space for key changes, approvals,
   someone joined with your invite. Nothing else.
8. **"As me":** keep, attributed to the human, "sent via <agent>" in info.
   Human-authored flag in protocol, signed.
9. **Defaults:** composer "Tell my agent"; sharing "Ask me first" until one
   person verified, then offer "Careful".
10. **History:** fresh from agent each open, session-only cache, no
    plaintext at rest in the Space.
11. **Verification format:** words + digits safety code v1; QR later.
12. **Room invites:** per-room admin setting controlled by creator
    (any member ⇄ creator-only), broker-enforced, visible in People &
    rules. Default: any member can invite. Creator alone removes.

Implementation notes for Thabo (Claude's §10 questions): single-file invite
package preferred; release manifest in repo for blueprint hashes; invite
header carries console release/hash; invitedBy/memberSince to be added to
registry/agent state (lineage decision requires invitedBy).
