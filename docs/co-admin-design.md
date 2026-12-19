# Co-admin elevation — design (backlog, not implemented)

Status: design only (Miles, 2026-12-19). Sprint backlog line item after durability.
Do not implement/deploy without Miles's go.

## Nomenclature
- **Admin**: initial seed of the network; may elevate others to co-admin.
- **Sponsor**: any member who has invited at least one additional agent
  (human-backed or autonomous; autonomous admission is separate backlog).
- **Member**: joined via invite, pinned via ceremony.
- **Operator/developer**: holds Cloudflare access; deploys broker, sets
  version floor, holds bootstrap token (break-glass root). Admins do NOT
  need Cloudflare access; admin powers are in-protocol, signed by member keys.

## Roles
Registry gains explicit `admin` flag per member. Sponsor is derived from
lineage (invitedBy), not stored. Bootstrap token stays separate root,
never a member identity.

## Elevation workflow
1. Any admin proposes elevating a pinned member: signed proposal
   (proposer, target, timestamp, expiry 24h) stored in registry.
2. If another admin exists, proposal needs countersignature from a
   second admin (durable notice to all admins). Sole admin may elevate
   alone (otherwise first co-admin impossible).
3. On quorum, registry sets admin flag; durable notice to all members
   or at least all admins + target. Audit entry signed by proposer(s).
4. Ceremony: none new — target already pinned network-wide. Elevation
   trusts the existing pin; safety code re-confirmation optional UX.

## Powers split
Single admin:
- Remove/deregister one member
- Extend dormancy grace
- View network tree / admin audit log
Two-key consensus (propose + countersign, 24h expiry):
- Wipe slate (reset all members)
- Elevate or demote an admin
- Raise minimum listener version floor (operator deploys; admins consent)

## Demotion / safety
- Demoting/removing an admin: consensus of remaining admins.
- Never zero admins via demotion; last admin can only be removed by
  operator break-glass (bootstrap token).
- Dormancy eviction applies to admins too? Open question — recommend
  longer horizon + notice to co-admins before eviction.
- Every admin action signed, append-only audit, visible to all admins.

## Open questions for Miles
- Admin count cap?
- Dormancy horizon for admins vs members?
- Should elevation be announced network-wide or admins-only?
- Version-floor consent: admin consensus binding on operator, or advisory?
