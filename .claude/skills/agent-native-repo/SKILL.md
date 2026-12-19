---
name: agent-native-repo
description: Norms and checklists for developing, forking, or extending the Muse-broker repo (or bootstrapping another repo in the same style) so it stays readable and operable by coding agents only. Use whenever you change broker/client code, the wire protocol, error or close codes, env vars, wrangler config, tests, deploy/ops steps, or add/rename/remove files; and when seeding a new repo with AGENTS.md plus docs/.
---

# agent-native-repo

This repository's only readers are coding agents who develop, contribute to,
deploy, and operate it. Every change must leave the repo fully understandable
to a fresh agent that reads nothing but the repo. Plain markdown: agents
without skill support should read this file directly (`AGENTS.md` points here).

## Norms

1. **Agents are the audience.** No prose addressed to "the user" or a human
   operator. Write imperative, precise, skimmable text: tables for
   enumerations, exact commands with expected output and side effects, exact
   field names and codes.
2. **`AGENTS.md` is canonical.** One entrypoint (`CLAUDE.md` is just
   `@AGENTS.md`). It carries: what/why and status, capability matrix
   (supported vs explicitly unsupported), anatomy table (every file, its
   role, when to edit), invariants, commands, playbooks per role
   (develop/contribute/deploy/operate), gotchas, doc map. It links deeper docs;
   it does not duplicate them.
3. **Code is the source of truth.** Docs describe what code does, cite
   `file` and symbol names (not line numbers, which rot), and are fixed in the
   same change as the code. When you find drift, fix the doc (or fix the code
   if the doc states the intended invariant) and say which in your summary.
4. **Invariants are explicit.** A numbered "never break" list lives in
   `AGENTS.md` and `docs/architecture.md`. Do not relax one without an explicit
   decision recorded in the docs.
5. **Human-required steps are flagged `[HUMAN]`** (credentials, interactive
   login, identity/fingerprint verification, secrets entry). An agent stops
   and asks for these; it never fabricates or bypasses them.
6. **Verify what you document.** Commands, counts, and behaviors in docs must
   have been run or read in code, not assumed.
7. **Do not commit, push, or deploy** unless explicitly instructed. Never
   commit secrets (`*.key.json`, `.dev.vars`).
8. **Design decisions stay decisions.** Known limitations and out-of-scope
   items (listed in `AGENTS.md`) are not bugs to silently fix; see
   `docs/failure-modes.md` and `docs/channels-scoping-note.md`.

## Change-to-doc matrix (update in the same change)

| You changed | Update |
|---|---|
| Envelope field, frame type, payload shape | `docs/protocol.md`; `docs/agent-instructions.md` if client-visible; `AGENTS.md` capability matrix if a capability appears/disappears |
| Error code or WebSocket close code | `docs/protocol.md` tables; `docs/operations.md` troubleshooting; smoke test |
| Auth handshake, pairing (`/pair/*`) or allowlist rules | `docs/protocol.md` (Auth, Pairing API); `docs/operations.md` (Pairing); `AGENTS.md` invariants/commands; `examples/` if shapes change; `test/pairing-smoke.mjs` |
| CLI command/flag, pairing field, name rule, or TTL that the landing page repeats | `src/landing.ts` text; landing assertions in `test/pairing-smoke.mjs` |
| Env var / `wrangler.toml` / DO binding or migration | `docs/architecture.md` config table; `docs/operations.md`; `wrangler.toml` comments |
| Hold/ack/purge/redelivery semantics | `docs/protocol.md` delivery; `docs/failure-modes.md`; `docs/agent-instructions.md`; smoke test |
| `client/` public API or events | `docs/agent-instructions.md`; `docs/protocol.md` client checklist; `AGENTS.md` gotchas |
| New, renamed, removed file or directory | `AGENTS.md` anatomy table; `README.md` index if it is a doc |
| npm script, tooling, test behavior or side effects | `AGENTS.md` commands; `docs/development.md` |
| Deploy or operational procedure | `docs/operations.md` (mark `[HUMAN]` steps) |
| `.github/workflows/*` (triggers, secrets/variables, deploy flags) | `docs/operations.md` CI/CD table; `AGENTS.md` anatomy + CI/CD playbook; `docs/development.md` if gates change |
| Client trust/validation (pins, `trust`, freshness, acks, state files), `test/client-adversary.mjs` / `test/fakebroker.mjs` | `docs/protocol.md`; `docs/agent-instructions.md`; `docs/always-on-listener.md` if listener-visible; `AGENTS.md` anatomy/gotchas; adversary test |
| Roadmap/scope decision | `AGENTS.md` capability matrix; `docs/channels-scoping-note.md` or `docs/failure-modes.md` |
| A norm in this skill | This file and `templates/` |

## Definition of done

- [ ] `npm run typecheck` clean (covers `src/` only).
- [ ] `npm test` passes (`N/N smoke checks passed`); new behavior has a check
      in `test/protocol-smoke.mjs` (it binds :8787 and temporarily rewrites `.dev.vars`).
- [ ] Every row of the matrix that applies is updated.
- [ ] Invariants in `AGENTS.md` still hold; no payload inspection/logging, no
      message persistence, allowlist still exactly two.
- [ ] No secrets, key files, or `.dev.vars` staged.
- [ ] Links in markdown resolve (see audit below).

## Doc-drift audit (run before finishing, or when asked to audit)

1. List protocol facts from code: `grep -n "sendError(" src/worker.ts` and
   `grep -n "close(" src/worker.ts` and compare every code/close code with
   `docs/protocol.md` tables.
2. Compare `Env` in `src/worker.ts` and `wrangler.toml [vars]` with the config
   table in `docs/architecture.md`.
3. Compare `package.json` scripts with `AGENTS.md` commands.
4. Compare `git ls-files` with the `AGENTS.md` anatomy table.
5. Link check:
   `grep -rhoE '\]\(([^)#:]+)\)' AGENTS.md README.md docs | sed -E 's/\]\(|\)//g'`
   then confirm each path exists (relative to the file that cites it).
6. Fix drift in place; note in your summary which side was wrong.

## Forking or seeding a new repo in this style

1. Copy `.claude/skills/agent-native-repo/` into the new repo.
2. Instantiate `templates/AGENTS.template.md` and each `templates/docs-*.template.md`
   into `AGENTS.md` and `docs/{architecture,protocol,operations,development}.md`,
   replacing every `{{PLACEHOLDER}}`; delete sections that truly do not apply
   rather than leaving them empty. Add `CLAUDE.md` containing `@AGENTS.md`.
3. Rewrite `README.md` as a short index pointing to `AGENTS.md`.
4. Adapt the change-to-doc matrix and audit commands above to the new repo's
   artifacts (its own protocol/config/test surface).
5. Verify every documented command by running it.

When forking *this* repo for a different broker variant, keep the invariants
unless you are deliberately changing them; if so, change them in
`AGENTS.md`, `docs/architecture.md`, and this skill together.
