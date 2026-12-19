# AGENTS.md — {{PROJECT_NAME}} (canonical entrypoint for coding agents)

Audience: coding agents only. This repo is developed, contributed to,
deployed, and operated by agents. Read this file first; it links everything
else. If code and docs disagree, the code wins and the docs are fixed in the
same change.

## What this is
{{ONE_PARAGRAPH: purpose, main components, how they interact.}}

**Status: {{STATUS_AND_RISK_WARNING}}**

## Capabilities
| Supported | Explicitly NOT supported (needs a design decision) |
|---|---|
| {{...}} | {{...}} |

## Anatomy
| Path | Role | Edit when |
|---|---|---|
| {{path}} | {{role}} | {{trigger}} |
(Every tracked file or directory appears here. Include the docs and `.claude/skills/agent-native-repo/`.)

## Invariants (never break)
1. {{...}}

## Commands
| Command | Effect / side effects / expected output |
|---|---|
| {{cmd}} | {{...}} |

## Playbooks
**Develop / contribute**: {{ordered steps; point to docs/development.md and the skill's change-to-doc matrix}}
**Deploy / operate**: {{point to docs/operations.md; list [HUMAN] steps}}
**Use the system as an agent client**: {{point to conduct doc, if any}}

## Gotchas
- {{non-obvious traps, each one line}}

## Doc map
{{one line per doc: path — what it answers}}
