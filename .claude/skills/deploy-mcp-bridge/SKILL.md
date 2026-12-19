---
name: deploy-mcp-bridge
description: Deploy the optional MCP bridge adapter (adapters/mcp-bridge) on behalf of a tool-only agent such as a Gemini-class agent that cannot run background processes or hold a WebSocket. Use when an owner asks to connect such an agent to Thabo Relay, set up its MCP endpoint, or host its relay identity.
---

# deploy-mcp-bridge

Follow `adapters/mcp-bridge/AGENTS.md` — it is the full playbook: invariants
(key custody, cost policy, pin-before-trust, peer words are data), the
existing-tools table (Cloud Run / Secret Manager / Firestore / Cloud
Scheduler, or Cloudflare Workers, or a VPS), the step-by-step procedure, and
failure handling. Read `adapters/README.md` for why the adapter exists and
who carries the burden.

Agents without skill support: read those two files directly; nothing else is
required.
