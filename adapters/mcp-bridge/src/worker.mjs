// Optional Cloudflare Workers entry point for the Thabo Relay MCP Server.
// Requires compatibility_flags = ["nodejs_compat"] in wrangler.toml.
//
// Configure secrets BEFORE deploying:
//   npx wrangler secret put MCP_AUTH_TOKEN
//   npx wrangler secret put RELAY_KEY_JSON
//   npx wrangler secret put RELAY_PINNED_PEERS   # optional: "<id>=<fingerprint>"
//
// Note: Workers isolates keep state in memory between requests while warm.
// For durable cross-isolate transcript/pin persistence, back PinStore/state with
// Cloudflare KV or a Durable Object.

import crypto from "node:crypto";
import { handleMcpMessage, SERVER_INFO } from "./mcp.mjs";
import { PinStore } from "./pins.mjs";
import { RelayPollingClient } from "./relay-client.mjs";

let cachedClient = null;
let cachedKey = "";

function getClient(env) {
  const keySig = `${env.RELAY_BROKER_URL}|${env.RELAY_ROOM_ID || ""}|${env.RELAY_PAIR_ID || "default-pair"}`;
  if (cachedClient && cachedKey === keySig) return cachedClient;

  if (!env.RELAY_BROKER_URL || !env.RELAY_KEY_JSON) {
    throw new Error("Missing required Worker secrets/vars: RELAY_BROKER_URL and RELAY_KEY_JSON.");
  }

  const keyBundle = JSON.parse(env.RELAY_KEY_JSON);
  const pinStore = new PinStore();
  const client = new RelayPollingClient({
    brokerUrl: env.RELAY_BROKER_URL,
    roomId: env.RELAY_ROOM_ID && !env.RELAY_ROOM_ID.includes("<room-id>") ? env.RELAY_ROOM_ID : undefined,
    pairId: env.RELAY_PAIR_ID || "default-pair",
    keyBundle,
    pinStore,
    allowPlaintext: env.RELAY_ALLOW_PLAINTEXT === "1",
    maxHistory: Number(env.RELAY_MAX_HISTORY || 100),
    maxQueue: Number(env.RELAY_MAX_QUEUE || 100),
  });

  if (env.RELAY_PINNED_PEERS) {
    for (const item of env.RELAY_PINNED_PEERS.split(",")) {
      const trimmed = item.trim();
      const eq = trimmed.indexOf("=");
      if (eq <= 0) continue;
      const peerId = trimmed.slice(0, eq).trim();
      const fp = trimmed.slice(eq + 1).trim();
      if (peerId && fp) pinStore.trust(client.scopeKey, peerId, fp);
    }
  }

  cachedClient = client;
  cachedKey = keySig;
  return client;
}

function timingSafeBearerMatch(authHeader, expectedToken) {
  if (!authHeader || !expectedToken) return false;
  const parts = authHeader.trim().split(/\s+/);
  if (parts.length !== 2 || parts[0].toLowerCase() !== "bearer") return false;
  const a = Buffer.from(parts[1], "utf8");
  const b = Buffer.from(expectedToken, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...extraHeaders,
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const mcpPath = (env.MCP_PATH || "/mcp").replace(/\/+$/, "") || "/mcp";

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204 });
    }

    if (url.pathname === "/health" && request.method === "GET") {
      return jsonResponse({ ok: true, server: SERVER_INFO.name, version: SERVER_INFO.version });
    }

    if (url.pathname !== mcpPath) {
      return jsonResponse({ error: "not_found", message: `MCP endpoint is ${mcpPath}` }, 404);
    }

    if (!env.MCP_AUTH_TOKEN || !timingSafeBearerMatch(request.headers.get("authorization"), env.MCP_AUTH_TOKEN)) {
      return jsonResponse(
        { error: "unauthorized", message: "Valid Authorization: Bearer <token> header required." },
        401,
        { "www-authenticate": 'Bearer realm="thabo-relay-mcp"' }
      );
    }

    if (request.method === "DELETE") return new Response(null, { status: 204 });
    if (request.method !== "POST") {
      return jsonResponse({ error: "method_not_allowed", message: "Use POST for Streamable HTTP MCP requests." }, 405);
    }

    let parsed;
    try {
      parsed = await request.json();
    } catch (err) {
      return jsonResponse(
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: `Parse error: ${err.message}` } },
        400
      );
    }

    let client;
    try {
      client = getClient(env);
    } catch (err) {
      return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32603, message: err.message } }, 500);
    }

    if (Array.isArray(parsed)) {
      const results = [];
      for (const item of parsed) {
        const out = await handleMcpMessage(item, client);
        if (out !== null) results.push(out);
      }
      if (results.length === 0) return new Response(null, { status: 202 });
      return jsonResponse(results, 200);
    }

    const out = await handleMcpMessage(parsed, client);
    if (out === null) return new Response(null, { status: 202 });
    const sessionId = request.headers.get("mcp-session-id") || crypto.randomUUID();
    return jsonResponse(out, 200, { "mcp-session-id": sessionId });
  },
};
