// Remote-ready Streamable HTTP MCP Server for Thabo Relay (Node.js >= 18.18).
// Designed to run locally behind an HTTPS tunnel (e.g., Cloudflare Tunnel):
//   cloudflared tunnel --url http://localhost:8787
//
// Zero external npm dependencies (uses Node built-ins only).

import crypto from "node:crypto";
import http from "node:http";
import path from "node:path";
import {
  checkPrivateFilePermissions,
  ensurePrivateDir,
  loadDotEnv,
  readJsonFileIfExists,
  writeFileAtomic,
} from "./fsutil.mjs";
import { handleMcpMessage, SERVER_INFO } from "./mcp.mjs";
import { PinStore } from "./pins.mjs";
import { RelayPollingClient } from "./relay-client.mjs";

loadDotEnv();

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || "127.0.0.1";
const MCP_PATH = (process.env.MCP_PATH || "/mcp").replace(/\/+$/, "") || "/mcp";
const AUTH_TOKEN = process.env.MCP_AUTH_TOKEN || "";
const ALLOW_INSECURE_NO_AUTH = process.env.MCP_ALLOW_INSECURE_NO_AUTH === "1";
const ALLOWED_ORIGINS = new Set(
  (process.env.MCP_ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
);

const BROKER_URL = process.env.RELAY_BROKER_URL || "";
const ROOM_ID = process.env.RELAY_ROOM_ID || "";
const PAIR_ID = process.env.RELAY_PAIR_ID || "default-pair";
const KEY_FILE = process.env.RELAY_KEY_FILE || "./state/agent.key.json";
const STATE_DIR = process.env.RELAY_STATE_DIR || "./state";
const PINS_FILE = process.env.RELAY_PINS_FILE || path.join(STATE_DIR, "pins.json");
const STATE_FILE = process.env.RELAY_STATE_FILE || path.join(STATE_DIR, "relay-state.json");
const ALLOW_PLAINTEXT = process.env.RELAY_ALLOW_PLAINTEXT === "1";
// Cost policy (adapters/README.md): background long-polling is OFF by default.
// On request-billed serverless hosts (Cloud Run) a held-open poll bills CPU
// for its whole duration; poll on demand + an external scheduler ping instead.
const BG_POLL_INTERVAL_MS = Number(process.env.RELAY_BG_POLL_INTERVAL_MS ?? 0);
const BG_POLL_WAIT_MS = Number(process.env.RELAY_BG_POLL_WAIT_MS ?? 0);
const MAX_HISTORY = Number(process.env.RELAY_MAX_HISTORY || 200);
const MAX_QUEUE = Number(process.env.RELAY_MAX_QUEUE || 200);
const MAX_SEEN_IDS = Number(process.env.RELAY_MAX_SEEN_IDS || 2000);
const MAX_BODY_BYTES = 1024 * 1024;

function failStartup(msg) {
  console.error(`[thabo-relay-mcp] Startup error: ${msg}`);
  process.exit(1);
}

if (!AUTH_TOKEN && !ALLOW_INSECURE_NO_AUTH) {
  failStartup(
    "MCP_AUTH_TOKEN is required so the public HTTPS endpoint is not left open. " +
      "Set MCP_AUTH_TOKEN (e.g. `openssl rand -base64url 32`), or set MCP_ALLOW_INSECURE_NO_AUTH=1 only for isolated local debugging."
  );
}
if (!BROKER_URL || BROKER_URL.includes("<broker-url>")) {
  failStartup("RELAY_BROKER_URL is missing or still a placeholder. Configure it in .env.");
}

// Load keypair from env (RELAY_KEY_JSON) or 0600 file (RELAY_KEY_FILE)
let keyBundle = null;
if (process.env.RELAY_KEY_JSON) {
  keyBundle = JSON.parse(process.env.RELAY_KEY_JSON);
} else {
  const perm = checkPrivateFilePermissions(KEY_FILE);
  if (perm.warning) console.warn(`[thabo-relay-mcp] Warning: ${perm.warning}`);
  keyBundle = readJsonFileIfExists(KEY_FILE);
  if (!keyBundle) {
    failStartup(
      `Key file not found at ${KEY_FILE}. Generate one with: npm run genkey -- --out ${KEY_FILE}`
    );
  }
}

ensurePrivateDir(STATE_DIR);

const pinStore = new PinStore({
  data: readJsonFileIfExists(PINS_FILE),
  persistFn: (data) => writeFileAtomic(PINS_FILE, JSON.stringify(data, null, 2) + "\n"),
});

const relayClient = new RelayPollingClient({
  brokerUrl: BROKER_URL,
  roomId: ROOM_ID && !ROOM_ID.includes("<room-id>") ? ROOM_ID : undefined,
  pairId: PAIR_ID,
  keyBundle,
  pinStore,
  initialState: readJsonFileIfExists(STATE_FILE),
  persistStateFn: (state) => writeFileAtomic(STATE_FILE, JSON.stringify(state, null, 2) + "\n"),
  allowPlaintext: ALLOW_PLAINTEXT,
  maxQueue: MAX_QUEUE,
  maxHistory: MAX_HISTORY,
  maxSeenIds: MAX_SEEN_IDS,
});

// Apply optional pre-trusted peer fingerprints from env
if (process.env.RELAY_PINNED_PEERS) {
  for (const item of process.env.RELAY_PINNED_PEERS.split(",")) {
    const trimmed = item.trim();
    if (!trimmed || trimmed.includes("<peer-")) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const peerId = trimmed.slice(0, eq).trim();
    const fp = trimmed.slice(eq + 1).trim();
    if (peerId && fp) pinStore.trust(relayClient.scopeKey, peerId, fp);
  }
}

function timingSafeBearerMatch(authHeader, expectedToken) {
  if (!authHeader || typeof authHeader !== "string") return false;
  const parts = authHeader.trim().split(/\s+/);
  if (parts.length !== 2 || parts[0].toLowerCase() !== "bearer") return false;
  const actual = Buffer.from(parts[1], "utf8");
  const expected = Buffer.from(expectedToken, "utf8");
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function setCorsHeaders(req, res) {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, Mcp-Session-Id");
    res.setHeader("Access-Control-Expose-Headers", "Mcp-Session-Id");
  }
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...extraHeaders,
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let bytes = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error("Request body too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  setCorsHeaders(req, res);
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }

  // Unauthenticated liveness probe (no sensitive data, no relay state)
  if (url.pathname === "/health" && req.method === "GET") {
    sendJson(res, 200, { ok: true, server: SERVER_INFO.name, version: SERVER_INFO.version });
    return;
  }

  if (url.pathname !== MCP_PATH) {
    sendJson(res, 404, { error: "not_found", message: `MCP endpoint is ${MCP_PATH}` });
    return;
  }

  // Enforce Bearer token auth on the MCP endpoint
  if (!ALLOW_INSECURE_NO_AUTH && !timingSafeBearerMatch(req.headers.authorization, AUTH_TOKEN)) {
    sendJson(
      res,
      401,
      { error: "unauthorized", message: "Valid Authorization: Bearer <token> header required." },
      { "www-authenticate": 'Bearer realm="thabo-relay-mcp"' }
    );
    return;
  }

  if (req.method === "GET") {
    // Stateless Streamable HTTP: GET without SSE stream returns 405 per MCP spec
    sendJson(res, 405, { error: "method_not_allowed", message: "Use POST for Streamable HTTP MCP requests." });
    return;
  }

  if (req.method === "DELETE") {
    res.writeHead(204);
    res.end();
    return;
  }

  if (req.method !== "POST") {
    sendJson(res, 405, { error: "method_not_allowed" });
    return;
  }

  let parsed;
  try {
    const raw = await readBody(req);
    parsed = JSON.parse(raw);
  } catch (err) {
    sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: `Parse error: ${err.message}` } });
    return;
  }

  // Handle single JSON-RPC message or batch array
  if (Array.isArray(parsed)) {
    const responses = [];
    for (const item of parsed) {
      const out = await handleMcpMessage(item, relayClient);
      if (out !== null) responses.push(out);
    }
    if (responses.length === 0) {
      res.writeHead(202);
      res.end();
      return;
    }
    sendJson(res, 200, responses);
    return;
  }

  const out = await handleMcpMessage(parsed, relayClient);
  if (out === null) {
    res.writeHead(202);
    res.end();
    return;
  }
  const sessionId = req.headers["mcp-session-id"] || crypto.randomUUID();
  sendJson(res, 200, out, { "mcp-session-id": String(sessionId) });
});

// Optional background polling loop to keep local queue warm and flush signed acks
let stopping = false;
let bgTimer = null;

async function startBackgroundPolling() {
  if (BG_POLL_INTERVAL_MS <= 0 || stopping) return;
  try {
    await relayClient.pollBroker({ waitMs: BG_POLL_WAIT_MS });
  } catch (err) {
    console.warn(`[thabo-relay-mcp] Background poll error: ${err.message}`);
  }
  if (!stopping) {
    bgTimer = setTimeout(startBackgroundPolling, BG_POLL_INTERVAL_MS);
    bgTimer.unref?.();
  }
}

server.listen(PORT, HOST, () => {
  console.log(
    `[thabo-relay-mcp] Listening on http://${HOST}:${PORT}${MCP_PATH} | scope=${relayClient.scopeId} | self=${relayClient.identity.handle} | fp=${relayClient.identity.fingerprint.slice(0, 17)}...`
  );
  if (ALLOW_INSECURE_NO_AUTH) {
    console.warn("[thabo-relay-mcp] WARNING: MCP_ALLOW_INSECURE_NO_AUTH=1 is active. Do NOT expose publicly!");
  }
  if (BG_POLL_INTERVAL_MS > 0) {
    startBackgroundPolling();
  }
});

function shutdown() {
  stopping = true;
  if (bgTimer) clearTimeout(bgTimer);
  server.close(() => process.exit(0));
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
