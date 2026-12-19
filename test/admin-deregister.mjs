// Admin deregistration smoke: BOOTSTRAP_TOKEN-gated member removal/reset.
// Non-admin rejected; admin removes one (registry+lineage gone, pair cleared,
// room membership removed, tokenless room-create fails, fresh invite rejoin
// restores membership); admin reset clears all. Port 8794.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  generateIdentity, pairCreate, pairJoin, pairStatus, roomCreate, roomJoin,
  roomStatus, networkTree, adminRemoveMember, adminResetMembers,
} from "../client/client.mjs";
import { startBroker } from "./harness.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PORT = 8794;
const BASE = `http://127.0.0.1:${PORT}`;
const BOOTSTRAP = "admin-smoke-bootstrap";
process.env.BOOTSTRAP_TOKEN = BOOTSTRAP;

const results = [];
function record(name, ok, detail = "") {
  results.push({ name, ok });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}
async function errOf(promise) { try { await promise; return null; } catch (e) { return e; } }
async function rawAdmin(pathname, body, token) {
  const res = await fetch(`${BASE}${pathname}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { "x-bootstrap-token": token } : {}) },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json().catch(() => ({})) };
}

let broker = null;
try {
  broker = await startBroker(root, PORT, ["--persist-to", fs.mkdtempSync(path.join(os.tmpdir(), "muse-admin-")),
    "--var", "ALLOWLIST_JSON:[]", "--var", "PAIR_ID:admin-smoke",
    "--var", `BOOTSTRAP_TOKEN:${BOOTSTRAP}`]);
  await broker.waitHealthy();

  const alice = generateIdentity("alice");
  const bob = generateIdentity("bob");
  const pair = await pairCreate(BASE, alice);
  await pairJoin(BASE, bob, pair.code);
  const room = await roomCreate(BASE, alice, { roomId: "admin-room" });
  await roomJoin(BASE, bob, "admin-room", room.code);
  record("setup: pair + room, both network members",
    (await pairStatus(BASE)).state === "paired" && (await roomStatus(BASE, "admin-room")).memberCount === 2);

  // Non-admin: no token, wrong token.
  const noTok = await rawAdmin("/admin/members/remove", { id: "bob" }, null);
  record("non-admin (no token) rejected 403", noTok.status === 403 && noTok.json.error === "admin_required");
  const wrong = await rawAdmin("/admin/members/reset", {}, "wrong-token");
  record("non-admin (wrong token) rejected 403", wrong.status === 403 && wrong.json.error === "admin_required");
  record("state untouched after non-admin attempts",
    (await pairStatus(BASE)).state === "paired" && (await roomStatus(BASE, "admin-room")).memberCount === 2);

  // Admin removes bob: registry, pair, room all cleaned.
  const removed = await adminRemoveMember(BASE, "bob");
  record("admin remove reports deregistered + pair cleared + room cleaned",
    removed.deregistered.includes("bob") && removed.pairCleared === true &&
    removed.rooms.some((r) => r.roomId === "admin-room" && r.removed.includes("bob")),
    JSON.stringify(removed));
  record("pair empty after member removal", (await pairStatus(BASE)).state === "empty");
  record("room membership removed (alice remains)",
    (await roomStatus(BASE, "admin-room")).memberCount === 1);

  // Bob is no longer a network member: tokenless room-create fails.
  const saved = process.env.BOOTSTRAP_TOKEN;
  delete process.env.BOOTSTRAP_TOKEN;
  const createErr = await errOf(roomCreate(BASE, bob, { roomId: "bob-room" }));
  record("deregistered member cannot create room tokenless",
    createErr?.status === 403, createErr?.message);
  process.env.BOOTSTRAP_TOKEN = saved;

  // Tree no longer lists bob (alice still member).
  const tree1 = await networkTree(BASE, alice);
  record("invite tree no longer lists removed member",
    !tree1.members.some((m) => m.id === "bob") && tree1.members.some((m) => m.id === "alice"));

  // Fresh invite/handshake restores membership.
  const pair2 = await pairCreate(BASE, alice);
  await pairJoin(BASE, bob, pair2.code);
  const tree2 = await networkTree(BASE, bob);
  record("rejoin via fresh invite restores membership",
    tree2.members.some((m) => m.id === "bob") && (await pairStatus(BASE)).state === "paired");

  // Admin reset: clean slate for everyone.
  const reset = await adminResetMembers(BASE);
  record("admin reset deregisters all members",
    reset.deregistered.includes("alice") && reset.deregistered.includes("bob") && reset.memberCount === 0,
    JSON.stringify(reset));
  record("pair cleared by reset", (await pairStatus(BASE)).state === "empty");
  record("room dissolved by reset", (await roomStatus(BASE, "admin-room")).exists === false);
  const treeErr = await errOf(networkTree(BASE, alice));
  record("former member cannot read tree after reset", treeErr?.status === 403, treeErr?.message);

  await broker.stop(); broker = null;
} catch (err) {
  record("suite completed without exception", false, broker ? broker.failureContext(err) : err.stack);
  if (broker) await broker.stop().catch(() => {});
}
const failed = results.filter((r) => !r.ok);
console.log(`\nadmin-deregister: ${results.length - failed.length}/${results.length} checks passed`);
process.exit(failed.length ? 1 : 0);
