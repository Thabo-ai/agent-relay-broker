// Listener version-compatibility smoke: announced clientVersion vs broker
// floor (MIN_LISTENER_VERSION / SUPPORTED_LISTENER_VERSIONS /
// REQUIRE_LISTENER_VERSION). Default floor admits legacy unversioned clients;
// raising floor + REQUIRE=1 rejects them with upgrade_required (WS error
// frame + close 4426, HTTP 426). Listener audit/inbox/exit on rejection.
// Run: node test/version-compat.mjs (also part of npm test), port 8793.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  generateIdentity, RelayClient, pairCreate, pairJoin, httpPoll, httpSend,
  buildSignedEnvelope, UpgradeRequiredError,
} from "../client/client.mjs";
import { startBroker } from "./harness.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PORT = 8793;
const BASE = `http://127.0.0.1:${PORT}`;
const BOOTSTRAP = "version-smoke-bootstrap";
process.env.BOOTSTRAP_TOKEN = BOOTSTRAP;

const results = [];
function record(name, ok, detail = "") {
  results.push({ name, ok });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function waitFor(emitter, event, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timeout waiting for ${event}`)), timeoutMs);
    emitter.once(event, (arg) => { clearTimeout(timer); resolve(arg); });
  });
}
async function upgradeError(promise) {
  try { await promise; return null; } catch (e) { return e; }
}

const clients = [];
function mkClient(identity, peer, clientVersion, transport = "ws") {
  const c = new RelayClient({
    url: transport === "http" ? BASE : `ws://127.0.0.1:${PORT}/relay`,
    identity, transport, pollWaitMs: 2000, pairId: "version-smoke",
    trusted: { [peer.id]: peer.fingerprint }, clientVersion,
  });
  c.on("error", () => {});
  clients.push(c);
  return c;
}

let broker = null;
try {
  // --- default floor: MIN 1.0.0, legacy admitted ---------------------------
  broker = await startBroker(root, PORT, ["--persist-to", fs.mkdtempSync(path.join(os.tmpdir(), "muse-ver-")),
    "--var", "ALLOWLIST_JSON:[]", "--var", "PAIR_ID:version-smoke",
    "--var", `BOOTSTRAP_TOKEN:${BOOTSTRAP}`]);
  await broker.waitHealthy();
  const alice = generateIdentity("alice");
  const bob = generateIdentity("bob");
  const pair = await pairCreate(BASE, alice);
  await pairJoin(BASE, bob, pair.code);

  const old = mkClient(alice, bob, "0.9.0");
  const oldUpgrade = waitFor(old, "upgrade_required");
  const oldClose = waitFor(old, "close", 20000); // local runtime delays reject-close handshake
  old.connect();
  const typed = await oldUpgrade;
  const closeInfo = await oldClose;
  record("ws below-floor rejected upgrade_required with statement",
    typed instanceof UpgradeRequiredError && typed.code === "upgrade_required" &&
    typed.clientVersion === "0.9.0" && typed.minListenerVersion === "1.0.0" &&
    typed.supportedListenerVersions.includes(">=1.0.0") &&
    typed.detail.includes("does not support listener version 0.9.0") &&
    typed.detail.includes("update your listener package"), typed.detail);
  record("ws below-floor closed 4426, no reconnect", closeInfo.code === 4426 && old.manuallyClosed);

  const atFloor = mkClient(alice, bob, "1.0.0");
  const atAuth = waitFor(atFloor, "authenticated");
  atFloor.connect();
  await atAuth;
  record("ws at-floor admitted", true);
  atFloor.close();
  await sleep(300);

  const legacy = mkClient(bob, alice, null);
  const legacyAuth = waitFor(legacy, "authenticated");
  legacy.connect();
  await legacyAuth;
  record("ws legacy unversioned admitted at default floor", true);
  legacy.close();
  await sleep(300);

  const httpOld = await upgradeError(httpPoll(BASE, alice, { pairId: "version-smoke" }, { clientVersion: "0.9.9" }));
  record("http poll below-floor 426 upgrade_required",
    httpOld?.status === 426 && httpOld?.code === "upgrade_required" &&
    httpOld?.minListenerVersion === "1.0.0" && httpOld?.supportedListenerVersions.includes(">=1.0.0"),
    httpOld?.message);
  const envlp = buildSignedEnvelope(alice, { to: "bob", destination: "bob", payload: "x" });
  const httpSendOld = await upgradeError(httpSend(BASE, alice, { pairId: "version-smoke" }, envlp, { clientVersion: "0.1.0" }));
  record("http send below-floor 426 upgrade_required", httpSendOld?.status === 426 && httpSendOld?.code === "upgrade_required");
  const httpAt = await httpPoll(BASE, alice, { pairId: "version-smoke" }, { clientVersion: "1.2.3" });
  record("http above-floor admitted", httpAt.ok === true);
  const httpLegacy = await httpPoll(BASE, alice, { pairId: "version-smoke" }, { clientVersion: null });
  record("http legacy unversioned admitted at default floor", httpLegacy.ok === true);

  const httpClientOld = mkClient(bob, alice, "0.5.0", "http");
  const httpTyped = waitFor(httpClientOld, "upgrade_required");
  httpClientOld.connect();
  const httpTypedErr = await httpTyped;
  record("http-transport client surfaces typed upgrade_required and stops",
    httpTypedErr instanceof UpgradeRequiredError && httpClientOld.manuallyClosed);
  await broker.stop(); broker = null;
  await sleep(500);

  // --- raised floor + REQUIRE=1: legacy rejected too ----------------------
  broker = await startBroker(root, PORT, ["--persist-to", fs.mkdtempSync(path.join(os.tmpdir(), "muse-ver2-")),
    "--var", "ALLOWLIST_JSON:[]", "--var", "PAIR_ID:version-smoke",
    "--var", `BOOTSTRAP_TOKEN:${BOOTSTRAP}`,
    "--var", "MIN_LISTENER_VERSION:2.0.0",
    "--var", "SUPPORTED_LISTENER_VERSIONS:>=2.0.0",
    "--var", "REQUIRE_LISTENER_VERSION:1"]);
  await broker.waitHealthy();
  const carol = generateIdentity("carol");
  const dave = generateIdentity("dave");
  const pair2 = await pairCreate(BASE, carol);
  await pairJoin(BASE, dave, pair2.code);

  const legacy2 = mkClient(carol, dave, null);
  const legacyUpgrade = waitFor(legacy2, "upgrade_required");
  legacy2.connect();
  const legacyErr = await legacyUpgrade;
  record("ws legacy rejected when floor raised + REQUIRE=1",
    legacyErr.clientVersion === "unknown/legacy" && legacyErr.minListenerVersion === "2.0.0" &&
    legacyErr.supportedListenerVersions === ">=2.0.0", legacyErr.detail);

  const httpLegacy2 = await upgradeError(httpPoll(BASE, carol, { pairId: "version-smoke" }, { clientVersion: null }));
  record("http legacy 426 when REQUIRE=1", httpLegacy2?.status === 426 && httpLegacy2?.clientVersion === "unknown/legacy");

  const v1 = mkClient(dave, carol, "1.0.0");
  const v1Upgrade = waitFor(v1, "upgrade_required");
  v1.connect();
  record("ws previously-supported version rejected after floor raise", (await v1Upgrade).minListenerVersion === "2.0.0");

  const v2 = mkClient(carol, dave, "2.0.0");
  const v2Auth = waitFor(v2, "authenticated");
  v2.connect();
  await v2Auth;
  record("ws at raised floor admitted", true);
  v2.close();

  // Listener: audit + inbox + nonzero exit on upgrade_required.
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "muse-ver-listener-"));
  fs.writeFileSync(path.join(workDir, "carol.key.json"), JSON.stringify(carol), { mode: 0o600 });
  const proc = spawn(process.execPath, [
    path.join(root, "client", "listener.mjs"),
    "--key", path.join(workDir, "carol.key.json"), "--url", BASE, "--pair-id", "version-smoke",
    "--inbox", path.join(workDir, "inbox.jsonl"), "--outbox", path.join(workDir, "outbox.txt"),
    "--state", path.join(workDir, "state.json"), "--client-version", "1.0.0",
  ], { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  proc.stdout.on("data", (d) => { out += d; });
  proc.stderr.on("data", (d) => { out += d; });
  const exitCode = await Promise.race([
    new Promise((r) => proc.on("exit", r)),
    sleep(15000).then(() => { proc.kill("SIGKILL"); return "timeout"; }),
  ]);
  const audit = fs.readFileSync(path.join(workDir, "state.json.audit.jsonl"), "utf8")
    .split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const inbox = fs.readFileSync(path.join(workDir, "inbox.jsonl"), "utf8")
    .split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const auditUpgrade = audit.find((r) => r.event === "upgrade_required");
  record("listener exits nonzero on upgrade_required (no reconnect loop)", exitCode === 2, `exit=${exitCode}`);
  record("listener audit-logs upgrade_required with broker statement",
    !!auditUpgrade && auditUpgrade.supportedListenerVersions === ">=2.0.0" &&
    auditUpgrade.detail.includes("update your listener package"));
  const alerts = fs.readFileSync(path.join(workDir, "state.json.alerts.jsonl"), "utf8")
    .split("\n").filter(Boolean).map((l) => JSON.parse(l));
  record("listener alert file surfaces upgrade_required high severity",
    alerts.some((r) => r.kind === "upgrade_required" && r.severity === "high" && !("text" in r)));
  record("listener inbox surfaces upgrade_required event",
    inbox.some((r) => r.event === "upgrade_required" && r.minListenerVersion === "2.0.0"));
} catch (err) {
  record("suite completed without exception", false, err.message);
  if (broker) console.error(broker.failureContext(err));
} finally {
  for (const c of clients) { try { c.close(); } catch { /* noop */ } }
  if (broker) await broker.stop();
}
const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
process.exit(failed.length ? 1 : 0);
