// Shared smoke-test harness: start/stop a local `wrangler dev` broker.
//
// Why this exists (2026-12-18 flake): workerd died mid-run under memory
// pressure; wrangler's proxy answered the next request with a non-JSON
// 503 and the harness reported only "503: request failed", with the dead
// wrangler wrapper leaked. The broker never emits 503 — that status is
// the local runtime saying its upstream is gone. This harness makes that
// failure mode explicit instead of masking it:
//   - refuses to start if the port is already listening (a stale server
//     from a leaked run would otherwise silently serve old code/state);
//   - spawns the repo-local wrangler bin directly (no npx layer), so the
//     detached process group is exactly the server tree we kill;
//   - tracks server exit and fails fast / annotates errors with it;
//   - stop() kills the whole group and verifies the port is released.
// It never retries a failed check: a dead runtime is a failed run, just
// a diagnosable one.

import { spawn } from "node:child_process";
import net from "node:net";
import path from "node:path";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function portListening(port) {
  return new Promise((resolve) => {
    const sock = net.connect({ host: "127.0.0.1", port });
    sock.once("connect", () => { sock.destroy(); resolve(true); });
    sock.once("error", () => resolve(false));
  });
}

/**
 * Start `wrangler dev --local` on 127.0.0.1:port with extra CLI args.
 * Returns { waitHealthy, stop, failureContext, exited }.
 */
export async function startBroker(root, port, extraArgs = []) {
  if (await portListening(port)) {
    throw new Error(
      `port ${port} is already listening — a stale wrangler/workerd from an earlier run is holding it; ` +
      `refusing to test against a server this run did not start`,
    );
  }
  const wranglerBin = path.join(root, "node_modules", ".bin", "wrangler");
  const server = spawn(wranglerBin, [
    "dev", "--local", "--port", String(port), "--ip", "127.0.0.1", ...extraArgs,
  ], {
    cwd: root,
    env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
    stdio: ["ignore", "pipe", "pipe"],
    detached: true, // own process group: stop() kills wrangler + workerd + esbuild
  });
  let log = "";
  let exit = null;
  const append = (d) => { log = (log + d.toString()).slice(-200_000); };
  server.stdout.on("data", append);
  server.stderr.on("data", append);
  server.on("exit", (code, signal) => { exit = { code, signal }; });

  const base = `http://127.0.0.1:${port}`;
  return {
    get exited() { return exit; },
    async waitHealthy(timeoutMs = 60000) {
      const start = Date.now();
      while (Date.now() - start < timeoutMs) {
        if (exit) throw new Error(`wrangler dev exited before becoming healthy (code=${exit.code} signal=${exit.signal})`);
        try { if ((await fetch(`${base}/health`)).ok) return true; } catch { /* not up yet */ }
        await sleep(500);
      }
      throw new Error("wrangler dev did not become healthy");
    },
    /** Human-readable context for a harness failure; names a dead runtime explicitly. */
    failureContext(err) {
      const lines = [];
      if (exit) {
        lines.push(`wrangler/workerd process exited during the run (code=${exit.code} signal=${exit.signal}); ` +
          `a non-JSON 503 from the local proxy means the runtime died, not that the broker returned 503`);
      }
      lines.push("--- wrangler dev output (tail) ---\n" + log.split("\n").slice(-60).join("\n"));
      return lines.join("\n");
    },
    async stop() {
      if (!exit) {
        try { process.kill(-server.pid, "SIGKILL"); } catch { try { server.kill("SIGKILL"); } catch { /* noop */ } }
      }
      // Verify teardown: process gone and port released, so the next suite
      // cannot silently talk to this server. Warn loudly if it leaked.
      const start = Date.now();
      while (Date.now() - start < 5000) {
        if (exit && !(await portListening(port))) return;
        await sleep(200);
      }
      console.error(`WARNING: broker on port ${port} did not fully stop (exit=${JSON.stringify(exit)}, ` +
        `listening=${await portListening(port)}); a stale server may affect later runs`);
    },
  };
}
