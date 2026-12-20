// File helpers for client state: atomic 0600 writes, private appends, and a
// single-process lock. Used for key files, E2E state, pin stores and the
// listener's inbox/outbox/state. Nothing here is broker-facing.

import fs from "node:fs";
import path from "node:path";

/**
 * Write `data` to `file` atomically with mode 0600: write a temp file in the
 * same directory, fsync it, rename over the target, then fsync the
 * directory (best effort). A crash leaves either the old or the new file,
 * never a torn one.
 */
export function writeFileAtomic(file, data) {
  const dir = path.dirname(file);
  const tmp = path.join(dir, `.${path.basename(file)}.tmp-${process.pid}-${Date.now()}`);
  const fd = fs.openSync(tmp, "w", 0o600);
  try {
    fs.writeSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.renameSync(tmp, file);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch { /* noop */ }
    throw err;
  }
  try { fs.chmodSync(file, 0o600); } catch { /* noop */ }
  try {
    const dfd = fs.openSync(dir, "r");
    try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); }
  } catch { /* directory fsync unsupported: best effort */ }
}

/** Create `file` (0600) if absent and force its mode to 0600 either way. */
export function ensurePrivateFile(file) {
  const fd = fs.openSync(file, "a", 0o600);
  fs.closeSync(fd);
  try { fs.chmodSync(file, 0o600); } catch { /* noop */ }
}

/** Append to a file that is created/kept 0600 (inbox holds decrypted plaintext). */
export function appendPrivate(file, data) {
  const fd = fs.openSync(file, "a", 0o600);
  try {
    fs.writeSync(fd, data);
  } finally {
    fs.closeSync(fd);
  }
  try { fs.chmodSync(file, 0o600); } catch { /* noop */ }
}

function bootId() {
  try { return fs.readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim(); } catch { return null; }
}
function procStart(pid) {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    return stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19];
  } catch { return null; }
}
function pidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === "EPERM";
  }
}

const heldLocks = new Set();
let exitHookInstalled = false;

/**
 * Take an exclusive lock for `file` (creates `<file>.lock` containing our pid).
 * A lock whose owner pid is dead is stolen. Throws Error{code:"state_locked"}
 * when another live process holds it. Returns a release function.
 */
export function acquireLock(file) {
  const lockFile = `${file}.lock`;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = fs.openSync(lockFile, "wx", 0o600);
      fs.writeSync(fd, JSON.stringify({ pid: process.pid, bootId: bootId(), start: procStart(process.pid) }));
      fs.closeSync(fd);
      heldLocks.add(lockFile);
      if (!exitHookInstalled) {
        exitHookInstalled = true;
        process.on("exit", () => { for (const l of heldLocks) { try { fs.unlinkSync(l); } catch { /* noop */ } } });
      }
      return () => {
        if (heldLocks.delete(lockFile)) { try { fs.unlinkSync(lockFile); } catch { /* noop */ } }
      };
    } catch (err) {
      if (err.code !== "EEXIST") throw err;
      let owner = NaN, lockBoot = null, lockStart = null;
      try {
        const raw = fs.readFileSync(lockFile, "utf8").trim();
        try { const j = JSON.parse(raw); owner = Number(j.pid); lockBoot = j.bootId ?? null; lockStart = j.start ?? null; }
        catch { owner = Number(raw); }
      } catch { /* raced away */ }
      // VM replacement/reboot: lock from a previous boot is stale even if
      // its pid was reused by an unrelated live process. Same for pid reuse
      // within a boot (start time differs).
      const staleBoot = lockBoot && bootId() && lockBoot !== bootId();
      const reusedPid = lockStart && procStart(owner) && String(lockStart) !== String(procStart(owner));
      if (!staleBoot && !reusedPid && Number.isFinite(owner) && owner !== process.pid && pidAlive(owner)) {
        throw Object.assign(new Error(`state file ${file} is in use by process ${owner} (lock ${lockFile}); two processes on one state file would reuse keys and counters`), { code: "state_locked" });
      }
      if (owner === process.pid && heldLocks.has(lockFile)) {
        throw Object.assign(new Error(`state file ${file} is already open in this process`), { code: "state_locked" });
      }
      try { fs.unlinkSync(lockFile); } catch { /* raced */ }
    }
  }
  throw Object.assign(new Error(`could not acquire lock ${lockFile}`), { code: "state_locked" });
}
