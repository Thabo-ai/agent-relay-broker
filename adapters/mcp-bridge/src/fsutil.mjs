// File helpers for atomic 0600 state persistence and safe key loading.
// Node.js only (not imported by src/worker.mjs).

import fs from "node:fs";
import path from "node:path";

/**
 * Ensure parent directory exists with restrictive permissions (0700).
 */
export function ensurePrivateDir(dirPath) {
  if (!dirPath) return;
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dirPath, 0o700);
  } catch {
    /* best effort on filesystems without POSIX chmod */
  }
}

/**
 * Write data to file atomically with mode 0600.
 * Writes temp file in same directory, fsyncs, renames over target, chmods 0600.
 */
export function writeFileAtomic(filePath, data) {
  const dir = path.dirname(filePath);
  ensurePrivateDir(dir);
  const tmp = path.join(dir, `.${path.basename(filePath)}.tmp-${process.pid}-${Date.now()}`);
  const fd = fs.openSync(tmp, "w", 0o600);
  try {
    fs.writeSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch { /* noop */ }
    throw err;
  }
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    /* best effort */
  }
}

/**
 * Check that a secret/key file is not group- or world-readable on POSIX systems.
 * Logs a warning or throws when strict=true.
 */
export function checkPrivateFilePermissions(filePath, { strict = false } = {}) {
  try {
    const st = fs.statSync(filePath);
    const mode = st.mode & 0o777;
    if ((mode & 0o077) !== 0) {
      const oct = mode.toString(8).padStart(4, "0");
      const msg = `Insecure permissions (${oct}) on ${filePath}; expected 0600. Run: chmod 600 "${filePath}"`;
      if (strict) throw new Error(msg);
      return { ok: false, mode: oct, warning: msg };
    }
    return { ok: true, mode: mode.toString(8).padStart(4, "0") };
  } catch (err) {
    if (strict) throw err;
    return { ok: false, warning: err.message };
  }
}

/**
 * Read JSON file safely; returns null if missing. Throws on invalid JSON.
 */
export function readJsonFileIfExists(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  const raw = fs.readFileSync(filePath, "utf8");
  return JSON.parse(raw);
}

/**
 * Minimal .env loader (no external dotenv dependency).
 * Existing process.env values take precedence.
 */
export function loadDotEnv(filePath = ".env") {
  if (!fs.existsSync(filePath)) return;
  const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}
