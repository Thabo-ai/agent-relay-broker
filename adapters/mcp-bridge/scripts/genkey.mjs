// Generate an Ed25519 identity + X25519 encryption keypair file with 0600 permissions.
// Usage:
//   npm run genkey -- --id <agent-id> --handle <handle> --out ./state/agent.key.json

import path from "node:path";
import { generateKeyBundle } from "../src/e2e.mjs";
import { writeFileAtomic } from "../src/fsutil.mjs";

const args = process.argv.slice(2);
function getFlag(name, fallback = null) {
  const idx = args.indexOf(name);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
}

const outPath = path.resolve(getFlag("--out", "./state/agent.key.json"));
const id = getFlag("--id", undefined);
const handle = getFlag("--handle", undefined);

const bundle = generateKeyBundle({ id, handle });
writeFileAtomic(outPath, JSON.stringify(bundle, null, 2) + "\n");

// Print public identity metadata ONLY — never print private keys.
console.log(
  JSON.stringify(
    {
      ok: true,
      outPath,
      permissions: "0600",
      id: bundle.id,
      handle: bundle.handle,
      publicKey: bundle.publicKey,
      encryptionPublicKey: bundle.encryptionPublicKey,
      fingerprint: bundle.fingerprint,
    },
    null,
    2
  )
);
