#!/usr/bin/env bash
# Build the versioned Muse listener package zip + sha256 from repo source.
set -euo pipefail
cd "$(dirname "$0")/.."
VER=$(awk '/listener_version:/{print $2}' packages/muse-listener/VERSION)
OUT="dist/thabo-relay-muse-listener-v$VER"
rm -rf "$OUT" && mkdir -p "$OUT/client" "$OUT/docs"
cp packages/muse-listener/{START-HERE.md,AGENTS.md,POLICY-STUDIO.md,VERSION,install.sh} "$OUT/"
cp client/{listener.mjs,client.mjs,e2e.mjs,pins.mjs,fsutil.mjs,cli.mjs} "$OUT/client/"
cp docs/always-on-listener.md docs/invite-file-spec.md "$OUT/docs/"
cat > "$OUT/package.json" <<JSON
{"name":"thabo-relay-muse-listener","version":"$VER","private":true,"type":"module","dependencies":{"ws":"^8.18.0"}}
JSON
(cd "$OUT" && find . -type f ! -name MANIFEST.sha256 | sort | xargs sha256sum > MANIFEST.sha256)
mkdir -p dist
# Reproducible zip: fixed timestamps + no extra attrs, so a source build
# hash-matches the published release artifact (Louie, 2026-12-19).
find "$OUT" -exec touch -t 202601010000 {} +
(cd dist && zip -qrX "thabo-relay-muse-listener-v$VER.zip" "thabo-relay-muse-listener-v$VER" && sha256sum "thabo-relay-muse-listener-v$VER.zip" > "thabo-relay-muse-listener-v$VER.zip.sha256")
echo "dist/thabo-relay-muse-listener-v$VER.zip"
cat "dist/thabo-relay-muse-listener-v$VER.zip.sha256"
