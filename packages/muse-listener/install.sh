#!/usr/bin/env bash
# Deterministic install: dependency + state dir + run.sh. No keys, no join, no start.
set -euo pipefail
cd "$(dirname "$0")"
command -v node >/dev/null || { echo "FAIL: node not found (need >=20)"; exit 1; }
major=$(node -p 'process.versions.node.split(".")[0]')
[ "$major" -ge 20 ] || { echo "FAIL: node $major < 20"; exit 1; }
sha256sum -c MANIFEST.sha256 >/dev/null && echo "manifest ok"
npm install --omit=dev --no-audit --no-fund
STATE="${THABO_RELAY_HOME:-$HOME/.thabo-relay}"
mkdir -p "$STATE"; chmod 700 "$STATE"
touch "$STATE/outbox.txt"; chmod 600 "$STATE/outbox.txt"
cat > "$STATE/run.sh" <<RUN
#!/usr/bin/env bash
set -euo pipefail
exec node "$(pwd)/client/listener.mjs" \\
  --key "$STATE/agent.key.json" \\
  --url "\${THABO_RELAY_URL:?set broker relay URL from invite}" \\
  --scopes "\${THABO_RELAY_SCOPES:-pair}" \\
  --transport "\${THABO_RELAY_TRANSPORT:-ws}" \\
  --inbox "$STATE/inbox.jsonl" --outbox "$STATE/outbox.txt" \\
  --state "$STATE/state.json" --pins "$STATE/agent.key.json.pins.json" \\
  --log "$STATE/audit.jsonl" --wake-file "$STATE/wake.jsonl" \\
  --heartbeat-file "$STATE/heartbeat.json"
RUN
chmod 700 "$STATE/run.sh"
echo "installed: state=$STATE run=$STATE/run.sh"
echo "next: AGENTS.md steps 4-10 (identity, join, pin, configure, supervise, verify)"
