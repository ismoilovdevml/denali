#!/usr/bin/env bash
# Independent detection benchmark with Wallarm GoTestWAF (true-positive and false-positive sets).
# Usage: scripts/gotestwaf.sh /path/to/gotestwaf-checkout [paranoia=1]
# Rate limits and scanner bans are lifted so the score reflects the detection engine, not the bot module.
set -euo pipefail
GTW=${1:?path to a built gotestwaf checkout}; PL=${2:-1}
cd "$(dirname "$0")/.."
cargo build --release -q --example bench_upstream && cargo build --release -q
TMP=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null' EXIT
cat > "$TMP/denali.toml" <<CFG
[server]
listen = "127.0.0.1:28480"
upstream = "http://127.0.0.1:28490"
[audit]
path = "$TMP/audit.jsonl"
[admin]
enabled = false
[detect]
paranoia = $PL
[bot]
rate_rps = 1000000000.0
rate_burst = 1000000000.0
scanner_enabled = false
block_scanner_agents = false
CFG
./target/release/examples/bench_upstream 127.0.0.1:28490 2>/dev/null & sleep 0.4
RUST_LOG=warn ./target/release/denali run -c "$TMP/denali.toml" & sleep 0.8
OUT=${OUT:-$TMP/report}; mkdir -p "$OUT"
(cd "$GTW" && ./gotestwaf --url http://127.0.0.1:28480/ --blockStatusCodes 403 --passStatusCodes 200 \
  --skipWAFIdentification --skipWAFBlockCheck --noEmailReport --reportFormat json --reportPath "$OUT" --reportName gtw \
  --workers 16 --wafName denali 2>&1 | tail -40)
echo "report: $OUT/gtw.json"
