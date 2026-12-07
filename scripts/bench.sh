#!/usr/bin/env bash
# Measures the latency Denali adds: same load against the upstream directly and through the proxy.
# Usage: scripts/bench.sh [duration=15s] [connections=64]
set -euo pipefail
DUR=${1:-15s}; CONN=${2:-64}
cd "$(dirname "$0")/.."
cargo build --release -q --example bench_upstream
cargo build --release -q
TMP=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$TMP"' EXIT
cat > "$TMP/denali.toml" <<CFG
[server]
listen = "127.0.0.1:8088"
upstream = "http://127.0.0.1:3900"
[audit]
path = "$TMP/audit.jsonl"
[admin]
enabled = false
[bot]
enabled = true
# one client IP generates all load: lift the per-IP limit for the benchmark
rate_rps = 1000000000.0
rate_burst = 1000000000.0
CFG
./target/release/examples/bench_upstream 127.0.0.1:3900 & sleep 0.5
RUST_LOG=warn ./target/release/denali run -c "$TMP/denali.toml" & sleep 0.8
URL='/api/products?category=shoes&sort=price&page=2&q=running+shoes'
H=(-H 'User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36' -H 'Accept: text/html' -H 'Accept-Language: en-US' -H 'sec-ch-ua: "Chromium";v="131"' -H 'sec-fetch-mode: navigate')
for target in "direct http://127.0.0.1:3900" "denali http://127.0.0.1:8088"; do
  set -- $target
  echo "== $1"
  oha --no-tui -z "$DUR" -c "$CONN" "${H[@]}" "$2$URL" | grep -E 'Requests/sec|Slowest|Fastest|Average|50.00%|95.00%|99.00%|99.90%|\[200\]|\[403\]'
done
echo "== denali, attack payload (blocked path)"
oha --no-tui -z 5s -c "$CONN" "${H[@]}" "http://127.0.0.1:8088/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--" | grep -E 'Requests/sec|50.00%|99.00%|\[200\]|\[403\]'
echo "== denali RSS (KB): $(ps -o rss= -p "$(pgrep -f 'target/release/denali run' | head -1)")"
