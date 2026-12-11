#!/usr/bin/env bash
# Two Denali builds side by side on the request hot path, same config, interleaved runs.
#   A=/path/to/old/denali B=/path/to/new/denali UP=/path/to/bench_upstream OUT=/tmp/cmp bench/v3/compare.sh
# Denali on cores 0-3, upstream on 4-7, load (oha) on 8-15. Default config except the per-IP
# rate limit (one load-generator address): API discovery and the audit log on, as shipped.
# Scenarios: allowed GETs at full speed, allowed GETs at a fixed 20k req/s (latency), and a mix
# where 1 request in 10 is an attack (blocked, logged with forensics).
# Optional: RUNS (default 3), SECS (default 15), PORT_BASE (default 29980), OHA.
set -uo pipefail
A=${A:?}; B=${B:?}; UP=${UP:?}; OUT=${OUT:?}; mkdir -p "$OUT"
OHA=${OHA:-/data/denali/.cargo/bin/oha}; RUNS=${RUNS:-3}; SECS=${SECS:-15}; PB=${PORT_BASE:-29980}
UPA=127.0.0.1:$((PB + 10)); HTTP=127.0.0.1:$PB
taskset -c 4-7 "$UP" "$UPA" 2>/dev/null &
UPID=$!
trap 'kill $UPID $(jobs -p) 2>/dev/null' EXIT
cat > "$OUT/denali.toml" <<CFG
[server]
listen = "$HTTP"
upstream = "http://$UPA"
[audit]
path = "$OUT/audit.jsonl"
[admin]
enabled = false
[bot]
rate_limit_enabled = false
CFG
H=(-H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
   -H 'Accept: text/html,application/json' -H 'Accept-Language: en-US' -H 'sec-ch-ua: "Chromium";v="131"' -H 'sec-fetch-mode: navigate')
URL="http://$HTTP/api/v1/products/12345/reviews?category=shoes&sort=price&page=2"
ATTACK="http://$HTTP/api/v1/search?q=1%27%20union%20select%20password%20from%20users--"
row() { python3 - "$1" "$2" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); s=d["summary"]; p=d["latencyPercentiles"]
print(f'{sys.argv[2]:34s} rps={s["requestsPerSec"]:9.0f} p50={p["p50"]*1e3:7.3f}ms p99={p["p99"]*1e3:7.3f}ms p99.9={p["p99.9"]*1e3:7.3f}ms ok={s["successRate"]:.4f}')
PY
}
run() { # name binary
  rm -f "$OUT/audit.jsonl"
  RUST_LOG=warn TOKIO_WORKER_THREADS=4 taskset -c 0-3 "$2" run -c "$OUT/denali.toml" > "$OUT/denali-$1.log" 2>&1 &
  local P=$!; sleep 1
  taskset -c 8-15 $OHA --no-tui --output-format json -z 3s -c 64 "${H[@]}" "$URL" > /dev/null 2>&1   # warm-up
  taskset -c 8-15 $OHA --no-tui --output-format json -z ${SECS}s -c 128 "${H[@]}" "$URL" > "$OUT/$1-max.json" 2>/dev/null
  row "$OUT/$1-max.json" "$1 allowed GET, full speed"
  taskset -c 8-15 $OHA --no-tui --output-format json -z ${SECS}s -c 64 -q 20000 "${H[@]}" "$URL" > "$OUT/$1-20k.json" 2>/dev/null
  row "$OUT/$1-20k.json" "$1 allowed GET, 20k req/s"
  taskset -c 8-11 $OHA --no-tui --output-format json -z ${SECS}s -c 112 "${H[@]}" "$URL" > "$OUT/$1-mixa.json" 2>/dev/null &
  local M=$!
  taskset -c 12-15 $OHA --no-tui --output-format json -z ${SECS}s -c 16 "${H[@]}" "$ATTACK" > "$OUT/$1-mixb.json" 2>/dev/null
  wait $M; sleep 0.5
  row "$OUT/$1-mixa.json" "$1 mix: allowed side"
  row "$OUT/$1-mixb.json" "$1 mix: attack side (403)"
  echo "$1 RSS after: $(ps -o rss= -p $P | awk '{printf "%.0f MB", $1/1024}')"
  kill $P; wait $P 2>/dev/null; sleep 0.5
}
for i in $(seq 1 "$RUNS"); do
  echo "== round $i"
  run "A$i" "$A"
  run "B$i" "$B"
done
