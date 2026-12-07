#!/usr/bin/env bash
# Added latency and throughput: identical load sent directly to an upstream and through Denali,
# at fixed request rates and at saturation. CPU sets keep the three processes apart.
#   OUT=/data/denali/results/lat bench/latency.sh
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd); OUT=${OUT:?}; mkdir -p "$OUT"
OHA=${OHA:-oha}; DUR=${DUR:-20s}
UP=127.0.0.1:28590; WAF=127.0.0.1:28580
cat > "$OUT/denali.toml" <<CFG
[server]
listen = "$WAF"
upstream = "http://$UP"
[audit]
path = "$OUT/audit.jsonl"
[admin]
enabled = false
[bot]
# one load-generator IP: lift per-IP limits, keep every other check on
rate_limit_enabled = false
CFG
taskset -c 4-7 "$ROOT/target/release/examples/bench_upstream" $UP 2>/dev/null & U=$!
RUST_LOG=warn TOKIO_WORKER_THREADS=4 taskset -c 0-3 "$ROOT/target/release/denali" run -c "$OUT/denali.toml" & D=$!
trap 'kill $U $D 2>/dev/null' EXIT; sleep 1
H=(-H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
   -H 'Accept: text/html,application/json' -H 'Accept-Language: en-US' -H 'sec-ch-ua: "Chromium";v="131"' -H 'sec-fetch-mode: navigate')
URL='/api/products?category=shoes&sort=price&page=2&q=running+shoes'
run() { # name target rate(0=max) conns
  local q=(); [ "$3" != 0 ] && q=(-q "$3")
  taskset -c 8-15 $OHA --no-tui --output-format json -z "$DUR" -c "$4" "${q[@]}" "${H[@]}" "http://$2$URL" > "$OUT/$1-$3.json" 2>/dev/null
  python3 - "$OUT/$1-$3.json" "$1" "$3" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); s=d["summary"]; p=d["latencyPercentiles"]
print(f'{sys.argv[2]:7s} rate={sys.argv[3]:>6s} rps={s["requestsPerSec"]:9.0f} p50={p["p50"]*1e3:.3f}ms p99={p["p99"]*1e3:.3f}ms p99.9={p["p99.9"]*1e3:.3f}ms ok={s["successRate"]:.4f}')
PY
}
for rate in 1000 5000 10000 20000 40000; do run direct $UP $rate 64; run denali $WAF $rate 64; done
run direct $UP 0 128; run denali $WAF 0 128
echo "denali RSS KB: $(ps -o rss= -p $D)"
# attack traffic cost (blocked by the engine, never reaches upstream)
taskset -c 8-15 $OHA --no-tui --output-format json -z 10s -c 64 "${H[@]}" "http://$WAF/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--" > "$OUT/denali-attack.json" 2>/dev/null
python3 -c "import json;d=json.load(open('$OUT/denali-attack.json'));print('attack-only rps=%.0f p99=%.3fms codes=%s'%(d['summary']['requestsPerSec'],d['latencyPercentiles']['p99']*1e3,d['statusCodeDistribution']))"
