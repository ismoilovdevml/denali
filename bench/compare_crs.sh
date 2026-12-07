#!/usr/bin/env bash
# Reference point: ModSecurity v3 + OWASP CRS (official owasp/modsecurity-crs:nginx image) measured
# with the same GoTestWAF suite and the same latency profile as Denali.
#   GTW=/data/denali/tools/gotestwaf OUT=/data/denali/results/crs bench/compare_crs.sh
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd); OUT=${OUT:?}; GTW=${GTW:?}; mkdir -p "$OUT"
OHA=${OHA:-oha}; DUR=${DUR:-20s}; UP=127.0.0.1:28690; CRS_PORT=28680
taskset -c 4-7 "$ROOT/target/release/examples/bench_upstream" $UP 2>/dev/null & U=$!
trap 'kill $U 2>/dev/null; podman rm -f denali-crs >/dev/null 2>&1' EXIT
for PL in 1 2; do
  podman rm -f denali-crs >/dev/null 2>&1
  podman run -d --name denali-crs --network host --cpuset-cpus 0-3 \
    -e PORT=$CRS_PORT -e BACKEND=http://$UP -e PARANOIA=$PL -e BLOCKING_PARANOIA=$PL -e ANOMALY_INBOUND=5 \
    -e MODSEC_RULE_ENGINE=On -e NGINX_WORKER_PROCESSES=4 -e SERVER_NAME=localhost \
    docker.io/owasp/modsecurity-crs:nginx >/dev/null
  for i in $(seq 60); do curl -s -o /dev/null "http://127.0.0.1:$CRS_PORT/" && break; sleep 1; done
  podman image inspect docker.io/owasp/modsecurity-crs:nginx --format '{{index .Labels "org.opencontainers.image.version"}} {{.Created}}' > "$OUT/image.txt"
  (cd "$GTW" && ./gotestwaf-linux --url "http://127.0.0.1:$CRS_PORT/" --blockStatusCodes 403 --passStatusCodes 200 \
    --skipWAFIdentification --skipWAFBlockCheck --noEmailReport --reportFormat json --reportPath "$OUT/gtw-pl$PL" \
    --reportName gtw --workers 16 --wafName "modsec-crs-pl$PL" 2>&1 | tail -12) > "$OUT/gotestwaf-pl$PL.txt"
  grep -E 'Application Security|API Security|Score' "$OUT/gotestwaf-pl$PL.txt"
  if [ $PL = 1 ]; then
    H=(-H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
       -H 'Accept: text/html,application/json' -H 'Accept-Language: en-US' -H 'sec-ch-ua: "Chromium";v="131"' -H 'sec-fetch-mode: navigate')
    URL='/api/products?category=shoes&sort=price&page=2&q=running+shoes'
    for rate in 1000 5000 10000 20000 40000 0; do
      q=(); c=64; [ $rate != 0 ] && q=(-q $rate) || c=128
      taskset -c 8-15 $OHA --no-tui --output-format json -z "$DUR" -c $c "${q[@]}" "${H[@]}" "http://127.0.0.1:$CRS_PORT$URL" > "$OUT/crs-$rate.json" 2>/dev/null
      python3 -c "import json;d=json.load(open('$OUT/crs-$rate.json'));s=d['summary'];p=d['latencyPercentiles'];print('crs rate=%6s rps=%9.0f p50=%.3fms p99=%.3fms p99.9=%.3fms ok=%.4f'%('$rate',s['requestsPerSec'],p['p50']*1e3,p['p99']*1e3,p['p99.9']*1e3,s['successRate']))"
    done
    echo "crs RSS KB: $(podman stats --no-stream --format '{{.MemUsage}}' denali-crs)"
  fi
done
