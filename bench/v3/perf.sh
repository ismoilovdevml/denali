#!/usr/bin/env bash
# Performance and resilience of Denali under the conditions the first benchmark skipped:
#   1. TLS (HTTP/1.1 and HTTP/2) latency at fixed rates, next to plain HTTP
#   2. small-GET latency while 40 clients POST 512 KiB bodies
#   3. a legitimate client's latency during a slowloris and slow-body attack (slowhttptest)
#   4. a soak run with resident memory sampled every 30 s
# Denali on cores 0-3, upstream on 4-7, load on 8-15.  OUT=/data/denali/v3/perf SOAK_MIN=60 bench/v3/perf.sh
# Optional: BIN (dir with denali + examples/bench_upstream; default target/release), PORT_BASE
# (three ports from it; default 29880), SECTIONS (subset of "1234"; default all).
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:?}; mkdir -p "$OUT"; OHA=${OHA:-/data/denali/.cargo/bin/oha}; SOAK_MIN=${SOAK_MIN:-60}
BIN=${BIN:-$ROOT/target/release}; PB=${PORT_BASE:-29880}; SECTIONS=${SECTIONS:-1234}
UP=127.0.0.1:$((PB + 10)); HTTP=127.0.0.1:$PB; TLS=127.0.0.1:$((PB + 1))
on() { [[ $SECTIONS == *$1* ]]; }
log() { echo "[$(date +%T)] $*"; }
taskset -c 4-7 "$BIN/examples/bench_upstream" $UP 2>/dev/null &
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=bench.local" \
  -addext "subjectAltName=DNS:bench.local,IP:127.0.0.1" -keyout "$OUT/key.pem" -out "$OUT/cert.pem" 2>/dev/null
cat > "$OUT/denali.toml" <<CFG
[server]
listen = "$HTTP"
upstream = "http://$UP"
# One load-generator IP sends the 40 parallel large POSTs (builds before 0.2.1 ignore the key).
inspect_queue_per_ip = 0
[tls]
listen = "$TLS"
cert = "$OUT/cert.pem"
key = "$OUT/key.pem"
[audit]
path = "$OUT/audit.jsonl"
[admin]
enabled = false
[bot]
# One load-generator IP: lift per-IP limits; every other check stays on.
rate_limit_enabled = false
CFG
RUST_LOG=warn TOKIO_WORKER_THREADS=4 taskset -c 0-3 "$BIN/denali" run -c "$OUT/denali.toml" > "$OUT/denali.log" 2>&1 &
DP=$!; trap 'kill $DP $(jobs -p) 2>/dev/null; podman rm -f denali-v3-slow >/dev/null 2>&1' EXIT; sleep 1
H=(-H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
   -H 'Accept: text/html,application/json' -H 'Accept-Language: en-US' -H 'sec-ch-ua: "Chromium";v="131"' -H 'sec-fetch-mode: navigate')
URL='/api/products?category=shoes&sort=price&page=2&q=running+shoes'
row() { python3 - "$1" "$2" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); s=d["summary"]; p=d["latencyPercentiles"]
print(f'{sys.argv[2]:28s} rps={s["requestsPerSec"]:9.0f} p50={p["p50"]*1e3:7.3f}ms p99={p["p99"]*1e3:7.3f}ms p99.9={p["p99.9"]*1e3:7.3f}ms ok={s["successRate"]:.4f}')
PY
}
on 1 && log "== 1. protocols at fixed rates"
on 1 && for rate in 1000 10000 0; do
  q=(); c=64; [ $rate != 0 ] && q=(-q $rate) || c=128
  taskset -c 8-15 $OHA --no-tui --output-format json -z 20s -c $c "${q[@]}" "${H[@]}" "http://$HTTP$URL" > "$OUT/h1-$rate.json" 2>/dev/null; row "$OUT/h1-$rate.json" "http/1.1 rate=$rate"
  taskset -c 8-15 $OHA --no-tui --output-format json -z 20s -c $c "${q[@]}" --insecure "${H[@]}" "https://$TLS$URL" > "$OUT/tls1-$rate.json" 2>/dev/null; row "$OUT/tls1-$rate.json" "https h1 rate=$rate"
  taskset -c 8-15 $OHA --no-tui --output-format json -z 20s -c $c "${q[@]}" --insecure --http2 -p 8 "${H[@]}" "https://$TLS$URL" > "$OUT/tls2-$rate.json" 2>/dev/null; row "$OUT/tls2-$rate.json" "https h2 rate=$rate"
done
if on 2; then
log "== 2. small GETs while 40 clients POST 512 KiB"
head -c 524288 /dev/urandom | base64 -w0 | head -c 524288 > "$OUT/body.txt"
taskset -c 8-15 $OHA --no-tui --output-format json -z 20s -c 32 -q 2000 "${H[@]}" "http://$HTTP$URL" > "$OUT/get-alone.json" 2>/dev/null; row "$OUT/get-alone.json" "GET alone 2k rps"
log "   control: the same POST load straight to the upstream"
taskset -c 12-15 $OHA --no-tui -z 15s -c 40 -m POST -T 'application/x-www-form-urlencoded' -D "$OUT/body.txt" "${H[@]}" "http://$UP/upload" > "$OUT/post-direct.txt" 2>&1
grep -E "Requests/sec|\[[0-9]{3}\]" "$OUT/post-direct.txt" | head -4
taskset -c 12-15 $OHA --no-tui -z 25s -c 40 -m POST -T 'application/x-www-form-urlencoded' -D "$OUT/body.txt" "${H[@]}" "http://$HTTP/upload" > "$OUT/post-load.txt" 2>&1 &
POSTPID=$!
sleep 3
taskset -c 8-11 $OHA --no-tui --output-format json -z 20s -c 32 -q 2000 "${H[@]}" "http://$HTTP$URL" > "$OUT/get-under-post.json" 2>/dev/null; row "$OUT/get-under-post.json" "GET under 40x512KiB POST"
wait $POSTPID; grep -E "Requests/sec|\[[0-9]{3}\]" "$OUT/post-load.txt" | head -5
fi
if on 3; then
log "== 3. legitimate client during slowloris + slow body"
podman rm -f denali-v3-slow >/dev/null 2>&1
podman run -d --name denali-v3-slow --network host docker.io/shekyan/slowhttptest -H -c 4000 -r 400 -i 10 -l 120 -u "http://$HTTP/" >/dev/null
sleep 20
taskset -c 8-15 $OHA --no-tui --output-format json -z 20s -c 16 -q 500 "${H[@]}" "http://$HTTP$URL" > "$OUT/get-under-slowloris.json" 2>/dev/null; row "$OUT/get-under-slowloris.json" "GET during slowloris"
podman rm -f denali-v3-slow >/dev/null 2>&1
podman run -d --name denali-v3-slow --network host docker.io/shekyan/slowhttptest -B -c 2000 -r 200 -i 10 -s 8192 -l 120 -u "http://$HTTP/upload" >/dev/null
sleep 20
taskset -c 8-15 $OHA --no-tui --output-format json -z 20s -c 16 -q 500 "${H[@]}" "http://$HTTP$URL" > "$OUT/get-under-slowbody.json" 2>/dev/null; row "$OUT/get-under-slowbody.json" "GET during slow body"
podman logs --tail 6 denali-v3-slow 2>&1 | tail -4; podman rm -f denali-v3-slow >/dev/null 2>&1
fi
if on 4; then
log "== 4. soak ${SOAK_MIN} min: 3k rps benign + 300 rps attacks, RSS every 30 s"
( while kill -0 $DP 2>/dev/null; do echo "$(date +%s) $(ps -o rss= -p $DP)"; sleep 30; done ) > "$OUT/rss.txt" &
taskset -c 8-13 $OHA --no-tui -z ${SOAK_MIN}m -c 64 -q 3000 "${H[@]}" "http://$HTTP$URL" > "$OUT/soak-benign.txt" 2>&1 &
S1=$!
taskset -c 14-15 $OHA --no-tui -z ${SOAK_MIN}m -c 8 -q 300 "${H[@]}" "http://$HTTP/search?q=1%27%20union%20select%20password%20from%20users--" > "$OUT/soak-attack.txt" 2>&1 &
S2=$!
wait $S1 $S2
python3 - "$OUT/rss.txt" <<'PY'
import sys
r=[(int(a),int(b)) for a,b in (l.split() for l in open(sys.argv[1]) if len(l.split())==2)]
print(f"RSS samples={len(r)} start={r[0][1]/1024:.1f} MB max={max(b for _,b in r)/1024:.1f} MB end={r[-1][1]/1024:.1f} MB")
half=r[len(r)//2:]; slope=(half[-1][1]-half[0][1])/1024/max(1,(half[-1][0]-half[0][0])/3600)
print(f"second-half growth: {slope:.2f} MB/hour")
PY
grep -E "Requests/sec|Success rate|\[2|\[4|\[5" "$OUT/soak-benign.txt" "$OUT/soak-attack.txt" | head -10
fi
log PERF_DONE
