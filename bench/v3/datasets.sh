#!/usr/bin/env bash
# Public payload suites against every WAF, same upstream, same 4 cores:
#   GoTestWAF (Wallarm) and blazehttp (SafeLine's own benchmark: 33,219 benign + 658 attack requests).
#   blazehttp is run with bench/v3/blazehttp-force-block.patch (-b 403): its probe URL carries raw < > "
#   that RFC 3986 parsers reject with 400, so its auto-detected "block code" would be wrong for Denali.
#   OUT=/data/denali/v3/datasets bench/v3/datasets.sh [denali coraza modsec]
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TOOLS=${TOOLS:-/data/denali/tools}; OUT=${OUT:?}; mkdir -p "$OUT"
WAFS=${*:-denali coraza modsec}
UP=127.0.0.1:37190
taskset -c 4-7 "$ROOT/target/release/examples/bench_upstream" $UP 2>/dev/null & UPID=$!
trap 'kill $UPID 2>/dev/null' EXIT
sleep 0.5
# Keep listen ports below the ephemeral range (32768+): blazehttp opens ~34k client sockets whose
# TIME_WAIT source ports would otherwise collide with the next WAF's listener.
port=${PORT_BASE:-29200}
for waf in $WAFS; do
  for pl in ${PLS:-1 2}; do
    port=$((port+1))
    if [ "$waf" = safeline ]; then
      # SafeLine is configured in its own console (application "bench-payload-suites": :37103 -> $UP,
      # defense mode, default protection). It has no paranoia levels, so it runs once.
      [ "$pl" = 2 ] && continue
      port=${SAFELINE_PORT:-37103}
    fi
    echo "== $waf PL$pl on :$port"
    "$ROOT/bench/v3/wafs.sh" start "$waf" $port $UP $pl || { echo "skip $waf"; continue; }
    [ -z "${SKIP_GTW:-}" ] && (cd "$TOOLS/gotestwaf" && timeout 1800 taskset -c 8-15 ./gotestwaf-linux --url "http://127.0.0.1:$port/" \
      --blockStatusCodes 403 --passStatusCodes 200 --skipWAFIdentification --skipWAFBlockCheck --noEmailReport \
      --reportFormat json --reportPath "$OUT/gtw-$waf-pl$pl" --reportName gtw --workers 16 --wafName "$waf-pl$pl" \
      > "$OUT/gtw-$waf-pl$pl.txt" 2>&1)
    grep -E "Application Security|API Security|Score" "$OUT/gtw-$waf-pl$pl.txt" 2>/dev/null | tail -3
    (cd "$TOOLS/compare/blazehttp" && timeout 3600 taskset -c 8-15 ./blazehttp-patched -b 403 -t "http://127.0.0.1:$port" -c 16 \
      > "$OUT/blaze-$waf-pl$pl.txt" 2>&1)
    tail -c 700 "$OUT/blaze-$waf-pl$pl.txt" | grep -E "检出率|误报率|准确率|平均耗时"
    "$ROOT/bench/v3/wafs.sh" stop "$waf" $port
  done
done
echo DATASETS_DONE
