#!/usr/bin/env bash
# Start / stop the WAFs under comparison, each on 4 pinned cores in front of the same upstream.
#   bench/v3/wafs.sh start <denali|coraza|modsec> <listen-port> <upstream host:port> [paranoia]
#   bench/v3/wafs.sh stop  <denali|coraza|modsec> <listen-port>
# Runs on the lab VM. State lives in $V3 (default /data/denali/v3).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
V3=${V3:-/data/denali/v3}; TOOLS=${TOOLS:-/data/denali/tools}; CPUS=${CPUS:-0-3}
cmd=$1; waf=$2; port=$3; up=${4:-}; pl=${5:-1}
dir=$V3/$waf-$port; mkdir -p "$dir"
case "$cmd/$waf" in
start/denali)
  cat > "$dir/denali.toml" <<CFG
[server]
listen = "127.0.0.1:$port"
upstream = "http://$up"
[waf]
mode = "block"
[detect]
paranoia = $pl
[audit]
path = "$dir/audit.jsonl"
[admin]
enabled = false
[bot]
# Payload suites send from one IP: no rate limits, bans or bot heuristics, so the score is the engine's.
enabled = false
CFG
  RUST_LOG=warn TOKIO_WORKER_THREADS=4 taskset -c "$CPUS" "$ROOT/target/release/denali" run -c "$dir/denali.toml" >"$dir/log" 2>&1 &
  echo $! > "$dir/pid" ;;
start/coraza)
  cat > "$dir/coraza.conf" <<CFG
Include $TOOLS/compare/crs/crs-setup.conf.example
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=$pl"
Include $TOOLS/compare/crs/rules/*.conf
CFG
  cat > "$dir/Caddyfile" <<CFG
{
	order coraza_waf first
	admin off
	auto_https off
}
:$port {
	bind 127.0.0.1
	coraza_waf {
		directives \`
			SecRuleEngine On
			SecRequestBodyAccess On
			SecResponseBodyAccess Off
			Include $dir/coraza.conf
		\`
	}
	reverse_proxy $up
}
CFG
  GOMAXPROCS=4 taskset -c "$CPUS" "$TOOLS/compare/caddy-coraza-linux" run --config "$dir/Caddyfile" --adapter caddyfile >"$dir/log" 2>&1 &
  echo $! > "$dir/pid" ;;
start/modsec)
  podman rm -f "denali-v3-modsec-$port" >/dev/null 2>&1 || true
  podman run -d --name "denali-v3-modsec-$port" --network host --cpuset-cpus "$CPUS" \
    -e PORT=$port -e SSL_PORT=$((port+1000)) -e BACKEND=http://$up -e PARANOIA=$pl -e BLOCKING_PARANOIA=$pl -e ANOMALY_INBOUND=5 \
    -e MODSEC_RULE_ENGINE=On -e MODSEC_AUDIT_ENGINE=Off -e NGINX_WORKER_PROCESSES=4 -e SERVER_NAME=localhost \
    docker.io/owasp/modsecurity-crs:nginx >/dev/null ;;
start/safeline) : ;;   # always-on stack, configured in its console; just wait for the port below
stop/safeline) : ;;
stop/modsec) podman rm -f "denali-v3-modsec-$port" >/dev/null 2>&1 || true ;;
stop/*) [ -f "$dir/pid" ] && kill "$(cat "$dir/pid")" 2>/dev/null || true ;;
*) echo "usage: $0 start|stop denali|coraza|modsec|safeline port [upstream] [paranoia]" >&2; exit 2 ;;
esac
if [ "$cmd" = start ]; then
  for _ in $(seq 60); do curl -s -o /dev/null "http://127.0.0.1:$port/" && exit 0; sleep 0.5; done
  echo "$waf on :$port did not come up; see $dir/log" >&2; exit 1
fi
