#!/usr/bin/env bash
# SIEM delivery test with real receivers: Grafana Loki, Splunk (HEC), syslog-ng (TCP) and a webhook.
# Denali gets N blocked requests; each receiver's count is compared with Denali's own sink counters.
#   OUT=/data/denali/v3/siem N=500 bench/v3/siem.sh
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:?}; N=${N:-500}; mkdir -p "$OUT" && chmod 700 "$OUT"
LOKI=37410; HEC=37420; SPLUNK_API=37422; SYSLOG=37430; HOOK=37440; WAF=37450; ADMIN=37451; UP=37452
rnd() { head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
SPW=$(rnd); HECTOK=$(python3 -c "import uuid;print(uuid.uuid4())"); ATOK=$(rnd)
printf '%s' "$SPW" > "$OUT/splunk.pass"; printf '%s' "$HECTOK" > "$OUT/hec.token"; printf '%s' "$ATOK" > "$OUT/admin.token"
chmod 600 "$OUT"/*.pass "$OUT"/*.token
cleanup() { podman rm -f denali-v3-loki denali-v3-splunk denali-v3-syslog >/dev/null 2>&1; kill $(jobs -p) 2>/dev/null; }
trap cleanup EXIT

echo "== receivers"
# wait_port <name> <port> <container-or-empty> <seconds>
wait_port() {
  for _ in $(seq "$4"); do (exec 3<>/dev/tcp/127.0.0.1/$2) 2>/dev/null && { echo "$1 up on :$2"; return 0; }; sleep 1; done
  echo "$1 NOT up on :$2"; [ -n "$3" ] && podman logs --tail 15 "$3" 2>&1 | cut -c1-200; return 1
}
podman rm -f denali-v3-loki denali-v3-splunk denali-v3-syslog >/dev/null 2>&1
podman run -d --name denali-v3-loki --network host docker.io/grafana/loki:3.5.0 \
  -config.file=/etc/loki/local-config.yaml -server.http-listen-port=$LOKI -server.grpc-listen-port=$((LOKI+1)) >/dev/null
mkdir -p "$OUT/syslog" && chmod 777 "$OUT/syslog" && chcon -R -t container_file_t "$OUT"
cat > "$OUT/syslog-ng.conf" <<CFG
@version: current
# syslog() understands RFC 6587 octet-counting framing and RFC 5424 headers, as Denali sends them.
source s_net { syslog(transport("tcp") port($SYSLOG)); };
destination d_file { file("/out/denali.log"); };
log { source(s_net); destination(d_file); };
CFG
podman run -d --name denali-v3-syslog --network host --entrypoint /usr/sbin/syslog-ng \
  -v "$OUT/syslog-ng.conf:/etc/syslog-ng/syslog-ng.conf:Z" -v "$OUT/syslog:/out:Z" \
  docker.io/balabit/syslog-ng:latest -F -f /etc/syslog-ng/syslog-ng.conf >/dev/null
podman run -d --name denali-v3-splunk -p 127.0.0.1:$HEC:8088 -p 127.0.0.1:$SPLUNK_API:8089 \
  -e SPLUNK_START_ARGS=--accept-license -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
  -e SPLUNK_PASSWORD="$SPW" -e SPLUNK_HEC_TOKEN="$HECTOK" -e SPLUNK_HEC_SSL=false docker.io/splunk/splunk:9.4 >/dev/null
python3 - "$HOOK" "$OUT/webhook.count" <<'PY' &
import http.server, json, sys
port, out = int(sys.argv[1]), sys.argv[2]; n = [0]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        try: d = json.loads(body); n[0] += len(d) if isinstance(d, list) else len(d.get("events", [d]))
        except Exception: pass
        open(out, "w").write(str(n[0])); self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
PY
wait_port loki $LOKI denali-v3-loki 60
for _ in $(seq 60); do [ "$(curl -s http://127.0.0.1:$LOKI/ready)" = ready ] && break; sleep 2; done; echo "loki ready: $(curl -s http://127.0.0.1:$LOKI/ready)"
wait_port syslog-ng $SYSLOG denali-v3-syslog 30
wait_port webhook $HOOK "" 10
echo "waiting for Splunk HEC (first start takes a few minutes)"
for _ in $(seq 120); do curl -s "http://127.0.0.1:$HEC/services/collector/health" | grep -q "HEC is healthy" && break; sleep 5; done
echo "splunk hec: $(curl -s http://127.0.0.1:$HEC/services/collector/health)"

echo "== denali with four sinks"
"$ROOT/target/release/examples/bench_upstream" 127.0.0.1:$UP 2>/dev/null &
cat > "$OUT/denali.toml" <<CFG
[server]
listen = "127.0.0.1:$WAF"
upstream = "http://127.0.0.1:$UP"
[audit]
path = "$OUT/audit.jsonl"
[admin]
listen = "127.0.0.1:$ADMIN"
token_file = "$OUT/admin.token"
[bot]
rate_limit_enabled = false
auto_ban = false
[[audit.sink]]
type = "loki"
url = "http://127.0.0.1:$LOKI/loki/api/v1/push"
[[audit.sink]]
type = "splunk_hec"
url = "http://127.0.0.1:$HEC/services/collector/event"
token_file = "$OUT/hec.token"
[[audit.sink]]
type = "syslog"
address = "127.0.0.1:$SYSLOG"
protocol = "tcp"
format = "cef"
[[audit.sink]]
type = "webhook"
url = "http://127.0.0.1:$HOOK/denali"
CFG
"$ROOT/target/release/denali" check -c "$OUT/denali.toml" || exit 1
"$ROOT/target/release/denali" run -c "$OUT/denali.toml" > "$OUT/denali.log" 2>&1 &
DP=$!; sleep 1
echo "sending $N blocked requests"
for i in $(seq "$N"); do
  curl -s -o /dev/null -A 'Mozilla/5.0 Chrome/131' "http://127.0.0.1:$WAF/search?id=$i&q=1%27%20union%20select%20password%20from%20users--"
done
# Let every sink drain or give up (max_retries with backoff) before reading the counters.
sleep 60
echo "== counts"
curl -s -H "Authorization: Bearer $ATOK" "http://127.0.0.1:$ADMIN/metrics" | grep -E '^denali_audit_sink_records_total' | tee "$OUT/denali-sink-metrics.txt"
loki=$(curl -s -G "http://127.0.0.1:$LOKI/loki/api/v1/query" --data-urlencode "query=sum(count_over_time({job=~\".+\"}[1h]))" | python3 -c "import json,sys;r=json.load(sys.stdin)['data']['result'];print(r[0]['value'][1] if r else 0)" 2>/dev/null || echo err)
[ "$loki" = 0 ] && loki=$(curl -s -G "http://127.0.0.1:$LOKI/loki/api/v1/query" --data-urlencode 'query=sum(count_over_time({action=~".+"}[1h]))' | python3 -c "import json,sys;r=json.load(sys.stdin)['data']['result'];print(r[0]['value'][1] if r else 0)")
splunk=$(curl -sk -u "admin:$SPW" "https://127.0.0.1:$SPLUNK_API/services/search/jobs/export" -d search="search index=main earliest=-1h | stats count" -d output_mode=json 2>/dev/null | python3 -c "import json,sys
for l in sys.stdin:
    l=l.strip()
    if l:
        d=json.loads(l)
        if d.get('result'): print(d['result']['count'])" | tail -1)
sys=$(grep -o "CEF:0|Denali" "$OUT/syslog/denali.log" 2>/dev/null | wc -l)
hook=$(cat "$OUT/webhook.count" 2>/dev/null || echo 0)
printf 'sent=%s loki=%s splunk=%s syslog=%s webhook=%s\n' "$N" "$loki" "${splunk:-err}" "$sys" "$hook" | tee "$OUT/result.txt"
head -c 400 "$OUT/syslog/denali.log"; echo
kill -TERM $DP; sleep 1
"$ROOT/target/release/denali" verify-audit "$OUT/audit.jsonl" | grep -E '"records"|"ok"' 
echo SIEM_DONE
