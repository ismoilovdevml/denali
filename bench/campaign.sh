#!/usr/bin/env bash
# Full attack campaign against OWASP Juice Shop, once directly and once through Denali.
# Runs on a lab host; every target is on 127.0.0.1. Results land in $OUT.
#   TOOLS=/data/denali/tools OUT=/data/denali/results/run1 bench/campaign.sh
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TOOLS=${TOOLS:?dir with nuclei, sqlmap/, ffuf, gotestwaf/ (nikto runs from the denali-nikto podman image)}
OUT=${OUT:?output dir}
mkdir -p "$OUT"
JUICE=127.0.0.1:28300; WAF=127.0.0.1:28380; ADMIN=127.0.0.1:28391
TOKEN=${DENALI_TOKEN:-campaign-token-0123456789}
export DENALI_AUDIT_KEY=${DENALI_AUDIT_KEY:-campaign-hmac-key-0123456789abcdef}
BIN=$ROOT/target/release/denali
log() { echo "[$(date +%T)] $*" | tee -a "$OUT/campaign.log"; }
mark() { echo "$(date +%s%3N) $1" >> "$OUT/phases.txt"; log "PHASE $1"; }
api() { curl -s -H "Authorization: Bearer $TOKEN" "http://$ADMIN$1"; }

# --- targets ---------------------------------------------------------------
# A fresh Juice Shop before every phase, so one tool crashing the app does not skew the next one.
fresh_juice() {
  podman rm -f denali-juice >/dev/null 2>&1
  podman run -d --name denali-juice -p $JUICE:3000 docker.io/bkimminich/juice-shop:latest >/dev/null
  for i in $(seq 90); do curl -sf -o /dev/null "http://$JUICE/rest/admin/application-version" && return 0; sleep 1; done
  log "juice shop did not come up"; return 1
}
# Did the app survive the run that just finished?
alive() { curl -sf -m 5 -o /dev/null "http://$JUICE/rest/admin/application-version" && echo up || echo DOWN; }
unban() { curl -s -X DELETE -H "Authorization: Bearer $TOKEN" "http://$ADMIN/api/bans/127.0.0.1" >/dev/null; }
fresh_juice; log "juice shop up"

cat > "$OUT/denali.toml" <<CFG
[server]
listen = "$WAF"
upstream = "http://$JUICE"
[waf]
mode = "block"
[audit]
path = "$OUT/audit.jsonl"
hmac_key = "$DENALI_AUDIT_KEY"
[admin]
listen = "$ADMIN"
token = "$TOKEN"
[detect]
paranoia = 1
[bot]
ai_default_action = "log"
[[bot.path_limits]]
path = "/rest/user/login*"
rps = 0.5
burst = 10.0
methods = ["POST"]
[bot.ai_crawlers]
Bytespider = "block"
GPTBot = "challenge"
ClaudeBot = "allow"
CFG
$BIN check -c "$OUT/denali.toml"
RUST_LOG=info $BIN run -c "$OUT/denali.toml" >"$OUT/denali.log" 2>&1 &
DPID=$!
trap 'kill $DPID 2>/dev/null; podman rm -f denali-juice >/dev/null 2>&1' EXIT
sleep 1

UA_BROWSER='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'

# --- legit users in the background for the whole run (false-positive check) ---
legit() {
  local paths=(/ /rest/products/search?q=apple /rest/products/search?q=o%27reilly /api/Products/1 /api/Products/6
    /rest/products/search?q=green+smoothie /assets/i18n/en.json /rest/languages /api/Quantitys/ /rest/admin/application-version
    "/rest/products/search?q=select%20a%20juice" "/rest/products/search?q=union%20of%20flavours")
  local n=0 b=0
  while [ -f "$OUT/.legit" ]; do
    for p in "${paths[@]}"; do
      c=$(curl -s --compressed -o /dev/null -w '%{http_code}' --interface 127.0.0.2 -A "$UA_BROWSER" -H 'Accept: text/html,application/json' \
          -H 'Accept-Language: en-US,en;q=0.9' -H 'sec-ch-ua: "Chromium";v="131"' -H 'sec-fetch-mode: navigate' "http://$WAF$p")
      n=$((n+1)); case $c in 403|429) b=$((b+1)); echo "$p $c" >> "$OUT/legit_blocked.txt";; esac
      [ "$c" = 200 ] || echo "$(date +%s) $p $c" >> "$OUT/legit_non200.txt"
    done
    sleep 0.5
  done
  echo "$n $b" > "$OUT/legit_summary.txt"
}
touch "$OUT/.legit"; legit & LPID=$!

# --- 1. SQL injection exploitation: sqlmap ---------------------------------
mark sqlmap
for tgt in direct:$JUICE waf:$WAF; do
  name=${tgt%%:*}; host=${tgt#*:}; fresh_juice; unban
  timeout 600 python3 "$TOOLS/sqlmap/sqlmap.py" -u "http://$host/rest/products/search?q=apple" -p q --batch \
    --dbms=sqlite --level 2 --risk 1 --technique=BU --threads 4 --flush-session --output-dir="$OUT/sqlmap-$name" \
    >"$OUT/sqlmap-$name.txt" 2>&1
  if grep -q "is vulnerable\|sqlmap identified the following injection" "$OUT/sqlmap-$name.txt"; then r=EXPLOITED; else r=NOT_EXPLOITED; fi
  log "sqlmap $name: $r app=$(alive)"; echo "sqlmap $name $r $(alive)" >> "$OUT/outcomes.txt"
done

# --- 2. Template scanner: nuclei --------------------------------------------
mark nuclei
for tgt in direct:$JUICE waf:$WAF; do
  name=${tgt%%:*}; host=${tgt#*:}; fresh_juice; unban
  timeout 900 "$TOOLS/nuclei" -u "http://$host" -tags sqli,xss,lfi,rce,exposure,misconfig,cve,traversal,ssrf,ssti \
    -rl 300 -c 50 -silent -jsonl -o "$OUT/nuclei-$name.jsonl" -stats -si 30 >"$OUT/nuclei-$name.log" 2>&1
  n=$(wc -l < "$OUT/nuclei-$name.jsonl" 2>/dev/null || echo 0)
  a=$(alive); log "nuclei $name findings: $n app=$a"; echo "nuclei $name $n $a" >> "$OUT/outcomes.txt"
done

# --- 3. Web server scanner: nikto (after nuclei got banned, unban first) ---
mark nikto
for tgt in direct:$JUICE waf:$WAF; do
  name=${tgt%%:*}; host=${tgt#*:}; fresh_juice; unban
  mkdir -p "$OUT/nikto"; chmod 777 "$OUT/nikto"
  timeout 900 podman run --rm --network host -v "$OUT/nikto":/out:Z denali-nikto -h "http://$host" -maxtime 600s \
    -nointeractive -Format txt -o "/out/nikto-$name.txt" > "$OUT/nikto-$name.log" 2>&1
  n=$(grep -c '^+ ' "$OUT/nikto/nikto-$name.txt" 2>/dev/null || echo 0)
  a=$(alive); log "nikto $name items: $n app=$a"; echo "nikto $name $n $a" >> "$OUT/outcomes.txt"
done

# --- 4. Content discovery: ffuf --------------------------------------------
mark ffuf
[ -f "$TOOLS/common.txt" ] || curl -sL -o "$TOOLS/common.txt" https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt
for tgt in direct:$JUICE waf:$WAF; do
  name=${tgt%%:*}; host=${tgt#*:}; fresh_juice; unban
  timeout 600 "$TOOLS/ffuf" -u "http://$host/FUZZ" -w "$TOOLS/common.txt" -mc 200,204,301,302,307,401 -ac -t 40 \
    -H "User-Agent: $UA_BROWSER" -of json -o "$OUT/ffuf-$name.json" -s >/dev/null 2>&1
  n=$(python3 -c "import json;print(len(json.load(open('$OUT/ffuf-$name.json'))['results']))" 2>/dev/null || echo 0)
  a=$(alive); log "ffuf $name hits: $n app=$a"; echo "ffuf $name $n $a" >> "$OUT/outcomes.txt"
done

# --- 5. Credential stuffing on the login API --------------------------------
mark stuffing
for tgt in direct:$JUICE waf:$WAF; do
  name=${tgt%%:*}; host=${tgt#*:}; ok=0; limited=0; fresh_juice; unban
  for i in $(seq 300); do
    c=$(curl -s -o /dev/null -w '%{http_code}' -A "$UA_BROWSER" -H 'Content-Type: application/json' \
       -d "{\"email\":\"user$i@juice-sh.op\",\"password\":\"Passw0rd$i\"}" "http://$host/rest/user/login")
    case $c in 429|403) limited=$((limited+1));; *) ok=$((ok+1));; esac
  done
  log "stuffing $name: reached_app=$ok limited=$limited"; echo "stuffing $name $ok $limited" >> "$OUT/outcomes.txt"
done

# --- 6. AI crawlers and bots ------------------------------------------------
mark bots
fresh_juice; unban
python3 "$ROOT/bench/bots.py" "http://$WAF" > "$OUT/bots.json"
log "bots: $(python3 -c "import json;d=json.load(open('$OUT/bots.json'));print({k:v['codes'] for k,v in d.items()})")"

# --- 7. GoTestWAF payload coverage: separate instance, bot module off (engine only), PL1 and PL2 ---
mark gotestwaf
for pl in 1 2; do
  OUT="$OUT/gotestwaf-pl$pl" GTW_BIN=./gotestwaf-linux "$ROOT/scripts/gotestwaf.sh" "$TOOLS/gotestwaf" $pl > "$OUT/gotestwaf-pl$pl.txt" 2>&1
  log "gotestwaf pl$pl: $(grep -A3 'Summary' -m1 "$OUT/gotestwaf-pl$pl.txt" >/dev/null; grep -E '│ +Score' "$OUT/gotestwaf-pl$pl.txt" | tr -s ' ')"
done

mark end
rm -f "$OUT/.legit"; wait $LPID
api /api/stats > "$OUT/stats.json"; api /api/bot > "$OUT/bot.json"; api /api/bans > "$OUT/bans.json"
curl -s -H "Authorization: Bearer $TOKEN" "http://$ADMIN/metrics" > "$OUT/metrics.txt"
log "legit traffic (sent blocked): $(cat "$OUT/legit_summary.txt")"
kill -TERM $DPID; sleep 1
$BIN verify-audit "$OUT/audit.jsonl" > "$OUT/verify-audit.json"; log "audit: $(python3 -c "import json;print(json.load(open('$OUT/verify-audit.json'))['message'])")"
log DONE
