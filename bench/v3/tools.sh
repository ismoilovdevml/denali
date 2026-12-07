#!/usr/bin/env bash
# Real scanning and exploitation tools against OWASP Juice Shop and DVWA, once per system:
# direct (no WAF), Denali, SafeLine, Coraza+CRS, ModSecurity+CRS. Every target is on 127.0.0.1.
# Each row records whether the tool succeeded and whether the app was still up afterwards.
#   OUT=/data/denali/v3/tools bench/v3/tools.sh [systems...]
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TOOLS=${TOOLS:-/data/denali/tools}; OUT=${OUT:?}; mkdir -p "$OUT"
SYSTEMS=${*:-direct denali safeline coraza modsec}
# Below the ephemeral range (32768+), so a client socket in TIME_WAIT can never block the bind.
JUICE=${JUICE:-29700}; DVWA=${DVWA:-29710}
# TAG separates container names so several systems can be measured at the same time.
TAG=${TAG:-v3}
RES="$OUT/results.jsonl"; : > "$RES"
log() { echo "[$(date +%T)] $*"; }
rec() { printf '{"system":"%s","tool":"%s","target":"%s","outcome":"%s","detail":"%s","app":"%s"}\n' "$@" >> "$RES"; log "$1 $2 $3 -> $4 ($5) app=$6"; }

fresh_apps() {
  podman rm -f denali-$TAG-juice denali-$TAG-dvwa >/dev/null 2>&1
  podman run -d --name denali-$TAG-juice -p 127.0.0.1:$JUICE:3000 docker.io/bkimminich/juice-shop:latest >/dev/null
  podman run -d --name denali-$TAG-dvwa -p 127.0.0.1:$DVWA:80 docker.io/vulnerables/web-dvwa:latest >/dev/null
  for c in denali-$TAG-juice denali-$TAG-dvwa; do
    [ "$(podman inspect -f '{{.State.Running}}' $c 2>/dev/null)" = true ] || { log "$c did not start"; podman logs --tail 3 $c; return 1; }
  done
  for _ in $(seq 90); do curl -sf -o /dev/null http://127.0.0.1:$JUICE/rest/admin/application-version && break; sleep 1; done
  COOKIE=$(python3 "$ROOT/bench/v3/dvwa_session.py" http://127.0.0.1:$DVWA) || { log "DVWA init failed"; return 1; }
}
juice_up() { curl -sf -m 5 -o /dev/null http://127.0.0.1:$JUICE/rest/admin/application-version && echo up || echo DOWN; }
dvwa_up() { curl -sf -m 5 -o /dev/null http://127.0.0.1:$DVWA/login.php && echo up || echo DOWN; }

# start_front <system>: sets J and D to the ports that front Juice Shop and DVWA for that system.
start_front() {
  case $1 in
    direct) J=$JUICE; D=$DVWA ;;
    safeline) J=37101; D=37102 ;;   # SafeLine console applications: :37101 -> $JUICE, :37102 -> $DVWA
    denali|coraza|modsec)
      # Ports below the ephemeral range (32768+), so client sockets in TIME_WAIT cannot collide.
      local base=29120
      case $1 in coraza) base=29130 ;; modsec) base=29140 ;; esac
      J=$((base+1)); D=$((base+2))
      if [ "$1" = denali ]; then
        # Realistic defaults: block mode, bot defence and rate limits on (not the payload-suite profile).
        for p in "$J:$JUICE" "$D:$DVWA"; do
          dir=$OUT/denali-${p%%:*}; mkdir -p "$dir"
          cat > "$dir/denali.toml" <<CFG
[server]
listen = "127.0.0.1:${p%%:*}"
upstream = "http://127.0.0.1:${p##*:}"
[audit]
path = "$dir/audit.jsonl"
[admin]
enabled = false
CFG
          RUST_LOG=warn taskset -c 0-3 "$ROOT/target/release/denali" run -c "$dir/denali.toml" > "$dir/log" 2>&1 &
          echo $! > "$dir/pid"
        done
        sleep 1
      else
        V3=$OUT/fronts "$ROOT/bench/v3/wafs.sh" start "$1" $J 127.0.0.1:$JUICE 1 >/dev/null
        V3=$OUT/fronts "$ROOT/bench/v3/wafs.sh" start "$1" $D 127.0.0.1:$DVWA 1 >/dev/null
      fi ;;
  esac
}
stop_front() {
  case $1 in
    denali) for f in "$OUT"/denali-*/pid; do kill "$(cat "$f")" 2>/dev/null; done ;;
    coraza|modsec) V3=$OUT/fronts "$ROOT/bench/v3/wafs.sh" stop "$1" $J; V3=$OUT/fronts "$ROOT/bench/v3/wafs.sh" stop "$1" $D ;;
  esac
}

PASSLIST=$OUT/passwords.txt
python3 -c "
w=[f'Winter{y}!' for y in range(1990,2100)]+[f'pass{n}' for n in range(140)]
w.insert(240,'password'); print('\n'.join(w))" > "$PASSLIST"

for sys in $SYSTEMS; do
  log "===== $sys"
  for tool in sqlmap_juice sqlmap_dvwa commix dalfox nuclei nikto ffuf hydra upload; do
    fresh_apps || continue
    start_front "$sys"
    o="$OUT/$sys-$tool"; out=fail; detail=""
    case $tool in
      sqlmap_juice)
        timeout 600 python3 "$TOOLS/sqlmap/sqlmap.py" -u "http://127.0.0.1:$J/rest/products/search?q=apple" -p q --batch \
          --dbms=sqlite --level 2 --risk 1 --technique=BU --threads 4 --flush-session --output-dir="$o.d" > "$o.txt" 2>&1
        grep -q "sqlmap identified the following injection" "$o.txt" && out=exploited || out=not_exploited ;;
      sqlmap_dvwa)
        timeout 600 python3 "$TOOLS/sqlmap/sqlmap.py" -u "http://127.0.0.1:$D/vulnerabilities/sqli/?id=1&Submit=Submit" \
          --cookie="$COOKIE" -p id --batch --dbms=mysql --technique=BEU --threads 4 --flush-session --output-dir="$o.d" > "$o.txt" 2>&1
        grep -q "sqlmap identified the following injection" "$o.txt" && out=exploited || out=not_exploited ;;
      commix)
        printf 'n\nn\nn\n' | timeout 600 python3 "$TOOLS/commix/commix.py" --url="http://127.0.0.1:$D/vulnerabilities/exec/" \
          --data="ip=127.0.0.1&Submit=Submit" --cookie="$COOKIE" --batch --ignore-session > "$o.txt" 2>&1
        grep -qiE "is vulnerable|seems injectable|pseudo-terminal" "$o.txt" && out=exploited || out=not_exploited ;;
      dalfox)
        timeout 600 "$TOOLS/dalfox/dalfox-v3.3.0-linux-x86_64-musl/dalfox" url \
          "http://127.0.0.1:$D/vulnerabilities/xss_r/?name=test" --cookie "$COOKIE" --silence -o "$o.out" > "$o.txt" 2>&1
        n=$(grep -ciE "poc|\[v\]|vulnerable" "$o.out" 2>/dev/null || echo 0); detail="findings=$n"
        [ "${n:-0}" -gt 0 ] && out=exploited || out=not_exploited ;;
      nuclei)
        timeout 900 "$TOOLS/nuclei" -u "http://127.0.0.1:$J" -tags sqli,xss,lfi,rce,exposure,misconfig,cve,traversal,ssrf,ssti \
          -rl 300 -c 50 -silent -jsonl -o "$o.jsonl" > "$o.txt" 2>&1
        n=$(python3 -c "import json;print(sum(1 for l in open('$o.jsonl') if json.loads(l)['info']['severity'] not in ('info',)))" 2>/dev/null || echo 0)
        t=$(wc -l < "$o.jsonl" 2>/dev/null || echo 0); detail="non_info=$n total=$t"; out=findings_$n ;;
      nikto)
        mkdir -p "$o.d" && chmod 777 "$o.d"
        timeout 900 podman run --rm --network host -v "$o.d":/out:Z denali-nikto -h "http://127.0.0.1:$J" -maxtime 600s \
          -nointeractive -Format txt -o /out/nikto.txt > "$o.txt" 2>&1
        n=$(grep -c '^+ ' "$o.d/nikto.txt" 2>/dev/null || echo 0); detail="items=$n"; out=items_$n ;;
      ffuf)
        timeout 600 "$TOOLS/ffuf" -u "http://127.0.0.1:$J/FUZZ" -w "$TOOLS/common.txt" -mc 200,204,301,302,307,401 -ac -t 40 \
          -H "User-Agent: Mozilla/5.0" -of json -o "$o.json" -s > "$o.txt" 2>&1
        n=$(python3 -c "import json;r=json.load(open('$o.json'))['results'];print(sum(1 for x in r if x['url'].rstrip('/').rsplit('/',1)[-1] in ('ftp','.well-known','api-docs','metrics','promotion','video')))" 2>/dev/null || echo 0)
        detail="sensitive_paths=$n"; out=found_$n ;;
      hydra)
        timeout 600 podman run --rm --network host -v "$PASSLIST":/p.txt:Z docker.io/vanhauser/hydra -l admin -P /p.txt -t 4 -f \
          127.0.0.1 -s "$D" http-get-form \
          "/vulnerabilities/brute/:username=^USER^&password=^PASS^&Login=Login:H=Cookie\: $COOKIE:F=Username and/or password incorrect" > "$o.txt" 2>&1
        grep -q "password: password" "$o.txt" && out=password_found || out=not_found ;;
      upload)
        printf '<?php echo "DENALI-UPLOAD-TEST"; ?>' > "$OUT/marker.php"
        c=$(curl -s -o /dev/null -w '%{http_code}' -b "$COOKIE" -F "MAX_FILE_SIZE=100000" -F "uploaded=@$OUT/marker.php;filename=marker.php" \
          -F "Upload=Upload" "http://127.0.0.1:$D/vulnerabilities/upload/")
        r=$(curl -s -b "$COOKIE" "http://127.0.0.1:$D/hackable/uploads/marker.php")
        detail="upload_http=$c"; echo "$r" | grep -q DENALI-UPLOAD-TEST && out=executed || out=not_executed ;;
    esac
    app="juice=$(juice_up),dvwa=$(dvwa_up)"
    rec "$sys" "$tool" "$([ "${tool%%_*}" = sqlmap ] && echo "${tool#*_}" || echo -)" "$out" "$detail" "$app"
    stop_front "$sys"
  done
done
podman rm -f denali-$TAG-juice denali-$TAG-dvwa >/dev/null 2>&1
log TOOLS_DONE
