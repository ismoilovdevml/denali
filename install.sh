#!/bin/sh
# Denali installer and upgrader.
#
#   curl -fsSL https://raw.githubusercontent.com/ismoilovdevml/denali/main/install.sh | sh
#   curl -fsSL .../install.sh | sh -s -- --version v0.1.0
#   curl -fsSL .../install.sh | sh -s -- --uninstall
#
# Run it again to upgrade: the binary is replaced, the config, keys and audit log are kept,
# and a running service is restarted.
#
# Options (or environment variables):
#   --version vX.Y.Z   DENALI_VERSION   release tag to install (default: latest)
#   --prefix DIR       DENALI_PREFIX    binary directory (default: /usr/local/bin as root, ~/.local/bin otherwise)
#   --no-service       DENALI_NO_SERVICE=1  do not create the systemd service, user, config or keys
#   --no-geoip         DENALI_NO_GEOIP=1    skip the free DB-IP Lite country/ASN databases (map, countries)
#   --uninstall                         remove the binary and service; config and data are left in place
#   DENALI_DOWNLOAD_BASE   override the download URL prefix (mirrors, tests)
set -eu

REPO="ismoilovdevml/denali"
VERSION="${DENALI_VERSION:-latest}"
PREFIX="${DENALI_PREFIX:-}"
NO_SERVICE="${DENALI_NO_SERVICE:-0}"
NO_GEOIP="${DENALI_NO_GEOIP:-0}"
ACTION="install"
CONF_DIR=/etc/denali
DATA_DIR=/var/lib/denali
UNIT=/etc/systemd/system/denali.service
GEO_DIR=/var/lib/denali/geoip
GEO_BIN=/usr/local/lib/denali/geoip-update
GEO_UNIT=/etc/systemd/system/denali-geoip

say() { printf '\033[1mdenali:\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mdenali: error:\033[0m %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
    --version=*) VERSION="${1#*=}"; shift ;;
    --prefix) PREFIX="${2:?--prefix needs a value}"; shift 2 ;;
    --prefix=*) PREFIX="${1#*=}"; shift ;;
    --no-service) NO_SERVICE=1; shift ;;
    --no-geoip) NO_GEOIP=1; shift ;;
    --uninstall) ACTION="uninstall"; shift ;;
    -h|--help) sed -n '2,20p' "$0" 2>/dev/null || true; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

IS_ROOT=0; [ "$(id -u)" = 0 ] && IS_ROOT=1
if [ -z "$PREFIX" ]; then
  if [ "$IS_ROOT" = 1 ]; then PREFIX=/usr/local/bin; else PREFIX="$HOME/.local/bin"; fi
fi
BIN="$PREFIX/denali"
HAS_SYSTEMD=0; [ -d /run/systemd/system ] && has systemctl && HAS_SYSTEMD=1

if [ "$ACTION" = uninstall ]; then
  if [ "$HAS_SYSTEMD" = 1 ] && [ -f "$UNIT" ]; then
    [ "$IS_ROOT" = 1 ] || die "run as root to remove the service"
    systemctl disable --now denali denali-geoip.timer >/dev/null 2>&1 || true
    rm -f "$UNIT" "$GEO_UNIT.service" "$GEO_UNIT.timer" "$GEO_BIN"; systemctl daemon-reload
    say "service removed"
  fi
  rm -f "$BIN" && say "removed $BIN"
  say "kept $CONF_DIR and $DATA_DIR (config, keys, audit log); delete them yourself if you no longer need them"
  exit 0
fi

has curl || die "curl is required"
has tar || die "tar is required"
if has sha256sum; then SHA="sha256sum"; elif has shasum; then SHA="shasum -a 256"; else die "sha256sum or shasum is required"; fi

os=$(uname -s); arch=$(uname -m)
case "$os/$arch" in
  Linux/x86_64|Linux/amd64) TARGET=x86_64-unknown-linux-musl ;;
  Linux/aarch64|Linux/arm64) TARGET=aarch64-unknown-linux-musl ;;
  *) die "no prebuilt binary for $os/$arch; build from source: cargo install --git https://github.com/$REPO" ;;
esac

if [ "$VERSION" = latest ]; then
  # The /releases/latest page redirects to /releases/tag/<tag>; no API token or rate limit involved.
  url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") \
    || die "cannot reach github.com to find the latest release"
  VERSION=${url##*/}
  case "$VERSION" in v*) ;; *) die "could not resolve the latest release (got '$VERSION')" ;; esac
fi
case "$VERSION" in v*) ;; *) VERSION="v$VERSION" ;; esac

CURRENT=""
if [ -x "$BIN" ]; then CURRENT="v$("$BIN" --version 2>/dev/null | awk '{print $2}')"; fi
if [ "$CURRENT" = "$VERSION" ]; then
  say "denali $VERSION is already installed at $BIN"
  exit 0
fi

BASE="${DENALI_DOWNLOAD_BASE:-https://github.com/$REPO/releases/download}"
ASSET="denali-$VERSION-$TARGET.tar.gz"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT INT TERM
say "downloading $ASSET"
curl -fsSL --retry 3 -o "$TMP/$ASSET" "$BASE/$VERSION/$ASSET" || die "download failed: $BASE/$VERSION/$ASSET"
curl -fsSL --retry 3 -o "$TMP/$ASSET.sha256" "$BASE/$VERSION/$ASSET.sha256" || die "checksum download failed"
want=$(awk '{print $1}' "$TMP/$ASSET.sha256")
got=$(cd "$TMP" && $SHA "$ASSET" | awk '{print $1}')
[ -n "$want" ] && [ "$want" = "$got" ] || die "checksum mismatch for $ASSET (expected $want, got $got)"
say "checksum ok ($got)"
tar -xzf "$TMP/$ASSET" -C "$TMP" denali
"$TMP/denali" --version >/dev/null 2>&1 || die "downloaded binary does not run on this system"

mkdir -p "$PREFIX"
# Replace atomically so a running service never sees a half-written file.
cp "$TMP/denali" "$BIN.new" && chmod 755 "$BIN.new" && mv -f "$BIN.new" "$BIN"
if [ -n "$CURRENT" ] && [ "$CURRENT" != "v" ]; then say "upgraded $CURRENT -> $VERSION ($BIN)"; else say "installed $VERSION ($BIN)"; fi
# Check the existing config with the new binary: report problems, never fail the upgrade.
if [ -r "$CONF_DIR/denali.toml" ]; then
  say "denali check $CONF_DIR/denali.toml:"
  # Bounded: a check must never hold up an upgrade (older binaries, odd environments).
  if command -v timeout >/dev/null 2>&1; then
    timeout 30 "$BIN" check -c "$CONF_DIR/denali.toml" 2>&1 | grep -E ' [!✗] |fix:|^summary:' || true
  else
    "$BIN" check -c "$CONF_DIR/denali.toml" 2>&1 | grep -E ' [!✗] |fix:|^summary:' || true
  fi
fi

if [ "$NO_SERVICE" = 1 ] || [ "$HAS_SYSTEMD" = 0 ] || [ "$IS_ROOT" = 0 ]; then
  [ "$IS_ROOT" = 0 ] && case ":$PATH:" in *":$PREFIX:"*) ;; *) say "add $PREFIX to your PATH" ;; esac
  [ "$NO_SERVICE" = 1 ] || [ "$HAS_SYSTEMD" = 1 ] || say "systemd not found: run it with 'denali run -c denali.toml'"
  [ "$NO_SERVICE" = 1 ] || [ "$IS_ROOT" = 1 ] || [ "$HAS_SYSTEMD" = 0 ] || say "run as root to also set up the systemd service"
  exit 0
fi

# ---- first-time service setup (never overwrites existing files) ----
if ! id denali >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin denali 2>/dev/null \
    || useradd -r -d "$DATA_DIR" -s /sbin/nologin denali
fi
install -d -m 750 -o root -g denali "$CONF_DIR"
install -d -m 750 -o denali -g denali "$DATA_DIR"
rand() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
if [ ! -f "$CONF_DIR/admin.token" ]; then
  (umask 027; rand > "$CONF_DIR/admin.token"); chgrp denali "$CONF_DIR/admin.token"
  NEW_TOKEN=1
fi
if [ ! -f "$CONF_DIR/audit.key" ]; then
  (umask 027; rand > "$CONF_DIR/audit.key"); chgrp denali "$CONF_DIR/audit.key"
fi
# Free DB-IP Lite country + ASN databases (CC BY 4.0) for the attack map and country rules,
# refreshed monthly by a systemd timer.
GEO_OK=0
if [ "$NO_GEOIP" != 1 ]; then
  install -d -m 755 "$(dirname "$GEO_BIN")"
  cat > "$GEO_BIN" <<'GEOEOF'
#!/bin/sh
# Refresh the DB-IP Lite databases used by Denali's [geoip] section, then reload Denali.
set -eu
DIR=${1:-/var/lib/denali/geoip}
mkdir -p "$DIR"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT INT TERM
for kind in country asn; do
  ok=""
  for month in "$(date -u +%Y-%m)" "$(date -u -d '1 month ago' +%Y-%m 2>/dev/null || true)"; do
    [ -n "$month" ] || continue
    if curl -fsSL --retry 2 -o "$TMP/$kind.gz" "https://download.db-ip.com/free/dbip-$kind-lite-$month.mmdb.gz"; then ok=$month; break; fi
  done
  [ -n "$ok" ] || { echo "geoip: could not download dbip-$kind-lite" >&2; exit 1; }
  gunzip -c "$TMP/$kind.gz" > "$TMP/$kind.mmdb"
  [ -s "$TMP/$kind.mmdb" ] || { echo "geoip: empty $kind database" >&2; exit 1; }
  chmod 644 "$TMP/$kind.mmdb"
  mv -f "$TMP/$kind.mmdb" "$DIR/dbip-$kind-lite.mmdb"
  echo "geoip: dbip-$kind-lite $ok"
done
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet denali; then systemctl reload denali; fi
GEOEOF
  chmod 755 "$GEO_BIN"
  if "$GEO_BIN" "$GEO_DIR" >/dev/null 2>&1; then
    GEO_OK=1; say "GeoIP databases ready in $GEO_DIR (IP geolocation by DB-IP, CC BY 4.0)"
  else
    say "warning: could not download the GeoIP databases; the attack map stays empty (re-run $GEO_BIN later)"
  fi
  if [ ! -f "$GEO_UNIT.timer" ]; then
    cat > "$GEO_UNIT.service" <<GEOEOF
[Unit]
Description=Refresh Denali GeoIP databases
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$GEO_BIN $GEO_DIR
GEOEOF
    cat > "$GEO_UNIT.timer" <<'GEOEOF'
[Unit]
Description=Monthly refresh of Denali GeoIP databases

[Timer]
OnCalendar=*-*-03 04:00:00
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
GEOEOF
    systemctl daemon-reload
    systemctl enable --now denali-geoip.timer >/dev/null 2>&1 || true
  fi
fi

if [ ! -f "$CONF_DIR/denali.toml" ]; then
  cat > "$CONF_DIR/denali.toml" <<'EOF'
# Denali configuration. Full reference: https://github.com/ismoilovdevml/denali/blob/main/denali.example.toml
# Apply changes with: systemctl reload denali

[server]
listen = "0.0.0.0:8080"
upstream = "http://127.0.0.1:3000"   # your application

[waf]
mode = "monitor"                     # start in monitor mode; switch to "block" once the dashboard looks clean

[audit]
path = "/var/lib/denali/audit.jsonl"
hmac_key_file = "/etc/denali/audit.key"

[admin]
listen = "127.0.0.1:9090"            # dashboard: ssh -L 9090:127.0.0.1:9090 <server>
token_file = "/etc/denali/admin.token"
EOF
  if [ "$GEO_OK" = 1 ]; then
    cat >> "$CONF_DIR/denali.toml" <<EOF

[geoip]                              # IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0
country_db = "$GEO_DIR/dbip-country-lite.mmdb"
asn_db = "$GEO_DIR/dbip-asn-lite.mmdb"
EOF
  fi
  chgrp denali "$CONF_DIR/denali.toml"; chmod 640 "$CONF_DIR/denali.toml"
  say "wrote $CONF_DIR/denali.toml (monitor mode, upstream http://127.0.0.1:3000)"
fi

if [ ! -f "$UNIT" ]; then
  cat > "$UNIT" <<EOF
[Unit]
Description=Denali web application firewall
Documentation=https://github.com/$REPO
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$BIN run -c $CONF_DIR/denali.toml
ExecReload=/bin/kill -HUP \$MAINPID
User=denali
Group=denali
WorkingDirectory=$DATA_DIR
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$DATA_DIR
LimitNOFILE=1048576
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now denali >/dev/null 2>&1 || die "service failed to start: journalctl -u denali"
  say "service started (systemctl status denali)"
else
  systemctl daemon-reload
  # Restart whenever the service is meant to run, even if it is crash-looping on the old binary.
  if systemctl is-enabled --quiet denali || systemctl is-active --quiet denali; then
    systemctl restart denali || die "service failed to restart: journalctl -u denali"
    for _ in 1 2 3 4 5 6 7 8 9 10; do systemctl is-active --quiet denali && break; sleep 1; done
    systemctl is-active --quiet denali || die "service is not running on $VERSION: journalctl -u denali"
    say "service restarted on $VERSION"
  fi
fi

say "dashboard: http://127.0.0.1:9090 (token in $CONF_DIR/admin.token)"
[ "${NEW_TOKEN:-0}" = 1 ] && say "edit $CONF_DIR/denali.toml to point upstream at your app, then: systemctl reload denali"
exit 0
