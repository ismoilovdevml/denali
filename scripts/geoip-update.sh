#!/bin/sh
# Download the free DB-IP Lite country and ASN databases (CC BY 4.0, monthly) for Denali's [geoip].
#   scripts/geoip-update.sh [dir=/var/lib/denali/geoip]
# Then set in denali.toml:
#   [geoip]
#   country_db = "<dir>/dbip-country-lite.mmdb"
#   asn_db = "<dir>/dbip-asn-lite.mmdb"
# and reload (systemctl reload denali). Safe to run from cron monthly.
set -eu
DIR=${1:-/var/lib/denali/geoip}
mkdir -p "$DIR"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT INT TERM
for kind in country asn; do
  ok=""
  # The file for the current month appears on the 1st; fall back to last month early in the month.
  for month in "$(date -u +%Y-%m)" "$(date -u -d '1 month ago' +%Y-%m 2>/dev/null || date -u -v-1m +%Y-%m)"; do
    url="https://download.db-ip.com/free/dbip-$kind-lite-$month.mmdb.gz"
    if curl -fsSL --retry 2 -o "$TMP/$kind.gz" "$url"; then ok=$month; break; fi
  done
  [ -n "$ok" ] || { echo "geoip: could not download dbip-$kind-lite" >&2; exit 1; }
  gunzip -c "$TMP/$kind.gz" > "$TMP/$kind.mmdb"
  [ -s "$TMP/$kind.mmdb" ] || { echo "geoip: empty $kind database" >&2; exit 1; }
  mv -f "$TMP/$kind.mmdb" "$DIR/dbip-$kind-lite.mmdb"   # atomic replace
  echo "geoip: dbip-$kind-lite $ok -> $DIR/dbip-$kind-lite.mmdb"
done
echo "geoip: IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
