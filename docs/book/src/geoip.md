# GeoIP

With GeoIP databases Denali adds country and ASN to events, fills the console's attack map and
analytics, and evaluates `countries` / `asns` conditions in `[[rule]]`s. Without them those
conditions never match and the map stays empty; everything else works.

```toml
[geoip]
country_db = "/var/lib/denali/geoip/dbip-country-lite.mmdb"
asn_db = "/var/lib/denali/geoip/dbip-asn-lite.mmdb"
```

Any MaxMind DB format (`.mmdb`) country or ASN database works: the free DB-IP Lite files (CC BY 4.0,
attribution required), MaxMind GeoLite2 (free account and licence key), or commercial editions.

## Getting and refreshing the databases

- The installer downloads DB-IP Lite into `/var/lib/denali/geoip/`, adds `[geoip]` to a new config
  and installs `denali-geoip.timer`, which refreshes the files monthly (3rd of the month, randomised
  within 6 h) and reloads Denali. Skip with `--no-geoip`.
- Manually: `scripts/geoip-update.sh [dir]` downloads the current month's files (falling back to
  last month early in the month) into `dir` (default `/var/lib/denali/geoip`).
- In Kubernetes, mount the files from a volume (`extraVolumes` / `extraVolumeMounts`) and set
  `config.geoip`.

The databases are opened at start-up and on every reload, so a refresh followed by
`systemctl reload denali` takes effect without dropping connections. A missing or unreadable file is
an error at start-up and on reload (the old config is kept on a failed reload).

## Notes

- Private, loopback, link-local, documentation and CGNAT (`100.64.0.0/10`) addresses never get a
  location.
- Country blocking is coarse: VPNs and proxies move users between countries. Prefer `challenge` to
  `block` for country rules unless you have a legal reason to block.
- The console's "block a country" and "challenge a network" buttons create console rules with
  `countries` / `asns` conditions.
