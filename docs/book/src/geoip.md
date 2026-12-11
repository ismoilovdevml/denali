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

### Exact points on the map: a City database

With a country database the threat map shades countries and places live requests on the country's
centre. Set `country_db` to a **City** database instead (`dbip-city-lite-YYYY-MM.mmdb`, about 130 MB,
or `GeoLite2-City.mmdb`) and every event also carries an approximate location (`loc`: latitude,
longitude, city). The map then shows each source where it is, as a point sized by its requests,
and live requests pulse there. A City database is a superset of a country one: rules, the country
shading and the reports keep working. Locations are city-level at best; the free databases are
often tens of kilometres off, so treat a point as "this region", not an address.

Located sources are aggregated in cells of a quarter of a degree (about 28 km), at most 5,000 cells;
`GET /api/geo` returns them as `points` (busiest first).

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

## Internal networks

Behind a reverse proxy on an internal network, most clients are private addresses with no location:
RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT `100.64.0.0/10`, loopback, link-local
(`169.254/16`, `fe80::/10`) and IPv6 ULA (`fc00::/7`). Denali counts requests from these as
**internal networks**, with or without GeoIP databases:

- by **named network** when the client falls into a `[[geoip.network]]` (checked first, in order;
  a name may also cover public ranges, such as an office's egress address);
- otherwise by **IPv4 /24** or **IPv6 /64** (`10.0.3.0/24`, `fd00:1:2:3::/64`).

```toml
[[geoip.network]]
name = "office"
cidrs = ["192.168.10.0/24", "2001:db8:10::/48"]

[[geoip.network]]
name = "servers"
cidrs = ["10.20.0.0/16"]
```

Per network the console shows requests, flagged requests (blocked, challenged, logged or would-block)
by attack type, unique client IPs and the most flagged client IPs:

- **Threat map:** without GeoIP the map area shows one tile per network and the list "Internal
  networks"; with GeoIP the internal networks are listed below the source countries. Selecting one
  shows its details and an **Events** button (the event list filtered to its CIDRs).
- **Overview:** "Top sources" and the attack map card list the internal networks when GeoIP is off
  or no hostile traffic has a public origin.
- **API:** `GET /api/geo` returns them under `internal`, `GET /api/stats` under `networks`.

Named networks are re-read on reload. Memory is bounded: at most 512 subnets are tracked one by one
(named networks always are); further subnets are counted together as "other internal subnets".
Unique client IPs are kept as 64-bit fingerprints, at most 256 per network. The counts are saved with
the other statistics (`audit.stats_snapshot_secs`) and survive restarts.
