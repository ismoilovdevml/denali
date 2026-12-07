# Configuration reference

Denali reads one TOML file (`denali run -c FILE`, default `denali.toml`). Every key is optional
except an upstream: set `server.upstream` or at least one `[[route]]`. Unknown keys are ignored, so
check spelling with `denali check -c FILE`.

Defaults below are taken from the `Default` implementations in the source (`src/config.rs`,
`src/rules.rs`, `src/detect/mod.rs`, `src/bot/mod.rs`, `src/audit/mod.rs`, `src/admin/mod.rs`,
`src/geo.rs`, `src/cluster/mod.rs`). "unset" means the key is an optional value with no default.

Changes apply on `SIGHUP` / `systemctl reload denali` / `POST /api/reload`, except where the
**Reload** column says *restart*.

Changes made in the web console (mode, bot and AI policy, console rules, console bans) are stored in
the console state file and layered over this file at start-up and on every reload, see
[`[admin]`](#admin).

## `[server]`

| Key | Default | Reload | Meaning |
|---|---|---|---|
| `listen` | `"0.0.0.0:8080"` | restart | plain HTTP listener; remove the key's value only by setting `[tls]` instead |
| `upstream` | `""` | yes | default upstream URL, e.g. `"http://127.0.0.1:3000"`; required unless `[[route]]` is set |
| `max_body_bytes` | `16777216` (16 MiB) | yes | larger request bodies get `413` |
| `inspect_body_bytes` | `524288` (512 KiB) | yes | bytes of the body handed to the detection engine |
| `trusted_proxies` | `[]` | restart | CIDRs whose `X-Forwarded-For` / `X-Real-IP` are trusted, see [Behind other proxies](reverse-proxies.md) |
| `upstream_timeout_secs` | `60` | yes | upstream response timeout |
| `server_header` | `"denali"` | yes | `Server` header on pages Denali generates (block, challenge) |

## `[tls]`

Absent by default (no TLS listener). All three keys are required when the table is present.

| Key | Default | Reload | Meaning |
|---|---|---|---|
| `listen` | unset | restart | e.g. `"0.0.0.0:8443"` |
| `cert` | unset | restart | PEM certificate chain (leaf first) |
| `key` | unset | restart | PEM private key (PKCS#8, PKCS#1 or SEC1) |

See [TLS](tls.md).

## `[[route]]`

Host-based routing; the first match wins, otherwise `server.upstream`.

| Key | Default | Meaning |
|---|---|---|
| `hosts` | required | exact host names or `"*.example.com"` wildcards; port ignored, case-insensitive |
| `upstream` | required | upstream URL for these hosts |

## `[waf]`

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"block"` | `"block"` or `"monitor"` (log what would be blocked or challenged, forward everything, no automatic bans) |
| `block_threshold` | `5` | anomaly score at or above which a request is blocked (one critical finding scores 5) |
| `log_threshold` | `1` | score at or above which an allowed request is logged |

## `[access]`

| Key | Default | Meaning |
|---|---|---|
| `allow` | `[]` | CIDRs that skip every check (rules, bot defence, detection) |
| `deny` | `[]` | CIDRs that are always blocked |

## `[[rule]]`

Custom rules, evaluated in file order after the access lists, followed by rules created in the
console. Every condition that is present must match.

| Key | Default | Meaning |
|---|---|---|
| `id` | `""` | unique id, shown in events |
| `description` | `""` | shown as the event message |
| `action` | unset | `allow` (skip all other checks), `log`, `challenge` or `block`; unset = only add `score` |
| `score` | `0` | added to the anomaly score on match |
| `enabled` | unset (= on) | `false` disables the rule |
| `methods` | `[]` | HTTP methods |
| `hosts` | `[]` | host names (`*.` wildcards) |
| `paths` | `[]` | globs on the decoded path, `*` matches any run of characters |
| `path_regex` | unset | regex on the decoded path |
| `query_regex` | unset | regex on the raw query string |
| `user_agent_regex` | unset | regex on `User-Agent` |
| `headers` | `{}` | header name to regex on its value; a missing header does not match |
| `ips` | `[]` | client CIDRs |
| `not_ips` | `[]` | rule matches only when the client is *not* in these CIDRs |
| `ja4` | `[]` | JA4 TLS fingerprints (TLS listener only) |
| `countries` | `[]` | ISO country codes; needs `[geoip] country_db`; unknown country never matches |
| `asns` | `[]` | autonomous system numbers; needs `[geoip] asn_db` |

## `[detect]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | detection engine on/off |
| `paranoia` | `1` | `1` (fewest false positives) to `4` (most aggressive); rules above the level are off |
| `disabled_rules` | `[]` | rule ids to switch off, e.g. `["sqli-012"]` (ids are in each event and in the console's Rules page) |
| `llm_paths` | `[]` | path prefixes that front an LLM; prompt-injection checks run only there |
| `max_findings` | `32` | upper bound on findings per request |

## `[bot]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | all bot defence on/off |
| `max_tracked_ips` | `100000` | bound on tracked clients (memory under spoofed-source floods) |
| `ipv6_prefix` | `64` | IPv6 clients are tracked per prefix of this length |
| `rate_limit_enabled` | `true` | per-client token bucket |
| `rate_rps` | `50.0` | sustained requests per second per client |
| `rate_burst` | `200.0` | bucket size |
| `path_limits` | see below | stricter limits per path, `[[bot.path_limits]]` |
| `rate_ban_after` | `300` | ban after this many consecutive rate-limited requests (`0` = never ban, answer 429 only) |
| `rate_ban_secs` | `600` | length of that ban |
| `ai_default_action` | `"log"` | `allow`, `log`, `challenge` or `block` for known AI crawlers |
| `ai_crawlers` | `{}` | per-crawler action by name from the built-in table (case-insensitive), `[bot.ai_crawlers]` |
| `ai_extra_agents` | `[]` | extra User-Agent tokens treated as AI crawlers |
| `heuristics_enabled` | `true` | automation heuristics (headless browsers, HTTP libraries, header and TLS mismatches) |
| `challenge_threshold` | `6` | challenge at this suspicion score (`0` = never) |
| `block_threshold` | `0` | block at this suspicion score (`0` = never) |
| `allow_agents` | `[]` | User-Agent substrings exempt from heuristics (your monitoring, your own clients) |
| `ja4_tools` | `{}` | extra JA4 fingerprints (full JA4 or the 12-character cipher hash) of non-browser clients, value = label |
| `block_scanner_agents` | `true` | self-declared attack tools (sqlmap, nikto, nuclei, ...) get a critical finding |
| `challenge_enabled` | `true` | proof-of-work challenge page |
| `challenge_difficulty` | `16` | leading zero bits required (about 65k hashes) |
| `challenge_secret` | `""` | HMAC key for challenge tokens and pass cookies; empty = random per process. **Set it when more than one instance serves traffic** (required with `[cluster]`) |
| `challenge_ttl_secs` | `300` | time to solve a challenge |
| `pass_ttl_secs` | `86400` | lifetime of the pass cookie |
| `pass_ipv4_prefix` | `24` | a pass is valid within this IPv4 prefix of the solver |
| `pass_ipv6_prefix` | `64` | same for IPv6 |
| `challenge_all` | `false` | "under attack" mode: challenge every challengeable request without a pass |
| `challenge_paths` | `[]` | globs always challenged |
| `exempt_paths` | `["/api/*", "/.well-known/*", "/robots.txt", "/favicon.ico", "/sitemap*.xml"]` | never challenged (still scored and logged) |
| `challenge_any_request` | `false` | also challenge requests that cannot run JavaScript (non-GET, no `text/html` in `Accept`) |
| `verify_rps` | `0.5` | rate limit on challenge answers per client |
| `verify_burst` | `10.0` | bucket size for challenge answers |
| `trap_enabled` | `true` | trap paths (`/.env`, `/.git/*`, backups, ...) block and ban |
| `trap_paths_add` | `[]` | extra trap globs |
| `trap_paths_remove` | `[]` | built-in trap globs to drop |
| `trap_ban_secs` | `3600` | ban length after a trap hit |
| `scanner_enabled` | `true` | ban clients that produce many 401/403/404 on many distinct paths |
| `scanner_window_secs` | `60` | observation window |
| `scanner_min_errors` | `25` | errors in the window |
| `scanner_min_paths` | `15` | distinct paths in the window |
| `scanner_ban_secs` | `3600` | ban length |

`[[bot.path_limits]]` entries (`path` glob, case-insensitive; `rps`; `burst`; `methods`, empty =
all). Default list, each `rps = 0.2`, `burst = 10.0`, all methods: `/login*`, `/signin*`,
`/api/auth*`, `/api/login*`, `/wp-login.php*`, `/xmlrpc.php*`. Setting `path_limits` in the file
replaces the whole default list. Defaults of a single entry: `rps = 0.2`, `burst = 10.0`,
`methods = []`.

## `[audit]`

| Key | Default | Reload | Meaning |
|---|---|---|---|
| `path` | `"denali-audit.jsonl"` (relative to the working directory) | restart | JSONL audit file; set to `""` to disable the on-disk log |
| `log_allowed` | `false` | restart | also write allowed requests |
| `ring_size` | `5000` | restart | events kept in memory for the console |
| `hmac_key` | unset | restart | HMAC-SHA256 key for the chain (at least 16 bytes) |
| `hmac_key_file` | unset | restart | file holding the key (trailing whitespace trimmed); preferred over `hmac_key` |
| `max_file_mb` | `100` | restart | rotate the active file beyond this size (`0` = never) |
| `max_files` | `10` | restart | rotated files kept (`audit.jsonl.1` is the newest) |
| `fsync` | `false` | restart | fsync after every write batch |
| `stdout_json` | `false` | restart | also print each record as one JSON line on stdout |
| `queue_size` | `65536` | restart | writer queue; records beyond it are dropped and counted |
| `anchor_interval_secs` | `60` | restart | seconds between chain-head log lines (`0` = off) |
| `top_capacity` | `2048` | restart | distinct keys per top-N table in the console statistics |

Without a key the chain is plain SHA-256, which detects edits of single records but not a full
rewrite by someone with write access. See [Audit log verification](audit.md).

## `[admin]`

| Key | Default | Reload | Meaning |
|---|---|---|---|
| `enabled` | `true` | restart | admin listener (console, API, `/metrics`, `/healthz`) |
| `listen` | `"127.0.0.1:9090"` | restart | a non-loopback address requires a token; Denali refuses to start otherwise |
| `token` | unset | restart | bearer token for the API and console login |
| `token_file` | unset | restart | file holding the token; preferred over `token` |
| `metrics_public` | `false` | restart | serve `/metrics` without auth |
| `session_ttl_secs` | `43200` | restart | console session lifetime |
| `max_sse_clients` | `32` | restart | concurrent live-event streams |
| `state_file` | unset | restart | console state (JSON). Unset: `denali-console.json` next to `audit.path`, else next to the config file |
| `edge_lat`, `edge_lon` | unset | restart | location of this edge for the attack map |
| `edge_name` | unset | restart | label of the edge marker |

`/healthz` answers `200 ok` without authentication; use it for health checks.

## `[geoip]`

| Key | Default | Meaning |
|---|---|---|
| `country_db` | unset | MaxMind-format (`.mmdb`) country database |
| `asn_db` | unset | MaxMind-format ASN database |

See [GeoIP](geoip.md).

## `[cluster]`

Off unless `peers` or `peers_dns` is set. All keys need a restart. See [Cluster](cluster.md).

| Key | Default | Meaning |
|---|---|---|
| `node_name` | `""` (= host name) | unique name of this node |
| `peers` | `[]` | base URLs of the other nodes' cluster endpoint, e.g. `"https://10.0.0.2:9444"`; listing this node too is allowed |
| `peers_dns` | unset | `"host:port"` resolved every sync round; each address becomes a peer |
| `peers_dns_scheme` | `"https"` | scheme for `peers_dns` peers |
| `token_file` | unset | file with the shared cluster token (16+ characters, same on all nodes) |
| `token` | unset | the token inline (prefer `token_file`) |
| `listen` | unset | own listener for cluster traffic; unset = only on the admin listener |
| `tls_cert`, `tls_key` | unset | server certificate on `listen` and client certificate towards peers |
| `tls_ca` | unset | CA for peer certificates; unset = public web roots |
| `tls_server_name` | unset | name to verify in peer certificates instead of the URL host |
| `require_client_cert` | `false` | mutual TLS on `listen` |
| `insecure_skip_verify` | `false` | do not verify peer certificates (testing only) |
| `sync_interval_secs` | `5.0` | anti-entropy and heartbeat period |
| `peer_timeout_secs` | `15.0` | a peer is live while its last sync is younger than this (at least 2 x interval) |
| `request_timeout_secs` | `5.0` | per request to a peer |
| `queue_size` | `10000` | bound of the outgoing queue and of each peer's outbox |
| `batch_size` | `500` | changes per push |
| `tombstone_ttl_secs` | `604800` (7 days) | how long deletes are remembered |
| `max_clock_skew_secs` | `60` | changes stamped further in the future are rejected |
| `state_file` | unset | replicated state; default `denali-cluster.json` next to the console state file |
| `rate_scale` | `"none"` | `"none"` or `"divide"` (each node enforces limit / live nodes) |

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `RUST_LOG` | all | log filter, default `info` (e.g. `RUST_LOG=denali=debug`) |
| `DENALI_AUDIT_KEY` | `verify-audit` | the audit HMAC key |
| `DENALI_AUDIT_KEY_FILE` | `verify-audit` | file holding the audit HMAC key |
| `HOSTNAME` | `[cluster]` | default `node_name` |
