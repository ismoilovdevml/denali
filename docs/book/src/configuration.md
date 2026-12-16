# Configuration reference

Denali reads one TOML file (`denali run -c FILE`, default `denali.toml`). Every key is optional
except an upstream: set `server.upstream` or at least one `[[route]]`. Check a file with
`denali check -c FILE`: it validates every section, including `[auth]` providers and `[cluster]`,
checks every referenced file and reports unknown keys with a suggestion (see
[Troubleshooting](troubleshooting.md)). `[auth]` and its providers reject unknown keys; the other
sections ignore them (`denali run` logs a warning for each).

The tables below list **every key of every section** with the default from the source code; the
meaning column is the field's documentation in the source (`src/config.rs`, `src/rules.rs`,
`src/detect/mod.rs`, `src/bot/mod.rs`, `src/audit/mod.rs`, `src/audit/sink.rs`, `src/admin/mod.rs`,
`src/auth/config.rs`, `src/geo.rs`, `src/cluster/mod.rs`). They are generated from the structs
(see `config_reference_defaults` in `src/admin/tests_wire.rs`), so a key missing here does not exist.
"unset" means an optional value with no default; "required" means the entry needs it.

**What a reload changes.** `SIGHUP`, `systemctl reload denali` or `POST /api/reload` re-read the file
and swap: `[waf]`, `[access]`, `[[rule]]`, `[detect]`, `[bot]` (rate limits divided by the live
node count when `cluster.rate_scale = "divide"`), `[geoip]`, `[[route]]` and `server.upstream`
targets, `server.trusted_proxies`, `[tls]` and `[cluster]` certificate files (on `SIGHUP` only), and the `[auth]` providers and role maps (sessions are kept; sessions of a removed
provider end). Everything else needs a **restart**: listener addresses and connection limits in
`[server]`, `[admin]`, `[audit]` (log file, sinks, redaction, statistics, event index), `[cluster]`, and the
session limits in `[auth]`.

Changes made in the web console (mode and per-host mode, bot and AI policy, console rules and
exceptions, console bans) are stored in the console state file and layered over this file at
start-up and on every reload, see `admin.state_file`. They win over this file: **Settings →
Protection** marks every console value that differs from it ("overrides denali.toml") and can reset
it to the file. With `[cluster]` they are replicated to every node.

## `[server]`

| Key | Default | Meaning |
|---|---|---|
| `listen` | `"0.0.0.0:8080"` | Plain HTTP listener. |
| `upstream` | `""` | Default upstream, e.g. "http://127.0.0.1:3000", or a list for round-robin. `h2c://host:port` speaks HTTP/2 with prior knowledge (gRPC). |
| `max_body_bytes` | `16777216` | Hard cap on request body size (bytes); larger requests get 413. |
| `inspect_body_bytes` | `1048576` | Bytes of body handed to inspectors. The rest is streamed to the upstream uninspected. |
| `inline_inspect_bytes` | `16384` | Bodies inspected beyond this size run on the blocking inspection pool. |
| `inspect_workers` | `0` | Blocking inspection threads; 0 = one per CPU. |
| `inspect_queue` | `256` | Large-body inspections allowed to wait for a worker before `inspect_overload` applies. |
| `inspect_overload` | `"block"` | When the inspection pool and its queue are full: `"block"` (answer 503) or `"allow"` (forward without body inspection, logged with an `inspect-overload` finding). |
| `inspect_queue_per_ip` | `16` | Large-body inspections one client (IPv6: per /64) may hold, running or queued; beyond it that client gets 503 whatever `inspect_overload` says, so one address cannot fill the queue for everyone. 0 = no per-client cap. |
| `uninspected_body` | `"block"` | Parseable body (JSON, form, XML, text) larger than `inspect_body_bytes`: `"block"`, `"log"` (forward, logged) or `"allow"`. |
| `body_override` | `[]` | Per-path `inspect_body_bytes` / `uninspected_body`, see `[[server.body_override]]`. |
| `trusted_proxies` | `[]` | CIDRs whose X-Forwarded-For / X-Real-IP / X-Forwarded-Proto we trust. The `Forwarded` header is never passed on as received (proxies in front rarely clean a client's own); Denali sends one element built from the resolved client address and the scheme. |
| `proxy_tls_headers` | `{}` | Behind a TLS-terminating proxy: header names carrying what it saw of the client's TLS, `{ ja4 = "x-ja4", sni = "x-tls-sni", alpn = "x-tls-alpn" }`. Read only from `trusted_proxies` and only when Denali did not terminate TLS; JA4 rules, JA4 bot signals and JA4 rate keys then work. A value that is not a JA4 is ignored. |
| `upstream_timeout_secs` | `60` | Time to the upstream's response headers. |
| `upstream_total_timeout_secs` | `0` | Whole upstream exchange including the response body; 0 = no limit (streams, downloads). |
| `connect_timeout_secs` | `5` | Timeout for opening a connection to an upstream. |
| `upstream_ca_file` | unset | Extra CA certificates (PEM bundle) trusted for `https://` upstreams, next to the public roots: an internal or corporate CA. Read at start; a restart applies a change. |
| `upstream_client_cert`, `upstream_client_key` | unset | Client certificate chain and key (PEM) presented to `https://` upstreams that require mutual TLS. Both or neither. |
| `upstream_pool_max_idle` | `256` | Idle keep-alive connections kept per upstream host. Raise it (1,024 to 4,096) when one backend takes thousands of concurrent requests, so connections are reused instead of re-opened (CPU and TIME_WAIT ports). |
| `proxy_protocol` | `false` | Read a PROXY protocol header (v1 or v2) from connections of `trusted_proxies`: an L4 load balancer in front (HAProxy, NLB, F5, LVS with TLS passthrough) passes the client address that way. The client then counts for bans, rate limits, rules and the per-client connection cap. Other peers are never read for one; a trusted peer without a header (a health check) keeps its own address. |
| `listen_backlog` | `4096` | Listen queue for connections not yet accepted; the kernel caps it at `net.core.somaxconn`. |
| `acceptors` | `1` | Accept loops per listener. Above 1 they share the port with SO_REUSEPORT and the kernel spreads new connections across them: more accepts per second on many cores (Linux). A restart applies a change. |
| `upstream_http2` | `false` | Speak HTTP/2 to http(s) upstreams (h2c prior knowledge for http://). |
| `health_path` | unset | Active health check: GET this path on every upstream target. |
| `health_interval_secs` | `10` | Seconds between active health checks (with `health_path`). |
| `upstream_eject_secs` | `10` | Passive health: how long a failing target stays out of rotation. |
| `upstream_eject_after_5xx` | `5` | Consecutive 5xx responses that eject a target; 0 = only connect errors eject. |
| `server_header` | `"denali"` | Set the Server header on WAF-generated pages to this value. |
| `api_path_prefixes` | `["/api/"]` | Path prefixes of JSON APIs. Block, challenge and rate-limit answers on these paths are JSON (`{"error":"blocked_by_waf","reference":"<event id>"}`) instead of an HTML page, as they are for any request whose `Accept` prefers JSON or whose body is JSON. See [What a blocked client sees](tuning.md#what-a-blocked-client-sees). |
| `body_timeout_secs` | `120` | Time allowed for the whole request body; 0 = no limit. Slow-drip (slowloris) clients are cut off by `min_body_rate_bytes` long before this, so it only has to bound a legitimate slow upload: 120 s carries 16 MiB (the default `max_body_bytes`) at about 1.1 Mbit/s. Raise it with `max_body_bytes` for big uploads over mobile links. |
| `min_body_rate_bytes` | `1024` | Minimum average body upload rate (bytes/s) once the grace period has passed; 0 = off. |
| `min_body_rate_grace_secs` | `5` | Seconds before `min_body_rate_bytes` is enforced. |
| `header_timeout_secs` | `15` | Time allowed for an HTTP/1 client to send the request headers. |
| `max_connections` | `10000` | Open client connections across all listeners; 0 = unlimited. |
| `max_connections_per_ip` | `256` | Open client connections per IP (IPv6: per /64); trusted proxies are exempt. 0 = unlimited. |
| `tcp_keepalive_secs` | `60` | TCP keepalive idle time for client connections; 0 = off. |
| `shutdown_grace_secs` | `20` | On SIGTERM / Ctrl-C: time for in-flight requests and WebSockets to finish. |
| `h2_max_concurrent_streams` | `256` | HTTP/2: concurrent streams per client connection. |
| `h2_max_header_list_bytes` | `65536` | HTTP/2: largest header list a client may send. |
| `h2_keepalive_timeout_secs` | `20` | HTTP/2: close a connection whose keepalive ping is not answered within this time. |

## `[[server.body_override]]`

Per-path body inspection limits. `uninspected_body = "block"` stays the secure default; an endpoint
that legitimately receives a large parseable body (a signing service taking ~2 MiB of base64
PKCS#7 in JSON, a document editor saving whole documents) gets its own limit or policy here
instead of weakening every path. The first entry whose `paths` match wins; a key left out keeps
the `[server]` value.

| Key | Default | Meaning |
|---|---|---|
| `paths` | required | `*` globs on the normalized path (percent-decoded, `//`, `.` and `..` resolved). Matched **case-sensitively**: another spelling (`/API/sign`) misses and gets the strict `[server]` values. |
| `inspect_body_bytes` | unset | Replaces `server.inspect_body_bytes` on these paths. |
| `uninspected_body` | unset | Replaces `server.uninspected_body` on these paths. |

```toml
[[server.body_override]]
paths = ["/api/sign/*"]              # ~2 MiB base64 PKCS#7 JSON: inspect all of it
inspect_body_bytes = 4194304

[[server.body_override]]
paths = ["/api/documents/*/save"]    # inspect the first 1 MiB, forward the rest (logged)
uninspected_body = "log"
```

Raising `inspect_body_bytes` raises the inspection work for those requests: a dense 2 MiB body
needs roughly twice the 38-55 ms measured for 1 MiB on one Xeon Silver 4316 core, so raise
`detect.cpu_budget_ms` with it or the request stops with `proto-011`. `uninspected_body = "log"`
costs nothing extra but leaves the tail unchecked. When `detect.max_decompressed_bytes` is unset
it follows the largest `inspect_body_bytes` here, so compressed bodies get the same room.

## `[tls]`

| Key | Default | Meaning |
|---|---|---|
| `listen` | required | e.g. `"0.0.0.0:8443"` |
| `cert` | required | Either one PEM path (with `key`), or `[[tls.cert]]` entries selected by SNI: `hosts = ["a.example.com", "*.example.org"], cert = "...", key = "..."`. The entry without `hosts` is the default (else the first entry). |
| `key` | unset | PEM private key (PKCS#8, PKCS#1 or SEC1) |

## `[[route]]`

| Key | Default | Meaning |
|---|---|---|
| `hosts` | required | Exact hosts or "*.example.com" wildcards. |
| `upstream` | required | One URL or a list (round-robin with health checks). |
| `upstream_http2` | unset | Overrides `server.upstream_http2` for this route. |
| `upstream_timeout_secs`, `upstream_total_timeout_secs` | unset | Override the server's timeouts for these hosts: a long report export, a fast API. |
| `packs` | unset | Managed rule packs for these hosts in place of `detect.packs`: `["java"]` in front of the Java application, `["sharepoint", "dotnet"]` in front of SharePoint. `[]` turns packs off here; unset = `detect.packs`. Console pack switches change `detect.packs` only. |
| `mode` | unset | `"block"` or `"monitor"` for these hosts; unset = `waf.mode`. A matching `waf.host_mode` entry (file or console) wins over it. |

## `[waf]`

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"block"` | `"block"` or `"monitor"` (log what would be blocked or challenged, forward everything, no automatic bans). Hosts with a mode of their own (`host_mode`, `[[route]] mode`) are not affected. |
| `host_mode` | `{}` | Mode per Host header: `"app.example.com" = "block"`, `"*.example.org" = "monitor"`, `"stage-*" = "monitor"`. `*` is one or more characters anywhere in the name (at most four). An exact host wins over a pattern, a pattern that starts with a name (`stage-*`) over one that starts with `*` (`*.example.org`), then the one with more literal characters; any entry here wins over the `mode` of a `[[route]]`. Hosts not listed follow the route's mode, else `mode`. Keys are matched case-insensitively, without the port. |
| `block_threshold` | `5` | Anomaly score at or above which a request is blocked. |
| `log_threshold` | `4` | Score at or above which a request is logged (but allowed). Any finding other than a low-signal `bot-suspicion` notice is logged regardless of its score; a request whose only findings are such notices is logged only when their total reaches this threshold. Default 4: above the largest suspicion score (3), so plain HTTP-library traffic (okhttp, axios, Dart) is counted as allowed instead of flooding the audit log. |

## `[access]`

| Key | Default | Meaning |
|---|---|---|
| `allow` | `[]` | CIDRs that skip every check (rules, bot defence, detection) |
| `deny` | `[]` | CIDRs that are always blocked |

## `[[rule]]`

| Key | Default | Meaning |
|---|---|---|
| `id` | required | unique id, shown in events |
| `description` | `""` | shown as the event message |
| `action` | unset | `allow` (skip all other checks), `log`, `challenge` or `block`; unset = only add `score` |
| `score` | `0` | Added to the anomaly score when the rule matches. |
| `enabled` | unset | `false` disables the rule |
| `methods` | `[]` | HTTP methods |
| `hosts` | `[]` | host names; `*` is one or more characters anywhere (`*.example.uz`, `stage-*`) |
| `paths` | `[]` | Glob patterns on the normalised path; `*` matches any run of characters. |
| `case_insensitive` | `false` | Match `paths` and `path_regex` ignoring ASCII case. |
| `path_regex` | unset | regex on the decoded path |
| `query_regex` | unset | regex on the raw query string |
| `user_agent_regex` | unset | regex on `User-Agent` |
| `headers` | `{}` | Header name -> regex on its value. A missing header does not match. |
| `ips` | `[]` | client CIDRs |
| `not_ips` | `[]` | rule matches only when the client is *not* in these CIDRs |
| `ja4` | `[]` | JA4 TLS fingerprints (TLS listener only) |
| `countries` | `[]` | ISO country codes (needs [geoip]); unknown country never matches. |
| `asns` | `[]` | Autonomous system numbers (needs [geoip] asn_db). |
| `feeds` | `[]` | Threat feeds (`[[intel.feed]]` names) that must list the client IP; any one matches. |
| `not_methods` | `[]` | the rule does not match these methods |
| `not_hosts` | `[]` | ...nor these hosts (patterns as in `hosts`) |
| `not_paths` | `[]` | ...nor these paths (globs as in `paths`) |
| `not_countries` | `[]` | matches only when the country is known and **not** one of these: `paths = ["/admin*"]`, `not_countries = ["UZ"]` blocks the admin panel from abroad without catching internal clients that have no location |
| `not_asns` | `[]` | matches only when the ASN is known and not one of these |
| `not_feeds` | `[]` | does not match when any of these threat feeds lists the client |
| `headers_missing` | `[]` | headers that must be absent, e.g. `methods = ["POST"]`, `headers_missing = ["origin", "referer"]` |
| `staged_until_ms` | unset | Staged rollout: until this time (Unix ms) the rule's block or challenge, and its score, apply only to `staged_percent` of clients; for the others the match is logged with score 0 and the message starts with `[staged, logged only]`. Afterwards the rule applies to everyone. |
| `staged_percent` | `0` | Share of clients (0-100) the action applies to while staged, chosen by a hash of the rule id and client IP, so a client gets the same outcome every time and on every node. 0 = log only. |

In the console, "Roll out: staged for 6 h / 24 h / 3 days / 7 days" with "log only" or "act on 10 / 25 /
50 % of clients" sets these (`POST /api/rules` with `"stage_hours"`); the rule shows "staged" and
a **Promote now** button (`POST /api/rules/{id}/promote`) ends the stage early. The matched requests
are in the events explorer under `rule=<id>`, so the false positives can be checked before the rule
blocks anyone.

## `[bola]`

Object enumeration (BOLA / IDOR): one client walking through other people's objects with a valid
token and a clean request (`/api/v1/accounts/10001`, `10002`, `10003` ...). No signature sees it; the
pattern does. For each identity and route template (`/api/v1/accounts/{id}`, per host) the distinct
ids within `window_secs` are counted, and past `max_ids` the identity is flagged
(`bola-enumeration`) and, with `action = "block"` or `"challenge"`, stopped on that route for
`block_secs`. Start with `action = "log"` and a `max_ids` above what your own screens load at once.

```toml
[bola]
enabled = true
key = "jwt_sub"                 # or header:x-api-key, cookie:SESSION, ja4, ip
max_ids = 30
window_secs = 300
action = "log"                  # then challenge or block
paths = ["/api/*/accounts/*", "/api/*/cards/*", "/api/*/customers/*"]
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | |
| `key` | `"jwt_sub"` | Who is counted: `jwt_sub`, `header:<name>`, `cookie:<name>`, `ja4` or `ip`. Requests without that identity are counted by IP. |
| `max_ids` | `30` | Distinct object ids one identity may touch on one route within the window. |
| `window_secs` | `300` | |
| `action` | `"log"` | `log`, `challenge` or `block`. |
| `block_secs` | `900` | How long a flagged identity stays challenged or blocked on that route. |
| `paths` | `[]` | Path globs to watch; empty = every path with an id in it. |
| `hosts` | `[]` | Hosts to watch; empty = every host. |

Flagged identities (last hour) are listed on the Health page.

## `[websocket]`

Client messages on WebSocket connections go through the same detection engine as request bodies.
Frames are parsed as they pass; the frame that completes a text message is held until the message
is judged, so in block mode an attack never reaches the application whole and the connection is
cut (in monitor mode it passes). Each message with findings is an audit event with method `WS`
and the upgrade request's path, host and client. Data that is not valid client frames closes the
connection in block mode. The client's `permessage-deflate` offer is removed from the upgrade
request so the server sends and expects plain frames. Server-to-client traffic is not inspected.

| Key | Default | Meaning |
|---|---|---|
| `inspect` | `true` | |
| `max_message_bytes` | `65536` | Larger messages, and binary ones, pass uninspected (counted on the Health page). |

## `[[jwt]]`

Bearer token verification on API paths. The signature is checked against the identity provider's
keys (JWKS), then `iss`, `aud`, `exp` and `nbf`. A forged token, one signed by another
provider, an expired one or a token for another audience is stopped before the API sees it, and
`jwt_sub` (rate limits, `[bola]`) can no longer be gamed by inventing a new `sub` per request:
with `action = "block"` only verified tokens get through.

Only RS256, ES256 and EdDSA are accepted (the same list as console sign-in): `alg: none`, HMAC
tokens and keys embedded in the token (`jwk`, `jku`, `x5u`, `x5c`) are refused. Keys from
`jwks_url` are fetched at start and every `refresh_secs`; a token with an unknown `kid` triggers one
early refetch (at most every 30 s). While no key has been loaded yet, tokens pass unchecked with a
`jwt-000` note rather than locking everyone out. Air-gapped sites use `jwks_file` (re-read on
reload).

```toml
[[jwt]]
name = "mobile-api"
hosts = ["api.bank.uz"]
paths = ["/api/*"]
except_paths = ["/api/auth/*", "/api/health"]
issuer = "https://sso.bank.uz/realms/retail"
audience = ["mobile-app"]
jwks_url = "https://sso.bank.uz/realms/retail/protocol/openid-connect/certs"
action = "log"                  # block once the Health page shows only expected refusals
```

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Shown in findings and on the Health page. |
| `hosts`, `paths` | `[]` | Hosts and path globs covered; empty = all. The first policy that covers a request applies. |
| `except_paths` | `[]` | Globs inside `paths` that need no token (sign-in, health checks). |
| `issuer` | required | Expected `iss`, exactly. |
| `audience` | `[]` | Accepted `aud` values; empty = not checked. |
| `jwks_url` / `jwks_file` | | One of them. `jwks_url` must be https (http only on loopback). |
| `ca_file` | | CA bundle for an internal identity provider. |
| `algorithms` | `["RS256", "ES256", "EdDSA"]` | |
| `required` | `true` | A request without a token is `jwt-001`. `false`: only tokens that are present are checked. |
| `action` | `"log"` | `log` or `block`. |
| `token` | `"authorization"` | `authorization` (`Bearer`), `header:<name>` or `cookie:<name>`. |
| `leeway_secs` | `60` | Clock skew allowed on `exp` and `nbf`. |
| `refresh_secs` | `3600` | JWKS refresh interval. |

Findings: `jwt-001` no token, `jwt-002` bad signature, format or algorithm, `jwt-003` wrong
issuer or audience, expired or not yet valid. Counts per policy are on the Health page.

## `[detect]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | detection engine on/off |
| `paranoia` | `1` | 1 (fewest false positives) .. 4 (most aggressive). |
| `disabled_rules` | `[]` | Rule ids to switch off. |
| `llm_paths` | `[]` | Path prefixes that front an LLM; prompt-injection checks run only there, except hidden Unicode tag text (U+E0000-E007F, `pi-006`), which is flagged on every path: a payment memo or a support message carrying hidden instructions is read later by an AI assistant (indirect prompt injection). Emoji flag sequences do not count. Matched on the normalized path ignoring ASCII case, so `/API/Chat` cannot dodge them on a backend that routes case-insensitively. |
| `max_findings` | `32` | Upper bound on findings returned per request. |
| `overflow` | `"block"` | What an inspection-limit finding (too many parameters, JSON too deep, CPU budget spent) does: `block` (scores like a critical rule) or `log` (recorded with score 0). |
| `cpu_budget_ms` | `100.0` | Wall-clock budget for inspecting one request, in milliseconds; 0 disables it. When it runs out, inspection stops with a `proto-011` finding whose action follows `overflow`. |
| `max_decompressed_bytes` | unset | Largest decompressed body inspected (`Content-Encoding` gzip, deflate, br, zstd). Unset = the largest `server.inspect_body_bytes` (including `[[server.body_override]]` values), so a compressed body gets the same room as the same body sent plain. A body that inflates past it is flagged (`proto-009`). An explicit value wins. |
| `max_decompress_ratio` | `100` | Largest decompression ratio accepted once the output passes 64 KiB (zip-bomb guard). zstd frames must also keep the RFC 9659 window limit (8 MiB) and at most 256 frames per body; otherwise `proto-008`. |
| `exclusion` | `[]` | Per-path false-positive tuning, see `[[detect.exclusion]]`. |
| `upload_block_extensions` | `["php", "php3", "php4", "php5", "php6", "php7", "php8", "phtml", "phar", "pht", "phps", "pgif", "shtml", "htaccess", "jsp", "jspx", "jspf", "jsw", "jsv", "asp", "aspx", "ashx", "asmx", "asa", "cer", "cdx", "cgi", "pl", "war"]` | Multipart file names with any of these extensions are blocked (`upload-001`); double extensions (`x.php.jpg`) and NUL / `;` / `::$DATA` / trailing-dot tricks are unwrapped. The default lists types a web server runs from an upload directory. `py`, `sh` and `jar` are not in it (ordinary attachments on developer, LMS and support portals); to block them again, repeat the list with them added, e.g. `upload_block_extensions = ["php", ..., "war", "py", "sh", "jar"]`. Web-shell content in an upload (`rce-*`) is checked whatever the extension. |
| `upload_dirs` | `["/uploads/", "/upload/", "/files/", "/images/", "/static/", "/media/", "/wp-content/uploads/"]` | Directories that hold user files: requesting a server-side script there is blocked (`upload-002`). |
| `packs` | `[]` | Managed rule packs to turn on: `java`, `atlassian`, `php`, `wordpress`, `drupal`, `nodejs`, `dotnet`, `sharepoint`, `python`, `edge`, `apache`, `bitrix`, `devops`, `web`, or `all`. |

### Managed rule packs

Virtual patches for CVEs that are exploited in the wild, grouped by product. Each signature
(`vp-<pack>-NNN`, with its CVE in the catalog and in the finding's message) matches the
exploit's distinctive request: the vulnerable endpoint together with the parameter, header or
encoding the exploit needs (for example `vp-edge-004`, CVE-2022-1388: `/mgmt/tm/util/bash`;
`vp-java-001`, Spring4Shell: a `class.module.classLoader.*` parameter). Ordinary requests to the
same product do not match, so a pack can stay on in front of applications that do not run it.

| Pack | Covers |
|---|---|
| `java` | Spring4Shell, Spring Cloud Function and Gateway SpEL, Struts 2 OGNL (Content-Type and `.action` parameters), Spring Boot Actuator heap dump / env / Jolokia from outside |
| `atlassian` | Confluence OGNL in the URL (CVE-2022-26134), setup reset (CVE-2023-22515), page variables (CVE-2021-26084), text-inline.vm (CVE-2023-22527) |
| `php` | PHPUnit eval-stdin, ThinkPHP invokefunction, Laravel Ignition, PHP-CGI soft hyphen (CVE-2024-4577), Symfony `_fragment` |
| `wordpress` | WP File Manager connector, XML-RPC `system.multicall` |
| `drupal` | Drupalgeddon 2 render arrays |
| `nodejs` | Next.js middleware bypass (CVE-2025-29927), React2Shell: prototype references in a Server Action payload (CVE-2025-55182), Vite `/@fs/` file read (CVE-2025-30208, CVE-2025-31125), Vite virtual-module code injection (CVE-2026-140097) |
| `dotnet` | NemesIIS (CVE-2026-142748): a cookieless-session segment `/(X(...))/` with a line separator, curly quote or three-dot traversal, any U+2028 / U+2029 in a path, and the exploit kit's `X-NemesIIS` header |
| `sharepoint` | ToolShell (CVE-2025-53770): `ToolPane.aspx` posted with a `SignOut.aspx` referer, and the `spinstall0.aspx` web shell; CVE-2026-50522: a serialized .NET object or a `SecurityContextToken` posted to `/_trust/` or `/_windows/` |
| `python` | Langflow (CVE-2025-3248): code with `exec` / `eval` / `os.system` sent to `/api/v1/validate/code`; ShadowRay (CVE-2023-48022): a shell command as a Ray job `entrypoint`; the Werkzeug / Flask debugger console running code; MLflow (CVE-2023-1177): a model version sourced from a server path |
| `edge` | Citrix ADC traversal, FortiOS traversal and auth bypass, F5 iControl bash, Ivanti Connect Secure, PAN-OS GlobalProtect SESSID, vCenter vROps upload, Workspace ONE SSTI, MOVEit, Exchange ProxyShell and ProxyLogon |
| `apache` | Apache 2.4.49/50 encoded traversal, mod_proxy unix-socket SSRF |
| `bitrix` | 1C-Bitrix vote module RCE (CVE-2022-27228), `restore.php` / `bitrixsetup.php` left on the site, internal directories (`/bitrix/modules/`, `php_interface`, `backup`, caches). `rk.php` and `redirect.php` are not touched. |
| `devops` | Grafana plugin traversal (CVE-2021-43798), GeoServer property-name RCE (CVE-2024-36401) |
| `web` | `X-Original-URL` / `X-Rewrite-URL` headers that rewrite the URL behind path-based rules |

Signatures score as critical (5), so they block at the default threshold; `disabled_rules`,
`[[detect.exclusion]]` and the console's per-rule switch work on them like on any rule. The console
(Rules → Detection engine) switches packs on and off without editing the file.

## `[bundles]`

Signed rule bundles: virtual-patch signatures delivered as files, without a new binary. See
[Signed rule bundles](bundles.md).

| Key | Default | Meaning |
|---|---|---|
| `dir` | `""` | Directory of `*.bundle` files, read at start and on reload; console imports are written here. Empty = off. |
| `trusted_keys` | `[]` | Ed25519 public keys (base64) whose bundles load. |

## `[[detect.exclusion]]`

Drops findings of some rules on some paths, instead of disabling a rule everywhere.

| Key | Default | Meaning |
|---|---|---|
| `paths` | `[]` | `*` globs on the normalized path. Matched **case-sensitively** (`/Admin` is not `/admin`): an exclusion switches checks off, so it must not widen to other spellings. If your backend routes case-insensitively, list each spelling you need. |
| `rules` | `[]` | Rule ids, `*` globs allowed (`xss-*`). |
| `locations` | `[]` | Optional: `body:content`, `query:q`, `header:x-note`, `cookie:theme`, `path`; a bare `body` means every body parameter. Empty = every location. |
| `hosts` | `[]` | Only on these Host headers (exact or `*.example.com`, case-insensitive, port ignored); empty = every host. |
| `description` | `""` | Free text shown in the console (why the exception exists). |

```toml
[[detect.exclusion]]
paths = ["/api/posts*"]
rules = ["xss-*"]
locations = ["body:content"]
hosts = ["cms.example.com"]
```

Exceptions can also be made in the console from an event (**Create exception…** in the event
details): they are stored with the other console changes, listed under **Rules & Policies →
Detection exceptions**, and can be copied as TOML into this file.

## `[bot]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | all bot defence on/off |
| `max_tracked_ips` | `100000` | Upper bound on tracked clients (memory bound under spoofed-source floods). Split over 64 shards, so the effective cap is rounded down to a multiple of 64. |
| `ipv6_prefix` | `64` | IPv6 clients are tracked and banned per prefix of this length (one /64 is usually one subscriber). |
| `overflow` | `"shared"` | When the client table is full of active clients: `shared` (fail closed: unknown clients share one strict bucket, `overflow_rps`/`overflow_burst`) or `evict` (fail open: drop the least recently seen of a sample, losing its history). |
| `overflow_rps` | `100.0` | Rate of the shared bucket used with `overflow = "shared"` when the client table is full. |
| `overflow_burst` | `200.0` | Burst of that shared bucket. |
| `max_bans` | `200000` | Upper bound on the ban list; the bans that expire first are dropped beyond it. |
| `state_dir` | `""` | Where bans and the generated challenge secret are kept. Empty = the audit log's directory (no persistence when the audit log is off). |
| `auto_ban` | `true` | Master switch for automatic bans (traps, scanner behaviour, rate-limit repeat offenders). |
| `trusted_networks` | `[]` | CIDRs never banned automatically (still rate limited and blocked per request). |
| `service_clients` | `[]` | Known machine-to-machine callers, `[[bot.service_clients]]` below: still checked for attacks and subject to custom rules, but not scored by the automation heuristics; matched by network, also not judged by scanner behaviour or rate limited. Reported as "internal service". |
| `rate_limit_enabled` | `true` | per-client token bucket |
| `rate_rps` | `50.0` | sustained requests per second per client |
| `rate_burst` | `200.0` | bucket size |
| `path_limits` | see `[[bot.path_limits]]` | stricter limits per path, `[[bot.path_limits]]` |
| `rate_limit_assets` | `false` | Count GET/HEAD requests for static files (scripts, styles, images, fonts, source maps; not `.json`) against the per-client rate limit. Off: a single-page app loads dozens of hashed chunks for one page view, so they go to their own bucket instead (see `asset_rate_multiplier`). |
| `asset_rate_multiplier` | `5.0` | Size of the static-file bucket as a multiple of `rate_rps` / `rate_burst`: one address flooding `/x-1.js`, `/x-2.js`, ... is still limited (and banned after `rate_ban_after` denials). `0` = no limit for static files. |
| `path_limit_exempt_networks` | `[]` | CIDRs exempt from `path_limits` (the per-client `rate_rps` limit still applies): service networks whose backends call login or token endpoints many times a second from one address. |
| `attack_ban_after` | `5` | Ban a client that trips this many different attack rules (SQL injection, XSS, command injection, traversal, SSRF, template injection, Log4Shell, XXE, NoSQL) within `attack_window_secs`: an automated tool or an AI agent rewriting its payload until one passes is stopped after a few tries instead of a few hundred. Counted in monitor mode, applied in block mode; trusted networks, `auto_ban` and `ban_scope` apply as for other automatic bans. Set 0 when running attack benchmarks from one address. |
| `attack_window_secs` | `120` | Window for `attack_ban_after`. |
| `attack_ban_secs` | `3600` | How long that ban lasts. |
| `ban_scope` | `"ip"` | What an automatic ban (trap path, scanner behaviour, rate limit) covers: `"ip"` the address (IPv6: its prefix), `"ip_ua"` the address together with the user agent, `"ip_ja4"` the address with the JA4 fingerprint (else the user agent). Behind carrier NAT or an office proxy the narrow scopes ban the script and keep everyone else on the address in. An address that collects 10 client bans within 10 minutes (a script rotating its user agent) is banned as a whole. Client bans are kept in memory on the node that made them and listed as `client_bans` in `GET /api/bans`; unbanning the address lifts them. Console bans stay address bans. |
| `rate_ban_after` | `300` | Ban after this many consecutive rate-limited requests (0 = never). |
| `rate_ban_secs` | `300` | length of that ban |
| `ai_default_action` | `"log"` | `allow`, `log`, `challenge` or `block` for known AI crawlers |
| `ai_crawlers` | `{}` | Per-crawler override, by name from the built-in table (case-insensitive), e.g. `GPTBot = "block"`. |
| `ai_extra_agents` | `[]` | Extra UA tokens to treat as AI crawlers. |
| `web_bot_auth` | `true` | Web Bot Auth: verify `Signature` / `Signature-Input` / `Signature-Agent` (RFC 9421, draft-ietf-webbotauth-httpsig-protocol) for the agents listed in `verified_agents`. |
| `verified_agents` | `{}` | Signature-Agent URL (e.g. `"https://chatgpt.com"`) -> action, applied only when the request signature verifies against that URL's key directory. Only these directories are fetched. |
| `heuristics_enabled` | `true` | automation heuristics (headless browsers, HTTP libraries, header and TLS mismatches) |
| `challenge_threshold` | `6` | Challenge when the suspicion score reaches this (0 = never). |
| `block_threshold` | `0` | Block when the suspicion score reaches this (0 = never). |
| `allow_agents` | `[]` | UA substrings exempt from heuristics (monitoring, own clients). |
| `ja4_tools` | `{}` | Extra JA4 fingerprints (full JA4 or the 12-char cipher hash) of non-browser TLS clients -> label. |
| `ja4_db` | `""` | Extra JA4 table in the FoxIO `ja4plus-mapping.csv` format (header row naming an `ja4` column plus `Application`/`Library`/`Device`), merged over the built-in table. |
| `block_scanner_agents` | `true` | Self-declared attack tools (sqlmap, nikto, nuclei, ...) get a critical finding. |
| `challenge_enabled` | `true` | proof-of-work challenge page |
| `challenge_difficulty` | `18` | Leading zero bits for an ordinary challenge. |
| `adaptive_difficulty` | `true` | Raise the difficulty by 2 bits under attack (`challenge_all`) and by 2 more for clients whose suspicion is high, up to `challenge_difficulty_max`. |
| `challenge_difficulty_max` | `22` | Upper bound for `adaptive_difficulty` (leading zero bits). |
| `challenge_secret` | `""` | HMAC secret for tokens and pass cookies; empty = generated once and kept in `state_dir`. Every instance of a cluster needs the same value. |
| `challenge_ttl_secs` | `300` | time to solve a challenge |
| `pass_ttl_secs` | `86400` | lifetime of the pass cookie |
| `pass_ipv4_prefix` | `24` | a pass is valid within this IPv4 prefix of the solver |
| `pass_ipv6_prefix` | `64` | same for IPv6 |
| `pass_bind_ja4` | `false` | Also bind the pass cookie to the client's JA4 TLS fingerprint (when Denali terminates TLS). |
| `challenge_refuse_automation` | `true` | The challenge page reports `navigator.webdriver` and headless browsers; a solution from one gets no pass. Stops Playwright, Selenium, Puppeteer and the AI agents built on them in their default setup (a hardened stealth browser can hide it: rate limits and BOLA still apply). Turn off when your own browser tests run through Denali. |
| `challenge_all` | `false` | "Under attack" mode: challenge every challengeable request without a pass. |
| `non_browser_under_attack` | `"block"` | Under attack, requests that cannot run the challenge (non-GET, no `text/html` in Accept). |
| `challenge_non_html` | `"block"` | AI crawlers whose policy is `challenge`, on requests that cannot run the challenge. |
| `challenge_paths` | `[]` | globs always challenged |
| `exempt_paths` | `["/api/*", "/.well-known/*", "/robots.txt", "/favicon.ico", "/sitemap*.xml"]` | Never challenged (score/log only). |
| `challenge_any_request` | `false` | Also challenge requests that cannot run JS (non-GET, no text/html in Accept). Off by default. |
| `verify_rps` | `0.5` | rate limit on challenge answers per client |
| `verify_burst` | `10.0` | bucket size for challenge answers |
| `trap_enabled` | `true` | trap paths (`/.env`, `/.git/*`, backups, ...) block and ban |
| `trap_paths_add` | `[]` | extra trap globs |
| `trap_paths_remove` | `[]` | built-in trap globs to drop |
| `trap_ban_secs` | `600` | ban length after a trap hit |
| `scanner_enabled` | `true` | ban clients that produce many 401/403/404 on many distinct paths |
| `scanner_window_secs` | `60` | observation window |
| `scanner_min_errors` | `25` | errors in the window |
| `scanner_min_paths` | `15` | distinct paths in the window |
| `scanner_ban_secs` | `600` | ban length |
| `scanner_statuses` | `[403, 404]` | Response statuses that count as scanner errors (401 deliberately excluded, see above). |

## `[[bot.path_limits]]`

| Key | Default | Meaning |
|---|---|---|
| `path` | unset | Path glob the limit applies to, e.g. `"/login*"`. |
| `rps` | `0.2` | Sustained requests per second per client on this path. |
| `burst` | `10.0` | Burst size per client on this path. |
| `methods` | `[]` | Only these methods count (empty = all). |
| `key` | `"ip"` | Who the limit counts per: `"ip"`, `"header:<name>"` (an API key header), `"cookie:<name>"` (a session cookie), `"jwt_sub"` (the `sub` claim of a `Bearer` JWT, read without verifying it) or `"ja4"`. Keys other than the IP keep people behind one NAT or office address from sharing a limit. A request without the key is counted per IP, and the per-client `rate_rps` limit still applies to every IP, so sending many keys from one address does not get past it. Identities are kept hashed, at most 200,000 per node. |
| `ip_ceiling` | `10` | With a key other than `ip`: one client address gets at most this many times the limit across every identity it sends (identities come from the client, so a new one per request would otherwise reset the limit). 0 = no ceiling. |

Built-in list (used when the file defines no `[[bot.path_limits]]`): `/login*`, `/signin*`,
`/api/auth*`, `/api/login*`, `/wp-login.php*` and `/xmlrpc.php*`, each 0.2 requests/s, burst 10,
`methods = ["POST"]`. See [Login and token endpoints](tuning.md#login-and-token-endpoints).

## `[[bot.service_clients]]`

Also editable in the console (Settings, *Clients & limits*), together with `bot.trusted_networks`, `[[bot.path_limits]]` and `[[server.body_override]]`: a console entry with the same name (path, network) replaces the file's, is kept in the console overrides and is replicated in a cluster.

Application servers, cluster nodes and batch jobs calling each other's APIs usually send an empty
or HTTP-library user agent. Without this section they are scored as "suspected automation" and
fill the console, the categories and the reports with low bot signals. A request that matches an
entry is reported as its own class, **internal service** (stats, events, AI Bot Shield, reports,
CSV/JSON exports), and:

* **still goes through** trap paths, attack-tool user agents, AI crawler policy, custom `[[rule]]`s
  and the whole detection engine (SQLi, XSS, ...);
* **skips** the automation heuristics (user agent, header consistency, JA4), so it carries no
  `bot-suspicion` finding;
* when the entry matched **by network**: is never challenged (proof-of-work page, under-attack mode,
  `challenge_paths`), is not judged by **scanner behaviour** (a service polling ids that no longer
  exist gets many 404s on distinct paths, exactly like a scanner) and skips the **rate limits** and
  path limits. Set `scanner = true` or `rate_limits = true` on the entry to keep either.

| Key | Default | Meaning |
|---|---|---|
| `name` | `"internal service"` | Label in statistics, events and reports. |
| `networks` | `[]` | CIDRs or addresses, matched against the **resolved** client IP (`X-Forwarded-For` is only honoured from `server.trusted_proxies`). |
| `user_agents` | `[]` | User-Agent substrings, case-insensitive. With `networks` set, **both** must match. |
| `scanner` | `false` | Keep scanner behaviour on for this (network) entry. |
| `rate_limits` | `false` | Keep the per-client rate limit and path limits on for this (network) entry. |

The first matching entry wins. An entry whose `networks` are all invalid is ignored (it never
widens to "any IP with this user agent").

A user agent is chosen by the client, so an entry with only `user_agents` is a **label and a
heuristics exemption** (like `allow_agents`): it does not lift challenges, and anyone can claim
it. Prefer `networks`, or `networks` together with `user_agents`:

```toml
[[bot.service_clients]]
name = "backend"
networks = ["10.20.0.0/16"]            # application servers
user_agents = ["okhttp/", "Go-http-client/"]

[[bot.service_clients]]
name = "batch jobs"
networks = ["10.30.4.0/24"]
```

Service clients are not exempt from automatic bans; list their networks in `trusted_networks` as
well if a ban must never hit them.

## `[audit]`

| Key | Default | Meaning |
|---|---|---|
| `path` | `"denali-audit.jsonl"` | JSONL file; None disables the on-disk log. |
| `log_allowed` | `false` | Also write allowed requests (verbose). |
| `ring_size` | `5000` | Events kept in memory for the dashboard. |
| `hmac_key` | unset | HMAC-SHA256 key for the hash chain (>= 16 bytes). Without a key the chain uses plain SHA-256, which only detects partial edits, not a full rewrite by someone with write access. |
| `hmac_key_file` | unset | File holding the HMAC key (trailing whitespace trimmed). Preferred over `hmac_key`. |
| `max_file_mb` | `100` | Rotate the active file when it would grow past this size. 0 = never rotate. |
| `max_files` | `10` | Rotated files kept (`audit.jsonl.1` is the newest). |
| `fsync` | `false` | fsync after every write batch (durability over throughput). |
| `stdout_json` | `false` | Also print every logged record as one JSON line on stdout (Docker / Loki shipping). |
| `queue_size` | `65536` | Writer queue capacity; records beyond it are dropped and counted. |
| `anchor_interval_secs` | `60` | Seconds between chain-head log lines (anchor these externally). 0 = off. |
| `top_capacity` | `2048` | Max distinct keys tracked per top-N table (IPs, paths, rules, user agents, JA4). |
| `host_capacity` | `1024` | Hosts (Host headers) with their own statistics for the console's host filter and "Top hosts". When the table is full, a new host takes the place of the quietest host idle for 15 minutes (at most one swap a second); otherwise it is counted in `(other)`. Exact `[[route]]` hosts are always tracked. About 80 KB per host seen (one host's day is kept in 5-minute buckets). A reload applies a new value. 0 = off (needs a restart to turn on). |
| `metrics_hosts` | `50` | Hosts with their own Prometheus series: the busiest this many get `denali_host_requests_total{host,action}`, `denali_host_monitored_total{host}`, `denali_host_responses_total{host,class}` (4xx, 5xx) and `denali_host_rule_hits_total{host,rule}` (their ten most frequent rules), plus `(other)`. Bounds the cardinality; 0 = none. |
| `redact` | `true` | Replace credentials in queries and finding evidence before events are kept anywhere (ring, live feed, disk, sinks, exports). See [`redact`]. |
| `redact_params` | `[]` | Extra parameter / header / cookie names to redact. Built in: credentials (`token`, `password`, `secret`, `key`, `session`, `jwt`, ...) and payment and identity fields (`cvv`, `cvc`, `pin`, `otp`, `sms_code`, `card_number`, `pan`, `pinfl`, `jshshir`, `passport`). |
| *(card numbers)* | always | Payment card numbers are masked by value wherever they appear (path, query, evidence, headers), whatever the field is called and even with `redact = false`: 13 to 19 digits with a card network's prefix (UzCard 8600, Humo 9860, Visa, Mastercard, Mir, UnionPay, Amex, JCB, Discover, Maestro) and a valid Luhn digit become `[CARD ****1234]`. No full PAN reaches the audit log, the index, the console or a SIEM (PCI DSS 3.3/3.4). |
| `stats_path` | unset | Statistics snapshot file. Default: `denali-stats.json` next to the audit log; none without one. |
| `stats_snapshot_secs` | `60` | Seconds between statistics snapshots. 0 = do not persist statistics. |
| `sink` | see `[[audit.sink]]` | SIEM streaming sinks (`[[audit.sink]]`). |
| `capture_headers` | `true` | Keep the request headers of logged (non-allowed) requests in their events (`forensics.headers`), with credentials replaced: `Authorization` keeps only its scheme, cookies only their names, secret-looking names and JWT / long-token values are masked. Every event also records the HTTP version, TLS server name and ALPN, the route, the cluster node and the response size and type. |
| `index` | see `[audit.index]` | Indexed event store for fast console searches (`[audit.index]`, off by default). |

## `[audit.index]`

An indexed copy of the logged events (the same events the audit log holds) in one file, so the
console's Events page and dossiers can search days of events in milliseconds instead of re-reading
the audit log. Off by default. The audit log stays the tamper-evident record: the index can be
deleted at any time and fills itself again from the audit log at the next start. Changes need a
restart.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Keep an indexed copy of the logged events for fast console searches. |
| `path` | unset | Index file. Default: `denali-index.redb` next to the audit log (or in the working directory). |
| `retention_days` | `14` | Events older than this many days are deleted. 0 = keep until `max_mb`. |
| `max_mb` | `2048` | Approximate upper bound for the index file, in MiB; the oldest events go first. About a third of it holds event data, the rest is B-tree structure. The file keeps its largest size and reuses freed pages. 0 = no size limit. |
| `queue_size` | `65536` | Events waiting to be written; beyond it they are dropped and counted (the audit log keeps them). |
| `cache_mb` | `64` | Page cache, MiB. |
| `backfill` | `true` | Fill a new, empty index from the audit log at startup (rotated files included, within `retention_days`). |

How it behaves:

- **Writes never slow requests.** Events go through a bounded queue to one writer thread; a full
  queue counts a drop (shown under Reports → Audit log). The same event id is stored once, so the
  backfill and live events can overlap.
- **Answers equal the other sources.** A search uses the most selective indexed condition (IP,
  host, rule, country, network, JA4, outcome, category, status, method or event id) to find
  candidates, then checks each with the full filter, so results match `source=memory` and
  `source=audit` exactly. Text, path and user-agent conditions alone read the time window.
- **Limits.** One search reads at most 2 million events or runs 8 s; the console marks a search
  that stopped there.
- **Measured** (release build, 16-vCPU lab VM, 1,000,000 events over 7 days, 50,000 client IPs):
  writes 24,000 to 25,000 events/s; one IP 0.3 ms; `rule=sqli-*` page 101 ms; last 24 hours with
  facets 459 ms; free text over all 7 days 3.3 s. The data took 886 MiB, the file 2,056 MiB.

## `[[audit.sink]]`

| Key | Default | Meaning |
|---|---|---|
| `type` | `"webhook"` | `"webhook"`, `"loki"`, `"splunk_hec"` or `"syslog"`. |
| `name` | unset | Label in the console and metrics. Default: `<type>-<n>`. |
| `url` | unset | webhook / loki / splunk_hec: full URL (http or https). Loki: the push endpoint (`…/loki/api/v1/push`); Splunk: the HEC event endpoint (`…/services/collector/event`). |
| `address` | unset | syslog: `host:port`. |
| `protocol` | `"udp"` | syslog: `"udp"`, `"tcp"` (RFC 6587 octet counting) or `"tls"`. |
| `format` | `"json"` | syslog message: `"json"` or `"cef"` (ArcSight CEF:0). |
| `events` | `"logged"` | `"logged"`: the records the disk log gets (non-allowed and monitored; all with `log_allowed`); `"all"`: every inspected request. |
| `include_admin` | `true` | Also forward administrative actions (logins, bans, rule changes). |
| `queue_size` | `10000` | Bounded queue per sink; records beyond it are dropped and counted (the request path never waits). |
| `batch_size` | `500` | Records per delivery. |
| `flush_ms` | `1000` | Deliver a partial batch after this long. |
| `timeout_secs` | `10` | Timeout for one delivery. |
| `max_retries` | `5` | Retries of a failed batch before it is counted as failed (HTTP 4xx other than 408/429 is not retried). |
| `backoff_ms` | `500` | First retry delay; doubles each retry, with jitter. |
| `max_backoff_ms` | `30000` | Longest retry delay. |
| `headers` | `{}` | Extra HTTP headers (e.g. `Authorization` for a proxy in front of Loki). |
| `hmac_secret` | unset | webhook: HMAC-SHA256 key; the body signature goes in `signature_header` as `sha256=<hex>`. |
| `hmac_secret_file` | unset | File holding `hmac_secret`; preferred. |
| `signature_header` | `"X-Denali-Signature"` | webhook: header carrying `sha256=<hex HMAC-SHA256 of the body>`. |
| `token` | unset | splunk_hec: HEC token (`Authorization: Splunk <token>`). |
| `token_file` | unset | File holding the Splunk HEC token; preferred. |
| `index` | unset | splunk_hec: index for the events (else the token default). |
| `sourcetype` | unset | splunk_hec: sourcetype; default `denali:event` / `denali:admin`. |
| `tenant` | unset | loki: tenant (`X-Scope-OrgID`). |
| `ca_file` | unset | PEM file with extra CA certificates (https URLs and syslog over TLS). |
| `server_name` | unset | TLS server name when it differs from the host in `address` / `url`. |
| `facility` | `16` | syslog facility (16 = local0). |
| `app_name` | `"denali"` | syslog APP-NAME field. |
| `hostname` | unset | syslog HOSTNAME field. Default: the machine's host name. |
| `max_message_bytes` | `8192` | Longest syslog message; longer ones are cut (UDP datagrams in particular). |

## `[admin]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | admin listener (console, API, `/metrics`, `/healthz`) |
| `listen` | `"127.0.0.1:9090"` | a non-loopback address requires a token; Denali refuses to start otherwise |
| `token` | unset | Bearer token for the API and dashboard login. Required when listen is not loopback. |
| `token_file` | unset | File holding the token (trailing whitespace trimmed). Preferred over `token`. |
| `metrics_public` | `false` | Serve /metrics without auth (for a Prometheus scraper on a trusted network). |
| `session_ttl_secs` | `43200` | Not used any more: console sessions follow `auth.session_ttl_secs` / `auth.session_idle_secs`. Kept so existing files still parse. |
| `max_sse_clients` | `32` | Concurrent live-event (SSE) streams. |
| `state_file` | unset | JSON file for changes made in the console (bans, AI policy, rules, under-attack mode). Default: `denali-console.json` next to the audit log (or the config file). |
| `edge_lat` | unset | Location of this edge, for the arcs on the attack map (decimal degrees). |
| `edge_lon` | unset | Longitude of this edge (with `edge_lat`). |
| `edge_name` | unset | Label for the edge marker, e.g. "fra-edge-01". |
| `trusted_proxies` | unset | Reverse proxies in front of the admin listener (CIDRs) whose `X-Forwarded-For`, `X-Real-IP` and `X-Forwarded-Proto` are believed. Unset = the same list as `server.trusted_proxies`; `[]` = believe no proxy (use the socket address). |

## `[auth]`

| Key | Default | Meaning |
|---|---|---|
| `public_url` | unset | Base URL of the admin console as browsers reach it, e.g. `https://waf-admin.example.com`. Needed for OIDC (the redirect URI is `{public_url}/auth/oidc/{id}/callback`). |
| `session_ttl_secs` | `28800` | Absolute session lifetime. |
| `session_idle_secs` | `3600` | Sign out after this long without a request. |
| *(sessions file)* | | With a state directory, sessions are saved to `denali-sessions.json` (mode 0600, cookie hashes only) on sign-in and sign-out, at most once a minute for activity, and at shutdown, so a restart or upgrade does not sign anyone out. Break-glass sessions are not saved. At start and on every reload each session is checked against the current configuration: one whose role or host scope the `role_map` (or the local user) would no longer give ends. Delete the file to sign everyone out at the next start. |
| `max_sessions` | `1000` | Upper bound on live sessions (all users). |
| `max_sessions_per_user` | `10` | Per user; the oldest session of that user is dropped when exceeded. |
| `break_glass` | `true` | Keep the `admin.token` login as a break-glass `admin` account. |
| `max_failures_per_ip` | `10` | Failed password logins per client IP before a lockout window. Failed `Authorization: Bearer` attempts (API tokens, break-glass token) have their own counter with the same limit. |
| `max_failures_per_user` | `5` | Failed password logins per username (any IP) before a lockout window. |
| `lockout_secs` | `300` | Lockout window. |
| `oidc` | see `[[auth.oidc]]` | OpenID Connect providers, see below. |
| `ldap` | see `[[auth.ldap]]` | LDAP / FreeIPA / Active Directory providers, see below. |
| `api_tokens` | see `[auth.api_tokens]` | Personal API tokens, see below. |

## `[auth.api_tokens]`

Personal API tokens (`dnl_...`) bound to an account; see [Admin API and API tokens](api.md).

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Allow creating tokens and signing in with them. `false` refuses every existing token too (until turned back on). |
| `default_expiry_days` | `90` | Lifetime when the request does not give `expires_in_days`. |
| `max_expiry_days` | `365` | Longest lifetime a user may ask for (at most 3650). |
| `allow_non_expiring` | `false` | Allow `expires_in_days = 0` (never expires). |
| `max_per_user` | `50` | Active (not expired, not revoked) tokens per account. |

## `[[auth.oidc]]`

| Key | Default | Meaning |
|---|---|---|
| `id` | required | Short id used in URLs: `/auth/oidc/{id}/login`. Letters, digits, `-`, `_`. |
| `name` | unset | Button label on the login screen. |
| `issuer` | required | Issuer URL exactly as the IdP puts it in `iss` (discovery is `{issuer}/.well-known/openid-configuration`). |
| `client_id` | required | Client id registered at the IdP. |
| `client_secret_file` | unset | File holding the client secret (readable only by denali); preferred over `client_secret`. |
| `scopes` | `["openid", "profile", "email"]` | Default `["openid", "profile", "email"]`; `openid` is always added. |
| `groups_claim` | `"groups"` | Claim holding the user's groups. Dotted paths reach nested claims (`realm_access.roles`). |
| `username_claim` | `"preferred_username"` | Claim used as the display username (falls back to `email`, then `sub`). |
| `allowed_email_domains` | `[]` | If non-empty, only these email domains may sign in. |
| `require_verified_email` | `true` | Require `email_verified = true` for the email used by `allowed_email_domains` and `role_map.email`. Default true. |
| `redirect_uri` | unset | Override the redirect URI (default `{public_url}/auth/oidc/{id}/callback`). |
| `ca_file` | unset | PEM CA bundle to trust instead of the public web roots (internal IdPs). |
| `algorithms` | `["RS256", "ES256", "EdDSA"]` | Signature algorithms accepted on ID tokens; subset of RS256, ES256, EdDSA. |
| `default_role` | unset | Role for users that match no `role_map` entry. Unset = refuse them. |
| `role_map` | see `role_map` | Group or email to role, see `role_map`. |
| `timeout_secs` | `10` | HTTP timeout for discovery, JWKS and token calls. |

## `[[auth.ldap]]`

| Key | Default | Meaning |
|---|---|---|
| `id` | required | Short id (`corp-ad`), used by the login form to pick the directory. |
| `name` | unset | Label on the login form; default the id. |
| `preset` | unset | `"freeipa"`, `"active_directory"` or `"openldap"`: defaults for the user filter, base DNs and group lookup. |
| `urls` | required | Servers tried in order: `ldaps://dc1.example.com`, `ldap://ipa1.example.com` (StartTLS). |
| `starttls` | `true` | Use StartTLS on `ldap://` URLs. Default true. Plain LDAP is refused except to loopback. |
| `ca_file` | unset | PEM CA bundle to trust instead of the public web roots (FreeIPA CA, AD CS root). |
| `base_dn` | required | Directory base, e.g. `"dc=example,dc=com"`; `{base_dn}` in other keys is replaced by it. |
| `user_base_dn` | unset | Where users live (default: preset, else `base_dn`). `{base_dn}` is substituted. |
| `bind_dn` | unset | Service account used to find the user's DN. Unset = anonymous search. |
| `bind_password_file` | unset | File holding the service account password; preferred over `bind_password`. |
| `user_filter` | unset | Filter with `{username}` (escaped per RFC 4515). Default from the preset. |
| `group_mode` | unset | `"member_of"` (read `group_attr`), `"ad_recursive"` (AD nested groups) or `"group_search"` (search with `group_filter`). |
| `group_attr` | unset | Attribute for `member_of` mode. Default `memberOf`. |
| `group_base_dn` | unset | Base for group searches (default `base_dn`). `{base_dn}` is substituted. |
| `group_filter` | unset | Filter for `group_search` mode. Default `(&(objectClass=groupOfNames)(member={dn}))`. |
| `display_name_attr` | unset | Attributes for the display name and email. |
| `email_attr` | unset | Attribute with the email address. |
| `connect_timeout_secs` | `5` | Timeout for connecting to one server (then the next URL is tried). |
| `timeout_secs` | `10` | Per-operation timeout (bind, search). |
| `default_role` | unset | Role when no `role_map` entry matches; unset = refuse the sign-in. |
| `role_map` | see `role_map` | Group to role, see `role_map`. |

## `[[auth.oidc.role_map]] / [[auth.ldap.role_map]]`

| Key | Default | Meaning |
|---|---|---|
| `group` | unset | Group name, group path (`/waf-admins`), group DN (`cn=waf-admins,ou=groups,...`) or object ID (Entra). Case-insensitive. |
| `email` | unset | Exact email address (for IdPs without groups, e.g. Google). Case-insensitive. |
| `role` | required | `"viewer"`, `"operator"` or `"admin"`; the highest matching entry wins. |

## `[geoip]`

| Key | Default | Meaning |
|---|---|---|
| `country_db` | unset | MaxMind-format (`.mmdb`) country database |
| `asn_db` | unset | MaxMind-format ASN database |
| `network` | `[]` | Named networks, see `[[geoip.network]]`. |

## `[[geoip.network]]`

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Shown on the threat map instead of a /24 or a country, e.g. `"office"`. 1 to 64 characters, unique. |
| `cidrs` | required | IPs or CIDRs, IPv4 or IPv6. Any range can be named, private or public. |

## `[cluster]`

| Key | Default | Meaning |
|---|---|---|
| `node_name` | `""` | Unique name of this node. Empty = the host name (the pod name in Kubernetes). |
| `peers` | `[]` | Base URLs of the other nodes' cluster endpoint, e.g. "https://10.0.0.2:9444". Listing this node too is fine (it recognises itself). Empty peers and no `peers_dns` = cluster off. |
| `peers_dns` | unset | "host:port" resolved every sync round; every address becomes a peer (Kubernetes headless Service). |
| `peers_dns_scheme` | `"https"` | Scheme for peers found through `peers_dns`. |
| `token_file` | unset | File holding the shared cluster token (16+ characters, same on every node). |
| `token` | unset | The token inline (prefer `token_file`). |
| `listen` | unset | Own listener for cluster traffic, e.g. "0.0.0.0:9444". Unset = the endpoints are only served on the admin listener. |
| `max_connections` | `128` | Open connections accepted on `listen` at once; more are closed right after accept. |
| `tls_cert` | unset | Certificate and key: server identity on `listen`, client identity towards peers. Re-read on SIGHUP. |
| `tls_key` | unset | PEM key for `tls_cert`. |
| `tls_ca` | unset | CA that signs peer certificates. Unset = public web roots. |
| `tls_server_name` | unset | Name to verify in peer certificates instead of the host in the peer URL. |
| `require_client_cert` | `false` | On `listen`, accept only peers presenting a certificate signed by `tls_ca` (mTLS). |
| `insecure_skip_verify` | `false` | Do not verify peer certificates (the token still authenticates). Testing only. |
| `sync_interval_secs` | `5.0` | Anti-entropy and heartbeat period. |
| `peer_timeout_secs` | `15.0` | A peer is counted live while its last successful sync is younger than this. |
| `request_timeout_secs` | `5.0` | per request to a peer |
| `queue_size` | `10000` | Bound on queued changes (outgoing queue and each peer's outbox). |
| `batch_size` | `500` | Changes per push request. |
| `tombstone_ttl_secs` | `604800` | How long deletes are remembered. A node partitioned for longer can bring a deleted item back. |
| `max_clock_skew_secs` | `60` | Changes stamped further than this in the future are rejected. |
| `state_file` | unset | Replicated state. Default: `denali-cluster.json` next to the console state file. |
| `rate_scale` | `"none"` | "none" or "divide" (each node enforces limit / live nodes). See `rate`. |

## `[intel]`

Threat-intelligence IP feeds, downloaded (or read from a file) and refreshed in the background. A
client IP on a feed is tagged with the feed's name: the tag is in the event
(`forensics.intel`), searchable (`intel=tor`), usable in custom rules (`feeds = ["tor"]`), and a feed
can log, challenge or block by itself. The lookup is a binary search over merged ranges. The last
good copy of every downloaded feed is cached and loaded at startup; a failed refresh keeps the
previous list. A reload applies new feeds.

Formats are detected: a JSON document contributes every string that is an IP or CIDR anywhere in it
(the AWS, Google Cloud, Azure, Cloudflare and Fastly range files work as they are); anything else is
read line by line, the first IP or CIDR of each line, `#` and `;` starting comments (Spamhaus DROP,
FireHOL `.netset`, the Tor bulk exit list, plain lists).

| Key | Default | Meaning |
|---|---|---|
| `cache_dir` | unset | Where downloaded feeds are cached. Default: `intel/` in the state directory. |

### `[[intel.feed]]`

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Tag and rule name: 1-40 letters, digits, `-`, `_`, `.`. |
| `url` | unset | Download from here (http or https; up to 5 redirects)... |
| `path` | unset | ...or read this local file (re-read every refresh). |
| `refresh_secs` | `86400` | Seconds between refreshes (at least 300). |
| `action` | unset | Unset = tag only; `"log"`, `"challenge"` or `"block"`. An `[access] allow` entry or an allow rule wins. |
| `score` | `0` | Anomaly score added to requests from listed IPs. |
| `max_entries` | `2000000` | Entries read at most (protects memory from a broken download). |
| `max_mb` | `64` | Largest download, MiB. |
| `timeout_secs` | `60` | Download timeout. |
| `ca_file` | unset | PEM file with extra CA certificates for the download. |
| `enabled` | `true` | |

Check each list's terms of use (Spamhaus DROP and the Tor exit list are free to use; AbuseIPDB and
most commercial feeds need an API key in the URL, which the console does not show).

## `[api]`

API protection and discovery. A reload applies changes (schema files are re-read then).

| Key | Default | Meaning |
|---|---|---|
| `discovery` | `true` | Build the API catalog (console: APIs) from the traffic: method + route template (`/api/v1/users/{id}`) per host with requests, 4xx/5xx, attacks, upstream time. Static files are left out. |
| `discovery_capacity` | `5000` | Endpoints tracked at most; further requests are counted as `other`. |

### `[[api.graphql]]`

Every GraphQL document on these paths (GET `?query=`, a JSON body `{"query": …}` or a batch
`[{…}, …]`, or `application/graphql`) is measured; strings and comments do not count.

| Key | Default | Meaning |
|---|---|---|
| `paths` | `["/graphql"]` | Path globs of the endpoint. |
| `hosts` | `[]` | Only on these hosts (exact or `*.example.com`); empty = every host. |
| `max_depth` | `10` | Selection-set nesting (`graphql-depth`). |
| `max_aliases` | `30` | Aliases in one document (`graphql-aliases`), the usual amplification trick. |
| `max_batch` | `10` | Operations in one batched request (`graphql-batch`). |
| `max_query_bytes` | `16384` | Largest document (`graphql-size`). |
| `introspection` | `true` | Allow `__schema` / `__type` (`graphql-introspection`); turn off in production. |
| `action` | `"block"` | `"log"`, `"challenge"` or `"block"` on a violation. |
| `score` | `0` | Anomaly score added per violation. |

Compressed request bodies are inflated before they are measured. A JSON body on the endpoint that
cannot be read whole (not JSON, larger than the inspection limit, or a `Content-Encoding` that
cannot be undone) is `graphql-unreadable` and gets `action`: its limits could not be checked.

### `[[api.schema]]`

Positive security from an OpenAPI 3 (or Swagger 2) document in JSON or YAML. YAML is read within
limits (one document, no includes, nesting 128, at most 10,000 aliases and 1 million nodes), so an
alias bomb is refused instead of expanded.

| Key | Default | Meaning |
|---|---|---|
| `file` | required | The document. |
| `hosts` | `[]` | Hosts it describes; empty = every host. |
| `base_path` | unset | Prefix of every path. Default: the path of the first `servers` URL (`basePath` in Swagger 2). |
| `paths` | `[]` | Only paths under these globs are checked (default: everything under `base_path`). |
| `exempt` | `[]` | Path globs never checked (health checks, docs). |
| `unknown_endpoint` | `"log"` | A path the document does not describe (`api-unknown-endpoint`). Start with `log`, switch to `block` once the log is clean. |
| `wrong_method` | `"log"` | A described path with a method the document does not list (`api-wrong-method`). `OPTIONS` and `HEAD` on a `GET` path always pass. |
| `validate_requests` | `true` | Check each request against its operation: parameters and the request body. |
| `invalid_request` | `"log"` | A request whose parameters or body break the schema. |

**Request validation.** For an operation the document describes, Denali checks:

- **Path and query parameters** (`api-invalid-param`): required ones are present; values are typed
  by their schema (`integer`, `number`, `boolean`, arrays as repeated `?id=1&id=2`, or `1,2` with
  `explode: false` / Swagger `collectionFormat: csv`) and validated against it.
- **The body**: a required body that is missing (`api-missing-body`); a `Content-Type` the
  operation does not take (`api-wrong-content-type`; `type/*` and `*/*` entries match too); a JSON
  or `application/x-www-form-urlencoded` body against the schema of that media type
  (`api-invalid-body`). Compressed bodies (`gzip`, `deflate`, `br`, `zstd`) are inflated first,
  within the same limits as inspection. A body that cannot be read whole (larger than the
  inspection limit, or a `Content-Encoding` that cannot be undone) is reported as
  `api-unchecked-body` under the same `invalid_request` action, so padding a request past the limit
  does not slip it by unnoticed.

The validator covers the JSON Schema that OpenAPI 3.0/3.1 and Swagger 2 use: `type` (with
`nullable` and 3.1 type lists), `enum`, `const`, `required` (a `readOnly` property is never
required in a request), `properties`, `additionalProperties`, `items`, `minItems` / `maxItems`,
`uniqueItems`, `minLength` / `maxLength`, `pattern`, `minimum` / `maximum` / `exclusiveMinimum` /
`exclusiveMaximum` (both forms), `multipleOf`, `minProperties` / `maxProperties`, `allOf`,
`anyOf`, `oneOf`, `not`, local `$ref`s (`#/components/...`, `#/definitions/...`) and the formats
`uuid`, `date`, `date-time`, `email`, `ipv4`, `ipv6`, `uri`, `int32`, `int64`. Unknown keywords
and formats pass. The finding names the first problem with its JSON pointer, e.g.
`POST /api/orders: the body does not match the schema: /items/0/qty: must be at least 1`. Work is
bounded per request (3 errors, nesting 64, 200 000 steps), so a hostile body or schema cannot
stall the proxy.

With a schema, the API catalog marks endpoints **documented** or **shadow** (served but not in the
schema) and lists schema operations never called as **zombie** candidates.

## `[[branding]]`

Also editable in the console (Settings, *Block pages*), with a live preview of the block, browser-check and withheld pages per host and language.

The block page names Denali Web Application Firewall as what stopped the request. It shows what the
visitor can do, the reference with a copy button, the time (UTC), the visitor's IP and the site,
and offers *Try again* and *Homepage*. It follows the visitor's light or dark setting. Its only
script copies the reference and is allowed by hash in the page's content security policy.

Branded block and challenge pages, per host. The block page shows the logo, name, accent colour,
message and support contact (the email link carries the reference number); the challenge page
keeps its strict content security policy, so it takes the language and the name only. Every value
is HTML-escaped. A reload applies changes.

| Key | Default | Meaning |
|---|---|---|
| `hosts` | `[]` | Hosts (exact or `*.example.com`); empty = every host without its own entry. |
| `name` | unset | Organisation name ("Protected by …"). |
| `logo_url` | unset | Logo on the block page: an https URL or a path on the site (`/static/logo.svg`). |
| `accent` | unset | `#rrggbb`. |
| `support_email`, `support_url` | unset | Contact shown on the block page. |
| `message` | unset | Extra sentence on the block page. |
| `language` | `"auto"` | `"en"`, `"uz"`, `"ru"`, or `"auto"`: the visitor's first supported `Accept-Language` (English otherwise). |

## `[dlp]`

Response data-loss prevention, off by default. Text responses (`text/*`, JSON, XML, JavaScript) up to
`max_bytes` are buffered and scanned; gzip, deflate, br and zstd are decoded, and a masked response is
sent decoded. Larger responses and other types pass through untouched. In monitor mode nothing is
changed, only logged. Findings are category `data_leak` with `dlp-*` rule ids; the event's evidence
is a masked sample, never the data. A withheld response is a 502 with the event reference.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | |
| `hosts` | `[]` | Only these hosts; empty = every host. |
| `paths` | `[]` | Only these path globs; empty = every path. |
| `max_bytes` | `262144` | Largest response scanned. |
| `stream_idle_ms` | `1000` | A response that pauses longer than this between chunks is a stream: passed on unscanned from there. Server-sent events and NDJSON are never buffered. |
| `max_inflight_mb` | `64` | Response bytes buffered for scanning at once, all requests together; past it a response is passed on unscanned (`denali_dlp_over_budget_total`). |
| `cards` | `"mask"` | Payment card numbers (13-19 digits passing the Luhn check); masking keeps the last 4 digits. |
| `private_keys` | `"block"` | PEM private keys. |
| `secrets` | `"mask"` | AWS, GitHub, Slack, Google and Stripe keys, and secret `.env` lines (`*_PASSWORD=`, `*_TOKEN=`, `DATABASE_URL=`…; the value is masked). |
| `errors` | `"log"` | Database errors and stack traces (SQL syntax errors, ORA-, SQLSTATE, Java / Python / .NET / PHP / Node traces). |

Each mode is `"off"`, `"log"`, `"mask"` or `"block"`. Add your own with `[[dlp.pattern]]`:
`name` (rule `dlp-<name>`), `regex`, `mode`, e.g. Uzbek passport numbers
`regex = '\b[A-Z]{2}\d{7}\b'`.

## `[[ato.endpoint]]`

Account-takeover and credential-stuffing detection on login endpoints. Denali reads the account name
from the request body (JSON or form) and, once the upstream answered, counts failed logins
(`failure_status`). Account names are kept hashed in memory. Findings: `ato-account-attack`,
`ato-ip-stuffing`, `ato-ja4-stuffing` (category `bot`), reported once per block.

| Key | Default | Meaning |
|---|---|---|
| `name` | `"login"` | Shown in findings. |
| `paths` | `["/login"]` | Path globs of the login endpoint. |
| `hosts` | `[]` | Only these hosts; empty = every host. |
| `methods` | `["POST"]` | |
| `user_fields` | `["username", "email", "login", "user", "phone"]` | Body fields holding the account name (the first present). |
| `failure_status` | `[401, 403]` | Response statuses that mean wrong credentials. |
| `window_secs` | `600` | Counting window. |
| `max_ips_per_user` | `5` | Failed logins to one account from this many IPs: further attempts on that account get `action` for `block_secs`. 0 = off. |
| `max_users_per_ip` | `10` | One IP failing on this many accounts: the IP is banned for `ban_ip_secs`. 0 = off. |
| `max_users_per_ja4` | `30` | One TLS fingerprint failing on this many accounts across IPs (a botnet): further attempts from it get `action`. 0 = off. |
| `action` | `"challenge"` | `"log"`, `"challenge"` or `"block"`. |
| `block_secs` | `900` | |
| `ban_ip_secs` | `3600` | 0 = report only. |

## `[alert]`

Alerts on this node's traffic and machinery, sent to Telegram, Slack or a webhook. Every node
evaluates its own traffic and names itself in messages. A reload applies new rules and channels;
rules that did not change keep their state (a firing alert does not fire again). The console's
Alerts page shows the rules, channels (with a test button), mutes and the history; every alert is
also an admin record (`alert`) in the audit log.

| Key | Default | Meaning |
|---|---|---|
| `console_url` | unset | Console address for the links in messages, e.g. `https://waf.example.com:9090`. |
| `node_name` | unset | Name of this node in messages. Default: the cluster node name, else the host name. |
| `queue_size` | `65536` | Events waiting for evaluation; beyond it they are dropped and counted (`alert_dropped`). |
| `history` | `500` | Alerts kept for the console's history. |

### `[[alert.channel]]`

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Name rules refer to. |
| `type` | `"telegram"` | `"telegram"`, `"slack"` (incoming webhook) or `"webhook"` (JSON POST). |
| `bot_token`, `bot_token_file` | unset | telegram: the bot token (prefer the file). |
| `chat_id` | unset | telegram: chat, group or channel id (`-100…`) or `@channelname`. |
| `api_url` | `"https://api.telegram.org"` | telegram: API base (a proxy). |
| `url`, `url_file` | unset | slack / webhook: target URL (Slack URLs are secrets: prefer the file). |
| `hmac_secret`, `hmac_secret_file` | unset | webhook: HMAC-SHA256 key; the signature goes in `X-Denali-Signature: sha256=<hex>` (as the webhook sink). |
| `headers` | `{}` | Extra HTTP headers. |
| `ca_file` | unset | PEM file with extra CA certificates. |
| `timeout_secs` | `10` | Per attempt. |
| `max_attempts` | `4` | Attempts per message (1 s, 2 s, 4 s ... between them; 4xx answers other than 408/429 are not retried). |
| `min_severity` | `"info"` | Only alerts of at least this severity go to this channel. |

Secret files are read when a message is sent, so a rotated file takes effect at once. Error texts
shown in the console never contain the URL (a Telegram URL carries the token).

### `[[alert.rule]]`

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Unique name. |
| `kind` | `"threshold"` | `"threshold"`, `"event"`, `"ratio"` or `"ops"` (below). |
| `filter` | `""` | Event filter in the API's query syntax (see [Event filters](api.md#event-filters)): `action=block`, `rule=sqli-*&not_ip=10.0.0.0/8`, `status=5xx&host=api.example.com`. Empty = every inspected request. |
| `of` | `""` | ratio: the events the share is taken of. Empty = every inspected request. |
| `threshold` | `0` | threshold: events in the window; ratio: percent; ops: count (at least 1). |
| `window_secs` | `60` | Sliding window, 10 to 86400 seconds. |
| `min_events` | `20` | ratio: no alert while fewer `of` events are in the window. |
| `group_by` | `"ip"` | event: `"none"`, `"ip"`, `"rule"`, `"host"`, `"path"`, `"asn"` or `"country"`; one message per value per cooldown. |
| `check` | unset | ops: `"audit_dropped"`, `"audit_write_errors"`, `"index_dropped"`, `"sink_failed"`, `"peer_down"` or `"alert_dropped"`. |
| `severity` | `"warning"` | `"info"`, `"warning"` or `"critical"`. |
| `cooldown_secs` | `900` | threshold / ratio / ops: repeat a firing alert after this long; event: per group value. |
| `max_messages` | `10` | event: messages per cooldown for the whole rule; further matches are counted and reported in the next message. 0 = no limit. |
| `channels` | `[]` | Channel names; empty = every channel. |
| `notify_resolved` | `true` | Send a "resolved" message when a threshold, ratio or ops alert clears. |
| `enabled` | `true` | |

Kinds:

- **threshold:** the events matching `filter` within `window_secs` reach `threshold`. The message
  names the top IPs, paths and rules of the window and links to those events.
- **event:** one event matching `filter` (a high score, a rule family), with its IP, request and
  rule; `group_by` and `cooldown_secs` keep one attacker from sending a message per request, and
  `max_messages` caps a burst from many IPs.
- **ratio:** `filter` is at least `threshold` percent of `of` (for example the 5xx share of every
  request), once at least `min_events` `of` events are in the window.
- **ops:** the node itself: records dropped by the audit log, the event index or the alert engine,
  audit write errors, SIEM sink failures, or cluster peers that are down.

**From the console.** Admins add, change and remove channels and rules on the Alerts page (with
ready-made rules: own servers blocked, block wave, 5xx share, Log4Shell, login attack, audit
records lost, cluster node down), or through `PUT` / `DELETE /api/alerts/channels/{name}` and
`/api/alerts/rules/{name}`. Console entries are layered over the file (one of the same name
replaces it), apply at once, survive restarts and reach every cluster node. Secrets (bot tokens,
webhook keys, Slack URLs) are kept in the console file (mode 0600) and never shown back;
`GET /api/alerts/config` lists them as `(set)`, and sending `(set)` keeps the stored one.

**Blocking your own infrastructure.** One rule catches a block of your own servers, pods or
service clients the moment it happens (before a whole service fails):

```toml
[[alert.rule]]
name = "own-infra-blocked"
kind = "event"
filter = "action=block&client=internal,service"
group_by = "ip"
cooldown_secs = 600
severity = "critical"
```

Alerts look at every inspected request (allowed ones too, so ratios work), on a bounded queue; the
proxy never waits for them. Muting a rule in the console (1 h, 4 h, 1 day) records its alerts
without sending them; mutes do not survive a restart.

### `[[alert.report]]`

The security report (the same one as Reports → Download) sent to channels on a schedule:

```toml
[[alert.report]]
name = "weekly"
every = "weekly"            # daily | weekly | monthly
day = "mon"                 # weekly: mon ... sun; monthly: 1-28
at = "09:00"
utc_offset = "+05:00"       # 09:00 in Tashkent = 04:00 UTC
format = "pdf"              # pdf | xlsx
channels = ["ops-telegram", "soc-webhook"]
```

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Shown in messages and the console. |
| `every` | `"weekly"` | `daily`, `weekly` or `monthly`. |
| `day` | `mon` / `1` | weekly: `mon` ... `sun`; monthly: day of the month, 1-28. |
| `at` | `"08:00"` | Local time of day, `HH:MM`. |
| `utc_offset` | `"+00:00"` | Offset of that local time from UTC. A fixed offset: no daylight-saving changes. |
| `period` | by `every` | What the report covers: `24h`, `7d` or `30d` (daily, weekly, monthly). |
| `format` | `"pdf"` | `pdf` or `xlsx`. |
| `host` | unset | Only this host: its statistics and events. |
| `source` | `"memory"` | Event table from `memory` or the `audit` log. |
| `events` | `100` | Rows in the event table, 1-1000. |
| `channels` | required | `[[alert.channel]]` names. |
| `node` | unset | In a cluster, only the node with this name sends it. Unset: every node sends the report of its own traffic. |

Telegram gets the file as a document with the key figures as the caption. Slack incoming webhooks
cannot carry files: Slack gets the key figures and a link to the console's Reports page
(`console_url`). Webhooks get JSON `{"type": "denali.report", "name", "node", "summary",
"filename", "content_type", "size", "file_base64"}`, signed like alerts when `hmac_secret` is set.

Every 30 s each schedule is checked. The slot each schedule last handled is kept in
`denali-report-schedule.json` next to the console state file, so a restart does not send a report
twice; a slot that passed more than an hour before the node noticed it (it was down) is skipped and
shown as missed. The console's Reports page lists the schedules, the next run and the last outcome,
with a Send now button (`POST /api/reports/schedules/{name}/send`, operator).

## `[rate_store]`

Rate limits counted across all nodes in Valkey / Redis; see [Cluster](cluster.md#exact-limits-with-valkey--redis-rate_store).

| Key | Default | Meaning |
|---|---|---|
| `url` | unset (off) | `redis://[user:password@]host:port/db`, `rediss://` for TLS (`valkey://`, `valkeys://` too). |
| `username` | unset | ACL user (overrides the URL's). |
| `password_file` | unset | File with the password (preferred over one in the URL). |
| `ca_file` | unset | Extra CA certificates (PEM) for `rediss://`. |
| `key_prefix` | `"denali:rl:"` | Prefix of every key. |
| `window_secs` | `10` | Counting window; a limit becomes `max(rps × window_secs, burst)` per window. |
| `sync_ms` | `250` | How often hot clients are synced. |
| `timeout_ms` | `500` | Budget for a connect or one sync round; beyond it the store counts as down. |
| `local_share` | `0.1` | A client is synced once it reaches this share of its limit on one node. |
| `max_keys` | `200000` | Clients tracked per node; beyond it new ones get the local limits only. |

## `[log]`

Operational log (startup, upstream health, reloads, errors); security events go to `[audit]`.
See [Observability](observability.md).

| Key | Default | Meaning |
|---|---|---|
| `format` | `"text"` | "text" or "json" (one object per line: timestamp, level, target, message, fields). `DENALI_LOG_FORMAT` overrides it. |
| `level` | `"info"` | Filter directives, e.g. "info,denali::net=debug". `RUST_LOG` overrides it. |

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `RUST_LOG` | all | log filter, overrides `[log] level` (e.g. `RUST_LOG=denali=debug`) |
| `DENALI_LOG_FORMAT` | `run` | `text` or `json`, overrides `[log] format` |
| `DENALI_AUDIT_KEY` | `verify-audit` | the audit HMAC key |
| `DENALI_AUDIT_KEY_FILE` | `verify-audit` | file holding the audit HMAC key |
| `HOSTNAME` | `[cluster]` | default `node_name` |
