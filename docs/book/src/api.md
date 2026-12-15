# Admin API and API tokens

The admin listener (`[admin] listen`, default `127.0.0.1:9090`) serves the console, the JSON API
under `/api/`, and `/metrics`. Everything the console does goes through this API, so anything you can
click you can also script, with `curl` or with [`denali ctl`](cli.md).

## Credentials

| Credential | Who | Role | CSRF header |
|---|---|---|---|
| Session cookie (`POST /login`, OIDC, LDAP) | a person in a browser | from the role mapping | required on every change (`X-Denali-CSRF`) |
| `Authorization: Bearer dnl_...` | a script acting for one account | the token's role | not needed |
| `Authorization: Bearer <admin.token>` | break-glass | `admin` | not needed |
| none | only when no sign-in method is configured, loopback only | `admin` | required on every change |

Bearer requests carry no cookie, so a browser cannot be tricked into sending them (no CSRF), but the
role check applies exactly as for a session.

## Personal API tokens

A signed-in user creates tokens for scripts, CI jobs and `denali ctl` in the console (**Settings →
API tokens**) or through the API. Each token belongs to the account that created it.

* **Format:** `dnl_<id>_<secret>`, e.g. `dnl_3f9a0c1b7d2e_V7q...` (60 characters). `id` is 12 hex
  characters and is public: it appears in listings and in the audit trail. `secret` is 43 base62
  characters, 256 bits from the operating system's random generator. The fixed `dnl_` prefix lets
  secret scanners (GitHub push protection, gitleaks, trufflehog) recognise a leaked Denali token;
  a pattern is `dnl_[0-9a-f]{12}_[0-9A-Za-z]{43}`.
* **Shown once.** The token is in the answer to the create request and nowhere else. Denali stores
  only a SHA-256 hash of it (a 256-bit random secret needs no slow password hash) and compares
  hashes in constant time.
* **Role ceiling.** A token's role is at most the creator's role when it is created: a viewer can make
  viewer tokens, an operator viewer or operator tokens. The default role is `viewer`.
* **Expiry.** Default 90 days (`auth.api_tokens.default_expiry_days`), at most 365
  (`max_expiry_days`). Tokens that never expire are refused unless
  `auth.api_tokens.allow_non_expiring = true`.
* **Who can create.** A console session (OIDC, LDAP or break-glass sign-in) or the break-glass
  `admin.token` as a bearer. An API token cannot create tokens, so a stolen token cannot extend its own
  lifetime. With no sign-in method configured (open loopback mode) there are no tokens.
* **Stops working** when it expires, is revoked, when its owner's sign-in provider is removed from
  the config, or when `auth.api_tokens.enabled = false`. Live event streams opened with a token end at
  their next heartbeat (15 s) after that.
* **Not re-checked against the IdP.** Denali cannot ask an OIDC provider or directory about a user on
  every API call. If someone leaves or is demoted, revoke their tokens (an admin sees every token), or
  have them use **Sign out everywhere** and choose to revoke their tokens too.

### Endpoints

```text
GET    /api/tokens          your tokens (admins: everyone's), settings
POST   /api/tokens          {"name": "ci-deploy", "role": "operator", "expires_in_days": 30}
DELETE /api/tokens/{id}     revoke (owner or admin)
POST   /api/session/logout-everywhere?revoke_tokens=1
```

Create (here with the break-glass token, from a machine that holds it):

```sh
curl -sS -X POST https://waf-admin.example.com/api/tokens \
  -H "Authorization: Bearer $(cat /etc/denali/admin.token)" \
  -H 'Content-Type: application/json' \
  -d '{"name":"ci-deploy","role":"operator","expires_in_days":30}'
```

```json
{
  "id": "3f9a0c1b7d2e",
  "name": "ci-deploy",
  "role": "operator",
  "owner": { "subject": "break-glass", "provider": "break-glass", "username": "break-glass", ... },
  "created_ms": 1765200000000,
  "expires_ms": 1767792000000,
  "status": "active",
  "token": "dnl_3f9a0c1b7d2e_...",
  "warning": "Store this token now: it is not shown again."
}
```

Use it:

```sh
export DENALI_TOKEN=dnl_3f9a0c1b7d2e_...
curl -sS -H "Authorization: Bearer $DENALI_TOKEN" https://waf-admin.example.com/api/stats
curl -sS -X POST -H "Authorization: Bearer $DENALI_TOKEN" -H 'Content-Type: application/json' \
  -d '{"ip":"203.0.113.7","secs":3600,"reason":"credential stuffing"}' \
  https://waf-admin.example.com/api/bans
curl -sS -X DELETE -H "Authorization: Bearer $DENALI_TOKEN" \
  https://waf-admin.example.com/api/tokens/3f9a0c1b7d2e
```

`GET /api/session` with a token shows who it acts as (`user`, `role`, `token.id`).

### Audit trail

Every change made with a token is written to the hash-chained audit log like a console change, with
the owner and the token id as the actor, for example
`203.0.113.20 (alice via corp-sso, operator, token 3f9a0c1b7d2e)`. Creating and revoking tokens are
recorded as `auth.token_created`, `auth.token_revoked` and `auth.tokens_revoked` (sign out everywhere);
a refused token whose id exists (expired, revoked, wrong secret) as `auth.token_rejected`. Reads are
not recorded. The token itself never reaches a log, the audit chain, an export or a SIEM sink: the
audit redactor replaces anything shaped like `dnl_<hex>_<secret>` in queries and finding evidence with
`[REDACTED]`.

### Failed attempts

Failed `Authorization: Bearer` attempts (API tokens and the break-glass token) count per client IP
(behind a proxy in `admin.trusted_proxies`, by default `server.trusted_proxies`, the address from
`X-Forwarded-For`; see [The admin console behind a proxy](reverse-proxies.md#the-admin-console-behind-a-proxy)):
after `auth.max_failures_per_ip` (default 10) failures within `auth.lockout_secs` (default 300 s), every
bearer request from that IP gets `429 Too Many Requests` with `Retry-After`, even with a valid token,
until the window passes. Browser sessions are not affected.

### Storage and clusters

Tokens are saved to `denali-tokens.json` next to the console state file (`denali-console.json`, see
`[admin] state_file`): mode 0600, replaced atomically. The file holds hashes, names, owners, roles and
times, never a token. The last use (time and client IP) is kept per node and written at most once a
minute per token. Without a state file (no audit path and no config path) tokens live in memory only.

With `[cluster]`, token records replicate like bans and console rules (key `tok/<id>`): a token created
on one node works on every node, and a revocation reaches every node within one sync round. A
revocation is never undone by a merge, even from a node that was partitioned while it happened. Usage
(`last_used`) is per node. Tokens that expired more than 30 days ago are removed hourly.

## Event filters

`GET /api/events`, `/api/events/facets`, `/api/events/stream` and `/api/export` take the same query
parameters; every condition that is set must match. List parameters take a comma-separated list
(any value matches).

| Parameter | Matches |
|---|---|
| `action` | `block`, `challenge`, `log`, `allow`, a comma list, `!allow` (everything not allowed) or `monitored` (would have been blocked in monitor mode) |
| `host` | Host header, case-insensitive; the port is ignored unless given (`app.example.com:8443`); `*.example.com` matches every subdomain |
| `id` | event ids: the `Reference:` on the block page and the `x-denali-event` response header |
| `ip` | client IPs and CIDRs (`10.0.3.0/24`); end with `*` for a prefix (`203.0.113.*`) |
| `path` | case-insensitive substring of the path |
| `rule` | rule ids of any finding, case-insensitive; end with `*` for a prefix (`sqli-*`) |
| `category` | finding categories (`sqli`, `xss`, `bot`, ...) |
| `country` | ISO country codes (needs GeoIP) |
| `asn` | AS numbers, `14061` or `AS14061` (needs GeoIP with `asn_db`) |
| `ja4` | JA4 fingerprints, case-insensitive; end with `*` for a prefix |
| `status` | response status codes (`404`) or classes (`4xx`, `5xx`) |
| `method` | HTTP methods, case-insensitive |
| `ua` | case-insensitive substring of the user agent |
| `intel` | threat-feed names listing the client IP (`[[intel.feed]]`) |
| `client` | client class: `internal` (private, CGNAT, loopback, link-local addresses), `service` (a `[[bot.service_clients]]` entry matched) or `external` |
| `min_score` | anomaly score at least this |
| `min_waf_us`, `max_waf_us` | time spent inside the WAF, in microseconds, at least / at most this |
| `q` | free text in the path, query, user agent, host, method, event id, client IP, JA4, rule ids, evidence and messages |
| `since_ms`, `until_ms` | events at or after / at or before this Unix time in milliseconds |
| `not_<parameter>` | excludes events that match the condition, for every parameter above except the time window: `not_asn=14061`, `not_status=4xx`, `not_ip=10.0.0.0/8` |

```sh
curl -H "Authorization: Bearer $DENALI_TOKEN" \
  'https://denali.example.com:9090/api/events?host=app.example.com&rule=sqli-*&action=!allow&not_country=NL'
```

### Paging and the audit log

`GET /api/events` returns the newest matching events first, with `total` (every match, not only the
page), `count`, `offset` and `limit`.

| Parameter | Effect |
|---|---|
| `limit` | events per page (default 100; up to the ring size for memory, 500 for the audit log) |
| `offset` | matches to skip (up to 20,000) |
| `source` | `memory` (default): the newest events kept in memory (`[audit] ring_size`). `index`: the event index (`[audit.index]`), fast over days of events; the answer adds `plan`, `scanned`, `partial` (the search stopped at 2 million events or 8 s, so `total` is a lower bound) and `ms`. `audit`: the audit log on disk, rotated files included; each request reads the files, and at most two such searches run at once (HTTP 503 otherwise) |

### Cluster-wide searches

With `[cluster]`, `GET /api/events` and `GET /api/events/facets` take `scope=cluster`: the node asks
every peer the same question over the cluster channel (`/cluster/v1/query`, cluster token or mutual
TLS) and merges the answers. Events are merged newest first and paged (a page reaches at most the
newest 2,000 per node); totals, outcome counts, facet values and histogram bars are summed (without
`since_ms` / `until_ms` the facets cover the last 24 hours so every node's bars line up). `nodes`
lists each node with `ok`, its `total`, or the `error` it gave; an unreachable node does not fail the
search. Every node needs this version.

### Facets

`GET /api/events/facets` summarises the matching events (same filter and `source`):

| Parameter | Effect |
|---|---|
| `fields` | comma list of `action`, `ip`, `country`, `asn`, `ja4`, `host`, `path`, `rule`, `category`, `status`, `method`, `ua` (default: all) |
| `top` | values per field (default 10, at most 100) |
| `buckets` | histogram bars (default 60, at most 240) |

With `source=index` the answer also has `plan`, `scanned`, `partial` and `ms`. The answer has `total`, `by_action` (block, challenge, log, allow, monitored), `first_ms`, `last_ms`,
`max_score`, `avg_waf_us`, `max_waf_us`, `facets.<field>` (`values` with `value`, `count`, `last_ms`
and, for networks, `label`; `distinct`; `other` counts values past 5,000 distinct ones) and
`histogram` (`from_ms`, `to_ms`, `step_ms`, `series`, and per bar the count of each series). With
`since_ms` and `until_ms` the histogram covers exactly that window; otherwise it spans the matching
events.

```sh
curl -H "Authorization: Bearer $DENALI_TOKEN" \
  'https://denali.example.com:9090/api/events/facets?ip=203.0.113.7&fields=host,path,rule&top=5'
```

The console's Events page, its dossiers (IP, network, country, JA4, host, path, rule) and its search
box are built on these endpoints.

## Threat feeds

`GET /api/intel` (viewer): every `[[intel.feed]]` with `source` (query hidden), `action`, `score`,
`entries`, `ranges`, `last_ok_ms`, `last_try_ms`, `last_error`, `from_cache`, plus `hits` (requests
from listed IPs since start). `POST /api/intel/refresh` `{"name": "tor"}` (operator; without `name`:
every feed) refreshes now.

## API catalog

`GET /api/discovery?host=` (viewer): `endpoints` (busiest first: `host`, `method`, `route`,
`requests`, `s4xx`, `s5xx`, `flagged`, `first_ms`, `last_ms`, `upstream_ms`, `schema` =
`documented` | `shadow` | `wrong method` | null without a schema), `total`, `other`, `capacity`,
`zombies` (schema operations never called) and `schemas`.

## Attack campaigns

`GET /api/campaigns` (viewer) groups hostile events (not allowed, or would-block in monitor mode)
by detection category, host and route template (`/api/v1/items/{id}`) and splits a group where no
event arrives for `gap_secs` (default 300). Parameters: the event filter and time window,
`source=memory|index`, `gap_secs`, `min_events` (default 10), `limit` (default 30). Each campaign
has `category`, `host`, `route`, `first_ms`, `last_ms`, `events`, `blocked`, `challenged`,
`monitored`, `ips`, `paths`, `countries`, `top_ips` and `top_rules`; `partial` says the search read
its limit (100,000 events). The Overview lists the largest of the selected range.

## Anomalies

`GET /api/anomalies` (viewer) says what is unusual now. For all requests and for hostile ones
(blocked, challenged, would-block), globally and per tracked host, the mean rate of the last
10 minutes is compared with the last 24 hours: the baseline is the median, the spread the median
absolute deviation (never below the Poisson noise), so one earlier burst does not move them. Each
metric has `state` (`spike`, `drop`, `normal`, or `learning` with less than two hours of
statistics), `now_per_min`, `baseline_per_min`, `change_pct` and the robust `z`. A spike needs
z ≥ 4, 1.5 times the baseline and at least 20 requests (5 hostile) a minute. `hosts` lists up to 15,
flagged first, with `share_of_spike_pct`: the host's part of the global rise. A user limited to
some hosts gets no `global` and only their hosts. The Overview shows flagged items as "Unusual now";
Analytics shows the full list, and "What changed?" compares the hostile events of the last
10 minutes with the hour before, by IP, network, country, path, rule and user agent.

## Block-mode readiness

`GET /api/readiness` (viewer) takes the would-block events of monitor mode (default: the last
24 hours; the event filter and `source=memory|index` apply) and reports per host what block mode
would stop: per rule the events, distinct clients, internal and service-client shares, requests the
application served normally (2xx/3xx) and the busiest route templates. A rule is marked `review`
with its `reasons` when most of its events come from internal addresses (private, CGNAT, loopback)
or configured service clients, or when 20 or more clients, none above a fifth of the events, trip
it and the application answered most of them normally, in a category that misfires on ordinary
input (SQL injection, XSS, protocol, NoSQL, prompt injection, custom rules, bot and rate limits). A
Log4Shell lookup or a traversal to `/etc/passwd` from many addresses is a botnet and stays
unmarked. A host without such rules is `ready`.
Settings → "Ready for block mode?" shows it with a Block button for ready hosts.

## Bot state of one client

`GET /api/bot/client?ip=` (viewer) shows what the bot defence remembers about an address now:
errors and distinct paths towards the scanner threshold in its window, the rate-limit tokens left
(and those of the static-file bucket), consecutive rate-limit denials, the automation suspicion
and pending challenges, or the service-client entry it matches. This is why the same request can
score 0 one minute and 5 the next: the event drawer shows it as "Bot defence now".

## Health

`GET /api/health` (viewer, every host) returns the machinery behind the traffic in one answer:
`proxy` (connections against the caps, the inspection pool, body counters, WebSockets, and every
upstream target with `healthy`, `probe_down`, `ejected_for_ms` and `ejections`), `sinks` (each SIEM
sink's sent, failed, dropped, queue and last error), `audit` and `index`, `dlp` (scope, the mode per
detector and the buffering budget), `ato` (below), `bola` (settings and the identities flagged in the
last hour), `jwt` (per `[[jwt]]` policy: keys loaded, their age, the last fetch error, and counts of
valid, missing, bad and expired tokens), `proxy_protocol` and `upstream_tls`. `proxy` also carries
`websocket_messages` (inspected, uninspected, flagged, connections cut). The console's Health page
shows it.

`GET /api/ato` (viewer) lists the watched login endpoints and what is blocked now: accounts under a
distributed attack (`kind: account`, with how many IPs failed on it), and IPs and TLS fingerprints
used for credential stuffing (`ip`, `ja4`, with how many accounts they tried). `POST /api/ato/unblock`
with `{"kind", "value", "endpoint"?}` (operator, `manage_bans`) lifts one; it is recorded in the
admin log.

In a cluster a block made on one node, and an unblock, reach every node (`ato/` keys).

## Rule bundles

`GET /api/bundles` (admin, `read_config`) lists the loaded signed rule bundles (name, version, signing
key, file and its SHA-256, signatures) and the files that were refused with the reason. `POST
/api/bundles` with a bundle envelope as the JSON body (admin, `reload_config`, up to 4 MiB) verifies it,
writes it to `[bundles] dir` and rebuilds the detection engine; `DELETE /api/bundles/{name}` removes
one. All three are recorded in the admin log (a refused import too). See
[Signed rule bundles](bundles.md).

## Clients, limits and pages

`GET /api/console/traffic` (viewer) returns, for `service_clients`, `path_limits`,
`trusted_networks`, `body_overrides` and `branding`, the entries of `denali.toml` (`file`) and those
made in the console (`console`). `PUT /api/console/{kind}/{key}` creates or replaces one console
entry with the JSON body in the shape of the file entry (`trusted_networks`: `{"trusted": true}` or
`false` to stop trusting a file entry); `DELETE` drops it. The key is the name (service clients,
body overrides, branding), the path glob (path limits) or the network, percent-encoded. The whole
configuration is validated before a change applies. Service clients, path limits and trusted
networks need `manage_policies` (operator); body overrides and branding need `reload_config`
(admin).

`GET /api/branding/preview?host=&page=block|challenge|withheld&lang=en|uz|ru` (viewer) renders the
page a visitor of `host` gets; `draft=` (a `[[branding]]` entry as JSON) or a `POST` body renders a
draft instead. The answer has its own policy (styles only, no script, `frame-ancestors 'self'`) so
the console can show it in a frame.

## Console change history

Every change made in the console (or replicated from a cluster peer) is kept as a version: who, what
and the resulting overrides, the newest 200 in `denali-console-history.jsonl` next to the state file.

| Endpoint | Role | Does |
|---|---|---|
| `GET /api/overrides/history` | viewer | `{current, kept, entries}`, newest first: `version`, `ts_ms`, `actor`, `action`, `changes` (`[{path, before, after}]` against the previous version; a rule or exception that appears or disappears whole is one change) and `current`. |
| `POST /api/overrides/rollback` `{"version": 41}` | operator | Returns mode, host modes, bot policy, console rules, exceptions and rule switches to that version, as a new version; bans stay as they are. Answers the changes it made. |

## Rule switches

| Endpoint | Role | Does |
|---|---|---|
| `POST /api/rules/{id}/toggle` `{"enabled": false}` | operator | Switches a custom rule off or on without deleting it: a console rule in place, a `[[rule]]` of the file through a console override. |
| `POST /api/rules/{id}/move` `{"dir": "up"}` | operator | Moves a console rule one place earlier or later among the console rules (they run after the file's rules, top to bottom). |
| `PUT /api/detect/rules/{id}` `{"enabled": false}` | operator | Switches a detection rule off (or back on) everywhere, layered over `[detect] disabled_rules`; switching it back to what the file says removes the override. To skip a rule on one host or path only, create an exception (`POST /api/exclusions`). |

Every change is an admin record in the audit log and replicates to cluster peers.

## Under-attack mode

`PUT /api/bot/policy` with `{"challenge_all": true, "minutes": 60}` (operator) switches under-attack
mode on for that long, at most 7 days; without `minutes` it stays on until switched off. At the end
the proxy stops challenging at once, the node switches the console setting off, records
`under_attack_ended` in the audit log and tells its cluster peers. `GET /api/system` shows
`under_attack` and `under_attack_until_ms`.

## Alerts

| Endpoint | Role | Does |
|---|---|---|
| `GET /api/alerts` | viewer | `{enabled, rules, channels, history, received, dropped}`: each rule with `firing`, `value`, `fired`, `last_fired_ms`, `muted_until_ms`; each channel with `sent`, `failed`, `last_error`; the newest alerts with their delivery per channel. `{enabled: false}` without `[alert]` rules or channels. |
| `POST /api/alerts/test` `{"channel": "ops"}` | operator | Sends a test message and answers once it was delivered (HTTP 502 with the reason otherwise). |
| `POST /api/alerts/mute` `{"rule": "blocked-flood", "minutes": 60}` | operator | Records the rule's alerts without sending them until then; `minutes: 0` lifts the mute. |

## Role matrix

The minimum role for each endpoint. Higher roles can do everything lower roles can. Endpoints not
in the table need `admin`.

| Endpoint | viewer | operator | admin |
|---|:-:|:-:|:-:|
| `GET /api/stats`, `/api/hosts`, `/api/events`, `/api/events/facets`, `/api/events/stream`, `/api/events/{id}`, `/api/bans`, `/api/geo`, `/api/system`, `/api/bot`, `/api/rules`, `/api/cluster`, `/api/overrides`, `/api/mode`, `/metrics` | yes | yes | yes |
| `GET /api/audit`, `/api/sinks` | yes | yes | yes |
| `GET/POST /api/tokens`, `DELETE /api/tokens/{id}` (own tokens; admins all) | yes | yes | yes |
| `POST /api/bans`, `DELETE /api/bans/{ip}` | | yes | yes |
| `PUT /api/bot/policy` | | yes | yes |
| `POST/PUT/DELETE /api/rules...` | | yes | yes |
| `POST /api/exclusions`, `DELETE /api/exclusions/{id}` | | yes | yes |
| `POST /api/rules/dry-run`, `/api/rules/toml`, `/api/exclusions/dry-run`, `/api/inspect` | | yes | yes |
| `PUT /api/mode`, `DELETE /api/overrides` | | yes | yes |
| `GET /api/export`, `/api/report` | | yes | yes |
| `GET /api/config`, `POST /api/reload` | | | yes |
| `/api/identity/*` (providers, LDAP test, sessions) | | | yes |

The same table is served by `GET /api/identity/providers` (`endpoints`) and enforced by
`auth::required_action`.

## Enforcement mode, console changes and exceptions

```text
GET    /api/mode                      global mode (running, denali.toml, console), every per-host /
                                      per-route mode, and the hosts seen in recent traffic with the
                                      mode each runs in, where it comes from and its would-block count
PUT    /api/mode                      {"mode": "block"}                       global
                                      {"mode": "block", "host": "app.example.com"}  one host or *.pattern
                                      {"mode": null, "host": "app.example.com"}     drop that host's console mode
GET    /api/overrides                 the console layer; `drift` lists every value it sets in place of a
                                      denali.toml value: {key, label, file, console, differs}
DELETE /api/overrides?key=K           reset one value to denali.toml (K from `drift`: mode,
                                      host_mode/<host>, bot.<setting>, ai/<agent>; also rule/<id>,
                                      exclusion/<id>)
DELETE /api/overrides?section=S       all, mode, host_modes, bot, rules, exclusions or bans
POST   /api/exclusions                {"id": "fp-search", "exclusion": {"paths": ["/search"],
                                      "rules": ["xss-*"], "hosts": ["shop.example.com"],
                                      "locations": ["query:q"], "description": "..."}}  (id optional)
POST   /api/exclusions/dry-run        {"exclusion": {...}}: findings dropped and requests that would
                                      no longer be blocked, among the events in memory, plus the TOML
DELETE /api/exclusions/{id}           a console exception (file ones: edit denali.toml)
```

Setting the global mode to the value `denali.toml` has removes the console value instead of pinning
it, so a later edit of the file applies. A per-host value is kept as set (it is an explicit choice for
that host). `POST /api/rules/dry-run` also returns `outcome_changes` (forwarded requests the rule
would block or challenge) and `would_let_through` (flagged requests an allow rule would pass).


## Filtering by host

Statistics are also kept per host (Host header, port and case ignored; `audit.host_capacity`, default
1,024 hosts; when the table is full a host idle for 15 minutes makes room, else further hosts go to
one `(other)` aggregate). Every read endpoint takes the same `host`
parameter the console's host filter uses:

| Endpoint | With `host=app.example.com` |
|---|---|
| `GET /api/stats` | Totals, categories, status classes, series, top lists, latency and `routes` of that host. `host_summary` (the Top hosts table), AI-crawler counts and `low_signal_allowed` (null) stay global; `host_known` is false for a host without traffic. |
| `GET /api/events`, `/api/events/stream` | Only events whose Host matches. `host=*.example.com` matches every subdomain. |
| `GET /api/export`, `/api/report` | The same filter for the exported events; the report's figures and title are the host's. |
| `GET /api/hosts` | (no parameter) every tracked host with requests, findings, block, challenge, log, monitored (would block), `since_ms`, `last_ms`, plus `capacity`, `capped` and the `(other)` row. |

`ip=` on the event endpoints takes one IP, a CIDR (`10.0.3.0/24`), a prefix ending in `*`, or several
of these separated by commas.

`GET /api/stats` also returns `routes`: the flagged requests (not allowed, or would-block) grouped by
host and route template, where id-like path segments (numbers, UUIDs, long hex, dates, random tokens)
become `{id}`: `/api/v1/items/796` and `/api/v1/items/877` are both `/api/v1/items/{id}`. Each row
has `host`, `template`, `count`, `distinct_paths` and up to five raw `paths`. Words, versions and short
codes (`v2`, `2fa`, `me`) are kept.

```sh
curl -sS -H "Authorization: Bearer $DENALI_TOKEN" \
  'https://waf-admin.example.com/api/stats?host=app.example.com' | jq '.totals, .routes[0]'
curl -sS -H "Authorization: Bearer $DENALI_TOKEN" \
  'https://waf-admin.example.com/api/export?format=csv&host=app.example.com&action=monitored' > app.csv
```

## Security notes

* Keep the admin listener private (loopback, a management network, or behind a reverse proxy with
  TLS). Tokens are bearer credentials: anyone holding one acts as its owner until it expires.
* Give scripts the lowest role that works and the shortest lifetime you can live with; one token
  per script, so revoking one does not break the others.
* Store tokens in a secret manager or a 0600 file, not in shell history or a command line (`ps`
  shows arguments to every local user). `denali ctl` reads `DENALI_TOKEN`, `--token-file` or its
  0600 `ctl.toml`.
* If a token leaks, revoke it (`denali ctl tokens revoke <id>` or the console): it is refused on its
  next request on every node.
