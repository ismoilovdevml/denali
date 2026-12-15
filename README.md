# Denali

**A fast, self-hosted web application firewall in one Rust binary, built for the era of AI-driven attacks.**

Put it in front of one app or a few hundred sites. It stops injection attacks, scanners, credential stuffing and
unwanted AI crawlers. Every decision shows up on a live console and goes to a tamper-evident audit log. The
console also tells you what is unusual right now, and whether a site is ready to switch from monitor to block mode.

![Denali console, live threat map](docs/img/console-map.jpg)

In a lab benchmark (v0.2.0) against SafeLine, Coraza + OWASP CRS and ModSecurity + OWASP CRS on the same hardware:

- **Accurate:**
  - GoTestWAF score 99.97% at paranoia 1, against 58–86% for the others.
  - On SafeLine's own benchmark (blazehttp, 33,219 real benign requests), it blocked 92.7% of attacks with 0.04%
    false positives.
  - On the half of that dataset Denali was never tuned on, it blocked 89.0% with 0.05% false positives. SafeLine
    blocked 70.2% with 0.05%, and CRS-based WAFs blocked 80–81% while also blocking 18–20% of benign traffic.
- **Stops real tools:**
  - sqlmap could not exploit Juice Shop or DVWA through it;
  - a hydra login brute force and nuclei, nikto and ffuf scans came away with nothing (only nikto still reported
    5 items);
  - the nuclei scan that crashed Juice Shop without a WAF did not crash it through Denali.
- **Fast and steady:**
  - 0.28 ms at p50 through Denali at 10k rps (about +0.2 ms over the bare upstream), and TLS adds about 0.05 ms;
  - slowloris attacks do not slow other clients;
  - a 1-hour soak at 3,300 rps showed flat memory (184 MB).
- **Light:** one static binary, about a 10 MB download. No database, no Docker stack.

Full method, raw output and caveats, including where it falls short: [docs/benchmarks.md](docs/benchmarks.md).

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/ismoilovdevml/denali/main/install.sh | sudo sh
```

The installer:
- downloads the latest release for your CPU (Linux x86_64 or arm64) and verifies its SHA-256;
- creates a `denali` systemd service in **monitor mode** with a random admin token and audit key;
- fetches the free DB-IP Lite country/ASN databases for the attack map and refreshes them monthly
  (skip with `--no-geoip`);
- upgrades in place when you run it again (config and keys are kept);
- removes the binary and service with `| sudo sh -s -- --uninstall`.

To pin a version, add `-s -- --version v0.5.0`.

Other ways:

```sh
docker run -p 8080:8080 -v ./denali.toml:/etc/denali/denali.toml ghcr.io/ismoilovdevml/denali:latest
cargo install --git https://github.com/ismoilovdevml/denali
helm install denali oci://ghcr.io/ismoilovdevml/charts/denali --version 0.5.0   # Kubernetes
```

## Use

1. Point it at your app in `/etc/denali/denali.toml`:

   ```toml
   [server]
   listen = "0.0.0.0:8080"
   upstream = "http://127.0.0.1:3000"

   [waf]
   mode = "monitor"   # switch to "block" once the dashboard looks clean
   ```

2. Check it with `sudo denali doctor -c /etc/denali/denali.toml` (or `denali check` in CI), then apply it with
   `systemctl reload denali`.
3. Open the dashboard with `ssh -L 9090:127.0.0.1:9090 your-server` and go to <http://127.0.0.1:9090>. The token is
   in `/etc/denali/admin.token`.

Every option is documented in [denali.example.toml](denali.example.toml), including TLS, host routing, AI crawler
policy, rate limits, custom rules and the LLM endpoints that get prompt-injection checks.

In front of many sites, these settings help:

```toml
[waf.host_mode]
"stage-*" = "monitor"          # every stage host at once; block the rest host by host

[bot]
ban_scope = "ip_ua"            # behind carrier NAT: ban the script, not everyone on the address

[audit.index]
enabled = true                 # search days of events in milliseconds

[geoip]
country_db = "/var/lib/denali/geoip/dbip-city-lite.mmdb"   # a City database places attacks exactly on the map
```

Then open Settings → **Ready for block mode?** to see, per host, what block mode would stop and which rules need a
look first.

Two commands help when tuning and auditing:

```sh
denali inspect "/search?q=1' union select password from users--"     # why would this be blocked?
DENALI_AUDIT_KEY=$(sudo cat /etc/denali/audit.key) denali verify-audit /var/lib/denali/audit.jsonl
```

## The console

Every number on it comes from Denali itself. There is no sample data. Every figure leads to the requests behind
it. Click a chart point, drag a time range, or click a KPI, a country, a status code, a latency bucket or a rule, and
the Events page opens with that filter. Changes you make in the console take effect at once and survive restarts:
bans, per-crawler AI policy, block-country and challenge-network rules, and under-attack mode. Sessions survive
restarts and upgrades too. Two themes (dark and light) switch with the sun/moon button, and Ctrl/Cmd+K opens a
command palette.

| | |
|---|---|
| ![Globe](docs/img/console-globe.jpg) | ![Hosts](docs/img/console-hosts.jpg) |
| **Threat map:** a flat map or a globe. Countries are shaded by hostile traffic, sources are exact points with a City database, and live requests pulse with an arc to your edge | **Hosts:** every site on one screen, with its mode, what is unusual now, the last hour against the hour before, blocked share, 4xx/5xx and latency |
| ![Events](docs/img/console-events.jpg) | ![IP dossier](docs/img/console-dossier.jpg) |
| **Events:** a query bar (`ip:`, `-asn:`, `status:5xx`, `client:internal`, `score>=5`), facets, a histogram to zoom, paging, live tail and bulk ban, over memory, the event index or the audit log | **Dossiers:** an IP, network, country, JA4, host, path or rule with its activity, related values and newest events; every value pivots further |
| ![Ready for block mode](docs/img/console-readiness.jpg) | ![Analytics](docs/img/console-analytics.jpg) |
| **Ready for block mode?** What block mode would stop per host, and the rules that would hit your own servers or ordinary users | **Analytics:** trends, *what is unusual now* (spikes and drops against the last 24 hours, the host behind them and what changed), status codes, latency, targeted paths |

The event drawer explains each decision. It shows the matched text, the decoded path and query, invisible
characters, the bot state of the client, and buttons for Copy as cURL, replay, exception and ban.

## What it does

| | |
|---|---|
| **Attacks** | Its own SQLi tokenizer and checks for XSS, RCE, LFI, SSRF (including obfuscated addresses), SSTI, Log4Shell, XXE, NoSQLi, LDAP, mail injection, SSI, deserialization (Java, PHP, .NET, YAML), prototype pollution, script in uploaded SVGs and protocol abuse (path parameters, duplicate JSON keys, request target vs Host, EBCDIC). Every value is decoded (URL, entities, Unicode, base64, UTF-16) wherever it appears: query, form, JSON, multipart, XML/SOAP, headers, cookies, path and WebSocket messages. |
| **AI crawlers and agents** | A per-crawler policy (GPTBot, ClaudeBot, Bytespider, PerplexityBot and others) that can allow, log, challenge or block. A proof-of-work challenge for headless browsers and suspicious clients that refuses browsers driven by WebDriver or headless automation. JA4 TLS fingerprints. Clients that keep rewriting their attack are banned. |
| **Scanners and abuse** | Honeypot trap paths, bans based on scanner behaviour, rate limits per IP, path, API key, session, JWT subject or JA4 (429 with `Retry-After`; static files get their own bucket). Limits can be made exact across nodes with Valkey / Redis. Bans can cover only the offending client behind a shared NAT. Also account-takeover and credential-stuffing detection, threat-intelligence feeds and LLM prompt-injection checks. |
| **Virtual patching and rules** | Rule packs for exploited CVEs: Spring, Struts, Spring Boot Actuator, Confluence, PHP frameworks, Symfony, WordPress, Drupal, 1C-Bitrix, Next.js, React Server Components, Vite, ASP.NET (NemesIIS), SharePoint (ToolShell), Langflow, Ray, MLflow, Grafana, GeoServer, Citrix, Fortinet, F5, Ivanti, PAN-OS, VMware, MOVEit, Exchange and Apache, on for every host or per route. New signatures as Ed25519-signed rule bundles, imported in the console on air-gapped sites. Custom rules match paths, hosts (`stage-*`), headers, IPs, countries, ASNs, JA4 and feeds, with exceptions (`not_countries`, `not_paths`, ...). Staged rule rollout, change history with one-click rollback. |
| **APIs** | Bearer tokens checked against the identity provider's JWKS (signature, issuer, audience, expiry), object enumeration (BOLA / IDOR) per identity and route, OpenAPI positive security with parameter and JSON body validation, GraphQL depth, alias, batch and introspection limits, API discovery (shadow and zombie endpoints), response DLP (card numbers, keys, stack traces). |
| **Audit** | Every blocked or logged request is written to an HMAC-SHA256 hash-chained JSONL file, and admin actions are recorded too. Payment card numbers are masked by value everywhere (PCI DSS), with CVV, PIN, OTP and national ids redacted by name. `verify-audit` finds edited, deleted or reordered records. An optional index makes days of events searchable in milliseconds. |
| **Investigation** | An events explorer with a query bar, facets and drag-to-zoom timeline; dossiers for every IP, network, JA4, rule and host; request forensics with Copy as cURL; attack campaigns; searches across all nodes. Anomaly detection says what is unusual now and what changed, and a readiness report shows what block mode would stop on each host. |
| **Alerts and reports** | Alert rules on traffic and on Denali itself to Telegram, Slack and webhooks, set in the file or in the console, including one that fires the moment block mode stops one of your own servers. Scheduled PDF / XLSX reports. |
| **Operations** | Live console, admin API, Prometheus `/metrics` with per-host and per-rule series, ready alert rules and a Grafana dashboard, text or JSON logs, `denali check` and `denali doctor`. Monitor and block mode per host, under-attack mode, hot reload on SIGHUP, graceful shutdown, TLS with SNI and certificate reload, upstream health checks and failover (a Health page shows them), internal CA and mutual TLS to upstreams, PROXY protocol behind L4 balancers, gRPC, IP allow/deny lists. Statistics for up to 1,024 hosts by default. |
| **Teams** | Single sign-on with OIDC (Keycloak, Authentik, Entra ID, Okta, Google) or LDAP (FreeIPA, Active Directory), local console accounts next to SSO, viewer, operator and admin roles, and per-host access for teams. Branded block pages per host. Service clients, trusted networks, path limits, body overrides and branded pages (with a live preview) editable in the console. Several nodes share bans, policies, rules and login-attack blocks. |
| **Automation** | `denali ctl` manages a running instance from the shell (status, mode, bans, rules, live events, exports), with personal API tokens (`dnl_...`) bound to an account: role-capped, expiring, revocable, audited and replicated across nodes. |
| **Integrations** | Events stream to Grafana Loki, Splunk HEC, syslog (RFC 5424, JSON or CEF) and signed webhooks. Exports to CSV, JSON, XLSX and PDF. A Helm chart. |

![Detection compared with SafeLine, Coraza and ModSecurity](docs/img/v3-detection.png)

![Real attack tools through each WAF](docs/img/v3-tools.png)

## License

Apache-2.0
