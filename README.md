# Denali

**A fast, self-hosted web application firewall in one Rust binary, built for the era of AI-driven attacks.**

Put it in front of any HTTP app. It stops injection attacks, scanners, credential stuffing and unwanted AI crawlers,
and shows every decision on a live dashboard. Each decision is also written to a tamper-evident audit log.

![Denali console, Overview](docs/img/console-overview.jpg)

In a lab benchmark against SafeLine, Coraza + OWASP CRS and ModSecurity + OWASP CRS on the same hardware:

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
- **Light:** one static binary of about 8 MB. No database, no Docker stack.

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

To pin a version, add `-s -- --version v0.2.0`.

Other ways:

```sh
docker run -p 8080:8080 -v ./denali.toml:/etc/denali/denali.toml ghcr.io/ismoilovdevml/denali:latest
cargo install --git https://github.com/ismoilovdevml/denali
helm install denali oci://ghcr.io/ismoilovdevml/charts/denali --version 0.2.0   # Kubernetes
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

Two commands help when tuning and auditing:

```sh
denali inspect "/search?q=1' union select password from users--"     # why would this be blocked?
DENALI_AUDIT_KEY=$(sudo cat /etc/denali/audit.key) denali verify-audit /var/lib/denali/audit.jsonl
```

## The console

Every number on it comes from Denali itself. There is no sample data. Every figure leads to the requests behind
it: click a chart point, drag a time range, or click a KPI, a heatmap cell, a status code, a latency bucket, a rule or a
country, and the Events page opens with that filter. Changes you make in the console take effect at once and survive
restarts: bans, per-crawler AI policy, block-country and challenge-network rules, and under-attack mode. Two themes
(dark and light); Ctrl/Cmd+K opens a command palette.

| | |
|---|---|
| ![Events](docs/img/console-events.jpg) | ![IP dossier](docs/img/console-dossier.jpg) |
| **Events:** a query bar (`ip:`, `-asn:`, `status:5xx`, `score>=5`), facets, a histogram to zoom, paging, live tail and bulk ban, over memory or the audit log on disk | **Dossiers:** an IP, network, country, JA4, host, path or rule with its activity, related values and newest events; every value pivots further |
| ![Analytics](docs/img/console-analytics.jpg) | ![AI Bot Shield](docs/img/console-bots.jpg) |
| **Analytics:** trends, a 7×24 heatmap, status codes, latency and targeted paths | **AI Bot Shield:** what each AI agent may do, and what every defence caught |

## What it does

| | |
|---|---|
| **Attacks** | Its own SQLi tokenizer and checks for XSS, RCE, LFI, SSRF, SSTI, Log4Shell, XXE, NoSQLi, LDAP, mail injection, SSI and protocol abuse. Every value is decoded (URL, entities, Unicode, base64) wherever it appears: query, form, JSON, multipart, XML/SOAP, headers, cookies and path. |
| **AI crawlers and agents** | A per-crawler policy (GPTBot, ClaudeBot, Bytespider, PerplexityBot and others) that can allow, log, challenge or block. A proof-of-work challenge for headless browsers and suspicious clients. JA4 TLS fingerprints. |
| **Scanners and abuse** | Honeypot trap paths, bans based on scanner behaviour, rate limits per IP, path, API key, session, JWT subject or JA4 (429 with `Retry-After`), exact across nodes with Valkey / Redis, account-takeover and credential-stuffing detection, threat-intelligence feeds and LLM prompt-injection checks. |
| **Virtual patching** | Rule packs for exploited CVEs (Spring, Struts, Confluence, PHP frameworks, WordPress, Drupal, Next.js, Citrix, Fortinet, F5, Ivanti, PAN-OS, VMware, MOVEit, Exchange, Apache), staged rule rollout, change history with one-click rollback. |
| **APIs** | OpenAPI positive security with parameter and JSON body validation, GraphQL depth, alias, batch and introspection limits, API discovery (shadow and zombie endpoints), response DLP (card numbers, keys, stack traces). |
| **Audit** | Every blocked or logged request is written to an HMAC-SHA256 hash-chained JSONL file, and admin actions are recorded too. `verify-audit` finds edited, deleted or reordered records. An optional index makes days of events searchable in milliseconds. |
| **Investigation** | An events explorer with a query bar, facets and drag-to-zoom timeline, dossiers for every IP, network, JA4, rule and host, request forensics with Copy as cURL, attack campaigns, and searches across all nodes. |
| **Alerts and reports** | Alert rules on traffic and on Denali itself to Telegram, Slack and webhooks; scheduled PDF / XLSX reports. |
| **Operations** | Live console, admin API, Prometheus `/metrics` with ready alert rules and a Grafana dashboard, text or JSON logs, `denali check` and `denali doctor`, monitor mode, under-attack mode, hot reload on SIGHUP, graceful shutdown, TLS with SNI and certificate reload, upstream health checks and failover, gRPC, custom rules (paths, headers, IPs, countries, ASNs, JA4) and IP allow/deny lists. |
| **Teams** | Single sign-on with OIDC (Keycloak, Authentik, Entra ID, Okta, Google) or LDAP (FreeIPA, Active Directory), viewer, operator and admin roles, and per-host access for teams. Branded block pages per host. Several nodes share bans, policies and rules. |
| **Automation** | `denali ctl` manages a running instance from the shell (status, mode, bans, rules, live events, exports), with personal API tokens (`dnl_...`) bound to an account: role-capped, expiring, revocable, audited and replicated across nodes. |
| **Integrations** | Events stream to Grafana Loki, Splunk HEC, syslog (RFC 5424, JSON or CEF) and signed webhooks. Exports to CSV, JSON, XLSX and PDF. A Helm chart. |

![Detection compared with SafeLine, Coraza and ModSecurity](docs/img/v3-detection.png)

![Real attack tools through each WAF](docs/img/v3-tools.png)

## License

Apache-2.0
