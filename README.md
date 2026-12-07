# Denali

**A fast, self-hosted web application firewall in one Rust binary, built for the era of AI-driven attacks.**

Put it in front of any HTTP app. It stops injection attacks, scanners, credential stuffing and unwanted AI crawlers,
and shows every decision on a live dashboard. Each decision is also written to a tamper-evident audit log.

![Denali console, Overview in the Denali Sunrise theme](docs/img/console-overview-sunrise.jpg)

- **Fast:** 77k requests/s on 4 cores with full inspection, adding +0.14 ms at p50 at 10k rps. On the same cores,
  nginx with ModSecurity and OWASP CRS served 2.4k requests/s.
- **Accurate:** GoTestWAF score 99.97% at paranoia 1, with 0 false positives on its benign set and on our own
  3,458-request benign corpus.
- **Proven on a vulnerable app:** against OWASP Juice Shop, sqlmap exploits the app in 5 s without Denali and fails
  through it. A nuclei scan crashes the app without Denali and is banned after 28 requests with it.
- **Light:** an 8 MB static binary that uses about 80 MB of memory under full load. No database, no Docker stack.

Full method, raw output and caveats: [docs/benchmarks.md](docs/benchmarks.md).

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

To pin a version, add `-s -- --version v0.1.0`.

Other ways:

```sh
docker run -p 8080:8080 -v ./denali.toml:/etc/denali/denali.toml ghcr.io/ismoilovdevml/denali:latest
cargo install --git https://github.com/ismoilovdevml/denali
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

2. Apply the change with `systemctl reload denali`.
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

Every number on it comes from Denali itself. There is no sample data. Changes you make in the console take effect at
once and survive restarts: bans, per-crawler AI policy, block-country and challenge-network rules, and under-attack
mode. Six themes are included.

| | |
|---|---|
| ![Threat map](docs/img/console-threatmap-ocean.jpg) | ![AI Bot Shield](docs/img/console-bots-cyber.jpg) |
| **Threat map:** where attacks come from, with one click to block a country or challenge a network | **AI Bot Shield:** what each AI agent may do, and what every defence caught |
| ![Rules](docs/img/console-rules-hawaii.jpg) | ![Analytics](docs/img/console-analytics-cosmos.jpg) |
| **Rules:** a rule builder with a dry run against recent traffic, and a request tester | **Analytics:** trends, a 7×24 heatmap, status codes, latency and targeted paths |

## What it does

| | |
|---|---|
| **Attacks** | Its own SQLi tokenizer and checks for XSS, RCE, LFI, SSRF, SSTI, Log4Shell, XXE, NoSQLi, LDAP, mail injection, SSI and protocol abuse. Every value is decoded (URL, entities, Unicode, base64) wherever it appears: query, form, JSON, multipart, XML/SOAP, headers, cookies and path. |
| **AI crawlers and agents** | A per-crawler policy (GPTBot, ClaudeBot, Bytespider, PerplexityBot and others) that can allow, log, challenge or block. A proof-of-work challenge for headless browsers and suspicious clients. JA4 TLS fingerprints. |
| **Scanners and abuse** | Honeypot trap paths, bans based on scanner behaviour, per-IP and per-path rate limits (429 with `Retry-After`) and LLM prompt-injection checks. |
| **Audit** | Every blocked or logged request is written to an HMAC-SHA256 hash-chained JSONL file, and admin actions are recorded too. `verify-audit` finds edited, deleted or reordered records. |
| **Operations** | Live console, admin API, Prometheus `/metrics`, monitor mode, under-attack mode, hot reload on SIGHUP, custom rules (paths, headers, IPs, countries, ASNs, JA4), IP allow/deny lists, CSV/JSON export and a printable report. |

![GoTestWAF results](docs/img/gotestwaf.png)

## License

Apache-2.0
