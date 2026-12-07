# Benchmarks and attack campaign

All numbers below come from one lab run on 2026-12-07. Raw console output is in
[`bench/results/`](../bench/results), and every number can be reproduced with the scripts in [`bench/`](../bench).

## Setup

- **Host:** VMware VM, 16 vCPU Intel Xeon Silver 4316 @ 2.30 GHz, Rocky Linux 9.6 (kernel 5.14).
- **CPU pinning:** Denali (or nginx/ModSecurity) runs on cores 0-3, the upstream on 4-7 and the load generator on 8-15,
  so the proxies never compete with the client for CPU.
- **Denali:** release build, default config, paranoia 1, bot module on, audit log on. Per-IP rate limits are lifted
  for the latency test only, because a single load-generator IP would otherwise be throttled.
- **Reference WAF:** `owasp/modsecurity-crs:nginx` 1.30.8 (ModSecurity v3 + OWASP CRS), official image defaults,
  4 nginx workers, inbound anomaly threshold 5.
- **Vulnerable app:** OWASP Juice Shop 20.5.0, a fresh container before every tool run.
- **Tools:** GoTestWAF (Wallarm, master as of 2026-10-28), sqlmap 1.10.12, nuclei 3.11.1, nikto 2.6.1, ffuf 2.1.0, oha.

## Latency and throughput

![Latency and throughput](img/latency.png)

The request is a GET with five query parameters and browser headers. Each fixed-rate step runs for 20 seconds.

| Offered load | Upstream direct p50 / p99 | Through Denali p50 / p99 | Added at p50 |
|---|---|---|---|
| 1k rps | 0.057 / 0.149 ms | 0.157 / 0.354 ms | +0.10 ms |
| 5k rps | 0.066 / 0.153 ms | 0.187 / 0.366 ms | +0.12 ms |
| 10k rps | 0.069 / 0.161 ms | 0.212 / 0.464 ms | +0.14 ms |
| 20k rps | 0.076 / 0.189 ms | 0.314 / 0.713 ms | +0.24 ms |
| 40k rps | 0.097 / 0.248 ms | 0.552 / 1.104 ms | +0.46 ms |

Saturation throughput, 4 cores each:

| Path | Max rps |
|---|---|
| Upstream alone (no proxy) | 397,132 |
| **Denali, full WAF** | **77,230** |
| Same nginx image, ModSecurity off | 29,682 |
| nginx + ModSecurity + CRS, image defaults (audit log on) | 1,850 |
| nginx + ModSecurity + CRS, audit log off | 2,397 |

- Most of the added latency is the extra proxy hop. Inspection itself takes a median of 1.9 µs per request, as the
  dashboard shows in the screenshot below.
- When every request is an attack, Denali answers 91,090 blocked requests per second, because blocked requests never
  reach the upstream.
- Resident memory under full load was 79 MB, and the stripped release binary is 8.0 MB.

## Detection: GoTestWAF

![GoTestWAF](img/gotestwaf.png)

GoTestWAF sends 816 requests:
- 675 known attack payloads, in many placements (URL path and parameters, headers, JSON, XML, SOAP, form and
  multipart bodies) and encodings (plain, URL, base64);
- 141 benign texts that a WAF should let through.

For this test the bot module is off, so the score measures the detection engine alone. Rate limits, traps and bans
would otherwise inflate the number of blocked requests.

| Engine | App attacks blocked | API attacks blocked | Benign passed | GoTestWAF score |
|---|---|---|---|---|
| Denali v0.1, first run (PL1) | 43.27% | 35.71% | 100% | 53.68% |
| **Denali PL1** | **99.85%** | **100%** | **100%** | **99.97%** |
| Denali PL2 | 100% | 100% | 100% | 100% |
| ModSecurity + CRS PL1 | 48.47% | 57.14% | 90.78% | 63.39% |
| ModSecurity + CRS PL2 | 56.42% | 71.43% | 38.30% | 59.40% |

**Read this table with care.**
- The first Denali run missed every base64-encoded payload and most payloads placed in the URL path, in arbitrary
  headers and in SOAP bodies. It also had no LDAP, mail-injection or SSI rules. Those gaps were fixed against this
  exact suite, so the GoTestWAF number is partly tuned.
- The independent checks are a held-out attack set written by an agent that never saw the engine, and a benign corpus:
  - held-out set: SQLi, XSS, SSTI and JNDI 100%, RCE 97.4%, LFI 97.1%, SSRF 89.3%;
  - benign corpus: 0 false positives over 3,458 requests (values in query, JSON, form, cookie, multipart, headers and
    paths, plus real header sets, XML documents and a 105 KB body).
- CRS was run with the image defaults and was not tuned for this suite.

## Attack campaign against OWASP Juice Shop

![Campaign](img/campaign.png)

Each tool ran twice against a fresh Juice Shop: once directly and once through Denali. Every run used the same
command line.

| Tool | Without WAF | Through Denali |
|---|---|---|
| sqlmap (UNION and boolean SQLi on `/rest/products/search?q=`) | **exploited** in 5 s | not exploited |
| nuclei (sqli, xss, lfi, rce, exposure, misconfig, cve, traversal, ssrf and ssti templates) | 9 findings, **app crashed** | 7 findings (6 header notes, 1 false critical, see below), app up |
| nikto | 29 items | 7 items (header notes) |
| ffuf, SecLists `common.txt` | 9 paths, including `/ftp` | 2 (SPA fallbacks); banned on its first request, a trap path |
| Credential stuffing (300 logins) | 300 reached the app | 11 reached the app (burst allowance); 289 got 429 |

- **nuclei:** Denali banned the scanner after 28 requests, through its scanner-behaviour check. Every request after
  that was refused.
- **The false critical:** nuclei reported CVE-2010-0738 (JBoss JMX console) through the WAF. Juice Shop is not JBoss,
  and the audit log shows how it happened:
  - nuclei's verb-tampering check sent a `HEAD`, which passed and got Juice Shop's catch-all 200 page;
  - Denali banned the scanner 4 ms later;
  - the matching `GET` got 403, and nuclei read the HEAD=200 / GET=403 difference as an auth bypass.

  So the finding is an artefact of the ban landing between two probes, not a vulnerability.
- **nuclei without the WAF:** the same scan crashed Juice Shop in both campaign runs.
- **Legitimate users:** a background client sent 2,652 requests during the whole campaign, from a separate IP and with
  normal browser headers. None of them was blocked. The client included search terms that look like SQL to a naive
  filter: `o'reilly`, `select a juice`, `union of flavours`.
- **Bots and AI crawlers:**
  - Bytespider was blocked (policy `block`) and GPTBot was challenged (policy `challenge`) on HTML pages. GPTBot
    still received `/api/*` and `robots.txt` (exempt paths).
  - ClaudeBot (`allow`) and PerplexityBot (default `log`) were let through as configured.
  - curl, python-requests and an empty user agent were scored and logged, not blocked, so API clients keep working by
    default.
  - Headless Chrome was only logged in this run. After it, the headless weight was raised so that headless browsers
    get the proof-of-work challenge on HTML pages.
- **Audit log:** 25,479 records. `denali verify-audit` reported the HMAC-SHA256 chain intact.

![Timeline](img/timeline.png)

## What the dashboard showed during the campaign

![Dashboard during the nuclei scan](img/campaign-dashboard-overview.png)

![Live events with benign SQL-looking searches allowed](img/campaign-dashboard-live.png)

## Limits of this evaluation

- **One host.** One VM and loopback networking. Numbers on real NICs with TLS termination will differ. TLS handshake
  cost is not included.
- **Rate limits.** The campaign attacks come from one IP, which makes bans and rate limits very effective. A
  distributed attacker that rotates IPs relies on detection alone, which is what the GoTestWAF column measures.
- **Body inspection cost.** Inspection cost grows linearly with body size: 1.9 ms for 64 KiB and 29 ms for 1 MiB.
  So the default 512 KiB limit costs roughly 15 ms of CPU for a maximum-size body. Lower
  `server.inspect_body_bytes` if large untrusted uploads are common.
- **Not tested:**
  - HTTP/2 under load;
  - WebSocket traffic through the WAF;
  - JA4 checks against real browsers over TLS at scale;
  - long-running memory growth.

## Reproduce

```sh
OUT=/tmp/lat bench/latency.sh                                     # latency + throughput
TOOLS=/opt/tools OUT=/tmp/campaign bench/campaign.sh              # full attack campaign (needs podman)
GTW=/opt/tools/gotestwaf OUT=/tmp/crs bench/compare_crs.sh        # ModSecurity + CRS reference
uv run --with matplotlib python bench/report.py RUN_DIR CRS_DIR   # figures in docs/img
```
