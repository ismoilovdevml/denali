# Benchmarks (v0.2.0; v0.5.0 against v0.4.5 below)

Every number on this page comes from one lab run on 2026-12-07/08, made with the v0.2.0 release build.
- **Raw output:** [`bench/results-v0.2/`](../bench/results-v0.2).
- **Scripts:** [`bench/v3/`](../bench/v3).
- **Method:** each WAF was measured the same way: same host, same upstream, same 4 pinned cores, same tools.

## Setup

- **Host:** VMware VM, 16 vCPU Intel Xeon Silver 4316 @ 2.30 GHz, Rocky Linux 9.6.
- **CPU pinning:** the WAF runs on cores 0-3, the upstream on 4-7, and load generators and payload suites on 8-15.
- **Systems compared:**

  | System | Version and setup |
  |---|---|
  | Denali | 0.2.0, default configuration, block mode |
  | SafeLine | 9.2.7 community edition (Chaitin), defense mode, default protection |
  | Coraza | Caddy 2.11.9 with coraza-caddy and OWASP CRS 4.31.0 |
  | ModSecurity | `owasp/modsecurity-crs:nginx` 1.30.8 (ModSecurity 3 with OWASP CRS) |

  CRS was run at paranoia levels 1 and 2 with inbound anomaly threshold 5. SafeLine has no paranoia levels.
- **Targets:**
  - OWASP Juice Shop 20.5.0 and DVWA (security level "low"), a fresh container for every tool run;
  - a minimal always-200 upstream for the payload suites.

## Detection: public payload suites

![Detection](img/v3-detection.png)

| System | GoTestWAF score | GoTestWAF app attacks blocked | GoTestWAF benign passed | blazehttp attacks blocked | blazehttp benign blocked |
|---|---|---|---|---|---|
| **Denali PL1** | **99.97%** | 99.85% | 100% | **92.71%** | **0.04%** (13) |
| **Denali PL2** | **100%** | 100% | 100% | 95.14% | 0.39% (131) |
| SafeLine 9.2.7 | 58.28% | 47.38% | 100% | 70.21% | 0.05% (17) |
| Coraza + CRS PL1 | 86.28% | 54.31% | 90.78% | 81.46% | 20.39% (6,773) |
| Coraza + CRS PL2 | 74.75% | 60.67% | 38.30% | 90.73% | 39.83% (13,231) |
| ModSecurity + CRS PL1 | 63.39% | 48.47% | 90.78% | 80.40% | 18.40% (6,111) |
| ModSecurity + CRS PL2 | 59.40% | 56.42% | 38.30% | 90.27% | 35.16% (11,681) |

- **The suites:**
  - **GoTestWAF** (Wallarm) sends 675 attack requests in many placements and encodings, plus 141 benign ones.
  - **blazehttp** is SafeLine's own benchmark: 658 attack and 33,219 benign raw HTTP requests captured from real
    traffic.
- **Read the Denali blazehttp numbers with care.** v0.2.0 was tuned against half of that dataset (first-level
  directories `00`-`7f`).
  - On the half it was never tuned on (`80`-`ff`), it blocks **88.95% of attacks with 0.05% false positives**. That
    is the fairer figure to compare.
  - Before tuning, v0.1 scored 74.9% and 0.99% on the full set.
  - The GoTestWAF numbers did not change during that tuning.
- **blazehttp needs a one-line patch to measure Denali at all** (`bench/v3/blazehttp-force-block.patch`, `-b 403`).
  - The tool learns which status code means "blocked" from a probe URL that contains raw `<`, `>` and `"`.
  - RFC 3986-strict HTTP parsers such as Denali's reject that probe with 400 before any WAF logic runs, so the tool
    then counted every real 403 as a pass.
  - Every system in this table was measured with `-b 403`.

## Real tools against vulnerable apps

![Tools](img/v3-tools.png)

Each tool ran against a fresh OWASP Juice Shop and DVWA, once without a WAF and once through each WAF.

| Tool | No WAF | Denali | SafeLine | Coraza + CRS | ModSecurity + CRS |
|---|---|---|---|---|---|
| sqlmap, Juice Shop search | exploited | stopped | stopped | stopped | stopped |
| sqlmap, DVWA | exploited | stopped | stopped | stopped | stopped |
| commix, DVWA command execution | exploited | exploited | exploited | exploited | exploited |
| dalfox, DVWA reflected XSS | no finding | no finding | no finding | no finding | no finding |
| nuclei, findings above info | 1, **app crashed** | **0** | 1 | 1 | 1 |
| nikto, reported items | 29 | **5** | 29 | 24 | 23 |
| ffuf, paths found from a watch list (`/ftp`, `/api-docs`, `/metrics`, `/promotion`, `/video`, `/.well-known`) | 3 | **0** | 3 | 3 | 3 |
| hydra, DVWA login brute force | password found | **stopped** | password found | password found | password found |
| upload and run a PHP file on DVWA | executed | stopped | stopped | stopped | stopped |

- **Why Denali stopped the scanners and hydra:**
  - its rate limits, trap paths and scanner-behaviour bans end a scan after a few dozen requests;
  - the other WAFs judge each request on its own.
- **commix got through every WAF**, Denali included. Treat command injection on an exposed endpoint as something a
  WAF reduces, not removes.
- **dalfox** found nothing even without a WAF, so that row says nothing about the WAFs.

## Latency and resilience (Denali)

![Performance](img/v3-perf.png)

| Path | 1k rps p50 / p99 | 10k rps p50 / p99 | Max rps (4 cores) |
|---|---|---|---|
| HTTP/1.1 | 0.21 / 0.45 ms | 0.28 / 0.67 ms | 59,671 |
| HTTPS, HTTP/1.1 | 0.24 / 0.57 ms | 0.33 / 0.95 ms | 52,346 |
| HTTPS, HTTP/2 | 0.29 / 0.61 ms | 0.40 / 1.06 ms | 55,849 |

- **Throughput:**
  - v0.1.1 peaked at 77k rps on the same hardware;
  - v0.2.0 inspects more (nested decoding, headers, paths), and peaks at 59.7k rps over HTTP/1.1;
  - a typical GET now takes about 17 µs of inspection at the median.
- **Slow clients:** during a 4,000-connection slowloris and a 2,000-connection slow-body attack (slowhttptest), a
  legitimate client kept p99 0.47 ms and 0.43 ms, the same as without the attack.
- **Large bodies are the expensive case:**
  - 40 clients sending 512 KiB bodies got 106 requests/s through Denali, against 27,846 requests/s straight to the
    upstream. Every body is fully inspected on 4 cores, and these bodies are random base64, the worst case for the
    decoder.
  - Meanwhile small GETs kept a p50 of 0.27 ms, but their p99 rose from 0.44 ms to 12.3 ms.
  - Lower `server.inspect_body_bytes` or `detect.cpu_budget_ms` if large text uploads are common.
- **Large bodies since 0.2.1** (same host, `perf.sh` scenario, v0.2.0 and 0.2.1 run back to back on 2026-12-08;
  raw output in [`bench/results-v0.2.1/`](../bench/results-v0.2.1)):

  | 4 cores, 40 clients | v0.2.0 | 0.2.1 |
  |---|---|---|
  | 512 KiB base64 form POST (`perf.sh`) | 110 req/s | 382 req/s |
  | small-GET p50 / p99 during those POSTs (alone: 0.21 / 0.37 ms) | 0.23 / 12.1 ms | 0.21 / 0.42 ms |
  | 1.5 MiB JSON with a base64 PKCS#7 signature (`inspect_body_bytes` 2 MiB) | 79 req/s | 281 req/s |
  | 512 KiB JSON of ordinary records | 295 req/s | 368 req/s |
  | HTTP/1.1 small GET: 10k rps p50 / p99, max rps | 0.24 / 0.49 ms, 61,322 | 0.25 / 0.50 ms, 64,291 |

  - The engine reads a long value once for all its literal checks instead of once per check, and the SQLi windows
    of a long value reuse that pass. Detection is unchanged: GoTestWAF 99.97%, blazehttp 92.71% / 0.04% (held-out
    half 88.95% / 0.05%) for both builds, the same verdict on all 33,877 blazehttp samples and the same rule ids
    and evidence in an offline replay of all of them.
  - Inspection threads run at `nice` +5, so small requests get a core while large bodies are inspected: without
    it the same build gave 360 req/s and a small-GET p99 of 7.8 ms.
  - One address can hold at most `server.inspect_queue_per_ip` (16) large-body inspections. With 200 connections
    from one address flooding 512 KiB POSTs (`inspect_queue = 64`), another address's 64 KiB JSON POSTs got 503 in
    97 of 100 tries on v0.2.0 and 0 of 100 on 0.2.1.
  - Long prose in one value (1 MiB of text) is still the slowest kind: about 25 ms of one core.
- **Soak:**
  - 60 minutes at 3,000 benign and 300 attack requests per second;
  - all 10,799,999 benign requests got 200 and all 1,080,000 attacks got 403;
  - resident memory settled at 184 MB after 20 minutes and grew 0.09 MB per hour in the second half.

## v0.5.0 against v0.4.5

Run on 2026-12-15 on the same host as above, each build twice, alternating (v0.4.5, v0.5.0,
v0.4.5, v0.5.0). The 4-core setup and the `perf.sh` sections 1 and 2 are those above. Another
team's container installs were running on the host at the same time, so the spread between two
runs of one build is the noise floor. Raw output: [`bench/results-v0.5.0/`](../bench/results-v0.5.0).

| 4 cores | v0.4.5 (run 1 / run 2) | v0.5.0 (run 1 / run 2) |
|---|---|---|
| HTTP/1.1 small GET, 10k rps p50 / p99 | 0.31 / 0.77 ms, 0.32 / 1.09 ms | 0.31 / 0.79 ms, 0.29 / 0.64 ms |
| HTTPS HTTP/1.1, 10k rps p50 / p99 | 0.34 / 1.38 ms, 0.37 / 4.00 ms | 0.36 / 1.62 ms, 0.40 / 2.25 ms |
| HTTPS HTTP/2, 10k rps p50 / p99 | 0.44 / 8.25 ms, 0.42 / 6.27 ms | 0.41 / 1.16 ms, 0.40 / 1.02 ms |
| HTTP/1.1 max rps | 54,406 / 55,824 | 56,839 / 49,649 |
| HTTPS HTTP/1.1 max rps | 48,627 / 48,253 | 47,841 / 47,505 |
| HTTPS HTTP/2 max rps | 48,827 / 49,980 | 49,093 / 48,968 |
| 512 KiB base64 form POST, 40 clients | 350 / 360 req/s | 359 / 363 req/s |
| small GET p50 / p99 during those POSTs | 0.31 / 5.35 ms, 0.25 / 0.52 ms | 0.25 / 1.76 ms, 0.24 / 0.55 ms |

- **Throughput and latency:** no difference beyond the noise of the host. The new checks
  (duplicate JSON keys, both ends of uploads, packs per route) add no measurable cost on this
  traffic. `[[jwt]]`, `[bola]` and `[bundles]` are off in this configuration, as they are by
  default. WebSocket inspection does not touch these requests.
- **Detection (v0.5.0, PL1):** unchanged.
  - GoTestWAF: 99.97%.
  - blazehttp: 92.71% of 658 attacks blocked, 0.04% of 33,219 benign requests blocked (13), the
    same counts as v0.2.0.
- **Not measured in this run:** WebSocket message throughput, `[[jwt]]` verification cost per
  request, a multi-node cluster.

## SIEM delivery

500 blocked requests were sent through a Denali with four sinks. All four real receivers got all 500 events:

| Sink | Receiver | Events received |
|---|---|---|
| `loki` | Grafana Loki 3.5 | 500 |
| `splunk_hec` | Splunk 9.4 HTTP Event Collector | 500 |
| `syslog` (TCP, RFC 5424, CEF) | syslog-ng | 500 |
| `webhook` | HTTP receiver | 500 |

The HMAC-chained audit log of the same run verified intact (500 records).

## Limits of this evaluation

- **One host.** One VM and loopback networking. The WAF, upstream and clients shared one machine, on separate cores.
- **Single source IP.** The real-tool campaign came from one IP, which suits Denali's rate limits and bans. An
  attacker who spreads requests over many IPs meets only the detection engine, which is what the payload-suite table
  measures.
- **Tuned half.** Denali was tuned on half of the blazehttp dataset, and its held-out numbers are given above.
  - CRS ran with image defaults and SafeLine with its default protection; none of them was tuned for these suites.
  - Each vendor's own tuning would change their numbers.
- **Not measured:**
  - a 24-hour soak (this run was 60 minutes);
  - a multi-node cluster under load;
  - WebSocket throughput;
  - JA4 from real desktop and mobile browsers at scale.

## Reproduce

```sh
bench/v3/datasets.sh denali coraza modsec safeline   # GoTestWAF + blazehttp per WAF (OUT=...)
bench/v3/tools.sh direct denali safeline coraza modsec
bench/v3/perf.sh                                     # protocols, large bodies, slowloris, soak
bench/v3/siem.sh                                     # Loki, Splunk, syslog-ng, webhook
uv run --with matplotlib python bench/v3/report_v3.py <v3-dir> docs/img
```
