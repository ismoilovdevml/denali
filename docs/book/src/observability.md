# Observability

Denali produces three streams. Keep them apart:

| Stream | What | Where |
|---|---|---|
| Audit log | Security events: blocked, challenged and monitored requests, admin actions. Hash-chained, tamper-evident. | `[audit] path`, `stdout_json`, SIEM sinks ([SIEM sinks](siem.md), [verification](audit.md)) |
| Operational log | The process: startup, listeners, upstream health, reloads, errors. | stdout, text or JSON (`[log]`) |
| Metrics | Counters, gauges and histograms. | `GET /metrics` on the admin listener |

Ship the audit log to the SIEM; ship the operational log to the log store your operators read
(Loki, Elasticsearch, journald). Neither contains request bodies or secrets: credentials in URLs and
headers are redacted in audit events, and the operational log does not log request content at all.

## Operational log

```toml
[log]
format = "json"        # "text" (default) or "json"
level = "info"         # filter directives, e.g. "info,denali::net=debug"
```

`DENALI_LOG_FORMAT=json` overrides `format`, `RUST_LOG` overrides `level` (handy in containers and
systemd units). `denali check` validates both.

A JSON line is one flat object:

```json
{"timestamp":"2026-12-08T15:49:03.452996Z","level":"ERROR","message":"config reload failed; keeping old config","error":"TOML parse error at line 32 ...","target":"denali"}
{"timestamp":"2026-12-08T15:49:23.665619Z","level":"WARN","message":"errors in the last interval","errors":"upstream_ejected=1 body_too_slow=1 tls_handshake=38 config_reload=1","window_secs":60,"target":"denali::errors"}
```

`timestamp` is UTC RFC 3339, `level` is `ERROR`/`WARN`/`INFO`/`DEBUG`, `target` is the Rust module,
other keys are the event's fields.

What gets logged:

- **Every minute, when something failed** (`target` `denali::errors`): the count per error kind since
  the last line. `WARN` if an upstream, inspection, reload or audit-drop class moved; `INFO` if only
  client-caused ones did (TLS handshakes, slow bodies, connection caps). Per-request failures are
  summarised here instead of logged one by one, so a TLS scan or a slowloris run cannot flood the log.
- Upstream connect failures and broken upstream exchanges (`WARN`, with the target URL), targets
  ejected, failing and recovering health checks.
- Config and certificate reload failures (`ERROR`, with the parse error), from SIGHUP and from
  `POST /api/reload`.
- Audit sink batches given up after retries (`WARN`, with the sink name and error), audit write
  failures (`ERROR`, at most once a minute).
- Failed TLS handshakes at `DEBUG`, at most one line per 10 s with the number suppressed.

When `[audit] stdout_json = true` too, audit events and log lines share stdout. Tell them apart by
key: log lines have `level`, audit records have `seq` and `hash`.

### journald to a SIEM or log store

With the systemd unit (`deploy/denali.service`), set the format in the unit and let the shipper read
the journal:

```ini
# systemctl edit denali
[Service]
Environment=DENALI_LOG_FORMAT=json
```

Promtail:

```yaml
scrape_configs:
  - job_name: denali
    journal:
      labels: { job: denali }
    relabel_configs:
      - source_labels: [__journal__systemd_unit]
        regex: denali.service
        action: keep
    pipeline_stages:
      - json: { expressions: { level: level, target: target } }
      - labels: { level: "" }
```

Vector:

```toml
[sources.denali]
type = "journald"
include_units = ["denali.service"]

[transforms.denali_json]
type = "remap"
inputs = ["denali"]
source = '. = merge!(., parse_json!(string!(.message)))'

[sinks.siem]
type = "elasticsearch"      # or splunk_hec_logs, loki, http, ...
inputs = ["denali_json"]
endpoints = ["https://es.example.com:9200"]
```

rsyslog (forward the unit's lines as they are; they are already JSON):

```
module(load="imjournal")
if $!_SYSTEMD_UNIT == "denali.service" then {
  action(type="omfwd" target="siem.example.com" port="6514" protocol="tcp"
         template="RSYSLOG_SyslogProtocol23Format")
}
```

In Kubernetes, add `DENALI_LOG_FORMAT=json` to the pod environment (or `config.log.format: json`
in the Helm values); the cluster log agent picks up stdout.

## Metrics

`GET /metrics` on the admin listener (Prometheus text format). It needs the admin token
(`Authorization: Bearer`) unless `[admin] metrics_public = true`.

| Metric | Type | Meaning |
|---|---|---|
| `denali_requests_total{action}` | counter | Requests by final decision: `allow`, `log`, `challenge`, `block` |
| `denali_monitored_total` | counter | Would have been blocked or challenged; let through by monitor mode |
| `denali_low_signal_allowed_total` | counter | Allowed; only signal was a low bot-suspicion score |
| `denali_bot_hints_total` | counter | Low-signal bot hints: `bot-suspicion` notices that did not decide the outcome (next to an attack finding, or on a request that went through). Not in `denali_findings_total` |
| `denali_service_client_requests_total` | counter | Requests from `[[bot.service_clients]]` (the "internal service" class) |
| `denali_findings_total{category}` | counter | Detection findings by category (`sqli`, `xss`, `rce`, `lfi`, `ssrf`, `bot`, ...). `bot` counts a suspicion score only when it alone blocked or challenged the request (or would have, in monitor mode) |
| `denali_host_requests_total{host,action}` | counter | Requests per host and final action, for the busiest `audit.metrics_hosts` hosts (default 50) and `(other)` |
| `denali_host_monitored_total{host}` | counter | Requests monitor mode let through that block mode would have stopped, per host |
| `denali_host_responses_total{host,class}` | counter | 4xx and 5xx responses per host |
| `denali_host_rule_hits_total{host,rule}` | counter | Findings per host and rule (each host's ten most frequent rules): "which site is attacked, and by what" |
| `denali_responses_total{class}` | counter | Responses by status class (`2xx` ... `5xx`); includes Denali's own 403/429/502/503/504 |
| `denali_waf_latency_microseconds` | histogram | Time spent inside the WAF per request (excludes the upstream) |
| `denali_upstream_latency_milliseconds` | histogram | Upstream round trip per forwarded request |
| `denali_errors_total{kind}` | counter | Operational errors, kinds below |
| `denali_connections_open` | gauge | Open client connections, all listeners |
| `denali_connections_max` | gauge | `server.max_connections` |
| `denali_upstream_targets{state}` | gauge | Upstream targets `healthy` / `unhealthy` (failed health check or ejected) |
| `denali_bans_active` | gauge | IP bans in force |
| `denali_mode{mode}` | gauge | 1 for the active mode (`block` or `monitor`) |
| `denali_info{version}` | gauge | Always 1; carries the version |
| `denali_uptime_seconds` | gauge | Seconds since start |
| `denali_audit_written_total` | counter | Audit records written |
| `denali_audit_dropped_total` | counter | Audit records dropped (writer queue full or write error) |
| `denali_audit_write_errors_total` | counter | Audit write errors |
| `denali_audit_redacted_total` | counter | Events with credentials redacted |
| `denali_audit_chain_seq` | gauge | Sequence number of the last chained record |
| `denali_audit_sink_records_total{sink,type,result}` | counter | Per SIEM sink: `sent`, `failed` (after retries), `dropped` (queue full) |
| `denali_audit_sink_retries_total{sink,type}` | counter | Delivery retries |
| `denali_audit_sink_queued{sink,type}` | gauge | Records waiting in the sink queue |
| `denali_audit_sink_last_success_timestamp_seconds{sink,type}` | gauge | Last successful delivery (0 = never) |

`denali_errors_total` kinds (every kind is exported from the start, at 0):

| `kind` | Counted when |
|---|---|
| `upstream_connect` | connecting to an upstream target failed |
| `upstream_timeout` | no response headers within `upstream_timeout_secs`, or the exchange passed `upstream_total_timeout_secs` |
| `upstream_request` | the upstream connection broke after connecting (reset, protocol error) |
| `upstream_ejected` | a target was taken out of rotation (connect error, `upstream_eject_after_5xx` streak, failed health check) |
| `body_timeout` | a client's body missed `body_timeout_secs` |
| `body_too_slow` | a client's body fell under `min_body_rate_bytes` |
| `inspect_overload` | the large-body inspection pool and its queue were full |
| `tls_handshake` | a TLS handshake failed or timed out (scanners, old clients, port probes) |
| `conn_limit` | a connection was refused by `max_connections` / `max_connections_per_ip` |
| `config_reload` | a config or certificate reload failed (old config kept) |

## Alerts

`deploy/prometheus/denali-alerts.yml` holds the rules; `denali-alerts.test.yml` next to it holds
their unit tests (`promtool test rules denali-alerts.test.yml`). The rules select the scrape job with
`job=~".*denali.*"`; change it if your job name differs.

| Alert | Severity | Question it answers |
|---|---|---|
| `DenaliDown` | critical | Is Denali running and scraped? (`up == 0` or no target) |
| `DenaliAddedLatency` | warning | Is the WAF adding more than 5 ms at p99? |
| `DenaliUpstream5xx` | critical | Are more than 5% of responses 5xx (above 1 rps)? |
| `DenaliErrors` | warning | Is Denali failing to reach the upstream (per `upstream_*` kind)? |
| `DenaliConfigReloadFailed` | warning | Did a reload fail in the last 15 minutes? |
| `DenaliAuditSinkFailing` | warning | Is a SIEM sink failing, dropping, or stuck for 15 minutes? |
| `DenaliAuditRecordsLost` | warning | Is the local audit log dropping records or failing to write? |
| `DenaliBlockSpike` | warning | Are blocks (or monitored would-be blocks) above 3x the last hour? |
| `DenaliInspectOverload` | warning | Are large bodies refused or uninspected because the pool is full? |
| `DenaliUpstreamUnhealthy` | warning | Is an upstream target out of rotation? |
| `DenaliConnectionsSaturated` | warning | Are open connections above 90% of `max_connections`? |

```yaml
# prometheus.yml
rule_files: [/etc/prometheus/denali-alerts.yml]
scrape_configs:
  - job_name: denali
    authorization: { credentials_file: /etc/prometheus/denali-admin.token }
    static_configs:
      - targets: ["waf-1.internal:9090"]
```

## Grafana dashboard

`deploy/grafana/denali-dashboard.json`: traffic by status class and action, detections by category,
WAF and upstream latency (p50/p95/p99), errors by kind, upstream targets, connections and bans, SIEM
sink delivery and the local audit log, plus version and mode. Import it in Grafana
(Dashboards > New > Import), pick your Prometheus data source for `DS_PROMETHEUS`; the `instance`
variable filters to one or more Denali nodes.

## Helm

```yaml
serviceMonitor:
  enabled: true                 # scrape /metrics with the admin token
  labels: { release: kube-prometheus-stack }
prometheusRule:
  enabled: true                 # the alerts above as a PrometheusRule
  labels: { release: kube-prometheus-stack }
grafanaDashboard:
  enabled: true                 # ConfigMap labelled grafana_dashboard: "1" for the Grafana sidecar
  annotations: { grafana_folder: Security }
  namespace: ""                 # where the sidecar looks; empty = the release namespace
config:
  log: { format: json }
```

The labels must match your Prometheus Operator's `ruleSelector` / `serviceMonitorSelector`
(kube-prometheus-stack selects `release: <its release name>` by default).

### Alert on the site under attack

```yaml
- alert: DenaliHostUnderAttack
  expr: sum by (host) (rate(denali_host_requests_total{action="block"}[5m])) > 5
  for: 5m
  annotations:
    summary: "{{ $labels.host }}: {{ $value | humanize }} blocked requests per second"
- alert: DenaliHostUpstream5xx
  expr: |
    sum by (host) (rate(denali_host_responses_total{class="5xx"}[5m]))
      / sum by (host) (rate(denali_host_requests_total[5m])) > 0.05
  for: 10m
```
