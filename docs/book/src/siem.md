# SIEM sinks

> This page describes a feature that is being added in parallel to this documentation. The shape below
> is the agreed configuration interface; field details will be filled in when the feature lands.

Audit events can be forwarded, in addition to the local hash-chained file, to one or more sinks.
Each sink is one `[[audit.sink]]` table:

```toml
[[audit.sink]]
type = "webhook"        # webhook | loki | splunk_hec | syslog

[[audit.sink]]
type = "loki"

[[audit.sink]]
type = "splunk_hec"

[[audit.sink]]
type = "syslog"
```

Until then, ship events with `audit.stdout_json = true` (one JSON object per line on stdout) and your
log collector (Vector, Fluent Bit, Promtail, the Kubernetes log pipeline), or by tailing the audit file.
