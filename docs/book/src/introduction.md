# Denali

Denali is a web application firewall that runs as a reverse proxy: clients connect to Denali, Denali
inspects each request and forwards the allowed ones to your application (the *upstream*).

One static binary contains:

- the proxy (HTTP and TLS listeners, host-based routing);
- the detection engine (SQL injection, XSS, command injection, path traversal, SSRF, protocol
  abuse, prompt injection on paths you mark as LLM endpoints), scored with an anomaly threshold;
- bot defence: per-IP rate limits, AI crawler policy, automation heuristics, a proof-of-work
  challenge, trap paths and scanner detection with automatic bans;
- custom rules and IP allow/deny lists;
- a hash-chained, optionally HMAC-keyed audit log;
- an admin listener with the web console, a JSON API and Prometheus `/metrics`.

Request flow, in order: ban list, access lists and custom rules, bot checks, detection engine, then
the decision (`allow`, `log`, `challenge` or `block`). In `monitor` mode a `block` or `challenge` is
logged but the request is forwarded, and automatic bans are not applied.

## How to read this book

- New install: [Quick start](quick-start.md), then [Tuning false positives](tuning.md) before you
  switch from `monitor` to `block`.
- Behind another proxy, CDN or load balancer: read
  [Behind nginx, Caddy, HAProxy or Cloudflare](reverse-proxies.md) first. A wrong
  `trusted_proxies` setting makes every visitor look like one IP address.
- More than one Denali instance: [Cluster](cluster.md).
- Every configuration key and its default: [Configuration reference](configuration.md).

The documentation describes Denali as built from the same commit. Release notes are in
[`docs/releases/`](https://github.com/ismoilovdevml/denali/tree/main/docs/releases).
