# FAQ

**Does Denali replace nginx?**
It is a reverse proxy with host routing and TLS termination, so a simple site can run with Denali
alone. It does not serve static files, cache, compress or rewrite URLs; keep nginx/Caddy for that and
put Denali in front of or behind it ([Behind other proxies](reverse-proxies.md)).

**Every visitor has the same IP in the console.**
Denali is behind a proxy and `server.trusted_proxies` does not include it (or the proxy does not set
`X-Forwarded-For`). Fix it before switching to block mode; one ban would otherwise block everyone.

**I changed `trusted_proxies` and nothing happened.**
It is read at start-up: restart Denali.

**How do I undo a ban?**
Console → bans, or `curl -X DELETE -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/api/bans/203.0.113.7`.
Bans are kept in memory (automatic ones) or in the console state file (console ones); with
`[cluster]` both kinds are replicated and survive restarts.

**Visitors keep getting the challenge page again and again.**
Several instances with different `bot.challenge_secret` values (empty means random per process), or a
client that blocks cookies. Set the same secret everywhere.

**Requests to my JSON API get a challenge page.**
Paths under `/api/*` are exempt by default; add your API paths to `bot.exempt_paths`. Only requests
that accept `text/html` are challenged unless `bot.challenge_any_request = true`.

**What happens if Denali is overloaded or the audit disk is full?**
Inspection is CPU-bound and bounded (`inspect_body_bytes`, `max_findings`). Audit writes are queued;
when the queue is full, records are dropped and counted rather than blocking requests.

**Does monitor mode ban anyone?**
No. In monitor mode blocks and challenges are logged only and automatic bans are not applied. Bans
that already exist (from the console, or replicated from a node in block mode) are still enforced,
but their requests are also only logged.

**Can I run several instances?**
Yes. Give them the same `bot.challenge_secret`. To share bans and console changes, enable
[`[cluster]`](cluster.md).

**Where are console changes stored?**
In `admin.state_file` (default `denali-console.json` next to the audit log). They are layered over
`denali.toml` at start-up and on every reload, and win over it. **Settings → Protection** lists every
value that differs from `denali.toml` ("overrides denali.toml") with a **Reset to file** action, as do
`GET /api/overrides` (`drift`) and `denali ctl overrides show`.
`DELETE /api/overrides?key=<key>` resets one value;
`DELETE /api/overrides?section=all|mode|host_modes|bot|rules|exclusions|bans` removes a whole section.

**Does Denali send data anywhere?**
No telemetry. Outbound connections: your upstreams, cluster peers if configured, and (installer only)
GitHub and download.db-ip.com.

**How do I report a vulnerability?**
Privately through GitHub Security Advisories, see [Security policy](security.md).
