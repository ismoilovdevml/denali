# CGNAT, offices and shared IPs

Denali's rate limits, bans and challenge passes are per client IP (IPv6 per `/64` by default). Many
users can share one IPv4 address:

- mobile carriers and some ISPs use carrier-grade NAT (one public address for thousands of
  subscribers);
- offices, schools and hotels put everyone behind one or a few addresses;
- corporate proxies and VPN exits.

## Why automatic bans can hit many users

Three features ban an IP automatically:

| Trigger | Default | Ban |
|---|---|---|
| trap path (`/.env`, `/.git/config`, backups, ...) | on | `bot.trap_ban_secs` = 3600 s |
| scanner behaviour: 25 errors (401/403/404) on 15 distinct paths in 60 s | on | `bot.scanner_ban_secs` = 3600 s |
| 300 consecutive rate-limited requests | on | `bot.rate_ban_secs` = 600 s |

A ban blocks the address, not the person. One infected laptop in an office, or one scanner on a
mobile network, locks out everyone else behind the same address for an hour. With
[`[cluster]`](cluster.md) the ban is replicated to every node. The rate limit itself (default
50 requests/s, burst 200) is also shared by everyone behind the address.

## Safer settings for sites with many users behind shared addresses

```toml
[bot]
rate_ban_after = 0          # answer 429 to excess requests, never ban for rate
trap_ban_secs = 300         # short bans; the trap request itself is still blocked
scanner_ban_secs = 300
scanner_min_errors = 60     # demand clearer scanner behaviour before banning
scanner_min_paths = 40
rate_rps = 100.0            # if office/CGNAT traffic legitimately exceeds the default
rate_burst = 400.0
```

- Known office or partner egress addresses: an allow rule for the paths they use, or
  `access.allow` if you trust everything from there (it skips all checks, including detection).
- Challenge passes are valid for the solver's `/24` (IPv4) or `/64` (IPv6) by default
  (`bot.pass_ipv4_prefix`, `pass_ipv6_prefix`), so people behind one NAT do not each solve the
  challenge; set `pass_ipv4_prefix = 32` if you need strictly per-address passes.
- Prefer challenges to bans for suspicious automation: the heuristics challenge
  (`bot.challenge_threshold`) rather than block (`bot.block_threshold = 0`, the default).
- Watch the console's ban list; lift a wrong ban there (it is lifted on every cluster node).
- Large bodies (over `server.inline_inspect_bytes`) are inspected on a shared pool, and one address
  may hold at most `server.inspect_queue_per_ip` (16) of those inspections at a time; beyond that it
  gets 503 with `Retry-After: 1`. A slot is held only while the body is inspected (milliseconds),
  not while it uploads. Raise it for a gateway that sends many large uploads at the same moment.

## Behind a proxy, every client looks like one IP

If `server.trusted_proxies` is missing the proxy in front of Denali, every request has the proxy's
address, and the first ban blocks the whole site. Fix `trusted_proxies` first
([Behind other proxies](reverse-proxies.md)); the event list in the console shows which IP Denali
used.
