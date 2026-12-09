# Tuning false positives

A false positive is a legitimate request that Denali blocks or challenges. Find them in monitor mode,
fix them with the narrowest setting that works, then switch to block.

## 1. Start in monitor mode

```toml
[waf]
mode = "monitor"
```

In monitor mode every decision is computed and logged, but `block` and `challenge` become `log`, the
request is forwarded and no automatic ban is applied. Run real traffic through it: a few days, and at
least one full business cycle (month-end jobs, imports, admin tasks).

## 2. Find what would be blocked

In the console, filter events by action. For each event the detail view shows the rule ids, the
location (path, query, body, header, cookie), the evidence and the score. Offline:

```sh
denali inspect -c /etc/denali/denali.toml -X POST \
  -H 'Content-Type: application/json' -d '{"comment":"Select the best option -- or not"}' /api/comments
```

The JSON output lists `findings`, `score` and `would_block`.

Score model: each finding adds its score (a critical finding is 5); `waf.block_threshold` (5) blocks,
`waf.log_threshold` (1) logs. A request is blocked by one critical finding or by several weaker ones.

## 3. Fix, narrowest first

| Situation | Setting |
|---|---|
| One detection rule misfires on your traffic | `detect.disabled_rules = ["<rule id>"]` (applies everywhere) |
| Many rules misfire after raising paranoia | lower `detect.paranoia` (1 is the default and the least noisy) |
| A trusted internal client (monitoring, partner) | `[[rule]]` with `ips` and `action = "allow"`, or `access.allow` (skips **every** check) |
| A path that carries code or markup by design (CMS editor, API that accepts SQL) | `[[rule]]` with `paths` (and ideally `ips` / `methods`) and `action = "allow"` |
| Your own API clients trip the bot heuristics | `bot.allow_agents = ["my-client/"]`, or `bot.exempt_paths` for paths that must never be challenged |
| JSON/XHR endpoints get the challenge page | they are exempt by default under `/api/*`; add others to `bot.exempt_paths` |
| Legitimate bursts hit the rate limit | raise `bot.rate_rps` / `rate_burst`, or add a `[[bot.path_limits]]` entry; see [CGNAT](cgnat.md) |
| A health checker hits `404`s and gets banned as a scanner | allow its IP (`[[rule]] action = "allow"`), or raise `bot.scanner_min_errors` |

An `allow` rule skips the bot checks and the detection engine for matching requests. Keep allow rules
as narrow as possible: combine `paths` with `methods`, `ips` or `hosts`.

Example: a CMS editor posting HTML only from the office:

```toml
[[rule]]
id = "cms-editor-from-office"
description = "CMS editor saves HTML"
action = "allow"
methods = ["POST"]
paths = ["/admin/editor/save*"]
ips = ["198.51.100.0/24"]
```

To switch off one detection rule on one path (and host) instead of everywhere, or instead of allowing
the whole path, use `[[detect.exclusion]]` (see the [configuration reference](configuration.md#detectexclusion)):
every other check keeps running there.

From the console: open the event, choose **Create exception…**. The rule builder opens prefilled from
the event (host, path with ids turned into `*`, method, client IP, the triggering rule ids and where
they matched). Pick **Skip the rule on this path** (a detection exception) or **Allow matching
requests** (an allow rule that skips every check); the dry run shows, against the events in memory,
how many findings would be dropped and which requests would no longer be blocked. Exceptions made
this way are listed under **Rules & Policies → Detection exceptions** with their TOML. Findings of
custom rules and bot checks cannot be skipped per path: narrow or edit that rule instead.

New rules start with the **Log** action. When the chosen action would block or challenge requests
that were allowed (per the dry run), **Create rule** asks for a second click that states how many.

Changes apply with `systemctl reload denali`. Rules created in the console apply at once and are
stored in the console state file.

## 4. Switch to block

When monitor mode shows no false positives for a full cycle, set `waf.mode = "block"` (file or
console). Keep watching blocked events for the first days; a `block` that should not happen can be
turned into an exception in the console.

With many sites behind one Denali, switch host by host: `[waf.host_mode]` in the file
(`"shop.example.com" = "block"`, `*.example.com` wildcards allowed), `mode` on a `[[route]]`, or
**Settings → Protection → Mode per host**, which lists the hosts seen with their "would block" counts.
Switching to Block in the console asks for confirmation and names the hosts it reaches. A console
value wins over `denali.toml` and is marked "overrides denali.toml" with a **Reset to file** action,
so a file managed by Ansible or GitOps never drifts silently.

## Paranoia levels

`detect.paranoia` enables rules up to that level: `1` catches common attacks with the fewest false
positives (the published accuracy numbers are at level 1); `2` to `4` add broader patterns that also
match more benign input. Raise it one step at a time and repeat the monitor-mode cycle.
