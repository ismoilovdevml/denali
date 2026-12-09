# Command line: `denali ctl`

`denali ctl` manages a running Denali through its [admin API](api.md): status, mode, bans, rules,
events, exports and API tokens. It is part of the `denali` binary; there is nothing else to install.

```text
denali ctl login                         check a server and token, save them (0600)
denali ctl logout [--revoke]             forget them (and revoke the token on the server)
denali ctl status                        version, uptime, mode, traffic, who you are
denali ctl mode get | set block|monitor [--host H] | reset [--host H]
denali ctl bans list | add <ip> [--ttl 2h] [--reason ...] | rm <ip>
denali ctl rules list | show <id> | apply <file.toml> | dry-run <file.toml> | rm <id>
denali ctl overrides show
denali ctl reload
denali ctl events list [--since 15m] [--limit 50] [--action block] [--ip 203.0.113.*]
denali ctl events tail [--action ...] [--ip ...] [--count N]
denali ctl audit export --format json|csv|xlsx|pdf -o FILE [--source memory|audit] [--since 7d] [--period 24h]
denali ctl report [--period 1h|24h|7d|30d]
denali ctl sinks
denali ctl sessions list
denali ctl tokens create --name NAME [--role viewer|operator|admin] [--expires-days N] | list | revoke <id>
```

Every command takes `--json` to print the server's raw JSON instead of a table.

## Connecting

```sh
denali ctl login --server https://waf-admin.example.com     # asks for the token (not echoed)
denali ctl status
```

`login` checks the token against `GET /api/session` and writes `~/.config/denali/ctl.toml`
(`$XDG_CONFIG_HOME/denali/ctl.toml` if set) with mode 0600. Without `login`, pass the connection on
each call or through the environment:

| Setting | Flag | Environment | Saved by `login` |
|---|---|---|---|
| Server | `--server URL` | `DENALI_SERVER` | yes |
| Token | `--token T`, `--token-file F` | `DENALI_TOKEN`, `DENALI_TOKEN_FILE` | yes |
| CA bundle | `--ca-file F` | `DENALI_CA_FILE` | yes |
| ctl.toml location | `--config F` | `DENALI_CTL_CONFIG` | |

Flags win over the environment, which wins over `ctl.toml`. The saved token is only used for the
saved server: pointing `--server` elsewhere never sends it there.

**TLS is always verified.** There is no `--insecure`: for a private CA pass `--ca-file`. Plain
`http://` is accepted only for loopback addresses (`http://127.0.0.1:9090`, `http://localhost:9090`),
so a token never crosses a network in clear text. When the admin API has no sign-in method at all
(loopback only), `ctl` works without a token and fetches the CSRF value itself.

`--token` puts the token on the command line, where other local users can see it in `ps`; prefer
`DENALI_TOKEN`, `--token-file` or `login`.

## Getting a token

Create one in the console (**Settings → API tokens**), or on the server with the break-glass token:

```sh
DENALI_SERVER=http://127.0.0.1:9090 DENALI_TOKEN_FILE=/etc/denali/admin.token \
  denali ctl tokens create --name ci-deploy --role operator --expires-days 30 > ci.token
```

The token is printed once, alone on stdout (details go to stderr), so it can be captured into a file
or a secret store. A token cannot create other tokens.

## Examples

```console
$ denali ctl status
server:    https://waf-admin.example.com
version:   0.2.0 (up 3d 4h)
mode:      block
signed in: alice via corp-sso (operator, token 3f9a0c1b7d2e)
requests:  1,204,551 total, 3,190 blocked (0.26%), 412 challenged, 77 logged
bans:      4 active
cluster:   node edge-1, 3 live node(s)

$ denali ctl mode set block --host app.example.com
mode: monitor
  app.example.com: block (console)
  *.int.example.com: monitor (denali.toml)

$ denali ctl mode reset --host app.example.com    # back to denali.toml / the global mode

$ denali ctl bans add 203.0.113.7 --ttl 6h --reason "credential stuffing"
banned 203.0.113.7 (6h 0m)

$ denali ctl events tail --action block
following live events from https://waf-admin.example.com (Ctrl-C to stop)
2026-12-08 14:03:11Z  block     198.51.100.23   GET /search?q=1' or 1=1--  score=9 sqli (sqli-tautology)
```

Rules use the same TOML as `denali.toml`. A file may hold `[[rule]]` tables or a single rule:

```toml
# block-old-admin.toml
[[rule]]
id = "block-old-admin"
action = "block"
paths = ["/wp-admin*"]
```

```sh
denali ctl rules dry-run block-old-admin.toml   # how many recent requests it would hit
denali ctl rules apply block-old-admin.toml     # create, or replace a console rule with the same id
```

`audit export` writes events as JSON or CSV (`--source audit` reads the on-disk audit log, rotated
files included) and the security report as XLSX or PDF; files are created with mode 0600.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | error (connection, server error, bad input); the server's message is printed |
| 2 | wrong arguments |
| 3 | not signed in, not allowed for your role, or too many failed attempts (401, 403, 429) |

## What each command needs

`status`, `mode get`, `bans list`, `rules list|show`, `overrides show`, `events`, `sinks` and `tokens`
work for every role; `bans add|rm`, `mode set|reset`, `rules apply|dry-run|rm`, `audit export` and `report`
need operator; `reload` and `sessions list` need admin. See the [role matrix](api.md#role-matrix).
