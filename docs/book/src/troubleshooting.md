# Troubleshooting: `denali check` and `denali doctor`

Two commands answer "is this installation going to work, and is it safe?" before users find out.

| Command | What it does | Network | Changes anything |
|---|---|---|---|
| `denali check -c FILE` | the config, every file it references, risky settings | none | no |
| `denali doctor -c FILE` | everything `check` does, plus live checks on this host | yes (read-only probes) | no |

Both accept:

- `--json`: machine output (`findings` is a list of `{level, code, section, message, hint}`; `level` is
  `ok`, `info`, `warn` or `error`).
- `--strict`: warnings fail the run.

Exit codes: `0` no errors (warnings allowed), `1` warnings with `--strict`, `2` errors (`denali run`
would refuse to start, or something is broken).

`doctor` also takes `--timeout SECS` (per network step, default 3; checks run concurrently, so the whole
run stays within a few multiples of it), `--tail N` (audit records to verify, default 1000),
`--send-test-event` (deliver one record to every audit sink) and `--check-update` (ask GitHub for the
latest release). Without those two flags `doctor` sends nothing to sinks and makes no call to the
internet beyond the endpoints in your config. It reads the admin API token from `DENALI_TOKEN`, else
from the config.

```sh
denali check -c /etc/denali/denali.toml            # in CI, before every reload
sudo denali doctor -c /etc/denali/denali.toml      # on the host; root sees port owners and key files
denali check -c denali.toml --json --strict | jq '.findings[] | select(.level != "ok")'
```

Run `doctor` as root (or as the service user) on the host itself: it checks whether the **service user**
from the systemd unit (`User=`, default `denali`) can read the files and write the paths, and whether
the unit's sandbox (`ProtectSystem=strict`, `ReadWritePaths=`, `ProtectHome=`) allows it. Binding a port
to test it is the only side effect; the socket is closed at once.

`denali run` logs unknown keys as warnings at start-up; loading stays lenient so an old config keeps
working after an upgrade.

## Codes

### Config file

| Code | Level | Meaning | Fix |
|---|---|---|---|
| `config-read` | error | the file cannot be read | check the `-c` path and permissions |
| `config-parse` | error | TOML syntax or a wrong value type; typos inside `[auth]` (strict section) land here with a suggestion | fix the TOML at the position shown |
| `config-invalid` | error | parsed, but `denali run` rejects it (bad upstream URL, cluster without token, ...) | fix the setting named in the message |
| `rules-invalid` | error | a `[[rule]]` or `[access]` entry does not compile | fix the regex / CIDR named in the message |
| `config-valid` | ok | parsed and validated | - |
| `unknown-key` | warn | a key no setting reads (`server.upstrem`), with "did you mean" | fix the spelling or remove it |
| `config-perms` | warn | the config is world-writable, or world-readable while it holds inline secrets | `chmod 640`, or move secrets to `*_file` settings |

### Files and paths

| Code | Level | Meaning | Fix |
|---|---|---|---|
| `file-missing` | error (warn for `bot.ja4_db`) | a referenced file does not exist | create it or fix the path |
| `file-unreadable` | error | it exists but this user cannot read it | `chgrp denali FILE && chmod 640 FILE` |
| `secret-file-perms` | warn | a token, key or password file is world-readable, or writable by group/others | `chmod 640` (root:denali) or `600` owned by the service user |
| `service-cannot-read` | warn | the service user cannot read the file (permission bits, a directory it cannot enter, or `ProtectHome=`) | fix ownership, or move it to `/etc/denali` |
| `path-writable` | ok | Denali can create/append the file (audit log, state files) | - |
| `path-not-writable` | error | the service user cannot write there | `install -d -o denali -g denali DIR` |
| `systemd-read-only` | error | the unit's `ProtectSystem=` makes the directory read-only for the service | move it under `/var/lib/denali` or add `ReadWritePaths=` |

Group-readable secret files are expected: the installer creates them `640 root:denali` so the service
reads them through its group.

### Listeners and TLS

| Code | Level | Meaning | Fix |
|---|---|---|---|
| `listen-invalid` | error | a `listen` value is not `host:port` | e.g. `"0.0.0.0:8080"` |
| `listen-conflict` | error | two listeners share a port | one port per listener |
| `tls-cert` | ok | certificate subject / SANs and days until expiry | - |
| `tls-cert-expired` | error | the certificate (or a chain certificate) has expired | renew, then `systemctl reload denali` |
| `tls-cert-expiring` | warn | it expires in less than 21 days | renew now |
| `tls-cert-not-yet-valid` | error | valid only from a future date | check the clock and the certificate |
| `tls-cert-invalid` | error | no PEM certificate in the file | use the PEM certificate (+ chain) |
| `tls-key` | ok | the key matches the certificate | - |
| `tls-key-mismatch` | error | the key belongs to another certificate | use the matching key (`privkey.pem` next to `fullchain.pem`) |
| `tls-key-invalid` | error | no usable PEM private key | PKCS#8, PKCS#1 or SEC1 PEM; RSA, ECDSA or Ed25519 |
| `tls-sni-mismatch` | warn | a `hosts` entry of `[[tls.cert]]` is not covered by its certificate | fix `hosts` or the certificate |
| `ca-file` | ok | CA bundle readable, certificate count | - |
| `ca-invalid` | error | a `ca_file` / `tls_ca` has no PEM certificates | point it at a PEM bundle |
| `ca-expired` | warn | the bundle holds expired CA certificates | refresh the bundle |

### Admin API

| Code | Level | Meaning | Fix |
|---|---|---|---|
| `admin-exposed-no-auth` | error | `admin.listen` is not loopback and no sign-in method exists; `denali run` refuses to start | set `admin.token_file` or `[auth]`, or listen on 127.0.0.1 |
| `admin-public` | info | the admin API listens beyond loopback (with sign-in) | prefer loopback + SSH tunnel / VPN, or firewall it |
| `admin-open-local` | info | loopback without sign-in: every local user is admin | set `admin.token_file` |
| `admin-auth` | ok | sign-in required | - |
| `admin-token-short` | warn | the admin token is shorter than 16 characters | use 32 random bytes |
| `admin-token-unused` | info | `admin.token` set but `auth.break_glass = false` | remove one of them |
| `metrics-public` | warn | `/metrics` without auth on a non-loopback listener | `metrics_public = false` or firewall |
| `admin-disabled` | info | admin API and console are off | - |

### Detection and traffic

| Code | Level | Meaning | Fix |
|---|---|---|---|
| `mode-monitor` | warn | `waf.mode = "monitor"`: nothing is blocked | switch to `"block"` after tuning |
| `waf-mode` | ok | mode block, thresholds | - |
| `threshold-zero` | error | `block_threshold = 0` blocks every request | default 5 |
| `log-threshold-high` | warn | `log_threshold` above `block_threshold` | `log_threshold <= block_threshold` |
| `inspect-body-large` | warn | `inspect_body_bytes` > 16 MiB: memory per request | 1-8 MiB |
| `inspect-body-small` | warn | `inspect_body_bytes` < 8 KiB: payloads after it are not inspected | at least 64 KiB |
| `uninspected-allow` | warn | `uninspected_body = "allow"`: padding a body hides an attack | `"block"` |
| `uninspected-log` | info | `uninspected_body = "log"` | `"block"` once tuned |
| `overload-allow` | warn | `inspect_overload = "allow"`: a flood makes bodies pass uninspected | `"block"` |
| `trusted-proxies-any` | warn | `trusted_proxies` contains `0.0.0.0/0` or `::/0`: any client picks its IP | list only your proxies |
| `trusted-proxies-empty` | warn / info | a proxy seems to be in front (loopback listener; or no TLS) but no proxy is trusted: all clients share one IP for bans and limits | set `server.trusted_proxies` (see [reverse proxies](reverse-proxies.md)) |
| `health-check-off` | info | several upstream targets, no `health_path` | `health_path = "/healthz"` |
| `pow-difficulty` | warn | challenge difficulty < 12 bits (trivial) or > 24 (slow for people); max below base or > 26 | 16-22 bits |
| `challenge-secret-short` | warn | `bot.challenge_secret` < 32 characters | `openssl rand -hex 32` |

### Audit, GeoIP, cluster, sign-in

| Code | Level | Meaning | Fix |
|---|---|---|---|
| `audit-off` | warn | no on-disk audit log | set `audit.path` |
| `audit-no-hmac` | info | the chain has no HMAC key | set `audit.hmac_key_file` |
| `audit-key-short` | error | the HMAC key is under 16 bytes | 32 random bytes |
| `sink-invalid` | error | a sink lacks `url` / `address` / Splunk token | complete the sink |
| `sink-plaintext` | warn (Splunk) / info | records (and the HEC token) over plain HTTP or syslog without TLS | `https://` or `protocol = "tls"` |
| `geoip-db` | ok | database type and build date | - |
| `geoip-invalid` | error | not a MaxMind-format database | download it again |
| `geoip-stale` | warn | built more than 45 days ago | refresh monthly (`denali-geoip.timer`) |
| `geoip-needed` | warn | rules use `countries` / `asns` without the matching database | set `geoip.country_db` / `asn_db` |
| `cluster-token-short` | warn | cluster token < 16 characters | 32 random bytes, same on every node |
| `cluster-tls-incomplete` | error | only one of `tls_cert` / `tls_key` | set both |
| `cluster-plaintext` | warn | `http://` peers off loopback | `https://` peers |
| `cluster-insecure` | warn | `insecure_skip_verify = true` | set `tls_ca` |
| `cluster-no-mtls` | warn | no mutual TLS: the token alone admits a node | `listen`, `tls_*`, `require_client_cert = true` |
| `cluster-mtls` | ok | peers use mutual TLS | - |

`bot.challenge_secret` missing on a cluster, and differing per node, make visitors loop on the challenge;
`check` reports the missing case as `config-invalid`. Whether all nodes use the same value cannot be
seen from one node: compare the files.

### Live checks (`doctor` only)

| Code | Level | Meaning | Fix |
|---|---|---|---|
| `port-free` | ok | the listener address can be bound | - |
| `port-denali` | ok | the port is held by a running process named `denali` | - |
| `port-in-use` | error (info if a Denali admin API answers) | another process holds it (pid and name shown when visible) | stop it or change the port |
| `port-privileged` | warn | port < 1024 without `CAP_NET_BIND_SERVICE` for this user | the systemd unit grants it |
| `port-unavailable` | error | the address is not on this host | use an assigned address or `0.0.0.0` |
| `upstream-reachable` | ok | DNS, TCP connect (and TLS, `health_path` GET) with latencies | - |
| `upstream-dns` | error | the upstream host does not resolve | fix the name / resolver |
| `upstream-unreachable` | error | TCP connect fails or times out | start the app, fix the address or firewall |
| `upstream-tls` | error | TLS handshake or certificate verification fails | valid certificate for the host name |
| `upstream-cert-expiring` | warn | the upstream certificate expires within 21 days | renew it |
| `upstream-health` | warn | `GET health_path` fails or answers >= 400 | fix the app or `health_path` |
| `upstream-invalid` | error | the upstream URL cannot be parsed | fix it |
| `oidc-discovery` | ok / error | `{issuer}/.well-known/openid-configuration` fetched and matches `issuer` | fix `issuer`, DNS, proxy |
| `oidc-jwks` | ok / error | the JWKS has keys | check the realm / tenant |
| `ldap-reachable` / `ldap-unreachable` | ok / error | connect (+ StartTLS) and bind (service account if configured, else anonymous) | URL, `ca_file`, service account |
| `sink-reachable` / `sink-unreachable` | ok / error | DNS + TCP (+ TLS) to the collector | address, firewall |
| `sink-tls` | error | TLS to the collector fails | `ca_file`, `server_name` |
| `sink-udp` | info | syslog over UDP: delivery cannot be confirmed | `tcp` / `tls` |
| `sink-test-event` | ok / error | `--send-test-event`: one admin record delivered | credentials, collector logs |
| `cluster-peer` | ok / error | each static peer: TCP and verified TLS | peer running, firewall, `tls_ca` |
| `audit-chain-tail` | ok / info | the last N records chain correctly (HMACs recomputed when the key is readable) | - |
| `audit-chain-broken` | error | a record in the tail was edited, removed or reordered | `denali verify-audit FILE`, investigate |
| `audit-disk` / `audit-disk-low` | ok / warn / error | free space on the audit volume (error < 100 MiB; warn < 1 GiB, < 5 %, or less than the rotated log can take) | free space or move the log |
| `systemd-active` | ok | `denali.service` is active | - |
| `systemd-inactive` | warn | the unit exists but is not active | `journalctl -u denali` |
| `systemd-restarts` | warn | systemd restarted the service (crashes, failed starts) | `journalctl -u denali -n 100` |
| `systemd-none` | info | no unit / no systemctl | - |
| `clock-ntp` / `clock-unsynced` / `clock-unknown` | ok / warn / info | NTP sync from `timedatectl`; OIDC token times, certificates and cluster stamps depend on the clock | `timedatectl set-ntp true` |
| `instance` | ok | the running instance: version, mode, uptime (admin API) | - |
| `instance-version` | warn | the running process is an older/other version than this binary | `systemctl restart denali` |
| `instance-mode` | info | running mode differs from the config (console override or not reloaded) | check Overrides / reload |
| `instance-metrics` / `instance-errors` | ok / warn | audit write errors, drops, sink failures since start | disk space, collectors |
| `instance-auth` | info | the admin API wants a token | `export DENALI_TOKEN=...` |
| `instance-down` | info | no admin API answers | start the service if it should run |
| `instance-api` | warn | the admin API answered with an error | `journalctl -u denali` |
| `update` / `update-available` / `update-check-failed` | ok / info / info | `--check-update` against the latest GitHub release | read `docs/releases`, re-run the installer |
| `check-timeout` | warn | a check did not finish in its time budget | raise `--timeout`, check the endpoint |
