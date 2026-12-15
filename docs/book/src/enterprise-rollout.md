# Rolling out at a bank or an enterprise

This page is a plan for putting Denali in front of production applications that cannot afford a
false block: internet banking, payment pages, mobile APIs, partner gateways. It assumes the
applications already run behind a load balancer or a reverse proxy.

## The plan

| Week | What | Done when |
|---|---|---|
| 1 | Install on one node per site, `mode = "monitor"`, real traffic through it | Events arrive, the Health page is green, the audit log verifies |
| 1–2 | Teach it your own traffic: service clients, trusted networks, body overrides, exceptions | The Readiness view shows no rule that mostly hits your own clients |
| 2–3 | Block mode host by host, starting with the least critical | A day of block mode on each host with no complaint |
| 3–4 | API protection: `[[jwt]]`, `[bola]`, `[[ato.endpoint]]` in log mode, then block | Refusals on the Health page are only the expected ones |
| 4+ | Second node, `[cluster]`, SIEM sinks, alerts, signed rule bundles | Failover tested; alerts reach the SOC |

Monitor mode records what block mode would have stopped (`monitored` events) without stopping it.
Nothing about the request path changes when a host switches to block mode.

## A starting configuration

```toml
[server]
listen = "0.0.0.0:8080"
upstream = ["http://10.10.1.11:8080", "http://10.10.1.12:8080"]
health_path = "/healthz"            # a cheap 200 page: dead targets leave the rotation at once
max_connections = 20000
max_connections_per_ip = 256
# API callers get JSON errors instead of the HTML block page.
api_path_prefixes = ["/api/", "/mobile/", "/v1/"]
# The balancer in front speaks the PROXY protocol (HAProxy send-proxy, AWS NLB):
# proxy_protocol = true
# trusted_proxies = ["10.10.0.0/24"]
# Internal backends signed by the bank's own CA, with a client certificate:
# upstream_ca_file = "/etc/denali/internal-ca.pem"
# upstream_client_cert = "/etc/denali/denali-client.pem"
# upstream_client_key = "/etc/denali/denali-client.key"

# Signed documents (E-IMZO, PKCS#7) are large: inspect them whole on the signing endpoints.
[[server.body_override]]
paths = ["/eimzo/*", "/api/documents/sign"]
inspect_body_bytes = 4194304

[waf]
mode = "monitor"

[detect]
paranoia = 1
packs = ["java", "dotnet", "web", "devops"]   # what runs behind you; see Managed rule packs

[[route]]
hosts = ["portal.bank.uz"]
upstream = "http://10.10.2.20:8080"
packs = ["sharepoint", "dotnet", "web"]

[bot]
# Behind carrier NAT many customers share an address: ban the script, not the address.
ban_scope = "ip_ja4"
trusted_networks = ["10.0.0.0/8"]

[[bot.service_clients]]
name = "core banking"
networks = ["10.20.0.0/16"]

[audit]
path = "/var/log/denali/audit.jsonl"
hmac_key_file = "/etc/denali/audit.key"

[audit.index]
enabled = true

[dlp]
enabled = true
cards = "log"
private_keys = "log"
secrets = "log"
errors = "log"

[[ato.endpoint]]
name = "login"
paths = ["/api/auth/login"]
user_fields = ["username", "phone"]

[admin]
listen = "127.0.0.1:9090"
```

Read it with `denali check -c denali.toml` before the first start, and with
`denali doctor -c denali.toml` on the host itself.

## Things banks ask

**Card numbers in logs.** Card numbers (13–19 digits, a card-network prefix, a valid Luhn
check) are masked as `[CARD ****1234]` in every audit record and log line, even with redaction off.
Fields named `cvv`, `cvc`, `pin`, `otp`, `pan`, `pinfl`, `passport` and the like are redacted
whole. `[dlp]` does the same for upstream answers.

**Tamper evidence.** The audit log is a hash chain. With `hmac_key_file` the chain needs the key,
so whoever can write the log cannot rewrite it unnoticed. `denali verify-audit` checks it. Keep the
key outside the log host's backups.

**Who did what in the console.** Every console and API change is an audit record with the user.
Sign-in goes through OIDC or LDAP, with roles per host. Give the SOC the `viewer` role and the
WAF team `operator`. Keep `admin` for two people.

**Keeping the console internal.** `[admin] listen` on loopback or a management VLAN only. Reach it
over SSH or a bastion. Denali never serves the console on the proxy port.

**New CVEs between releases.** Managed packs carry virtual patches for exploited CVEs. A new one
can arrive as a signed rule bundle the same day. The bundle is signed by a key the bank trusts and
imported in the console on air-gapped sites. See [Signed rule bundles](bundles.md).

**Data leaving the country.** Denali sends nothing anywhere unless configured to:
- GeoIP databases are files on disk;
- threat feeds, SIEM sinks and alerts are opt-in;
- `doctor --check-update` is the only call that reaches GitHub.

## Before switching a host to block mode

- The Readiness view for the host says *ready*. Every rule it lists has been looked at, and
  either it is a real attack or it got an exception (*Skip on a host…* in the catalog).
- `service_clients` cover every internal system that calls the host: core banking, monitoring,
  partner gateways.
- The block page names the bank and a support contact (Settings, *Block pages*), and the
  reference on it finds the event in the console.
- Someone on call knows the way back. Settings, *Protection*, monitor mode for that host takes
  one click; no reload or restart is needed.
