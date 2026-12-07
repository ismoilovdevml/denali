# Security policy

Report vulnerabilities privately through GitHub:
**<https://github.com/ismoilovdevml/denali/security/advisories/new>**. Do not open a public issue
for a vulnerability. The full policy is in
[`SECURITY.md`](https://github.com/ismoilovdevml/denali/blob/main/SECURITY.md).

## Hardening checklist

- Keep the admin listener on `127.0.0.1` (default). If it must listen elsewhere, set
  `admin.token_file` (Denali refuses a non-loopback listener without a token) and restrict the port
  with a firewall or NetworkPolicy.
- Keep `admin.token`, `audit.key` and the cluster token in files readable only by root and the
  `denali` group; prefer `*_file` keys over inline values.
- Set `server.trusted_proxies` to exactly the proxies in front of Denali, see
  [Behind other proxies](reverse-proxies.md).
- Make the upstream unreachable except through Denali (bind it to `127.0.0.1`, firewall, or
  NetworkPolicy).
- Use an HMAC key for the audit chain and anchor the chain head externally
  ([Audit log verification](audit.md)).
- Verify release artifacts (`gh attestation verify`, `cosign verify`), see
  [Install and upgrade](install.md).
- Cluster: use TLS with `require_client_cert = true` across untrusted networks.
