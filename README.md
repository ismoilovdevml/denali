# Denali

**A fast, lightweight, self-hosted web application firewall in Rust, built for the era of AI-driven attacks.**

One static binary in front of your app: semantic attack detection, AI crawler and agent defense
(JA4 TLS fingerprints, proof-of-work challenge, honeypot paths, scanner behaviour), a live dashboard,
and a tamper-evident audit log.

> Status: early development (v0.1). The proxy core, custom rules and access lists work today;
> detection engine, bot defense and dashboard are landing now.

## Quick start

```sh
cargo build --release
cat > denali.toml <<'TOML'
[server]
listen = "0.0.0.0:8080"
upstream = "http://127.0.0.1:3000"

[waf]
mode = "block"          # or "monitor"
TOML
./target/release/denali run -c denali.toml
```

Test a payload offline: `denali inspect "/search?q=1' or 1=1--"`

## Licence

Apache-2.0
