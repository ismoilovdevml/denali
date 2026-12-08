//! Static checks (`denali check`): the config file, every file it references, and settings that
//! are valid but risky. No network, nothing written.

use super::files::{FileKind, Host, check_file, check_writable};
use super::{Level, Report, keys, x509};
use crate::config::{Config, OverloadPolicy, UninspectedPolicy};
use crate::core::Mode;
use std::net::SocketAddr;
use std::path::Path;

/// Days before expiry at which a certificate is reported.
pub const CERT_WARN_DAYS: i64 = 21;
/// GeoIP databases older than this are reported (DB-IP Lite and GeoLite2 are monthly).
pub const GEOIP_STALE_DAYS: i64 = 45;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Run every static check. Returns the parsed config when it parsed (even if it failed
/// validation) so the live checks can use it.
pub fn run(path: &Path, host: &Host, r: &mut Report) -> Option<Config> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            r.error(
                "config-read",
                "config",
                format!("{}: {e}", path.display()),
                "check the path given with -c and that this user can read it",
            );
            return None;
        }
    };
    let unknown = keys::unknown_keys(&text);
    let cfg: Config = match toml::from_str::<Config>(&text) {
        Ok(c) => c,
        Err(e) => {
            let msg = keys::explain_auth_error(&text).unwrap_or_else(|| {
                let m = e.to_string().trim().to_string();
                match keys::suggestion_for_serde_error(&m) {
                    Some(s) => format!("{m} (did you mean `{s}`?)"),
                    None => m,
                }
            });
            r.error(
                "config-parse",
                "config",
                msg,
                "fix the TOML at the position shown; denali.example.toml lists every setting",
            );
            report_unknown(r, unknown);
            return None;
        }
    };
    let valid = match Config::parse(&text) {
        Err(e) => {
            r.error(
                "config-invalid",
                "config",
                e.to_string(),
                "denali run refuses this config; fix the setting named in the message",
            );
            false
        }
        Ok(_) => match crate::cluster::validate(&cfg)
            .and_then(|_| cfg.auth.validate())
            .and_then(|_| cfg.log.validate())
            .and_then(|_| {
                cfg.log
                    .format_with(std::env::var(crate::logging::FORMAT_ENV).ok().as_deref())
                    .map(|_| ())
            }) {
            Err(e) => {
                r.error(
                    "config-invalid",
                    "config",
                    e.to_string(),
                    "denali run refuses this config; fix the setting named in the message",
                );
                false
            }
            Ok(_) => match crate::rules::RuleSet::compile(&cfg.rules, &cfg.access) {
                Err(e) => {
                    r.error(
                        "rules-invalid",
                        "rule",
                        e.to_string(),
                        "fix the [[rule]] or [access] entry named in the message",
                    );
                    false
                }
                Ok(_) => true,
            },
        },
    };
    if valid {
        let targets: usize = cfg.server.upstream.iter().count()
            + cfg
                .routes
                .iter()
                .map(|r| r.upstream.iter().count())
                .sum::<usize>();
        r.ok(
            "config-valid",
            "config",
            format!(
                "{} parsed and validated: {targets} upstream target(s), {} route(s), {} custom rule(s)",
                path.display(),
                cfg.routes.len(),
                cfg.rules.len()
            ),
        );
    }
    report_unknown(r, unknown);
    config_perms(r, path, &cfg);
    listeners(r, &cfg);
    tls(r, host, &cfg);
    admin(r, host, &cfg);
    waf(r, &cfg);
    server(r, &cfg);
    audit(r, host, &cfg);
    geoip(r, host, &cfg);
    bot(r, host, &cfg);
    cluster(r, host, &cfg);
    auth(r, host, &cfg);
    Some(cfg)
}

fn report_unknown(r: &mut Report, unknown: Vec<keys::UnknownKey>) {
    for k in unknown {
        let section = if k.section.is_empty() {
            "config"
        } else {
            &k.section
        };
        r.warn(
            "unknown-key",
            section,
            k.message(),
            "fix the spelling or remove the key; denali.example.toml lists every setting",
        );
    }
}

fn non_empty(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// Secrets written into the config file itself.
fn inline_secrets(cfg: &Config) -> Vec<&'static str> {
    let mut v = Vec::new();
    if non_empty(&cfg.admin.token).is_some() && cfg.admin.token_file.is_none() {
        v.push("admin.token");
    }
    if non_empty(&cfg.cluster.token).is_some() && cfg.cluster.token_file.is_none() {
        v.push("cluster.token");
    }
    if non_empty(&cfg.audit.hmac_key).is_some() && cfg.audit.hmac_key_file.is_none() {
        v.push("audit.hmac_key");
    }
    if !cfg.bot.challenge_secret.trim().is_empty() {
        v.push("bot.challenge_secret");
    }
    if cfg
        .audit
        .sinks
        .iter()
        .any(|s| non_empty(&s.token).is_some() || non_empty(&s.hmac_secret).is_some())
    {
        v.push("audit.sink token/hmac_secret");
    }
    if cfg.auth.oidc.iter().any(|o| o.client_secret.is_some()) {
        v.push("auth.oidc client_secret");
    }
    if cfg.auth.ldap.iter().any(|l| l.bind_password.is_some()) {
        v.push("auth.ldap bind_password");
    }
    v
}

fn config_perms(r: &mut Report, path: &Path, cfg: &Config) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = std::fs::metadata(path) else {
            return;
        };
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o002 != 0 {
            r.warn(
                "config-perms",
                "config",
                format!(
                    "{} is world-writable (mode {mode:04o}): any local user can change the firewall",
                    path.display()
                ),
                "chmod 640 the config (owner root, group denali)",
            );
        }
        let secrets = inline_secrets(cfg);
        if mode & 0o004 != 0 && !secrets.is_empty() {
            r.warn(
                "config-perms",
                "config",
                format!(
                    "{} is world-readable (mode {mode:04o}) and contains secrets: {}",
                    path.display(),
                    secrets.join(", ")
                ),
                "chmod 640 the config, or move the secrets to *_file settings",
            );
        }
    }
    #[cfg(not(unix))]
    let _ = (r, path, cfg);
}

/// "0.0.0.0:8080" -> socket address; None for host names.
fn sock(addr: &str) -> Option<SocketAddr> {
    addr.trim().parse().ok()
}

fn listen_list(cfg: &Config) -> Vec<(&'static str, &'static str, String)> {
    let mut v = Vec::new();
    if let Some(l) = non_empty(&cfg.server.listen) {
        v.push(("server", "server.listen", l.to_string()));
    }
    if let Some(t) = &cfg.tls {
        v.push(("tls", "tls.listen", t.listen.clone()));
    }
    if cfg.admin.enabled {
        v.push(("admin", "admin.listen", cfg.admin.listen.clone()));
    }
    if cfg.cluster.enabled()
        && let Some(l) = non_empty(&cfg.cluster.listen)
    {
        v.push(("cluster", "cluster.listen", l.to_string()));
    }
    v
}

/// Listeners Denali opens (section, setting, address); used by the live port check too.
pub fn listeners_of(cfg: &Config) -> Vec<(&'static str, &'static str, String)> {
    listen_list(cfg)
}

fn listeners(r: &mut Report, cfg: &Config) {
    let list = listen_list(cfg);
    let mut parsed: Vec<(&str, SocketAddr)> = Vec::new();
    for (section, what, addr) in &list {
        match sock(addr) {
            Some(a) => parsed.push((what, a)),
            None => {
                let port_ok = addr
                    .rsplit_once(':')
                    .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
                if !port_ok {
                    r.error(
                        "listen-invalid",
                        section,
                        format!("{what} = {addr:?} is not host:port"),
                        "use an address like \"0.0.0.0:8080\" or \"127.0.0.1:9090\"",
                    );
                }
            }
        }
    }
    for (i, (wa, a)) in parsed.iter().enumerate() {
        for (wb, b) in &parsed[i + 1..] {
            let overlap = a.port() == b.port()
                && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified());
            if overlap {
                r.error(
                    "listen-conflict",
                    "server",
                    format!("{wa} ({a}) and {wb} ({b}) use the same port"),
                    "give every listener its own port",
                );
            }
        }
    }
}

/// Certificate + key pair: readable, parseable, not expired, key matches, hosts covered.
pub fn check_cert_pair(
    r: &mut Report,
    host: &Host,
    section: &str,
    cert_path: &str,
    key_path: &str,
    hosts: &[String],
    now: i64,
) {
    let cert = check_file(
        r,
        host,
        section,
        "certificate",
        cert_path,
        FileKind::Plain,
        Level::Error,
    );
    let key = check_file(
        r,
        host,
        section,
        "private key",
        key_path,
        FileKind::Secret,
        Level::Error,
    );
    let Some(cert) = cert else { return };
    let certs = match x509::pem_certs(&cert) {
        Ok(c) if !c.is_empty() => c,
        Ok(_) => {
            r.error(
                "tls-cert-invalid",
                section,
                format!("{cert_path}: no PEM certificate in the file"),
                "the file must hold the certificate (and chain) in PEM format",
            );
            return;
        }
        Err(e) => {
            r.error(
                "tls-cert-invalid",
                section,
                format!("{cert_path}: {e}"),
                "the file must hold the certificate (and chain) in PEM format",
            );
            return;
        }
    };
    let mut leaf_info = None;
    for (i, (_, info)) in certs.iter().enumerate() {
        let what = if i == 0 {
            format!("certificate {cert_path}")
        } else {
            format!("chain certificate #{i} in {cert_path}")
        };
        let Some(info) = info else {
            r.info(
                "tls-cert-invalid",
                section,
                format!("{what}: could not decode the validity dates"),
                None,
            );
            continue;
        };
        cert_dates(r, section, &what, info, now, i == 0);
        if i == 0 {
            leaf_info = Some(info.clone());
        }
    }
    if let Some(info) = &leaf_info {
        for h in hosts {
            if !info.covers(h) {
                r.warn(
                    "tls-sni-mismatch",
                    section,
                    format!(
                        "{cert_path} does not cover host {h:?} ({})",
                        info.describe()
                    ),
                    "fix hosts = [...] for this entry or use a certificate that includes the name",
                );
            }
        }
    }
    let Some(key) = key else { return };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let key = match PrivateKeyDer::from_pem_slice(&key) {
        Ok(k) => k,
        Err(e) => {
            r.error(
                "tls-key-invalid",
                section,
                format!("{key_path}: no usable private key ({e})"),
                "the file must hold the PEM private key (PKCS#8, PKCS#1 or SEC1)",
            );
            return;
        }
    };
    let chain: Vec<CertificateDer<'static>> = certs
        .iter()
        .map(|(der, _)| CertificateDer::from(der.clone()))
        .collect();
    #[allow(deprecated)]
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| std::sync::Arc::new(rustls::crypto::ring::default_provider()));
    match rustls::sign::CertifiedKey::from_der(chain, key, &provider) {
        Ok(_) => r.ok(
            "tls-key",
            section,
            format!("{key_path} matches the certificate"),
        ),
        Err(rustls::Error::InconsistentKeys(_)) => r.error(
            "tls-key-mismatch",
            section,
            format!("{key_path} does not belong to {cert_path}"),
            "use the key the certificate was issued for (certbot: privkey.pem next to fullchain.pem)",
        ),
        Err(e) => r.error(
            "tls-key-invalid",
            section,
            format!("{key_path}: {e}"),
            "use an RSA, ECDSA P-256/P-384 or Ed25519 key in PEM format",
        ),
    }
}

/// Expiry / not-yet-valid for one certificate. `leaf` adds the "who is it for" summary.
pub fn cert_dates(
    r: &mut Report,
    section: &str,
    what: &str,
    info: &x509::CertInfo,
    now: i64,
    leaf: bool,
) {
    let days = info.days_left(now);
    let until = x509::date(info.not_after);
    if info.not_after <= now {
        r.error(
            "tls-cert-expired",
            section,
            format!("{what} expired on {until} ({})", info.describe()),
            "renew the certificate, then systemctl reload denali",
        );
    } else if info.not_before > now {
        r.error(
            "tls-cert-not-yet-valid",
            section,
            format!("{what} is valid only from {}", x509::date(info.not_before)),
            "check the system clock and the certificate dates",
        );
    } else if days < CERT_WARN_DAYS {
        r.warn(
            "tls-cert-expiring",
            section,
            format!(
                "{what} expires on {until}, in {days} day(s) ({})",
                info.describe()
            ),
            "renew it now (certbot renew), then systemctl reload denali",
        );
    } else if leaf {
        r.ok(
            "tls-cert",
            section,
            format!("{what}: {}; expires {until} ({days} days)", info.describe()),
        );
    }
}

/// A CA bundle: readable, has certificates, none expired.
pub fn check_ca(r: &mut Report, host: &Host, section: &str, what: &str, path: &str, now: i64) {
    let Some(pem) = check_file(r, host, section, what, path, FileKind::Plain, Level::Error) else {
        return;
    };
    match x509::pem_certs(&pem) {
        Ok(c) if !c.is_empty() => {
            let expired: Vec<String> = c
                .iter()
                .filter_map(|(_, i)| i.as_ref())
                .filter(|i| i.not_after <= now)
                .map(|i| i.subject_cn.clone().unwrap_or_else(|| "(no CN)".into()))
                .collect();
            if expired.is_empty() {
                r.ok(
                    "ca-file",
                    section,
                    format!("{what} {path}: {} certificate(s)", c.len()),
                );
            } else {
                r.warn(
                    "ca-expired",
                    section,
                    format!(
                        "{what} {path}: expired CA certificate(s): {}",
                        expired.join(", ")
                    ),
                    "replace the bundle with the current CA certificates",
                );
            }
        }
        Ok(_) => r.error(
            "ca-invalid",
            section,
            format!("{what} {path}: no PEM certificate in the file"),
            "point it at a PEM bundle (-----BEGIN CERTIFICATE-----)",
        ),
        Err(e) => r.error(
            "ca-invalid",
            section,
            format!("{what} {path}: {e}"),
            "point it at a PEM bundle (-----BEGIN CERTIFICATE-----)",
        ),
    }
}

fn tls(r: &mut Report, host: &Host, cfg: &Config) {
    let Some(t) = &cfg.tls else { return };
    let Ok(entries) = t.entries() else { return }; // reported by config-invalid
    let now = now();
    for e in &entries {
        check_cert_pair(r, host, "tls", &e.cert, &e.key, &e.hosts, now);
    }
}

/// The admin token Denali would use (file wins), without reporting anything.
fn admin_token(cfg: &Config) -> Option<String> {
    cfg.admin.resolve_token().ok().flatten()
}

fn admin(r: &mut Report, host: &Host, cfg: &Config) {
    let a = &cfg.admin;
    if !a.enabled {
        r.info(
            "admin-disabled",
            "admin",
            "admin API and console are disabled",
            None,
        );
        return;
    }
    if let Some(p) = non_empty(&a.token_file) {
        check_file(
            r,
            host,
            "admin",
            "admin.token_file",
            p,
            FileKind::Secret,
            Level::Error,
        );
    }
    let token = admin_token(cfg);
    if let Some(t) = &token
        && t.len() < 16
    {
        r.warn(
            "admin-token-short",
            "admin",
            format!("the admin token has {} characters", t.len()),
            "use a long random token: head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n'",
        );
    }
    if token.is_some() && !cfg.auth.break_glass {
        r.info(
            "admin-token-unused",
            "admin",
            "admin.token is set but auth.break_glass = false, so it cannot sign in",
            Some("remove the token or set auth.break_glass = true"),
        );
    }
    let has_auth = (cfg.auth.break_glass && token.is_some())
        || !cfg.auth.oidc.is_empty()
        || !cfg.auth.ldap.is_empty();
    let Some(addr) = sock(&a.listen) else { return };
    let loopback = addr.ip().is_loopback();
    if !loopback && !has_auth {
        r.error(
            "admin-exposed-no-auth",
            "admin",
            format!("admin.listen {addr} is not loopback and no sign-in method is configured (denali run refuses to start)"),
            "set admin.token_file (or configure [auth] OIDC/LDAP), or listen on 127.0.0.1",
        );
    } else if !loopback {
        r.info(
            "admin-public",
            "admin",
            format!("admin API listens on {addr}, beyond loopback"),
            Some("prefer 127.0.0.1 plus an SSH tunnel or VPN, or firewall the port to admin networks"),
        );
    } else if !has_auth {
        r.info(
            "admin-open-local",
            "admin",
            format!("admin API on {addr} without sign-in: every local user of this host is admin"),
            Some("set admin.token_file to require a sign-in"),
        );
    } else {
        r.ok(
            "admin-auth",
            "admin",
            format!("admin API on {addr} requires sign-in"),
        );
    }
    if a.metrics_public && !loopback {
        r.warn(
            "metrics-public",
            "admin",
            format!("/metrics is served without auth on {addr}"),
            "set admin.metrics_public = false, or firewall the port to the Prometheus host",
        );
    }
    if let Some(p) = non_empty(&a.state_file) {
        check_writable(r, host, "admin", "admin.state_file", Path::new(p));
    }
}

fn waf(r: &mut Report, cfg: &Config) {
    let w = &cfg.waf;
    if w.mode == Mode::Monitor {
        r.warn(
            "mode-monitor",
            "waf",
            "waf.mode = \"monitor\": attacks are logged, nothing is blocked",
            "switch to mode = \"block\" once the console shows no false positives",
        );
    }
    if w.block_threshold == 0 {
        r.error(
            "threshold-zero",
            "waf",
            "waf.block_threshold = 0 blocks every request",
            "use the default 5 (one high-confidence finding blocks)",
        );
    }
    if w.log_threshold > w.block_threshold {
        r.warn(
            "log-threshold-high",
            "waf",
            format!(
                "waf.log_threshold ({}) is above block_threshold ({}): requests that score in between are blocked but low-signal ones are never logged",
                w.log_threshold, w.block_threshold
            ),
            "set log_threshold <= block_threshold (default 4 with block 5)",
        );
    }
    if w.mode == Mode::Block && w.block_threshold > 0 {
        r.ok(
            "waf-mode",
            "waf",
            format!(
                "mode block, block_threshold {}, log_threshold {}",
                w.block_threshold, w.log_threshold
            ),
        );
    }
}

fn server(r: &mut Report, cfg: &Config) {
    let s = &cfg.server;
    const MIB: usize = 1024 * 1024;
    if s.inspect_body_bytes > 16 * MIB {
        r.warn(
            "inspect-body-large",
            "server",
            format!(
                "server.inspect_body_bytes = {} MiB: every inspected request may buffer that much",
                s.inspect_body_bytes / MIB
            ),
            "keep it at 1-8 MiB; larger uploads stream through (see uninspected_body)",
        );
    } else if s.inspect_body_bytes < 8 * 1024 {
        r.warn(
            "inspect-body-small",
            "server",
            format!(
                "server.inspect_body_bytes = {} bytes: payloads placed after that are not inspected",
                s.inspect_body_bytes
            ),
            "use at least 64 KiB (default 1 MiB)",
        );
    }
    match s.uninspected_body {
        UninspectedPolicy::Allow => r.warn(
            "uninspected-allow",
            "server",
            "server.uninspected_body = \"allow\": padding a JSON/form body past inspect_body_bytes hides the attack",
            "use \"block\" (default) and raise inspect_body_bytes for endpoints that need large bodies",
        ),
        UninspectedPolicy::Log => r.info(
            "uninspected-log",
            "server",
            "server.uninspected_body = \"log\": oversized parseable bodies pass partly uninspected (logged)",
            Some("use \"block\" once the log shows which endpoints need larger bodies"),
        ),
        UninspectedPolicy::Block => {}
    }
    if s.inspect_overload == OverloadPolicy::Allow {
        r.warn(
            "overload-allow",
            "server",
            "server.inspect_overload = \"allow\": a flood of large bodies makes Denali forward bodies uninspected",
            "use \"block\" (503 while the inspection pool is full)",
        );
    }
    let nets = crate::rules::parse_nets(&s.trusted_proxies).unwrap_or_default();
    if nets.iter().any(|n| n.prefix_len() == 0) {
        r.warn(
            "trusted-proxies-any",
            "server",
            "server.trusted_proxies contains 0.0.0.0/0 or ::/0: any client can choose its IP with X-Forwarded-For",
            "list only the addresses of your load balancer / CDN",
        );
    }
    if nets.is_empty() {
        let listen = non_empty(&s.listen).and_then(sock);
        if listen.is_some_and(|a| a.ip().is_loopback()) {
            r.warn(
                "trusted-proxies-empty",
                "server",
                "server.listen is loopback (a proxy in front) but trusted_proxies is empty: every request appears to come from the proxy, so bans and rate limits hit everyone at once",
                "set trusted_proxies = [\"127.0.0.1/32\", \"::1/128\"] (the proxy's address)",
            );
        } else if cfg.tls.is_none() {
            r.info(
                "trusted-proxies-empty",
                "server",
                "no [tls] and trusted_proxies is empty: if a load balancer or CDN is in front, all clients share its IP",
                Some("set server.trusted_proxies to the proxy's CIDRs (see Behind nginx, Caddy, HAProxy or Cloudflare)"),
            );
        }
    }
    let multi =
        s.upstream.iter().count() > 1 || cfg.routes.iter().any(|r| r.upstream.iter().count() > 1);
    if multi && s.health_path.is_none() {
        r.info(
            "health-check-off",
            "server",
            "several upstream targets but no server.health_path: a dead target is only ejected after failed requests",
            Some("set server.health_path = \"/healthz\" (any cheap 200 page)"),
        );
    }
}

fn audit(r: &mut Report, host: &Host, cfg: &Config) {
    let a = &cfg.audit;
    match non_empty(&a.path) {
        None => r.warn(
            "audit-off",
            "audit",
            "audit.path is unset: no tamper-evident log on disk",
            "set audit.path = \"/var/lib/denali/audit.jsonl\"",
        ),
        Some(p) => check_writable(r, host, "audit", "audit.path", Path::new(p)),
    }
    if let Some(p) = non_empty(&a.hmac_key_file) {
        check_file(
            r,
            host,
            "audit",
            "audit.hmac_key_file",
            p,
            FileKind::Secret,
            Level::Error,
        );
    }
    match a.key() {
        Ok(Some(_)) => {}
        Ok(None) => r.info(
            "audit-no-hmac",
            "audit",
            "no audit HMAC key: the chain detects edits but not a full rewrite by someone with write access",
            Some("set audit.hmac_key_file to a file with 32 random bytes (hex)"),
        ),
        Err(e) if e.to_string().contains("at least 16 bytes") => r.error(
            "audit-key-short",
            "audit",
            e.to_string(),
            "use a key of at least 16 bytes (head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n')",
        ),
        Err(_) => {} // unreadable file: reported above
    }
    for (i, s) in a.sinks.iter().enumerate() {
        sink(r, host, s, i);
    }
}

fn sink(r: &mut Report, host: &Host, s: &crate::audit::sink::SinkConfig, i: usize) {
    use crate::audit::sink::{SinkKind, SyslogProtocol};
    let name = s
        .name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| format!("{}-{}", s.kind.as_str(), i + 1));
    let what = format!("sink {name}");
    match s.kind {
        SinkKind::Syslog => {
            match non_empty(&s.address) {
                None => r.error(
                    "sink-invalid",
                    "audit",
                    format!(
                        "{what}: syslog needs address = \"host:port\" (denali run refuses to start)"
                    ),
                    "set address = \"siem.example.com:6514\"",
                ),
                Some(addr) => {
                    if s.protocol != SyslogProtocol::Tls && !host_is_loopback(addr) {
                        r.info(
                        "sink-plaintext",
                        "audit",
                        format!("{what}: syslog over {:?} to {addr} is unencrypted", s.protocol),
                        Some("use protocol = \"tls\" when the records cross an untrusted network"),
                    );
                    }
                }
            }
        }
        _ => match non_empty(&s.url) {
            None => r.error(
                "sink-invalid",
                "audit",
                format!(
                    "{what}: {} needs url (denali run refuses to start)",
                    s.kind.as_str()
                ),
                "set url = \"https://...\"",
            ),
            Some(u) => {
                let parsed = u.parse::<http::Uri>().ok();
                let ok = parsed.as_ref().is_some_and(|p| {
                    matches!(p.scheme_str(), Some("http" | "https")) && p.host().is_some()
                });
                if !ok {
                    r.error(
                        "sink-invalid",
                        "audit",
                        format!("{what}: url must be http:// or https:// with a host"),
                        "set url = \"https://...\"",
                    );
                } else if u.starts_with("http://") && !host_is_loopback(u) {
                    let level = if s.kind == SinkKind::SplunkHec {
                        Level::Warn
                    } else {
                        Level::Info
                    };
                    r.push(
                        level,
                        "sink-plaintext",
                        "audit",
                        format!("{what}: records (and credentials) go over plain HTTP"),
                        Some("use an https:// URL"),
                    );
                }
            }
        },
    }
    if let Some(p) = non_empty(&s.token_file) {
        check_file(
            r,
            host,
            "audit",
            &format!("{what} token_file"),
            p,
            FileKind::Secret,
            Level::Error,
        );
    }
    if let Some(p) = non_empty(&s.hmac_secret_file) {
        check_file(
            r,
            host,
            "audit",
            &format!("{what} hmac_secret_file"),
            p,
            FileKind::Secret,
            Level::Error,
        );
    }
    if s.kind == SinkKind::SplunkHec
        && non_empty(&s.token).is_none()
        && non_empty(&s.token_file).is_none()
    {
        r.error(
            "sink-invalid",
            "audit",
            format!("{what}: splunk_hec needs token or token_file (denali run refuses to start)"),
            "set token_file to a file holding the HEC token",
        );
    }
    if let Some(p) = non_empty(&s.ca_file) {
        check_ca(r, host, "audit", &format!("{what} ca_file"), p, now());
    }
}

/// Host part of a URL or host:port is loopback.
pub fn host_is_loopback(s: &str) -> bool {
    let h = if s.contains("://") {
        s.parse::<http::Uri>()
            .ok()
            .and_then(|u| u.host().map(str::to_string))
            .unwrap_or_default()
    } else {
        s.rsplit_once(':')
            .map(|(h, _)| h.to_string())
            .unwrap_or_default()
    };
    let h = h.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>().is_ok_and(|i| i.is_loopback())
}

fn geoip(r: &mut Report, host: &Host, cfg: &Config) {
    let g = &cfg.geoip;
    let now = now();
    for (what, p) in [
        ("geoip.country_db", &g.country_db),
        ("geoip.asn_db", &g.asn_db),
    ] {
        let Some(p) = non_empty(p) else { continue };
        let Some(data) = check_file(r, host, "geoip", what, p, FileKind::Plain, Level::Error)
        else {
            continue;
        };
        match maxminddb::Reader::from_source(data) {
            Err(e) => r.error(
                "geoip-invalid",
                "geoip",
                format!("{what} {p}: {e}"),
                "download the .mmdb again (DB-IP Lite or MaxMind GeoLite2)",
            ),
            Ok(db) => {
                let m = db.metadata();
                let built = m.build_epoch as i64;
                let age = (now - built).div_euclid(86_400);
                if age > GEOIP_STALE_DAYS {
                    r.warn(
                        "geoip-stale",
                        "geoip",
                        format!(
                            "{what} {p} ({}) was built {} ({age} days ago)",
                            m.database_type,
                            x509::date(built)
                        ),
                        "refresh it monthly (install.sh sets up the denali-geoip.timer)",
                    );
                } else {
                    r.ok(
                        "geoip-db",
                        "geoip",
                        format!(
                            "{what} {p}: {}, built {} ({age} days ago)",
                            m.database_type,
                            x509::date(built)
                        ),
                    );
                }
            }
        }
    }
    if non_empty(&g.country_db).is_none() && cfg.rules.iter().any(|r| !r.countries.is_empty()) {
        r.warn(
            "geoip-needed",
            "geoip",
            "rules match on countries but geoip.country_db is unset: those conditions never match",
            "set geoip.country_db (see GeoIP)",
        );
    }
    if non_empty(&g.asn_db).is_none() && cfg.rules.iter().any(|r| !r.asns.is_empty()) {
        r.warn(
            "geoip-needed",
            "geoip",
            "rules match on ASNs but geoip.asn_db is unset: those conditions never match",
            "set geoip.asn_db (see GeoIP)",
        );
    }
}

fn bot(r: &mut Report, host: &Host, cfg: &Config) {
    let b = &cfg.bot;
    if b.enabled && b.challenge_enabled {
        if b.challenge_difficulty < 12 {
            r.warn(
                "pow-difficulty",
                "bot",
                format!(
                    "bot.challenge_difficulty = {} bits: a script solves it in microseconds",
                    b.challenge_difficulty
                ),
                "use 16-22 bits (default 20)",
            );
        } else if b.challenge_difficulty > 24 {
            r.warn(
                "pow-difficulty",
                "bot",
                format!("bot.challenge_difficulty = {} bits: real browsers need many seconds (22 bits already take 1-4 s)", b.challenge_difficulty),
                "use 16-22 bits (default 20)",
            );
        }
        if b.adaptive_difficulty && b.challenge_difficulty_max < b.challenge_difficulty {
            r.warn(
                "pow-difficulty",
                "bot",
                format!(
                    "bot.challenge_difficulty_max ({}) is below challenge_difficulty ({})",
                    b.challenge_difficulty_max, b.challenge_difficulty
                ),
                "set challenge_difficulty_max >= challenge_difficulty (default 22)",
            );
        } else if b.adaptive_difficulty && b.challenge_difficulty_max > 26 {
            r.warn(
                "pow-difficulty",
                "bot",
                format!("bot.challenge_difficulty_max = {} bits: visitors under attack wait tens of seconds", b.challenge_difficulty_max),
                "keep the maximum at 22-24 bits",
            );
        }
    }
    let secret = b.challenge_secret.trim();
    if !secret.is_empty() && secret.len() < 32 {
        r.warn(
            "challenge-secret-short",
            "bot",
            format!("bot.challenge_secret has {} characters", secret.len()),
            "use 32+ random characters: openssl rand -hex 32",
        );
    }
    if !b.ja4_db.trim().is_empty() {
        check_file(
            r,
            host,
            "bot",
            "bot.ja4_db",
            b.ja4_db.trim(),
            FileKind::Plain,
            Level::Warn,
        );
    }
    let audit_dir =
        non_empty(&cfg.audit.path).and_then(|p| Path::new(p).parent().map(Path::to_path_buf));
    if let Some(dir) = crate::persist::state_dir(cfg)
        && audit_dir.as_deref() != Some(dir.as_path())
    {
        check_writable(r, host, "bot", "bot state", &dir.join("denali-bans.json"));
    }
}

fn cluster(r: &mut Report, host: &Host, cfg: &Config) {
    let c = &cfg.cluster;
    if !c.enabled() {
        return;
    }
    let now = now();
    if let Some(p) = non_empty(&c.token_file) {
        check_file(
            r,
            host,
            "cluster",
            "cluster.token_file",
            p,
            FileKind::Secret,
            Level::Error,
        );
    }
    let token = match non_empty(&c.token_file) {
        Some(p) => std::fs::read_to_string(p)
            .ok()
            .map(|t| t.trim_end().to_string()),
        None => c.token.clone(),
    };
    if let Some(t) = token
        && t.len() < 16
    {
        r.warn(
            "cluster-token-short",
            "cluster",
            format!("the cluster token has {} characters", t.len()),
            "use 16+ random characters, the same on every node: openssl rand -hex 32",
        );
    }
    match (non_empty(&c.tls_cert), non_empty(&c.tls_key)) {
        (Some(cert), Some(key)) => check_cert_pair(r, host, "cluster", cert, key, &[], now),
        (Some(_), None) | (None, Some(_)) => r.error(
            "cluster-tls-incomplete",
            "cluster",
            "set both cluster.tls_cert and cluster.tls_key (or neither)",
            "add the missing setting",
        ),
        (None, None) => {}
    }
    if let Some(ca) = non_empty(&c.tls_ca) {
        check_ca(r, host, "cluster", "cluster.tls_ca", ca, now);
    }
    let plain: Vec<&String> = c
        .peers
        .iter()
        .filter(|p| p.starts_with("http://") && !host_is_loopback(p))
        .collect();
    if !plain.is_empty() || (c.peers_dns.is_some() && c.peers_dns_scheme == "http") {
        r.warn(
            "cluster-plaintext",
            "cluster",
            "cluster peers over plain http: bans, rules and the token cross the network unencrypted",
            "use https:// peers with cluster.tls_cert / tls_key / tls_ca",
        );
    }
    if c.insecure_skip_verify {
        r.warn(
            "cluster-insecure",
            "cluster",
            "cluster.insecure_skip_verify = true: peer certificates are not checked",
            "set tls_ca to the CA that signed the peer certificates and remove insecure_skip_verify",
        );
    }
    if !c.require_client_cert {
        r.warn(
            "cluster-no-mtls",
            "cluster",
            "cluster without mutual TLS: anyone who obtains the token can join or push state",
            "set cluster.listen, tls_cert, tls_key, tls_ca and require_client_cert = true",
        );
    } else {
        r.ok(
            "cluster-mtls",
            "cluster",
            "cluster peers authenticate with mutual TLS",
        );
    }
    if let Some(p) = non_empty(&c.state_file) {
        check_writable(r, host, "cluster", "cluster.state_file", Path::new(p));
    }
}

fn auth(r: &mut Report, host: &Host, cfg: &Config) {
    let now = now();
    for o in &cfg.auth.oidc {
        let section = "auth";
        if let Some(p) = non_empty(&o.client_secret_file) {
            check_file(
                r,
                host,
                section,
                &format!("auth.oidc {} client_secret_file", o.id),
                p,
                FileKind::Secret,
                Level::Error,
            );
        }
        if let Some(p) = non_empty(&o.ca_file) {
            check_ca(
                r,
                host,
                section,
                &format!("auth.oidc {} ca_file", o.id),
                p,
                now,
            );
        }
    }
    for l in &cfg.auth.ldap {
        let section = "auth";
        if let Some(p) = non_empty(&l.bind_password_file) {
            check_file(
                r,
                host,
                section,
                &format!("auth.ldap {} bind_password_file", l.id),
                p,
                FileKind::Secret,
                Level::Error,
            );
        }
        if let Some(p) = non_empty(&l.ca_file) {
            check_ca(
                r,
                host,
                section,
                &format!("auth.ldap {} ca_file", l.id),
                p,
                now,
            );
        }
    }
}
