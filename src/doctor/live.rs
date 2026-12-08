//! Live checks for `denali doctor`. Read-only: ports are bound and released at once, remote
//! endpoints get a DNS lookup, a TCP connect, a TLS handshake or a GET; nothing is written and no
//! event is sent unless `--send-test-event` asks for it. Every check runs concurrently under its
//! own time budget, so the whole run is bounded.

use super::files;
use super::net::{self, ms};
use super::statics::{CERT_WARN_DAYS, listeners_of, now};
use super::{Finding, Report};
use crate::config::Config;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Options {
    /// Per network step (DNS, connect, handshake, request).
    pub timeout: Duration,
    /// Audit records verified at the end of the log.
    pub tail: usize,
    pub send_test_event: bool,
    pub check_update: bool,
    /// Token for the running instance's admin API (`DENALI_TOKEN`); else the configured one.
    pub token: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(3),
            tail: 1000,
            send_test_event: false,
            check_update: false,
            token: None,
        }
    }
}

type Check = Pin<Box<dyn Future<Output = Vec<Finding>> + Send>>;

fn finish(r: Report) -> Vec<Finding> {
    r.findings
}

pub async fn run(cfg: &Config, opts: &Options, r: &mut Report) {
    let t = opts.timeout;
    let mut checks: Vec<(String, &'static str, Check)> = Vec::new();
    let admin = admin_base(cfg);

    for (section, what, addr) in listeners_of(cfg) {
        let admin = admin.clone();
        checks.push((
            section.into(),
            "port",
            Box::pin(port(section, what, addr, admin, t)),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut ups: Vec<(&'static str, String, bool)> = Vec::new();
    for u in cfg.server.upstream.iter() {
        ups.push(("server", u.clone(), cfg.server.upstream_http2));
    }
    for rt in &cfg.routes {
        for u in rt.upstream.iter() {
            ups.push((
                "route",
                u.clone(),
                rt.upstream_http2.unwrap_or(cfg.server.upstream_http2),
            ));
        }
    }
    for (section, u, h2) in ups.into_iter().take(32) {
        if seen.insert(u.clone()) {
            let health = cfg.server.health_path.clone();
            checks.push((
                section.into(),
                "upstream",
                Box::pin(upstream(section, u, h2, health, t)),
            ));
        }
    }
    for o in cfg.auth.oidc.clone() {
        let public = cfg.auth.public_url.clone();
        checks.push(("auth".into(), "oidc", Box::pin(oidc(o, public, t))));
    }
    for l in cfg.auth.ldap.clone() {
        checks.push(("auth".into(), "ldap", Box::pin(ldap(l))));
    }
    for (i, s) in cfg.audit.sinks.iter().enumerate() {
        checks.push((
            "audit".into(),
            "sink",
            Box::pin(sink(s.clone(), i, t, opts.send_test_event)),
        ));
    }
    if cfg.cluster.enabled() {
        for p in cfg.cluster.peers.iter().take(32) {
            checks.push((
                "cluster".into(),
                "peer",
                Box::pin(peer(p.clone(), cfg.cluster.clone(), t)),
            ));
        }
    }
    if let Some(p) = cfg.audit.path.as_deref().filter(|p| !p.trim().is_empty()) {
        let path = PathBuf::from(p);
        let key = cfg.audit.key().map_err(|e| e.to_string());
        let (tail, max_mb, max_files) = (opts.tail, cfg.audit.max_file_mb, cfg.audit.max_files);
        checks.push((
            "audit".into(),
            "audit-tail",
            Box::pin(async move {
                tokio::task::spawn_blocking(move || audit_tail(&path, key, tail, max_mb, max_files))
                    .await
                    .unwrap_or_default()
            }),
        ));
    }
    checks.push(("host".into(), "systemd", Box::pin(systemd(t))));
    checks.push(("host".into(), "clock", Box::pin(clock(t))));
    if cfg.admin.enabled {
        let token = opts
            .token
            .clone()
            .or_else(|| cfg.admin.resolve_token().ok().flatten());
        checks.push((
            "instance".into(),
            "instance",
            Box::pin(instance(admin.clone(), token, cfg.waf.mode, t)),
        ));
    }
    if opts.check_update {
        checks.push(("update".into(), "update", Box::pin(update(t))));
    }

    // Each check gets a few steps' worth of time; the slowest bounds the whole run.
    let budget = t * 4 + Duration::from_secs(1);
    let mut set = tokio::task::JoinSet::new();
    let n = checks.len();
    let mut names = Vec::with_capacity(n);
    for (i, (section, name, fut)) in checks.into_iter().enumerate() {
        names.push((section.clone(), name));
        set.spawn(async move {
            match tokio::time::timeout(budget, fut).await {
                Ok(f) => (i, f),
                Err(_) => {
                    let mut r = Report::default();
                    r.warn(
                        "check-timeout",
                        &section,
                        format!("{name} check did not finish within {}s", budget.as_secs()),
                        "the endpoint is slow or unreachable; re-run with a larger --timeout",
                    );
                    (i, finish(r))
                }
            }
        });
    }
    let mut results: Vec<Option<Vec<Finding>>> = vec![None; n];
    let _ = tokio::time::timeout(budget + Duration::from_secs(1), async {
        while let Some(res) = set.join_next().await {
            if let Ok((i, f)) = res {
                results[i] = Some(f);
            }
        }
    })
    .await;
    for (i, res) in results.into_iter().enumerate() {
        match res {
            Some(f) => r.findings.extend(f),
            None => r.warn(
                "check-timeout",
                &names[i].0,
                format!("{} check did not finish (timed out or failed)", names[i].1),
                "re-run with a larger --timeout; report a bug if it repeats on a reachable endpoint",
            ),
        }
    }
}

/// Where to reach the admin API from this host.
fn admin_base(cfg: &Config) -> Option<String> {
    if !cfg.admin.enabled {
        return None;
    }
    let l = cfg.admin.listen.trim();
    Some(match l.parse::<std::net::SocketAddr>() {
        Ok(a) if a.ip().is_unspecified() => match a {
            std::net::SocketAddr::V4(_) => format!("http://127.0.0.1:{}", a.port()),
            std::net::SocketAddr::V6(_) => format!("http://[::1]:{}", a.port()),
        },
        Ok(a) => format!("http://{a}"),
        Err(_) => format!("http://{l}"),
    })
}

async fn healthz(base: &str, t: Duration) -> bool {
    let Ok(tls) = net::tls_client(None, true) else {
        return false;
    };
    matches!(net::get(&format!("{base}/healthz"), &[], tls, t).await, Ok(r) if r.status == 200 && &r.body[..] == b"ok")
}

// ------------------------------------------------------------------------------------------
// Listeners

async fn port(
    section: &'static str,
    what: &'static str,
    addr: String,
    admin: Option<String>,
    t: Duration,
) -> Vec<Finding> {
    let mut r = Report::default();
    match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => {
            drop(l);
            r.ok("port-free", section, format!("{what} {addr}: free to bind"));
        }
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            let port = net::host_port(&addr).map(|x| x.1).unwrap_or(0);
            let owner = tokio::task::spawn_blocking(move || listener_owner(port))
                .await
                .ok()
                .flatten();
            match owner {
                Some((pid, comm)) if comm == "denali" => r.ok(
                    "port-denali",
                    section,
                    format!("{what} {addr}: held by the running Denali (pid {pid})"),
                ),
                Some((pid, comm)) => r.error(
                    "port-in-use",
                    section,
                    format!("{what} {addr}: in use by pid {pid} ({comm})"),
                    "stop that process or pick another port",
                ),
                None => {
                    let denali = match &admin {
                        Some(b) => healthz(b, t).await,
                        None => false,
                    };
                    if denali {
                        r.info(
                            "port-in-use",
                            section,
                            format!("{what} {addr}: in use (owner not visible to this user; a Denali admin API answers, so probably Denali)"),
                            Some("run doctor as root to see the owning process"),
                        );
                    } else {
                        r.error(
                            "port-in-use",
                            section,
                            format!("{what} {addr}: in use by another process"),
                            "find it with ss -ltnp 'sport = :PORT', stop it or pick another port",
                        );
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => r.warn(
            "port-privileged",
            section,
            format!("{what} {addr}: {e} (ports below 1024 need CAP_NET_BIND_SERVICE)"),
            "the systemd unit grants it (AmbientCapabilities=CAP_NET_BIND_SERVICE); otherwise use a port >= 1024",
        ),
        Err(e) => r.error(
            "port-unavailable",
            section,
            format!("{what} {addr}: {e}"),
            "use an address assigned to this host (ip -br addr), or 0.0.0.0",
        ),
    }
    finish(r)
}

/// (pid, command) of the process listening on TCP `port` (Linux /proc; needs root for others').
fn listener_owner(port: u16) -> Option<(u32, String)> {
    let mut inodes = Vec::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(f) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 || cols[3] != "0A" {
                continue;
            }
            let p = cols[1]
                .rsplit_once(':')
                .and_then(|(_, p)| u16::from_str_radix(p, 16).ok());
            if p == Some(port) {
                inodes.push(format!("socket:[{}]", cols[9]));
            }
        }
    }
    if inodes.is_empty() {
        return None;
    }
    for e in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path())
                && inodes.iter().any(|i| target.as_os_str() == i.as_str())
            {
                let comm = std::fs::read_to_string(e.path().join("comm"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                return Some((pid, comm));
            }
        }
    }
    None
}

// ------------------------------------------------------------------------------------------
// Upstreams

async fn upstream(
    section: &'static str,
    url: String,
    h2: bool,
    health: Option<String>,
    t: Duration,
) -> Vec<Finding> {
    let mut r = Report::default();
    let (base, h2) = match crate::net::upstream::parse_target(&url, h2) {
        Ok(x) => x,
        Err(e) => {
            r.error(
                "upstream-invalid",
                section,
                e.to_string(),
                "fix the upstream URL",
            );
            return finish(r);
        }
    };
    let (scheme, host, port) = match net::endpoint(&base) {
        Ok(x) => x,
        Err(e) => {
            r.error(
                "upstream-invalid",
                section,
                e.to_string(),
                "fix the upstream URL",
            );
            return finish(r);
        }
    };
    let (addrs, dns) = match net::resolve(&host, port, t).await {
        Ok(x) => x,
        Err(e) => {
            r.error(
                "upstream-dns",
                section,
                format!("upstream {url}: {e}"),
                "fix the host name or /etc/resolv.conf; Denali resolves it the same way",
            );
            return finish(r);
        }
    };
    let (stream, addr, conn) = match net::connect(&addrs, t).await {
        Ok(x) => x,
        Err(e) => {
            r.error(
                "upstream-unreachable",
                section,
                format!("upstream {url}: {e}"),
                "start the application or fix the address; check firewalls between Denali and it",
            );
            return finish(r);
        }
    };
    let mut msg = format!(
        "upstream {url}: {addr}, DNS {}, connect {}",
        ms(dns),
        ms(conn)
    );
    if scheme == "https" {
        // Same trust as the proxy: the public web roots.
        let tls = match net::tls_client(None, true) {
            Ok(c) => c,
            Err(e) => {
                r.error("upstream-tls", section, format!("upstream {url}: {e}"), "-");
                return finish(r);
            }
        };
        match net::handshake(stream, &host, tls, t).await {
            Ok((d, ver, leaf)) => {
                msg.push_str(&format!(", {ver} {}", ms(d)));
                if let Some(c) = leaf {
                    let days = c.days_left(now());
                    if days < CERT_WARN_DAYS {
                        r.warn(
                            "upstream-cert-expiring",
                            section,
                            format!(
                                "upstream {url}: certificate expires in {days} day(s) ({})",
                                c.describe()
                            ),
                            "renew the upstream certificate; Denali refuses expired ones",
                        );
                    }
                }
            }
            Err(e) => {
                r.error(
                    "upstream-tls",
                    section,
                    format!("upstream {url}: {e}"),
                    "the upstream certificate must be valid for the host name and chain to a public root",
                );
                return finish(r);
            }
        }
    } else {
        drop(stream);
    }
    if let Some(p) = &health
        && !(h2 && scheme == "http")
        && let Ok(tls) = net::tls_client(None, true)
    {
        let u = format!("{base}{p}");
        let hint =
            "the active health check marks this target down; fix the app or server.health_path";
        match net::get(&u, &[], tls, t).await {
            Ok(resp) if resp.status < 400 => msg.push_str(&format!(
                ", GET {p} {} in {}",
                resp.status,
                ms(resp.elapsed)
            )),
            Ok(resp) => r.warn(
                "upstream-health",
                section,
                format!("upstream {url}: GET {p} answered {}", resp.status),
                hint,
            ),
            Err(e) => r.warn(
                "upstream-health",
                section,
                format!("upstream {url}: {e}"),
                hint,
            ),
        }
    }
    r.findings.insert(
        0,
        Finding {
            level: super::Level::Ok,
            code: "upstream-reachable",
            section: section.into(),
            message: msg,
            hint: None,
        },
    );
    finish(r)
}

// ------------------------------------------------------------------------------------------
// Sign-in providers

async fn oidc(
    o: crate::auth::config::OidcConfig,
    public_url: Option<String>,
    t: Duration,
) -> Vec<Finding> {
    let mut r = Report::default();
    let base = public_url.unwrap_or_else(|| "http://127.0.0.1".into());
    let p = match crate::auth::oidc::OidcProvider::new(&o, Some(&base)) {
        Ok(p) => p,
        Err(e) => {
            r.error(
                "oidc-discovery",
                "auth",
                format!("oidc {}: {e}", o.id),
                "fix the provider settings",
            );
            return finish(r);
        }
    };
    let meta = match tokio::time::timeout(t * 2, p.metadata()).await {
        Ok(Ok(m)) => m,
        Ok(Err(e)) => {
            r.error(
                "oidc-discovery",
                "auth",
                e.to_string(),
                "check issuer (exactly as the IdP's iss), DNS and that the IdP is reachable from this host",
            );
            return finish(r);
        }
        Err(_) => {
            r.error(
                "oidc-discovery",
                "auth",
                format!("oidc {}: discovery timed out", o.id),
                "check that the IdP is reachable from this host (proxy, firewall)",
            );
            return finish(r);
        }
    };
    r.ok(
        "oidc-discovery",
        "auth",
        format!("oidc {}: discovery ok ({})", o.id, meta.issuer),
    );
    let http = match crate::auth::http::HttpClient::new(o.ca_file.as_deref(), t) {
        Ok(h) => h,
        Err(e) => {
            r.error(
                "oidc-jwks",
                "auth",
                format!("oidc {}: {e}", o.id),
                "fix ca_file",
            );
            return finish(r);
        }
    };
    match http.get(&meta.jwks_uri).await {
        Ok(resp) if resp.status.is_success() => {
            let keys = serde_json::from_slice::<serde_json::Value>(&resp.body)
                .ok()
                .and_then(|v| v["keys"].as_array().map(|a| a.len()));
            match keys {
                Some(n) if n > 0 => r.ok(
                    "oidc-jwks",
                    "auth",
                    format!("oidc {}: JWKS has {n} key(s)", o.id),
                ),
                _ => r.error(
                    "oidc-jwks",
                    "auth",
                    format!("oidc {}: {} returned no keys", o.id, meta.jwks_uri),
                    "the IdP must publish its signing keys; check the realm/tenant",
                ),
            }
        }
        Ok(resp) => r.error(
            "oidc-jwks",
            "auth",
            format!(
                "oidc {}: {} answered HTTP {}",
                o.id, meta.jwks_uri, resp.status
            ),
            "check the IdP; without its keys no ID token can be verified",
        ),
        Err(e) => r.error(
            "oidc-jwks",
            "auth",
            format!("oidc {}: {e:#}", o.id),
            "check that the JWKS URL is reachable from this host",
        ),
    }
    finish(r)
}

async fn ldap(l: crate::auth::config::LdapConfig) -> Vec<Finding> {
    let mut r = Report::default();
    let p = match crate::auth::ldap::LdapProvider::new(&l) {
        Ok(p) => p,
        Err(e) => {
            r.error(
                "ldap-unreachable",
                "auth",
                format!("ldap {}: {e}", l.id),
                "fix the provider settings",
            );
            return finish(r);
        }
    };
    let what = if l.bind_dn.is_some() {
        "connect + service-account bind"
    } else {
        "connect + anonymous bind"
    };
    for c in p.test_connection().await {
        if c.ok {
            r.ok(
                "ldap-reachable",
                "auth",
                format!(
                    "ldap {} {}: {} ({}, {} ms)",
                    l.id, c.url, c.detail, what, c.latency_ms
                ),
            );
        } else {
            r.error(
                "ldap-unreachable",
                "auth",
                format!("ldap {} {}: {}", l.id, c.url, c.detail),
                "check the URL, ca_file (FreeIPA / AD CS root), StartTLS and the service account",
            );
        }
    }
    finish(r)
}

// ------------------------------------------------------------------------------------------
// Audit sinks, cluster peers

async fn sink(
    s: crate::audit::sink::SinkConfig,
    i: usize,
    t: Duration,
    send_test: bool,
) -> Vec<Finding> {
    use crate::audit::sink::{SinkKind, SyslogProtocol};
    let mut r = Report::default();
    let name = s
        .name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| format!("{}-{}", s.kind.as_str(), i + 1));
    let target = match s.kind {
        SinkKind::Syslog => s
            .address
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no address"))
            .and_then(|a| {
                net::host_port(&a).map(|(h, p)| {
                    (
                        if s.protocol == SyslogProtocol::Tls {
                            "tls"
                        } else {
                            "tcp"
                        }
                        .to_string(),
                        h,
                        p,
                    )
                })
            }),
        _ => s
            .url
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no url"))
            .and_then(|u| net::endpoint(&u)),
    };
    let (scheme, host, port) = match target {
        Ok(x) => x,
        Err(e) => {
            r.error(
                "sink-unreachable",
                "audit",
                format!("sink {name}: {e}"),
                "fix url / address",
            );
            return finish(r);
        }
    };
    let (addrs, dns) = match net::resolve(&host, port, t).await {
        Ok(x) => x,
        Err(e) => {
            r.error(
                "sink-unreachable",
                "audit",
                format!("sink {name}: {e}"),
                "fix the host name",
            );
            return finish(r);
        }
    };
    if s.kind == SinkKind::Syslog && s.protocol == SyslogProtocol::Udp {
        r.info(
            "sink-udp",
            "audit",
            format!(
                "sink {name}: {host}:{port} resolves to {} (UDP: delivery cannot be confirmed)",
                addrs[0]
            ),
            Some("use protocol = \"tcp\" or \"tls\" to get delivery errors"),
        );
    } else {
        match net::connect(&addrs, t).await {
            Err(e) => {
                r.error(
                    "sink-unreachable",
                    "audit",
                    format!("sink {name}: {e}"),
                    "check the collector address and firewalls; records queue and are dropped when the queue fills",
                );
                return finish(r);
            }
            Ok((stream, addr, conn)) => {
                let mut msg = format!("sink {name}: {addr}, DNS {}, connect {}", ms(dns), ms(conn));
                if scheme == "https" || scheme == "tls" {
                    let sni = s.server_name.clone().unwrap_or_else(|| host.clone());
                    let res = match net::tls_client(s.ca_file.as_deref(), true) {
                        Ok(c) => net::handshake(stream, &sni, c, t).await,
                        Err(e) => Err(e),
                    };
                    match res {
                        Ok((d, ver, _)) => msg.push_str(&format!(", {ver} {}", ms(d))),
                        Err(e) => {
                            r.error(
                                "sink-tls",
                                "audit",
                                format!("sink {name}: {e}"),
                                "set ca_file to the collector's CA, or server_name when the certificate names another host",
                            );
                            return finish(r);
                        }
                    }
                }
                r.ok("sink-reachable", "audit", msg);
            }
        }
    }
    if send_test {
        let mut cfg = s.clone();
        cfg.include_admin = true;
        cfg.max_retries = cfg.max_retries.min(1);
        let wait = t * 2;
        let res =
            tokio::task::spawn_blocking(move || -> anyhow::Result<(u64, u64, Option<String>)> {
                use std::sync::atomic::Ordering::Relaxed;
                let h = crate::audit::sink::start(&cfg, i)?;
                let rec = serde_json::json!({
                    "kind": "admin",
                    "ts_ms": crate::core::now_ms(),
                    "actor": "denali-doctor",
                    "action": "doctor-test",
                    "detail": { "note": "test event from denali doctor --send-test-event" },
                });
                h.offer_admin(&std::sync::Arc::new(rec));
                h.flush_blocking(wait);
                Ok((
                    h.stats.sent.load(Relaxed),
                    h.stats.failed.load(Relaxed),
                    h.stats.last_error.lock().clone(),
                ))
            })
            .await;
        match res {
            Ok(Ok((sent, _, _))) if sent > 0 => r.ok(
                "sink-test-event",
                "audit",
                format!("sink {name}: test event delivered"),
            ),
            Ok(Ok((_, _, err))) => r.error(
                "sink-test-event",
                "audit",
                format!(
                    "sink {name}: test event not delivered within {}s{}",
                    wait.as_secs(),
                    err.map(|e| format!(": {e}")).unwrap_or_default()
                ),
                "check credentials (token, headers) and the collector's logs",
            ),
            Ok(Err(e)) => r.error(
                "sink-test-event",
                "audit",
                format!("sink {name}: {e}"),
                "fix the sink settings",
            ),
            Err(e) => r.error("sink-test-event", "audit", format!("sink {name}: {e}"), "-"),
        }
    }
    finish(r)
}

async fn peer(url: String, c: crate::cluster::ClusterConfig, t: Duration) -> Vec<Finding> {
    let mut r = Report::default();
    let (scheme, host, port) = match net::endpoint(&url) {
        Ok(x) => x,
        Err(e) => {
            r.error(
                "cluster-peer",
                "cluster",
                e.to_string(),
                "fix cluster.peers",
            );
            return finish(r);
        }
    };
    let res = async {
        let (addrs, _) = net::resolve(&host, port, t).await?;
        let (stream, addr, conn) = net::connect(&addrs, t).await?;
        let mut msg = format!("peer {url}: {addr}, connect {}", ms(conn));
        if scheme == "https" && !c.insecure_skip_verify {
            let ca = c.tls_ca.as_deref().filter(|s| !s.trim().is_empty());
            let tls = net::tls_client(ca, ca.is_none())?;
            let sni = c.tls_server_name.clone().unwrap_or_else(|| host.clone());
            let (d, ver, _) = net::handshake(stream, &sni, tls, t).await?;
            msg.push_str(&format!(", {ver} {} (certificate verified)", ms(d)));
        }
        anyhow::Ok(msg)
    }
    .await;
    match res {
        Ok(m) => r.ok("cluster-peer", "cluster", m),
        Err(e) => r.error(
            "cluster-peer",
            "cluster",
            format!("peer {url}: {e}"),
            "check the peer is running, the firewall, and that its certificate matches tls_ca / tls_server_name",
        ),
    }
    finish(r)
}

// ------------------------------------------------------------------------------------------
// Audit log tail and disk

/// Split a stored line into (hashed body, stored hash); see `audit::chain`.
fn split_line(line: &[u8]) -> Option<(Vec<u8>, &str)> {
    const SUFFIX: usize = 9 + 64 + 2;
    if line.len() < SUFFIX + 2 {
        return None;
    }
    let (head, suffix) = line.split_at(line.len() - SUFFIX);
    if !suffix.starts_with(b",\"hash\":\"") || !suffix.ends_with(b"\"}") {
        return None;
    }
    let hash = std::str::from_utf8(&suffix[9..9 + 64]).ok()?;
    let mut body = Vec::with_capacity(head.len() + 1);
    body.extend_from_slice(head);
    body.push(b'}');
    Some((body, hash))
}

/// Verify the last `n` records of the active audit file (linkage always; hashes when the key is
/// available or the chain is plain SHA-256). Also checks the free space on its volume.
pub fn audit_tail(
    path: &Path,
    key: Result<Option<Vec<u8>>, String>,
    n: usize,
    max_file_mb: u64,
    max_files: usize,
) -> Vec<Finding> {
    use std::io::{Read, Seek, SeekFrom};
    let mut r = Report::default();
    disk(&mut r, path, max_file_mb, max_files);
    let shown = path.display();
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            r.info(
                "audit-chain-tail",
                "audit",
                format!("{shown}: no audit log yet"),
                None,
            );
            return finish(r);
        }
        Err(e) => {
            r.warn(
                "audit-chain-tail",
                "audit",
                format!("{shown}: {e}"),
                "run doctor as root or as the service user to verify the log",
            );
            return finish(r);
        }
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let window = len.min(
        (n as u64)
            .saturating_mul(8192)
            .clamp(64 * 1024, 32 * 1024 * 1024),
    );
    let start = len - window;
    let mut buf = Vec::with_capacity(window as usize);
    if f.seek(SeekFrom::Start(start)).is_err() || f.take(window).read_to_end(&mut buf).is_err() {
        r.warn(
            "audit-chain-tail",
            "audit",
            format!("{shown}: read failed"),
            "check the file system",
        );
        return finish(r);
    }
    let mut lines: Vec<&[u8]> = buf.split(|&b| b == b'\n').collect();
    let partial = !buf.ends_with(b"\n");
    lines.pop(); // the piece after the final newline (empty, or a line still being written)
    if start > 0 && !lines.is_empty() {
        lines.remove(0); // cut in the middle
    }
    let skip = lines.len().saturating_sub(n);
    let lines = &lines[skip..];
    if lines.is_empty() {
        r.info(
            "audit-chain-tail",
            "audit",
            format!("{shown}: no complete records yet"),
            None,
        );
        return finish(r);
    }
    let (key, key_note) = match key {
        Ok(k) => (k, None),
        Err(e) => (None, Some(e)),
    };
    let hasher = crate::audit::chain::Hasher::new(key.clone());
    let mut prev: Option<(u64, String)> = None;
    let mut first = None;
    let mut alg_seen = String::new();
    let mut hashes_checked = true;
    for line in lines {
        let fail = |r: &mut Report, seq: Option<u64>, msg: String| {
            r.error(
                "audit-chain-broken",
                "audit",
                format!(
                    "{shown}: {}{msg}",
                    seq.map(|s| format!("record seq {s}: ")).unwrap_or_default()
                ),
                "run denali verify-audit on the file for the full report; investigate before rotating it away",
            );
        };
        let v: serde_json::Value = match serde_json::from_slice(line) {
            Ok(v) => v,
            Err(e) => {
                fail(
                    &mut r,
                    prev.as_ref().map(|p| p.0 + 1),
                    format!("not a JSON record ({e})"),
                );
                return finish(r);
            }
        };
        let (Some(seq), Some(p), Some(alg), Some(hash)) = (
            v["seq"].as_u64(),
            v["prev"].as_str(),
            v["alg"].as_str(),
            v["hash"].as_str(),
        ) else {
            fail(&mut r, None, "record without seq/prev/alg/hash".into());
            return finish(r);
        };
        if let Some((pseq, phash)) = &prev {
            if seq != pseq + 1 {
                fail(
                    &mut r,
                    Some(seq),
                    format!("sequence break (expected {})", pseq + 1),
                );
                return finish(r);
            }
            if p != phash {
                fail(
                    &mut r,
                    Some(seq),
                    format!("prev does not match the hash of seq {pseq}"),
                );
                return finish(r);
            }
        }
        let can_hash = alg == crate::audit::chain::ALG_SHA
            || (alg == crate::audit::chain::ALG_HMAC && hasher.has_key());
        if can_hash {
            let Some((body, stored)) = split_line(line) else {
                fail(&mut r, Some(seq), "malformed hash suffix".into());
                return finish(r);
            };
            let h = if alg == crate::audit::chain::ALG_SHA {
                crate::audit::chain::Hasher::new(None).digest(p, &body)
            } else {
                hasher.digest(p, &body)
            };
            if h != stored {
                fail(
                    &mut r,
                    Some(seq),
                    "hash mismatch: the record was modified".into(),
                );
                return finish(r);
            }
        } else {
            hashes_checked = false;
        }
        alg_seen = alg.to_string();
        first.get_or_insert(seq);
        prev = Some((seq, hash.to_string()));
    }
    let (last, _) = prev.unwrap_or_default();
    let mut msg = format!(
        "{shown}: last {} record(s) verified (seq {}..={last}, {alg_seen})",
        lines.len(),
        first.unwrap_or(0)
    );
    if partial {
        msg.push_str("; last line still being written");
    }
    if hashes_checked {
        r.ok("audit-chain-tail", "audit", msg);
    } else {
        r.info(
            "audit-chain-tail",
            "audit",
            format!(
                "{msg}: linkage only, the HMAC key is not readable here{}",
                key_note.map(|e| format!(" ({e})")).unwrap_or_default()
            ),
            Some(
                "run doctor as root (or with access to audit.hmac_key_file) to recompute the HMACs",
            ),
        );
    }
    finish(r)
}

fn disk(r: &mut Report, path: &Path, max_file_mb: u64, max_files: usize) {
    let Some((free, total)) = files::disk_space(path) else {
        return;
    };
    const MIB: u64 = 1024 * 1024;
    let gib = |b: u64| format!("{:.1} GiB", b as f64 / (1024.0 * MIB as f64));
    let need = if max_file_mb > 0 {
        max_file_mb * MIB * (max_files as u64 + 1)
    } else {
        0
    };
    let msg = format!("{} free of {} on the audit volume", gib(free), gib(total));
    if free < 100 * MIB {
        r.error(
            "audit-disk-low",
            "audit",
            msg,
            "free space now: when the disk fills, audit records are dropped",
        );
    } else if free < MIB * 1024 || free * 20 < total {
        r.warn(
            "audit-disk-low",
            "audit",
            msg,
            "free space or move audit.path to a larger volume",
        );
    } else if need > free {
        r.warn(
            "audit-disk-low",
            "audit",
            format!("{msg}; the rotated log may need up to {}", gib(need)),
            "lower audit.max_file_mb / max_files or free space",
        );
    } else {
        r.ok("audit-disk", "audit", msg);
    }
}

// ------------------------------------------------------------------------------------------
// Host: systemd, clock

async fn command(t: Duration, prog: &str, args: &[&str]) -> Option<String> {
    let out = tokio::time::timeout(
        t,
        tokio::process::Command::new(prog)
            .args(args)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

async fn systemd(t: Duration) -> Vec<Finding> {
    let mut r = Report::default();
    let Some(out) = command(
        t,
        "systemctl",
        &[
            "show",
            "denali",
            "--property=LoadState,ActiveState,SubState,NRestarts",
        ],
    )
    .await
    else {
        r.info(
            "systemd-none",
            "host",
            "systemctl not available: service state not checked",
            None,
        );
        return finish(r);
    };
    let get = |k: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(k).and_then(|v| v.strip_prefix('=')))
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let (load, active, sub, restarts) = (
        get("LoadState"),
        get("ActiveState"),
        get("SubState"),
        get("NRestarts"),
    );
    if load.is_empty() || load == "not-found" {
        r.info(
            "systemd-none",
            "host",
            "no denali.service unit on this host",
            None,
        );
    } else if active == "active" {
        r.ok(
            "systemd-active",
            "host",
            format!("denali.service is {active} ({sub})"),
        );
        if let Ok(n) = restarts.parse::<u64>()
            && n > 0
        {
            r.warn(
                "systemd-restarts",
                "host",
                format!(
                    "denali.service was restarted {n} time(s) by systemd (crashes or failed starts)"
                ),
                "journalctl -u denali -n 100 shows why",
            );
        }
    } else {
        r.warn(
            "systemd-inactive",
            "host",
            format!("denali.service is {active} ({sub})"),
            "journalctl -u denali -n 50, then systemctl start denali",
        );
    }
    finish(r)
}

async fn clock(t: Duration) -> Vec<Finding> {
    let mut r = Report::default();
    match command(t, "timedatectl", &["show", "-p", "NTPSynchronized", "--value"]).await {
        Some(s) if s.trim() == "yes" => r.ok("clock-ntp", "host", "system clock is NTP-synchronised"),
        Some(s) if s.trim() == "no" => r.warn(
            "clock-unsynced",
            "host",
            "system clock is not NTP-synchronised: OIDC token times, certificate checks and cluster change stamps depend on it",
            "timedatectl set-ntp true (or configure chrony)",
        ),
        _ => r.info("clock-unknown", "host", "clock sync state unknown (no timedatectl)", None),
    }
    finish(r)
}

// ------------------------------------------------------------------------------------------
// Running instance and updates

/// Sum of the samples of a Prometheus metric (optionally only lines containing `filter`).
pub(crate) fn metric(text: &str, name: &str, filter: &str) -> Option<f64> {
    let mut found = false;
    let mut sum = 0.0;
    for l in text.lines() {
        if l.starts_with('#') {
            continue;
        }
        let Some((key, val)) = l.rsplit_once(' ') else {
            continue;
        };
        let base = key.split('{').next().unwrap_or("");
        if base == name
            && key.contains(filter)
            && let Ok(v) = val.trim().parse::<f64>()
        {
            sum += v;
            found = true;
        }
    }
    found.then_some(sum)
}

async fn instance(
    base: Option<String>,
    token: Option<String>,
    mode: crate::core::Mode,
    t: Duration,
) -> Vec<Finding> {
    let mut r = Report::default();
    let Some(base) = base else { return finish(r) };
    if !healthz(&base, t).await {
        r.info(
            "instance-down",
            "instance",
            format!("no Denali admin API answers on {base}"),
            Some("start it (systemctl start denali) if it should be running"),
        );
        return finish(r);
    }
    let Ok(tls) = net::tls_client(None, true) else {
        return finish(r);
    };
    let headers: Vec<(&str, String)> = token
        .iter()
        .map(|t| ("authorization", format!("Bearer {t}")))
        .collect();
    let stats = match net::get(&format!("{base}/api/stats"), &headers, tls.clone(), t).await {
        Ok(resp) if resp.status == 200 => {
            serde_json::from_slice::<serde_json::Value>(&resp.body).ok()
        }
        Ok(resp) if resp.status == 401 || resp.status == 403 => {
            r.info(
                "instance-auth",
                "instance",
                format!(
                    "Denali answers on {base}, but /api/stats needs a token (HTTP {})",
                    resp.status
                ),
                Some("export DENALI_TOKEN=<admin token> to see mode, version and counters"),
            );
            return finish(r);
        }
        Ok(resp) => {
            r.warn(
                "instance-api",
                "instance",
                format!("{base}/api/stats answered HTTP {}", resp.status),
                "check journalctl -u denali",
            );
            return finish(r);
        }
        Err(e) => {
            r.warn(
                "instance-api",
                "instance",
                e.to_string(),
                "check journalctl -u denali",
            );
            return finish(r);
        }
    };
    let Some(s) = stats else { return finish(r) };
    let version = s["version"].as_str().unwrap_or("?").to_string();
    let running_mode = s["mode"].as_str().unwrap_or("?").to_string();
    let up = s["uptime_secs"].as_u64().unwrap_or(0);
    r.ok(
        "instance",
        "instance",
        format!(
            "running Denali {version} on {base}: mode {running_mode}, up {}h{:02}m",
            up / 3600,
            (up % 3600) / 60
        ),
    );
    if version != env!("CARGO_PKG_VERSION") {
        r.warn(
            "instance-version",
            "instance",
            format!(
                "the running instance is {version}, this binary is {}",
                env!("CARGO_PKG_VERSION")
            ),
            "systemctl restart denali to run the installed binary",
        );
    }
    let cfg_mode = serde_json::to_value(mode)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string));
    if cfg_mode.as_deref().is_some_and(|m| m != running_mode) {
        r.info(
            "instance-mode",
            "instance",
            format!(
                "running mode is {running_mode} but the config says {} (a console override, or a config not reloaded)",
                cfg_mode.unwrap_or_default()
            ),
            Some("check Overrides in the console, or systemctl reload denali"),
        );
    }
    if let Ok(resp) = net::get(&format!("{base}/metrics"), &headers, tls, t).await
        && resp.status == 200
    {
        let text = String::from_utf8_lossy(&resp.body);
        let mut problems = Vec::new();
        for (name, filter, what) in [
            ("denali_audit_write_errors_total", "", "audit write errors"),
            ("denali_audit_dropped_total", "", "audit records dropped"),
            (
                "denali_audit_sink_records_total",
                "result=\"failed\"",
                "sink records failed",
            ),
            (
                "denali_audit_sink_records_total",
                "result=\"dropped\"",
                "sink records dropped",
            ),
        ] {
            if let Some(v) = metric(&text, name, filter)
                && v > 0.0
            {
                problems.push(format!("{what}: {v}"));
            }
        }
        if problems.is_empty() {
            r.ok(
                "instance-metrics",
                "instance",
                "no audit write errors, drops or sink failures since start",
            );
        } else {
            r.warn(
                "instance-errors",
                "instance",
                format!("since start: {}", problems.join(", ")),
                "see Audit and SIEM sinks in the console; check disk space and the collectors",
            );
        }
    }
    finish(r)
}

pub(crate) fn version_tuple(v: &str) -> Option<(u64, u64, u64)> {
    let v = v.trim().trim_start_matches('v');
    let core = v.split(['-', '+']).next()?;
    let mut it = core.split('.').map(|x| x.parse::<u64>().ok());
    Some((
        it.next()??,
        it.next().flatten().unwrap_or(0),
        it.next().flatten().unwrap_or(0),
    ))
}

async fn update(t: Duration) -> Vec<Finding> {
    let mut r = Report::default();
    let url = "https://api.github.com/repos/ismoilovdevml/denali/releases/latest";
    let res = async {
        let tls = net::tls_client(None, true)?;
        let resp = net::get(
            url,
            &[("accept", "application/vnd.github+json".into())],
            tls,
            t,
        )
        .await?;
        if resp.status != 200 {
            anyhow::bail!("GitHub answered HTTP {}", resp.status);
        }
        let v: serde_json::Value = serde_json::from_slice(&resp.body)?;
        v["tag_name"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("no tag_name in the answer"))
    }
    .await;
    let ours = env!("CARGO_PKG_VERSION");
    match res {
        Ok(tag) => match (version_tuple(&tag), version_tuple(ours)) {
            (Some(latest), Some(cur)) if latest > cur => r.info(
                "update-available",
                "update",
                format!("Denali {tag} is available (this binary is {ours})"),
                Some("read docs/releases, then re-run install.sh to upgrade"),
            ),
            _ => r.ok(
                "update",
                "update",
                format!("up to date ({ours}, latest release {tag})"),
            ),
        },
        Err(e) => r.info(
            "update-check-failed",
            "update",
            format!("update check failed: {e}"),
            None,
        ),
    }
    finish(r)
}
