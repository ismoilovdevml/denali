//! TOML configuration. Each module owns its own section struct; this file only stitches them together.

use crate::core::Mode;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Default `server.inspect_body_bytes`, also the decompression cap when neither is configured.
pub const DEFAULT_INSPECT_BODY_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub tls: Option<TlsConfig>,
    pub waf: WafConfig,
    pub access: crate::rules::AccessConfig,
    pub detect: crate::detect::DetectConfig,
    pub bot: crate::bot::BotConfig,
    pub audit: crate::audit::AuditConfig,
    pub admin: crate::admin::AdminConfig,
    pub auth: crate::auth::AuthConfig,
    pub geoip: crate::geo::GeoConfig,
    pub cluster: crate::cluster::ClusterConfig,
    pub log: crate::logging::LogConfig,
    /// Alert rules and notification channels (`[alert]`).
    pub alert: crate::alert::AlertConfig,
    /// Threat-intelligence IP feeds (`[[intel.feed]]`).
    pub intel: crate::intel::IntelConfig,
    /// API protection: GraphQL limits, OpenAPI schemas, discovery (`[api]`).
    pub api: crate::apisec::ApiConfig,
    /// Response data-loss prevention (`[dlp]`).
    pub dlp: crate::dlp::DlpConfig,
    /// Account-takeover and credential-stuffing detection (`[[ato.endpoint]]`).
    pub ato: crate::ato::AtoConfig,
    /// Object enumeration (BOLA / IDOR) detection (`[bola]`).
    pub bola: crate::bola::BolaConfig,
    /// Signed rule bundles (`[bundles]`).
    pub bundles: crate::detect::bundle::BundleConfig,
    /// WebSocket message inspection (`[websocket]`).
    pub websocket: crate::wsinspect::WsConfig,
    /// Bearer token verification on API paths (`[[jwt]]`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub jwt: Vec<crate::apijwt::JwtPolicy>,
    /// Cluster-wide rate limits through Valkey / Redis (`[rate_store]`).
    pub rate_store: crate::ratestore::RateStoreConfig,
    /// Branded block and challenge pages per host (`[[branding]]`).
    #[serde(rename = "branding")]
    pub branding: Vec<crate::branding::BrandingConfig>,
    #[serde(rename = "route")]
    pub routes: Vec<RouteConfig>,
    #[serde(rename = "rule")]
    pub rules: Vec<crate::rules::RuleConfig>,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut cfg: Config = toml::from_str(text)?;
        cfg.resolve();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Fill settings derived from others when they are not set explicitly.
    fn resolve(&mut self) {
        // `waf.host_mode` keys are compared normalized (lowercase, no port or trailing dot).
        if !self.waf.host_mode.is_empty() {
            let hm = std::mem::take(&mut self.waf.host_mode);
            self.waf.host_mode = hm
                .into_iter()
                .map(|(k, v)| (normalize_host_glob(&k).unwrap_or(k), v))
                .collect();
        }
        // A compressed body gets the same room as the same body sent plain: a 600 KiB JSON must
        // not pass plain and fail with proto-009 when gzip-encoded.
        if self.detect.max_decompressed_bytes.is_none() {
            let largest = self
                .server
                .body_override
                .iter()
                .filter_map(|o| o.inspect_body_bytes)
                .fold(self.server.inspect_body_bytes, usize::max);
            self.detect.max_decompressed_bytes = Some(largest);
        }
    }

    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        if self.server.upstream.is_empty() && self.routes.is_empty() {
            anyhow::bail!("set server.upstream or at least one [[route]]");
        }
        self.alert.validate()?;
        self.intel.validate()?;
        self.rate_store.validate()?;
        if self.rate_store.enabled() && self.cluster.rate_scale == crate::cluster::RateScale::Divide
        {
            anyhow::bail!(
                "[rate_store] and cluster.rate_scale = \"divide\" both scale the rate limits for the cluster: use one (rate_store counts exactly, divide only splits the limit)"
            );
        }
        validate_packs("detect.packs", &self.detect.packs)?;
        for (i, r) in self.routes.iter().enumerate() {
            if let Some(p) = &r.packs {
                validate_packs(&format!("route[{i}].packs"), p)?;
            }
        }
        crate::branding::BrandingConfig::validate(&self.branding)?;
        for l in &self.bot.path_limits {
            crate::bot::LimitKey::parse(&l.key)
                .map_err(|e| anyhow::anyhow!("bot.path_limits {:?}: {e}", l.path))?;
            if l.path.is_empty()
                || l.rps.is_nan()
                || l.rps <= 0.0
                || l.burst.is_nan()
                || l.burst < 1.0
            {
                anyhow::bail!(
                    "bot.path_limits {:?}: set path, rps > 0 and burst >= 1",
                    l.path
                );
            }
        }
        crate::rules::parse_nets(&self.bot.trusted_networks)
            .map_err(|e| anyhow::anyhow!("bot.trusted_networks: {e}"))?;
        for c in &self.bot.service_clients {
            crate::rules::parse_nets(&c.networks)
                .map_err(|e| anyhow::anyhow!("bot.service_clients {:?}: {e}", c.name))?;
            if c.networks.is_empty() && c.user_agents.is_empty() {
                anyhow::bail!(
                    "bot.service_clients {:?}: set networks and/or user_agents",
                    c.name
                );
            }
        }
        for u in self.server.upstream.iter() {
            crate::net::upstream::parse_target(u, self.server.upstream_http2)?;
        }
        for r in &self.routes {
            if r.upstream.is_empty() {
                anyhow::bail!("route {:?} has no upstream", r.hosts);
            }
            for u in r.upstream.iter() {
                crate::net::upstream::parse_target(u, r.upstream_http2.unwrap_or(false))?;
            }
        }
        crate::rules::parse_nets(&self.server.trusted_proxies)
            .map_err(|e| anyhow::anyhow!("server.trusted_proxies: {e}"))?;
        if let Some(l) = &self.admin.trusted_proxies {
            crate::rules::parse_nets(l)
                .map_err(|e| anyhow::anyhow!("admin.trusted_proxies: {e}"))?;
        }
        // Upstream TLS files: readable and parseable, or the config is refused.
        crate::net::tls::upstream_client_config(&self.server)?;
        crate::apijwt::JwtGate::compile(&self.jwt)?;
        self.bundles.validate()?;
        if self
            .server
            .api_path_prefixes
            .iter()
            .any(|p| !p.starts_with('/'))
        {
            anyhow::bail!("server.api_path_prefixes: every prefix must start with '/'");
        }
        for k in self.waf.host_mode.keys() {
            normalize_host_glob(k).map_err(|e| anyhow::anyhow!("waf.host_mode: {e}"))?;
        }
        if let Some(t) = &self.tls {
            t.entries()?;
        }
        for o in &self.server.body_override {
            if o.paths.is_empty() || o.paths.iter().any(|p| !p.starts_with(['/', '*'])) {
                anyhow::bail!(
                    "server.body_override: paths must be non-empty globs starting with '/' or '*'"
                );
            }
            if o.inspect_body_bytes.is_none() && o.uninspected_body.is_none() {
                anyhow::bail!(
                    "server.body_override {:?}: set inspect_body_bytes and/or uninspected_body",
                    o.paths
                );
            }
        }
        if let Some(p) = &self.server.health_path
            && !p.starts_with('/')
        {
            anyhow::bail!("server.health_path must start with '/'");
        }
        self.auth.validate()?;
        self.geoip.validate()?;
        crate::cluster::validate(self)?;
        Ok(())
    }

    /// Index of the `[[route]]` serving this Host header (port stripped, case-insensitive);
    /// None = the default `server.upstream`.
    pub fn route_for(&self, host: &str) -> Option<usize> {
        let h = crate::net::host::normalized_host(host);
        self.routes
            .iter()
            .position(|r| r.hosts.iter().any(|x| host_matches(x, &h)))
    }

    /// The mode set for this Host header specifically, and where it comes from: a matching
    /// `waf.host_mode` entry (exact host first, then the longest `*.` wildcard), else the `mode`
    /// of the `[[route]]` serving it. None = the global `waf.mode` applies.
    pub fn mode_override(&self, host: &str) -> Option<(Mode, ModeSource)> {
        let hm = &self.waf.host_mode;
        if hm.is_empty() && self.routes.iter().all(|r| r.mode.is_none()) {
            return None;
        }
        let h = crate::net::host::normalized_host(host);
        if let Some(m) = hm.get(&h) {
            return Some((*m, ModeSource::Host(h)));
        }
        // The most specific pattern: one that starts with a name (`stage-*`, picking an environment)
        // beats one that starts with `*` (`*.trk.uz`, a whole domain); then the most literal
        // characters.
        let wild = hm
            .iter()
            .filter(|(p, _)| p.contains('*') && host_glob_matches(p, &h))
            .max_by_key(|(p, _)| {
                (
                    !p.starts_with('*'),
                    p.bytes().filter(|b| *b != b'*').count(),
                )
            });
        if let Some((p, m)) = wild {
            return Some((*m, ModeSource::Host(p.clone())));
        }
        let i = self
            .routes
            .iter()
            .position(|r| r.hosts.iter().any(|x| host_matches(x, &h)))?;
        self.routes[i].mode.map(|m| (m, ModeSource::Route(i)))
    }

    /// Upstream list for a Host header.
    pub fn upstream_for(&self, host: &str) -> &Upstreams {
        match self.route_for(host) {
            Some(i) => &self.routes[i].upstream,
            None => &self.server.upstream,
        }
    }
}

/// Where a per-host mode comes from (see [`Config::mode_override`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModeSource {
    /// A `waf.host_mode` key (as normalized).
    Host(String),
    /// The `[[route]]` at this index.
    Route(usize),
}

/// A Host pattern as used in `waf.host_mode` keys: an exact host or `*.example.com`, lowercase,
/// no port, no trailing dot. Err = a user-facing reason.
pub fn normalize_host_pattern(p: &str) -> Result<String, String> {
    let raw = p.trim();
    if raw.contains(['/', '@', ' ', '?', '#']) {
        return Err(format!(
            "{p:?}: expected a host name or *.example.com (no scheme, path or spaces)"
        ));
    }
    let n = crate::net::host::normalized_host(raw);
    let body = n.strip_prefix("*.").unwrap_or(&n);
    if body.is_empty()
        || n.len() > 253
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:_".contains(&b))
    {
        return Err(format!(
            "{p:?}: expected a host name or *.example.com (no scheme, path or spaces)"
        ));
    }
    Ok(n)
}

/// A `waf.host_mode` key: a host name, or a pattern with `*` (one or more characters) anywhere:
/// `*.example.com`, `stage-*`, `stage-*.example.com`, `*-test.example.com`. Lowercase, no port, no
/// trailing dot; at most four `*` and at least three other characters. Err = a user-facing reason.
pub fn normalize_host_glob(p: &str) -> Result<String, String> {
    let raw = p.trim();
    let bad = || {
        format!(
            "{p:?}: expected a host name or a pattern such as *.example.com or stage-* (no scheme, path or spaces)"
        )
    };
    if raw.contains(['/', '@', ' ', '?', '#']) {
        return Err(bad());
    }
    let n = crate::net::host::normalized_host(raw);
    let stars = n.bytes().filter(|b| *b == b'*').count();
    let literal = n.len() - stars;
    if n.is_empty()
        || n.len() > 253
        || stars > 4
        || (stars > 0 && literal < 3)
        || n.contains("**")
        || !n
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:_*".contains(&b))
    {
        return Err(bad());
    }
    Ok(n)
}

/// A [`normalize_host_glob`] pattern against an already normalized host (`*` = one or more
/// characters, dots included). Iterative, with one backtrack point: at most pattern × host steps
/// whatever the pattern, so a long Host header cannot make it explode.
pub(crate) fn host_glob_matches(pattern: &str, host: &str) -> bool {
    // `*` (one or more) is "any one character" followed by "zero or more".
    const ANY: u8 = 0;
    const STAR: u8 = 1;
    let mut p: Vec<u8> = Vec::with_capacity(pattern.len() + 4);
    for b in pattern.bytes() {
        if b == b'*' {
            p.extend_from_slice(&[ANY, STAR]);
        } else {
            p.push(b);
        }
    }
    let h = host.as_bytes();
    let (mut pi, mut hi) = (0usize, 0usize);
    let mut back: Option<(usize, usize)> = None; // (pattern index after the star, host index)
    while hi < h.len() {
        if pi < p.len() && p[pi] == STAR {
            back = Some((pi + 1, hi));
            pi += 1;
        } else if pi < p.len() && (p[pi] == ANY || p[pi] == h[hi]) {
            pi += 1;
            hi += 1;
        } else if let Some((bp, bh)) = back {
            // Let the last star take one more character and retry from there.
            back = Some((bp, bh + 1));
            pi = bp;
            hi = bh + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == STAR {
        pi += 1;
    }
    pi == p.len()
}

/// `pattern` (exact or `*.suffix`) against an already normalized host.
fn validate_packs(field: &str, packs: &[String]) -> anyhow::Result<()> {
    for p in packs {
        if !p.eq_ignore_ascii_case("all")
            && !crate::detect::packs::PACKS
                .iter()
                .any(|d| d.name.eq_ignore_ascii_case(p))
        {
            anyhow::bail!(
                "{field}: unknown pack {p:?} (known: all, {})",
                crate::detect::packs::PACKS
                    .iter()
                    .map(|d| d.name)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    Ok(())
}

pub(crate) fn host_matches(pattern: &str, host: &str) -> bool {
    let p = crate::net::host::normalized_host(pattern);
    if let Some(suffix) = p.strip_prefix("*.") {
        host.ends_with(&format!(".{suffix}"))
    } else {
        p == host
    }
}

/// `server.proxy_tls_headers`: header names (lower case) of TLS details from a trusted proxy.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyTlsHeaders {
    pub ja4: Option<String>,
    pub sni: Option<String>,
    pub alpn: Option<String>,
}

impl ProxyTlsHeaders {
    pub fn is_empty(&self) -> bool {
        self.ja4.is_none() && self.sni.is_none() && self.alpn.is_none()
    }
}

/// One upstream URL or a list of them (round-robin with health checks).
/// `"http://a"` and `["http://a", "http://b"]` are both accepted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Upstreams(pub Vec<String>);

impl Upstreams {
    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|u| u.trim().is_empty())
    }
    pub fn iter(&self) -> impl Iterator<Item = &String> {
        self.0.iter().filter(|u| !u.trim().is_empty())
    }
    pub fn first(&self) -> &str {
        self.iter().next().map(|s| s.as_str()).unwrap_or("")
    }
}

impl From<&str> for Upstreams {
    fn from(s: &str) -> Self {
        Upstreams(vec![s.to_string()])
    }
}

impl From<String> for Upstreams {
    fn from(s: String) -> Self {
        Upstreams(vec![s])
    }
}

impl std::fmt::Display for Upstreams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.join(", "))
    }
}

impl Serialize for Upstreams {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.0.len() == 1 {
            s.serialize_str(&self.0[0])
        } else {
            self.0.serialize(s)
        }
    }
}

impl<'de> Deserialize<'de> for Upstreams {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(String),
            Many(Vec<String>),
        }
        Ok(match OneOrMany::deserialize(d)? {
            OneOrMany::One(s) if s.is_empty() => Upstreams(vec![]),
            OneOrMany::One(s) => Upstreams(vec![s]),
            OneOrMany::Many(v) => Upstreams(v),
        })
    }
}

/// What to do with a parseable body (JSON, form, XML, text) that is larger than
/// `inspect_body_bytes`, i.e. partly uninspected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum UninspectedPolicy {
    #[default]
    Block,
    Log,
    Allow,
}

/// Per-path body inspection settings: `[[server.body_override]]`. The first entry whose `paths`
/// glob matches the normalized request path wins; unset fields keep the `[server]` values.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BodyOverride {
    /// `*` globs on the normalized path, matched case-sensitively (a spelling that misses gets
    /// the `[server]` values).
    pub paths: Vec<String>,
    /// Replaces `server.inspect_body_bytes` on these paths.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inspect_body_bytes: Option<usize>,
    /// Replaces `server.uninspected_body` on these paths.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uninspected_body: Option<UninspectedPolicy>,
}

/// What to do when the blocking inspection pool and its queue are full.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OverloadPolicy {
    /// Answer 503: the body cannot be inspected now.
    #[default]
    Block,
    /// Forward without body inspection (logged with an `inspect-overload` finding).
    Allow,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Plain HTTP listener.
    pub listen: Option<String>,
    /// Default upstream, e.g. "http://127.0.0.1:3000", or a list for round-robin.
    /// `h2c://host:port` speaks HTTP/2 with prior knowledge (gRPC).
    /// Headers a trusted TLS-terminating proxy sets with what it saw of the client's TLS
    /// (`ja4 = "x-ja4"`, `sni = "x-tls-sni"`, `alpn = "x-tls-alpn"`). Read only from
    /// `trusted_proxies`, and only when Denali did not terminate TLS itself; JA4 rules, the JA4
    /// bot signals and JA4 rate keys then work behind the proxy.
    pub proxy_tls_headers: ProxyTlsHeaders,
    pub upstream: Upstreams,
    /// Hard cap on request body size (bytes); larger requests get 413.
    pub max_body_bytes: usize,
    /// Bytes of body handed to inspectors. The rest is streamed to the upstream uninspected.
    pub inspect_body_bytes: usize,
    /// Bodies inspected beyond this size run on the blocking inspection pool.
    pub inline_inspect_bytes: usize,
    /// Blocking inspection threads; 0 = one per CPU.
    pub inspect_workers: usize,
    /// Large-body inspections allowed to wait for a worker before `inspect_overload` applies.
    pub inspect_queue: usize,
    pub inspect_overload: OverloadPolicy,
    /// Parseable body (JSON, form, XML, text) larger than `inspect_body_bytes`.
    pub uninspected_body: UninspectedPolicy,
    /// Per-path `inspect_body_bytes` / `uninspected_body`: `[[server.body_override]]` tables.
    pub body_override: Vec<BodyOverride>,
    /// Large-body inspections one client (IPv6: per /64) may hold, running or queued; beyond it
    /// that client gets 503 whatever `inspect_overload` says. 0 = no per-client cap.
    pub inspect_queue_per_ip: usize,
    /// CIDRs whose X-Forwarded-For / X-Real-IP we trust for the client address.
    pub trusted_proxies: Vec<String>,
    /// Read a PROXY protocol header (v1 or v2) from connections of `trusted_proxies`: an L4 load
    /// balancer (HAProxy, NLB, F5) in front passes the client address that way. Connections from
    /// other peers are never read for one.
    pub proxy_protocol: bool,
    /// Listen queue for connections not yet accepted (the kernel caps it at net.core.somaxconn).
    pub listen_backlog: u32,
    /// Accept loops per listener. Above 1 they share the port with SO_REUSEPORT (Linux), and the
    /// kernel spreads new connections across them: more accepts per second on many cores.
    pub acceptors: usize,
    /// Time to the upstream's response headers.
    pub upstream_timeout_secs: u64,
    /// Whole upstream exchange including the response body; 0 = no limit (streams, downloads).
    pub upstream_total_timeout_secs: u64,
    pub connect_timeout_secs: u64,
    /// Extra CA certificates (PEM bundle) trusted for https:// upstreams, next to the public roots:
    /// a bank's or company's internal CA. Read at start (a restart applies a change).
    pub upstream_ca_file: Option<String>,
    /// Client certificate and key (PEM) presented to https:// upstreams that require mutual TLS.
    pub upstream_client_cert: Option<String>,
    pub upstream_client_key: Option<String>,
    /// Idle keep-alive connections kept per upstream host. Raise it (1,024-4,096) when one backend
    /// takes thousands of requests at once, so connections are reused instead of re-opened.
    pub upstream_pool_max_idle: usize,
    /// Speak HTTP/2 to http(s) upstreams (h2c prior knowledge for http://).
    pub upstream_http2: bool,
    /// Active health check: GET this path on every upstream target.
    pub health_path: Option<String>,
    pub health_interval_secs: u64,
    /// Passive health: how long a failing target stays out of rotation.
    pub upstream_eject_secs: u64,
    /// Consecutive 5xx responses that eject a target; 0 = only connect errors eject.
    pub upstream_eject_after_5xx: u32,
    /// Set the Server header on WAF-generated pages to this value.
    pub server_header: String,
    /// Path prefixes of JSON APIs. Block, challenge and rate-limit answers on these paths are JSON
    /// (`{"error":"blocked_by_waf","reference":"<event id>"}`) instead of an HTML page, as they are
    /// for any request whose `Accept` prefers JSON or whose body is JSON.
    pub api_path_prefixes: Vec<String>,
    /// Time allowed for the whole request body; 0 = no limit. Slow-drip clients are cut off by
    /// `min_body_rate_bytes` long before this, so it only has to bound a legitimate slow upload.
    pub body_timeout_secs: u64,
    /// Minimum average body upload rate (bytes/s) once the grace period has passed; 0 = off.
    pub min_body_rate_bytes: u64,
    pub min_body_rate_grace_secs: u64,
    /// Time allowed for an HTTP/1 client to send the request headers.
    pub header_timeout_secs: u64,
    /// Open client connections across all listeners; 0 = unlimited.
    pub max_connections: usize,
    /// Open client connections per IP (IPv6: per /64); trusted proxies are exempt. 0 = unlimited.
    pub max_connections_per_ip: u32,
    /// TCP keepalive idle time for client connections; 0 = off.
    pub tcp_keepalive_secs: u64,
    /// On SIGTERM / Ctrl-C: time for in-flight requests and WebSockets to finish.
    pub shutdown_grace_secs: u64,
    pub h2_max_concurrent_streams: u32,
    pub h2_max_header_list_bytes: u32,
    pub h2_keepalive_timeout_secs: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: Some("0.0.0.0:8080".into()),
            proxy_tls_headers: ProxyTlsHeaders::default(),
            upstream: Upstreams::default(),
            max_body_bytes: 16 * 1024 * 1024,
            inspect_body_bytes: DEFAULT_INSPECT_BODY_BYTES,
            inline_inspect_bytes: 16 * 1024,
            inspect_workers: 0,
            inspect_queue: 256,
            inspect_overload: OverloadPolicy::Block,
            uninspected_body: UninspectedPolicy::Block,
            body_override: vec![],
            inspect_queue_per_ip: 16,
            trusted_proxies: vec![],
            upstream_timeout_secs: 60,
            upstream_total_timeout_secs: 0,
            connect_timeout_secs: 5,
            upstream_ca_file: None,
            upstream_client_cert: None,
            upstream_client_key: None,
            upstream_pool_max_idle: 256,
            proxy_protocol: false,
            listen_backlog: 4096,
            acceptors: 1,
            upstream_http2: false,
            health_path: None,
            health_interval_secs: 10,
            upstream_eject_secs: 10,
            upstream_eject_after_5xx: 5,
            server_header: "denali".into(),
            api_path_prefixes: vec!["/api/".into()],
            body_timeout_secs: 120,
            min_body_rate_bytes: 1024,
            min_body_rate_grace_secs: 5,
            header_timeout_secs: 15,
            max_connections: 10_000,
            max_connections_per_ip: 256,
            tcp_keepalive_secs: 60,
            shutdown_grace_secs: 20,
            h2_max_concurrent_streams: 256,
            h2_max_header_list_bytes: 64 * 1024,
            h2_keepalive_timeout_secs: 20,
        }
    }
}

impl ServerConfig {
    /// Effective `(inspect_body_bytes, uninspected_body)` for a normalized request path.
    pub fn body_policy(&self, norm_path: &str) -> (usize, UninspectedPolicy) {
        let o = self
            .body_override
            .iter()
            .find(|o| o.paths.iter().any(|p| crate::detect::glob(p, norm_path)));
        (
            o.and_then(|o| o.inspect_body_bytes)
                .unwrap_or(self.inspect_body_bytes),
            o.and_then(|o| o.uninspected_body)
                .unwrap_or(self.uninspected_body),
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TlsConfig {
    pub listen: String,
    /// Either one PEM path (with `key`), or `[[tls.cert]]` entries selected by SNI:
    /// `hosts = ["a.example.com", "*.example.org"], cert = "...", key = "..."`.
    /// The entry without `hosts` is the default (else the first entry).
    pub cert: CertSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CertSource {
    Path(String),
    List(Vec<SniCert>),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SniCert {
    #[serde(default)]
    pub hosts: Vec<String>,
    pub cert: String,
    pub key: String,
}

impl TlsConfig {
    /// Every certificate entry; a single `cert`/`key` pair becomes the default entry.
    pub fn entries(&self) -> anyhow::Result<Vec<SniCert>> {
        match &self.cert {
            CertSource::Path(c) => {
                let key = self.key.clone().ok_or_else(|| {
                    anyhow::anyhow!("tls.key is required with tls.cert = \"path\"")
                })?;
                Ok(vec![SniCert {
                    hosts: vec![],
                    cert: c.clone(),
                    key,
                }])
            }
            CertSource::List(v) if v.is_empty() => anyhow::bail!("tls: no [[tls.cert]] entries"),
            CertSource::List(v) => Ok(v.clone()),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct WafConfig {
    pub mode: Mode,
    /// Anomaly score at or above which a request is blocked.
    pub block_threshold: u32,
    /// Score at or above which a request is logged (but allowed). Any finding other than a
    /// low-signal `bot-suspicion` notice is logged regardless of its score; a request whose only
    /// findings are such notices is logged only when their total reaches this threshold.
    /// Default 4: above the largest suspicion score (3), so plain HTTP-library traffic
    /// (okhttp, axios, Dart) is counted as allowed instead of flooding the audit log.
    pub log_threshold: u32,
    /// Mode per Host header: `"app.example.com" = "block"`, `"*.example.org" = "monitor"`,
    /// `"stage-*" = "monitor"`. `*` stands for one or more characters anywhere in the name. An
    /// exact host wins over a pattern, a pattern starting with a name (`stage-*`) over one starting
    /// with `*` (`*.example.org`), then the one with more literal characters, and any entry here
    /// over the `mode` of a `[[route]]`. Hosts not listed follow the route's mode, else `mode`.
    pub host_mode: std::collections::BTreeMap<String, Mode>,
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Block,
            block_threshold: 5,
            log_threshold: 4,
            host_mode: Default::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteConfig {
    /// Exact hosts or "*.example.com" wildcards.
    pub hosts: Vec<String>,
    /// One URL or a list (round-robin with health checks).
    pub upstream: Upstreams,
    /// Overrides `server.upstream_http2` for this route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_http2: Option<bool>,
    /// Overrides `server.upstream_timeout_secs` for these hosts (a slow report export, a fast API).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_timeout_secs: Option<u64>,
    /// Overrides `server.upstream_total_timeout_secs` for these hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_total_timeout_secs: Option<u64>,
    /// `"block"` or `"monitor"` for these hosts; unset = `waf.mode`. A matching `waf.host_mode`
    /// entry (file or console) wins over it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// Managed rule packs for these hosts, in place of `detect.packs`: the Java signatures in
    /// front of the Java application, the SharePoint ones in front of SharePoint. `[]` turns
    /// packs off here; unset = `detect.packs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packs: Option<Vec<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_string_or_list() {
        let c = Config::parse("[server]\nupstream = \"http://a:1\"\n").unwrap();
        assert_eq!(c.server.upstream.0, vec!["http://a:1"]);
        let c = Config::parse(
            "[server]\nupstream = [\"http://a:1\", \"h2c://b:2\"]\n[[route]]\nhosts = [\"x.test\"]\nupstream = [\"http://c:3\"]\n",
        )
        .unwrap();
        assert_eq!(c.server.upstream.0.len(), 2);
        assert_eq!(c.upstream_for("x.test:8080").first(), "http://c:3");
        assert!(Config::parse("[server]\nupstream = \"ftp://a\"\n").is_err());
        assert!(Config::parse("[server]\nupstream = []\n").is_err());
    }

    #[test]
    fn ipv6_host_routing() {
        let c = Config::parse(
            "[server]\nupstream = \"http://d:1\"\n[[route]]\nhosts = [\"::1\"]\nupstream = \"http://v6:1\"\n[[route]]\nhosts = [\"*.Example.com\"]\nupstream = \"http://w:1\"\n",
        )
        .unwrap();
        assert_eq!(c.upstream_for("[::1]:8080").first(), "http://v6:1");
        assert_eq!(c.upstream_for("[::1]").first(), "http://v6:1");
        assert_eq!(c.upstream_for("a.EXAMPLE.com:443").first(), "http://w:1");
        assert_eq!(c.upstream_for("example.com").first(), "http://d:1");
    }

    #[test]
    fn tls_single_and_sni_forms() {
        let c = Config::parse(
            "[server]\nupstream = \"http://d:1\"\n[tls]\nlisten = \"0:443\"\ncert = \"/c.pem\"\nkey = \"/k.pem\"\n",
        )
        .unwrap();
        assert_eq!(c.tls.unwrap().entries().unwrap().len(), 1);
        let c = Config::parse(
            "[server]\nupstream = \"http://d:1\"\n[tls]\nlisten = \"0:443\"\n[[tls.cert]]\nhosts = [\"a.test\"]\ncert = \"/a.pem\"\nkey = \"/a.key\"\n[[tls.cert]]\ncert = \"/d.pem\"\nkey = \"/d.key\"\n",
        )
        .unwrap();
        let e = c.tls.unwrap().entries().unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].hosts, vec!["a.test"]);
        assert!(
            Config::parse(
                "[server]\nupstream = \"http://d:1\"\n[tls]\nlisten = \"0:443\"\ncert = \"/c.pem\"\n"
            )
            .is_err(),
            "key required"
        );
    }

    #[test]
    fn decompression_cap_follows_inspect_limit() {
        let c = Config::parse("[server]\nupstream = \"http://d:1\"\n").unwrap();
        assert_eq!(
            c.detect.max_decompressed_bytes,
            Some(c.server.inspect_body_bytes)
        );
        assert_eq!(c.server.inspect_body_bytes, DEFAULT_INSPECT_BODY_BYTES);
        let c =
            Config::parse("[server]\nupstream = \"http://d:1\"\ninspect_body_bytes = 2097152\n")
                .unwrap();
        assert_eq!(c.detect.max_decompressed_bytes, Some(2 << 20));
        // A per-path override raises it too.
        let c = Config::parse(
            "[server]\nupstream = \"http://d:1\"\n[[server.body_override]]\npaths = [\"/sign\"]\ninspect_body_bytes = 4194304\n",
        )
        .unwrap();
        assert_eq!(c.detect.max_decompressed_bytes, Some(4 << 20));
        // An explicit value wins.
        let c = Config::parse(
            "[server]\nupstream = \"http://d:1\"\ninspect_body_bytes = 2097152\n[detect]\nmax_decompressed_bytes = 65536\n",
        )
        .unwrap();
        assert_eq!(c.detect.max_decompressed_bytes, Some(65536));
    }

    #[test]
    fn body_override_per_path() {
        let c = Config::parse(
            "[server]\nupstream = \"http://d:1\"\n[[server.body_override]]\npaths = [\"/api/sign/*\"]\ninspect_body_bytes = 4194304\n[[server.body_override]]\npaths = [\"/docs/*/save\"]\nuninspected_body = \"log\"\n",
        )
        .unwrap();
        let s = &c.server;
        assert_eq!(
            s.body_policy("/api/sign/pkcs7"),
            (4 << 20, UninspectedPolicy::Block)
        );
        assert_eq!(
            s.body_policy("/docs/42/save"),
            (DEFAULT_INSPECT_BODY_BYTES, UninspectedPolicy::Log)
        );
        // Case-sensitive: another spelling gets the strict [server] values.
        assert_eq!(
            s.body_policy("/API/sign/pkcs7"),
            (DEFAULT_INSPECT_BODY_BYTES, UninspectedPolicy::Block)
        );
        assert_eq!(
            s.body_policy("/other"),
            (DEFAULT_INSPECT_BODY_BYTES, UninspectedPolicy::Block)
        );
        for bad in [
            "[[server.body_override]]\npaths = []\nuninspected_body = \"log\"\n",
            "[[server.body_override]]\npaths = [\"api\"]\nuninspected_body = \"log\"\n",
            "[[server.body_override]]\npaths = [\"/api\"]\n",
        ] {
            let text = format!("[server]\nupstream = \"http://d:1\"\n{bad}");
            assert!(Config::parse(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn defaults_for_slow_uploads() {
        let s = ServerConfig::default();
        assert_eq!(s.body_timeout_secs, 120);
        assert!(s.min_body_rate_bytes > 0, "slowloris floor stays on");
        assert_eq!(s.uninspected_body, UninspectedPolicy::Block);
    }

    #[test]
    fn per_host_mode_precedence() {
        let c = Config::parse(
            r#"
[server]
upstream = "http://d:1"
[waf]
mode = "monitor"
[waf.host_mode]
"Pay.Example.com." = "block"
"*.example.com" = "block"
"*.int.example.com" = "monitor"
[[route]]
hosts = ["*.example.com", "shop.example.org"]
upstream = "http://r:1"
mode = "monitor"
[[route]]
hosts = ["api.example.org"]
upstream = "http://r:2"
mode = "block"
[[route]]
hosts = ["plain.example.org"]
upstream = "http://r:3"
"#,
        )
        .unwrap();
        let m = |h: &str| c.mode_override(h).map(|(m, _)| m);
        // Exact host_mode key, normalized from the file spelling.
        assert_eq!(
            c.mode_override("pay.example.com:8443"),
            Some((Mode::Block, ModeSource::Host("pay.example.com".into())))
        );
        // Longest wildcard wins.
        assert_eq!(
            c.mode_override("db.int.example.com"),
            Some((Mode::Monitor, ModeSource::Host("*.int.example.com".into())))
        );
        // host_mode beats the route's mode.
        assert_eq!(m("www.example.com"), Some(Mode::Block));
        // Route mode when no host_mode entry matches.
        assert_eq!(m("shop.example.org"), Some(Mode::Monitor));
        assert_eq!(
            c.mode_override("API.example.org"),
            Some((Mode::Block, ModeSource::Route(1)))
        );
        // A route without mode and an unrouted host follow the global mode.
        assert_eq!(m("plain.example.org"), None);
        assert_eq!(m("other.test"), None);
        let bad = |t: &str| {
            Config::parse(&format!(
                "[server]\nupstream = \"http://d:1\"\n[waf.host_mode]\n{t}\n"
            ))
            .is_err()
        };
        assert!(bad("\"a b\" = \"block\""));
        assert!(bad("\"a.test\" = \"off\""));
        assert!(bad("\"*.\" = \"block\""));
        assert!(!bad("\"*.a.test\" = \"block\""));
        assert!(!bad("\"stage-*\" = \"monitor\""));
        assert!(bad("\"*\" = \"monitor\""));
        assert!(bad("\"a**\" = \"monitor\""));
    }

    #[test]
    fn host_mode_patterns_anywhere() {
        let c = Config::parse(
            "[server]\nupstream = \"http://d:1\"\n[waf]\nmode = \"block\"\n[waf.host_mode]\n\"stage-*\" = \"monitor\"\n\"*.trk.uz\" = \"block\"\n\"stage-pay.trk.uz\" = \"block\"\n\"*-test.trk.uz\" = \"monitor\"\n",
        )
        .unwrap();
        let m = |h: &str| c.mode_override(h).map(|(m, _)| m);
        // `stage-*` picks an environment: it beats the domain-wide `*.trk.uz`...
        assert_eq!(m("stage-app.trk.uz"), Some(Mode::Monitor));
        assert_eq!(m("app.trk.uz"), Some(Mode::Block));
        assert_eq!(m("stage-app.edcom.uz"), Some(Mode::Monitor));
        // ...and an exact host beats every pattern.
        assert_eq!(m("stage-pay.trk.uz"), Some(Mode::Block));
        assert_eq!(m("api-test.trk.uz"), Some(Mode::Monitor));
        assert_eq!(m("STAGE-X.example.org:443"), Some(Mode::Monitor));
        assert_eq!(m("prod.example.org"), None);
        // `*` is one or more characters.
        assert!(!host_glob_matches("stage-*", "stage-"));
        assert!(host_glob_matches("*.trk.uz", "a.b.trk.uz"));
        assert!(!host_glob_matches("*.trk.uz", "trk.uz"));
        assert!(host_glob_matches("a*b*c", "aXbYc"));
        assert!(
            !host_glob_matches("a*b*c", "abc"),
            "each * takes at least one character"
        );
        assert!(host_glob_matches("*-test.*.uz", "api-test.shop.uz"));
        assert!(!host_glob_matches("*-test.*.uz", "api-test.uz"));
        // A pathological pattern against a long host answers at once (no exponential backtracking).
        let long = "a".repeat(253);
        let t = std::time::Instant::now();
        assert!(!host_glob_matches("a*a*a*a*b", &long));
        assert!(
            t.elapsed() < std::time::Duration::from_millis(50),
            "{:?}",
            t.elapsed()
        );
    }

    #[test]
    fn bad_trusted_proxies_fail_validation() {
        assert!(
            Config::parse("[server]\nupstream = \"http://d:1\"\ntrusted_proxies = [\"nope\"]\n")
                .is_err()
        );
    }
}
