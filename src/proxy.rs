//! Reverse proxy and the per-request decision pipeline.
//!
//! Order (cheap checks first, so a denied client never makes the WAF read its body):
//! ban list -> internal endpoints -> access lists + custom rules -> bot guard
//! -> (denied? answer now, body unread) -> read the body (deadline, min rate, size cap)
//! -> detection (large bodies on the blocking pool) -> anomaly scoring -> mode
//! -> respond (block / challenge / forward the inspected prefix + the streamed rest).

use crate::config::{Config, OverloadPolicy, UninspectedPolicy, WafConfig};
use crate::core::{
    Action, Category, Event, Finding, Location, Mode, ReqView, TlsInfo, new_event_id, now_ms,
    truncate,
};
use crate::net::body::{BodyError, BodyLimits, DeadlineBody, GuardedBody, PrefixBody, read_prefix};
use crate::net::conn::ConnLimiter;
use crate::net::inspect::{InspectPool, Refused};
use crate::net::upstream::{EjectPolicy, Pool, TargetHealth};
use crate::rules::parse_nets;
use crate::state::AppState;
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::body::{Body, Incoming};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use ipnet::IpNet;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type RespBody = BoxBody<Bytes, BoxError>;
type UpBody = BoxBody<Bytes, BoxError>;
type UpClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, UpBody>;

/// Everything derived from one config generation. Rebuilt lazily when the config pointer changes
/// (SIGHUP reload or a console change), so `trusted_proxies` and upstream lists hot-reload.
struct Derived {
    cfg: Arc<Config>,
    trusted: Vec<IpNet>,
    default_pool: Option<Arc<Pool>>,
    route_pools: Vec<Arc<Pool>>,
}

impl Derived {
    fn build(cfg: Arc<Config>, old: Option<&Derived>) -> anyhow::Result<Self> {
        let mut health: HashMap<String, Arc<TargetHealth>> = HashMap::new();
        if let Some(o) = old {
            for p in o.pools() {
                health.extend(p.health_entries());
            }
        }
        let s = &cfg.server;
        let trusted = parse_nets(&s.trusted_proxies)?;
        let default_pool = if s.upstream.is_empty() {
            None
        } else {
            let urls: Vec<String> = s.upstream.iter().cloned().collect();
            Some(Arc::new(Pool::build(&urls, s.upstream_http2, &health)?))
        };
        let route_pools = cfg
            .routes
            .iter()
            .map(|r| {
                let urls: Vec<String> = r.upstream.iter().cloned().collect();
                Pool::build(&urls, r.upstream_http2.unwrap_or(s.upstream_http2), &health)
                    .map(Arc::new)
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            cfg,
            trusted,
            default_pool,
            route_pools,
        })
    }

    fn pools(&self) -> impl Iterator<Item = &Arc<Pool>> {
        self.default_pool.iter().chain(self.route_pools.iter())
    }

    fn is_trusted(&self, ip: IpAddr) -> bool {
        self.trusted.iter().any(|n| n.contains(&ip))
    }

    fn pool_for(&self, host: &str) -> Option<&Arc<Pool>> {
        match self.cfg.route_for(host) {
            Some(i) => self.route_pools.get(i),
            None => self.default_pool.as_ref(),
        }
    }

    fn eject_policy(&self) -> EjectPolicy {
        EjectPolicy {
            eject_ms: self.cfg.server.upstream_eject_secs * 1000,
            after_5xx: self.cfg.server.upstream_eject_after_5xx,
        }
    }
}

#[derive(Default)]
struct Counters {
    answered_unread: AtomicU64,
    body_timeouts: AtomicU64,
    body_too_large: AtomicU64,
    body_uninspected: AtomicU64,
    streamed_bodies: AtomicU64,
    upstream_failovers: AtomicU64,
    upstream_errors: AtomicU64,
}

pub struct Proxy {
    pub state: Arc<AppState>,
    h1: UpClient,
    h2: UpClient,
    derived: ArcSwap<Derived>,
    inspect: InspectPool,
    /// Shared by every listener: global and per-IP connection caps.
    pub limiter: Arc<ConnLimiter>,
    upgrades: TaskTracker,
    upgrades_cancel: CancellationToken,
    counters: Counters,
}

/// Outgoing request body.
enum OutBody {
    Empty,
    /// Fully read (it fit in the inspection prefix).
    Buffered(Bytes, Option<HeaderMap>),
    /// Inspected prefix + the rest streamed from the client.
    Stream(PrefixBody),
}

/// Everything the decision needs besides the request itself.
#[derive(Default)]
struct Verdict {
    findings: Vec<Finding>,
    forced: Option<Action>,
    ban_secs: Option<u64>,
    bypass: bool,
    /// Skip detection (banned, denied, or blocked by a rule; as before body reading existed).
    skip_detect: bool,
    /// Status instead of the default block page (429 rate limit, 503 inspection overload).
    block_status: Option<(u16, Option<u64>)>,
    /// Explanation for a client the bot guard refused (non-browser under attack mode).
    message: Option<&'static str>,
    /// Matched `[[bot.service_clients]]` entry (reported as "internal service").
    service: Option<crate::bot::ServiceMatch>,
}

/// Request data owned for inspection on the blocking pool.
struct OwnedReq {
    client_ip: IpAddr,
    method: http::Method,
    uri: Uri,
    path: String,
    query: String,
    headers: HeaderMap,
    body: Bytes,
    truncated: bool,
    tls: Option<Arc<TlsInfo>>,
}

impl OwnedReq {
    fn inspect(&self, engine: &crate::detect::Engine) -> Vec<Finding> {
        engine.inspect(&ReqView {
            client_ip: self.client_ip,
            method: &self.method,
            uri: &self.uri,
            path: &self.path,
            query: &self.query,
            headers: &self.headers,
            body: &self.body,
            body_truncated: self.truncated,
            tls: self.tls.as_deref(),
        })
    }
}

fn build_client(cfg: &Config, http2_only: bool) -> anyhow::Result<UpClient> {
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_keepalive(Some(Duration::from_secs(60)));
    if cfg.server.connect_timeout_secs > 0 {
        http.set_connect_timeout(Some(Duration::from_secs(cfg.server.connect_timeout_secs)));
    }
    // Public roots plus an internal CA, and a client certificate for mutual TLS when configured.
    let b = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(crate::net::tls::upstream_client_config(&cfg.server)?)
        .https_or_http();
    let https = if http2_only {
        b.enable_http2().wrap_connector(http)
    } else {
        b.enable_http1().enable_http2().wrap_connector(http)
    };
    Ok(Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(cfg.server.upstream_pool_max_idle.max(1))
        .pool_timer(TokioTimer::new())
        .timer(TokioTimer::new())
        .http2_only(http2_only)
        .build(https))
}

impl Proxy {
    pub fn new(state: Arc<AppState>) -> anyhow::Result<Arc<Self>> {
        let cfg = state.cfg.load_full();
        let s = &cfg.server;
        let derived = Derived::build(cfg.clone(), None)?;
        let px = Arc::new(Self {
            h1: build_client(&cfg, false)?,
            h2: build_client(&cfg, true)?,
            derived: ArcSwap::from_pointee(derived),
            inspect: InspectPool::new(s.inspect_workers, s.inspect_queue, s.inspect_queue_per_ip),
            limiter: ConnLimiter::new(s.max_connections, s.max_connections_per_ip),
            upgrades: TaskTracker::new(),
            upgrades_cancel: CancellationToken::new(),
            counters: Counters::default(),
            state,
        });
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(health_loop(Arc::downgrade(&px)));
        }
        crate::net::register_stats(Arc::downgrade(&px));
        Ok(px)
    }

    /// Current derived config; rebuilt when the live config changed.
    fn derived(&self) -> Arc<Derived> {
        let cfg = self.state.cfg.load();
        let cur = self.derived.load_full();
        if Arc::ptr_eq(&cur.cfg, &cfg) {
            return cur;
        }
        let next = match Derived::build(cfg.clone(), Some(&cur)) {
            Ok(d) => d,
            Err(e) => {
                tracing::error!(error = %e, "applying new proxy config failed; keeping the old upstreams and trusted proxies");
                Derived {
                    cfg: cfg.clone(),
                    trusted: cur.trusted.clone(),
                    default_pool: cur.default_pool.clone(),
                    route_pools: cur.route_pools.clone(),
                }
            }
        };
        let next = Arc::new(next);
        self.derived.store(next.clone());
        next
    }

    /// True if `ip` is in the current `server.trusted_proxies`.
    /// `server.proxy_protocol` of the running config.
    pub fn proxy_protocol(&self) -> bool {
        self.derived().cfg.server.proxy_protocol
    }

    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.derived().is_trusted(ip)
    }

    /// Wait for upgraded connections (WebSockets) to finish until `deadline`, then cut them.
    pub async fn drain_upgrades(&self, deadline: tokio::time::Instant) {
        self.upgrades.close();
        if tokio::time::timeout_at(deadline, self.upgrades.wait())
            .await
            .is_err()
        {
            tracing::info!(
                open = self.upgrades.len(),
                "closing WebSockets still open at the shutdown deadline"
            );
            self.upgrades_cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(1), self.upgrades.wait()).await;
        }
    }

    /// Counters for the admin API / metrics.
    pub fn stats(&self) -> serde_json::Value {
        let d = self.derived();
        let now = now_ms();
        let c = &self.counters;
        let mut pools = serde_json::Map::new();
        if let Some(p) = &d.default_pool {
            pools.insert("default".into(), serde_json::json!(p.stats(now)));
        }
        for (i, p) in d.route_pools.iter().enumerate() {
            pools.insert(
                format!("route{}:{}", i, d.cfg.routes[i].hosts.join(",")),
                serde_json::json!(p.stats(now)),
            );
        }
        serde_json::json!({
            "connections": self.limiter.stats(),
            "inspect_pool": self.inspect.stats(),
            "answered_before_body": c.answered_unread.load(Relaxed),
            "body_timeouts": c.body_timeouts.load(Relaxed),
            "body_too_large": c.body_too_large.load(Relaxed),
            "body_uninspected": c.body_uninspected.load(Relaxed),
            "streamed_bodies": c.streamed_bodies.load(Relaxed),
            "upstream_failovers": c.upstream_failovers.load(Relaxed),
            "upstream_errors": c.upstream_errors.load(Relaxed),
            "websockets_open": self.upgrades.len(),
            "websocket_messages": crate::wsinspect::stats_json(),
            "upstreams": pools,
        })
    }

    pub async fn handle(
        self: Arc<Self>,
        req: Request<Incoming>,
        peer: SocketAddr,
        tls: Option<Arc<TlsInfo>>,
    ) -> Result<Response<RespBody>, Infallible> {
        Ok(self.handle_inner(req, peer, tls).await)
    }

    async fn handle_inner(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
        mut tls: Option<Arc<TlsInfo>>,
    ) -> Response<RespBody> {
        let t0 = Instant::now();
        let state = &self.state;
        let d = self.derived();
        let cfg = &*d.cfg;
        let (mut parts, body) = req.into_parts();
        let peer_trusted = d.is_trusted(peer.ip());
        let client_ip = client_ip(peer.ip(), peer_trusted, &d.trusted, &parts.headers);
        if peer_trusted && tls.is_none() && forwarded_proto(&parts.headers) == Some("https") {
            // TLS ends at the proxy in front (protection posture reports it as such).
            state.note_upstream_tls();
        }
        // TLS details the proxy in front measured (`server.proxy_tls_headers`), from it only.
        if peer_trusted && tls.is_none() {
            tls = proxy_tls(&cfg.server.proxy_tls_headers, &parts.headers).map(Arc::new);
        }
        let has_body = !body.is_end_stream();
        let parts_version = parts.version;

        let max = cfg.server.max_body_bytes;
        let declared_len = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared_len.is_some_and(|len| len > max as u64) {
            let mut r = simple(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            // Answered before reading the body: an HTTP/1 connection cannot be reused.
            set_close(&mut r, parts.version);
            return r;
        }
        let uri = parts.uri.clone();
        let path = uri.path().to_string();
        let query = uri.query().unwrap_or("").to_string();
        let norm_path = crate::net::path::normalize_path(&path);
        let now = now_ms();
        let mut geo = state.geo.load().lookup(client_ip);
        let intel = state.intel.set.load_full();
        geo.intel = intel.lookup(client_ip);
        if !geo.intel.is_empty() {
            state.intel.hits.fetch_add(1, Relaxed);
        }
        let mut v = Verdict::default();

        // Phase 1: everything that needs no body.
        {
            let view = ReqView {
                client_ip,
                method: &parts.method,
                uri: &uri,
                path: &path,
                query: &query,
                headers: &parts.headers,
                body: b"",
                body_truncated: false,
                tls: tls.as_deref(),
            };
            let banned = state
                .bans
                .check(&client_ip, now)
                .map(|b| ("ip-banned", format!("IP is banned: {}", b.reason)))
                .or_else(|| {
                    state
                        .soft_bans
                        .check(
                            state.bans.key(client_ip),
                            view.user_agent(),
                            view.ja4(),
                            now,
                        )
                        .map(|b| {
                            (
                                "client-banned",
                                format!(
                                    "this client ({}) is banned on this address: {}",
                                    b.client, b.reason
                                ),
                            )
                        })
                });
            if let Some((rule_id, message)) = banned {
                v.service = state.bot.service_client(&view);
                v.forced = Some(Action::Block);
                v.skip_detect = true;
                v.findings.push(Finding {
                    rule_id: rule_id.into(),
                    category: Category::IpReputation,
                    score: 0,
                    location: Location::Connection,
                    evidence: client_ip.to_string(),
                    message,
                });
            } else {
                if let Some(resp) = state.bot.handle_internal(&view, now) {
                    let mut r = resp.map(full);
                    if has_body {
                        set_close(&mut r, parts.version);
                    }
                    return r;
                }
                let ro = state.rules.load().evaluate(&view, &norm_path, &geo);
                v.bypass = ro.bypass;
                v.forced = ro.action;
                v.findings.extend(ro.findings);
                // Threat feeds that act by themselves (an allow rule or list wins).
                if !v.bypass {
                    for name in &geo.intel {
                        let Some(fd) = intel.get(name) else { continue };
                        if fd.action.is_none() && fd.score == 0 {
                            continue;
                        }
                        v.findings.push(Finding {
                            rule_id: format!("intel-{name}"),
                            category: Category::IpReputation,
                            score: fd.score,
                            location: Location::Connection,
                            evidence: client_ip.to_string(),
                            message: format!("IP is on the threat feed {name}"),
                        });
                        if let Some(a) = fd.action {
                            v.forced = Some(v.forced.map_or(a, |cur| cur.max(a)));
                        }
                    }
                }
                if !v.bypass && v.forced != Some(Action::Block) {
                    let bv = state.bot.check(&view, now);
                    v.findings.extend(bv.findings);
                    if let Some(a) = bv.action {
                        v.forced = Some(v.forced.map_or(a, |c| c.max(a)));
                    }
                    v.ban_secs = bv.ban_secs;
                    if let Some(st) = bv.status {
                        v.block_status = Some((st, bv.retry_after_secs));
                    }
                    v.message = bv.message;
                    v.service = bv.service;
                } else {
                    v.service = state.bot.service_client(&view);
                    v.skip_detect = true;
                }
            }
        }

        let host = parts
            .headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .or_else(|| uri.host())
            .unwrap_or("")
            .to_string();
        // `waf.host_mode` / `[[route]] mode`, else the global mode.
        let monitor = state.mode_for(cfg, &host) == Mode::Monitor;
        let (pre, _) = decide(&v.findings, v.bypass, v.forced, &cfg.waf);
        // Denied on cheap facts alone: answer without reading a byte of the body.
        let early = !monitor && matches!(pre, Action::Block | Action::Challenge);

        let pool = d.pool_for(&host);

        let mut out_body = OutBody::Empty;
        let mut login: Option<crate::ato::Login> = None;
        let mut bytes_in = 0u64;
        if !early {
            let grpc = grpc_stream(parts.version, &parts.headers, pool.map(|p| &**p));
            let run_detect = !v.skip_detect && !v.bypass;
            let mut inspected = Bytes::new();
            let mut truncated = false;
            // `[[server.body_override]]` may change both per path.
            let (inspect_limit, uninspected) = cfg.server.body_policy(&norm_path);
            if has_body {
                let limits = BodyLimits {
                    max_bytes: max as u64,
                    // gRPC streams are long-lived: no deadline or rate floor, only the size cap.
                    deadline: (!grpc && cfg.server.body_timeout_secs > 0)
                        .then(|| Duration::from_secs(cfg.server.body_timeout_secs)),
                    min_rate: if grpc {
                        0
                    } else {
                        cfg.server.min_body_rate_bytes
                    },
                    grace: Duration::from_secs(cfg.server.min_body_rate_grace_secs),
                };
                let mut g = GuardedBody::new(body, limits);
                if run_detect && !grpc {
                    match read_prefix(&mut g, inspect_limit).await {
                        Ok(p) => {
                            bytes_in = p.data.len() as u64;
                            inspected = p.data.clone();
                            out_body = if p.complete {
                                OutBody::Buffered(p.data, p.trailers)
                            } else {
                                truncated = true;
                                self.counters.streamed_bodies.fetch_add(1, Relaxed);
                                OutBody::Stream(PrefixBody::new(p.data, g))
                            };
                        }
                        Err(e) => {
                            return self.body_failed(
                                e,
                                &parts,
                                &path,
                                &query,
                                client_ip,
                                &tls,
                                &geo,
                                now,
                                t0,
                                g.received(),
                            );
                        }
                    }
                } else {
                    self.counters.streamed_bodies.fetch_add(1, Relaxed);
                    out_body = OutBody::Stream(PrefixBody::new(Bytes::new(), g));
                }
            }
            if run_detect {
                let limit = inspect_limit;
                let ilen = inspected.len().min(limit);
                truncated |= inspected.len() > limit;
                if truncated && is_parseable(&parts.headers) {
                    let score = match uninspected {
                        UninspectedPolicy::Block => Some(cfg.waf.block_threshold),
                        UninspectedPolicy::Log => Some(0),
                        UninspectedPolicy::Allow => None,
                    };
                    if let Some(score) = score {
                        self.counters.body_uninspected.fetch_add(1, Relaxed);
                        v.findings.push(Finding {
                            rule_id: "body-uninspected".into(),
                            category: Category::Protocol,
                            score,
                            location: Location::Body(content_type(&parts.headers).into()),
                            evidence: format!("inspected {limit} bytes of a larger body"),
                            message: format!(
                                "body larger than inspect_body_bytes ({limit}); the rest was not inspected"
                            ),
                        });
                    }
                }
                if ilen > cfg.server.inline_inspect_bytes {
                    let engine = state.detect.load_full();
                    let job = OwnedReq {
                        client_ip,
                        method: parts.method.clone(),
                        uri: uri.clone(),
                        path: path.clone(),
                        query: query.clone(),
                        headers: parts.headers.clone(),
                        body: inspected.slice(..ilen),
                        truncated,
                        tls: tls.clone(),
                    };
                    match self
                        .inspect
                        .run(client_ip, move || job.inspect(&engine))
                        .await
                    {
                        Ok(f) => v.findings.extend(f),
                        Err(why) => {
                            // A client over its own share is always refused: letting it through
                            // uninspected would make flooding a way around inspection.
                            let per_ip = why == Refused::Client;
                            let block =
                                per_ip || cfg.server.inspect_overload == OverloadPolicy::Block;
                            v.findings.push(Finding {
                                rule_id: "inspect-overload".into(),
                                category: Category::Protocol,
                                score: 0,
                                location: Location::Connection,
                                evidence: format!("{ilen} bytes"),
                                message: format!(
                                    "{}; request {} uninspected",
                                    if per_ip {
                                        "client holds inspect_queue_per_ip inspections"
                                    } else {
                                        "inspection pool full"
                                    },
                                    if block { "refused" } else { "forwarded" }
                                ),
                            });
                            if block {
                                v.forced = Some(Action::Block);
                                v.block_status = Some((503, Some(1)));
                            }
                        }
                    }
                } else {
                    let view = ReqView {
                        client_ip,
                        method: &parts.method,
                        uri: &uri,
                        path: &path,
                        query: &query,
                        headers: &parts.headers,
                        body: &inspected[..ilen],
                        body_truncated: truncated,
                        tls: tls.as_deref(),
                    };
                    v.findings.extend(state.detect.load().inspect(&view));
                }
            }
            // GraphQL limits and OpenAPI schemas (`[api]`).
            let api = state.apisec.load();
            let ato = state.ato.load();
            if !v.bypass && !grpc && (!api.is_empty() || !ato.is_empty()) {
                let ilen = inspected.len().min(inspect_limit);
                let view = ReqView {
                    client_ip,
                    method: &parts.method,
                    uri: &uri,
                    path: &path,
                    query: &query,
                    headers: &parts.headers,
                    body: &inspected[..ilen],
                    body_truncated: truncated,
                    tls: tls.as_deref(),
                };
                // Compressed bodies are inflated (and JSON parsed) once for both checks.
                let body = crate::detect::decode_body(&view, &cfg.detect);
                if !api.is_empty() {
                    let (f, a) = api.check(&view, &body, &norm_path);
                    v.findings.extend(f);
                    if let Some(a) = a {
                        v.forced = Some(v.forced.map_or(a, |cur| cur.max(a)));
                    }
                }
                // Login endpoints (`[[ato.endpoint]]`): attacked accounts and stuffing JA4s.
                if let Some(l) = ato.login(&view, &body, &norm_path) {
                    if let Some((f, a)) = ato.check(&l, &view, now) {
                        v.findings.push(f);
                        v.forced = Some(v.forced.map_or(a, |cur| cur.max(a)));
                    }
                    login = Some(l);
                }
            }
        }
        if let Some(n) = declared_len {
            bytes_in = bytes_in.max(n);
        }
        // Bearer tokens on API paths (`[[jwt]]`): forged, expired or foreign tokens.
        let jwt = state.jwt.load();
        if !jwt.is_empty() && !v.bypass {
            let view = ReqView {
                client_ip,
                method: &parts.method,
                uri: &uri,
                path: &path,
                query: &query,
                headers: &parts.headers,
                body: b"",
                body_truncated: false,
                tls: tls.as_deref(),
            };
            if let (Some((f, a)), _) = jwt.check(&view, &norm_path, &host, now) {
                v.findings.push(f);
                v.forced = Some(v.forced.map_or(a, |cur| cur.max(a)));
            }
        }
        // Object enumeration (`[bola]`): one identity walking through other people's ids.
        let bola = state.bola.load();
        if bola.enabled() && !v.bypass {
            let view = ReqView {
                client_ip,
                method: &parts.method,
                uri: &uri,
                path: &path,
                query: &query,
                headers: &parts.headers,
                body: b"",
                body_truncated: false,
                tls: tls.as_deref(),
            };
            if let Some((f, a)) = bola.check(&view, &norm_path, &host, now) {
                v.findings.push(f);
                v.forced = Some(v.forced.map_or(a, |cur| cur.max(a)));
            }
        }

        let (mut action, score) = decide(&v.findings, v.bypass, v.forced, &cfg.waf);
        let mut monitored = false;
        if monitor && matches!(action, Action::Block | Action::Challenge) {
            monitored = true;
            action = Action::Log;
        }
        // Different attack rules from one client in a short time: a tool or an AI agent rewriting
        // its payload until one passes. Counted in monitor mode too; the ban applies in block mode.
        if v.ban_secs.is_none()
            && (monitored || matches!(action, Action::Block | Action::Challenge))
        {
            let rules: Vec<&str> = v
                .findings
                .iter()
                .filter(|f| f.score > 0 && is_attack(f.category))
                .map(|f| f.rule_id.as_str())
                .collect();
            if let Some(secs) = state.bot.note_attack(client_ip, &rules, now) {
                v.ban_secs = Some(secs);
                v.findings.push(Finding {
                    rule_id: "bot-attack-repeat".into(),
                    category: Category::Scanner,
                    score: 0,
                    location: Location::Connection,
                    evidence: client_ip.to_string(),
                    message: format!(
                        "{} different attack rules from this client within {} s: an automated attack tool",
                        cfg.bot.attack_ban_after, cfg.bot.attack_window_secs
                    ),
                });
            }
        }
        if let Some(secs) = v.ban_secs
            && !monitored
        {
            let reason = v
                .findings
                .iter()
                .find(|f| {
                    matches!(
                        f.category,
                        Category::Trap | Category::Scanner | Category::RateLimit
                    )
                })
                .map(|f| f.message.clone())
                .unwrap_or_else(|| "automatic ban".into());
            // The address (replicated to the other nodes when [cluster] is on), or only this
            // client on it with bot.ban_scope = ip_ua / ip_ja4.
            state.auto_ban_client(
                client_ip,
                parts
                    .headers
                    .get(http::header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or(""),
                tls.as_ref().and_then(|t| t.ja4.as_deref()),
                secs,
                reason,
            );
        }
        let waf_us = t0.elapsed().as_micros() as u64;

        let mut ev = Event {
            id: new_event_id(),
            ts_ms: now,
            client_ip,
            method: parts.method.to_string(),
            host: truncate(&host, 255),
            path: truncate(&path, 512),
            query: truncate(&query, 512),
            user_agent: truncate(
                parts
                    .headers
                    .get(header::USER_AGENT)
                    .and_then(|h| h.to_str().ok())
                    .unwrap_or(""),
                256,
            ),
            ja4: tls.as_ref().and_then(|t| t.ja4.clone()),
            action,
            monitored,
            status: 0,
            score,
            findings: v.findings,
            waf_us,
            upstream_ms: None,
            bytes_in,
            country: geo.country.clone(),
            asn: geo.asn,
            as_org: geo.as_org.clone(),
            loc: geo.loc.clone(),
            service: v.service.as_ref().map(|s| s.name.to_string()),
            forensics: None,
        };
        // Request details for the events that are kept (the audit log, monitor mode, log_allowed):
        // a plain allowed request skips the allocations.
        if action != Action::Allow || monitored || cfg.audit.log_allowed {
            // The city name only for kept events (City databases): one more lookup here instead
            // of a name decoded and allocated on every request.
            if let Some(l) = ev.loc.as_mut() {
                l.city = state.geo.load().city_name(client_ip);
            }
            ev.forensics = Some(Box::new(crate::core::Forensics {
                http_version: Some(http_version(parts.version).into()),
                sni: tls.as_ref().and_then(|t| t.sni.clone()),
                alpn: tls.as_ref().and_then(|t| t.alpn.clone()),
                node: state.cluster.get().map(|c| c.node().to_string()),
                route: cfg.route_for(&host).map(|i| cfg.routes[i].hosts.join(",")),
                resp_bytes: None,
                resp_type: None,
                intel: geo.intel.iter().map(|s| s.to_string()).collect(),
                headers: if cfg.audit.capture_headers && (action != Action::Allow || monitored) {
                    capture_headers(&parts.headers)
                } else {
                    Vec::new()
                },
            }));
        }

        // API callers get JSON they can parse instead of an HTML page.
        let api = matches!(action, Action::Block | Action::Challenge)
            && wants_json(&parts.headers, &path, &cfg.server.api_path_prefixes);
        let mut resp = match action {
            Action::Block => match (v.block_status, v.message) {
                (Some((429, retry)), _) => too_many(&ev.id, retry, api),
                (Some((503, retry)), _) => busy(&ev.id, retry, api),
                (_, Some(m)) if api => json_error(
                    StatusCode::FORBIDDEN,
                    &ev.id,
                    serde_json::json!({
                        "error": "blocked_by_waf",
                        "reason": "browser_check_required",
                        "message": m,
                        "reference": ev.id,
                    }),
                ),
                (_, Some(m)) => crate::bot::no_js_response(&ev.id, m).map(full),
                _ if api => blocked_json(&ev.id, &cfg.server.server_header),
                _ => {
                    let brand = crate::branding::pick(&cfg.branding, &host);
                    let lang = crate::branding::lang(
                        brand,
                        parts
                            .headers
                            .get(header::ACCEPT_LANGUAGE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    block_page(
                        &ev.id,
                        &cfg.server.server_header,
                        crate::branding::block_html(
                            &ev.id,
                            brand,
                            lang,
                            crate::branding::Visit {
                                host: &host,
                                client_ip: &client_ip.to_string(),
                            },
                        ),
                    )
                }
            },
            // A JSON client cannot run the browser check: tell it what happened instead of
            // sending an interstitial it cannot show (no token is issued).
            Action::Challenge if api => json_error(
                StatusCode::FORBIDDEN,
                &ev.id,
                serde_json::json!({
                    "error": "challenge_required",
                    "message": CHALLENGE_JSON_MESSAGE,
                    "reference": ev.id,
                }),
            ),
            Action::Challenge => {
                let view = ReqView {
                    client_ip,
                    method: &parts.method,
                    uri: &uri,
                    path: &path,
                    query: &query,
                    headers: &parts.headers,
                    body: b"",
                    body_truncated: false,
                    tls: tls.as_deref(),
                };
                let brand = crate::branding::pick(&cfg.branding, &host);
                let lang =
                    crate::branding::lang(brand, view.header("accept-language").unwrap_or(""));
                let texts = crate::branding::challenge_texts(brand, lang);
                let mut r = state
                    .bot
                    .challenge_response_with(&view, now, &texts)
                    .map(full);
                if let Ok(v) = HeaderValue::from_str(&ev.id) {
                    r.headers_mut().insert("x-denali-event", v);
                }
                r
            }
            Action::Allow | Action::Log => match pool {
                None => simple(StatusCode::BAD_GATEWAY, "no upstream for this host"),
                Some(pool) => {
                    let on_upgrade = parts.extensions.remove::<hyper::upgrade::OnUpgrade>();
                    // WebSocket messages are inspected like request bodies (`[websocket]`).
                    let ws = (on_upgrade.is_some()
                        && cfg.websocket.inspect
                        && !v.bypass
                        && is_websocket(&parts.headers))
                    .then(|| crate::wsinspect::WsInspect {
                        state: state.clone(),
                        template: ev.clone(),
                        block: !monitor,
                        max_message: cfg.websocket.max_message_bytes,
                    });
                    let t1 = Instant::now();
                    let fwd = Fwd {
                        client_ip,
                        peer: peer.ip(),
                        peer_trusted,
                        is_tls: tls.is_some(),
                    };
                    let is_head = parts.method == http::Method::HEAD;
                    // For a response DLP withholds: JSON for API callers, else the branded page.
                    let dlp_api = wants_json(&parts.headers, &path, &cfg.server.api_path_prefixes);
                    let dlp_lang = parts
                        .headers
                        .get(header::ACCEPT_LANGUAGE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let r = self
                        .forward(&d, pool, parts, out_body, fwd, on_upgrade, ws)
                        .await;
                    ev.upstream_ms = Some(t1.elapsed().as_secs_f64() * 1000.0);
                    let dlp = state.dlp.load_full();
                    let ct = r
                        .headers()
                        .get(header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    if !is_head && dlp.wants(&host, &norm_path, &ct) {
                        let withheld = |id: &str| {
                            withheld_response(id, dlp_api, cfg, &host, client_ip, &dlp_lang)
                        };
                        apply_dlp(r, &dlp, !monitor, &mut ev, &withheld).await
                    } else {
                        r
                    }
                }
            },
        };
        if !matches!(action, Action::Allow | Action::Log) {
            harden(resp.headers_mut());
            if early && has_body {
                self.counters.answered_unread.fetch_add(1, Relaxed);
                set_close(&mut resp, parts_version);
            }
        }
        ev.status = resp.status().as_u16();
        if let Some(l) = &login {
            let (f, ban) =
                state
                    .ato
                    .load()
                    .observe(l, client_ip, ev.ja4.as_deref(), ev.status, now);
            if !f.is_empty() {
                ev.findings.extend(f);
                if ev.action == Action::Allow {
                    ev.action = Action::Log;
                }
            }
            if let Some((secs, reason)) = ban {
                state.auto_ban(client_ip, secs, reason);
            }
        }
        if let Some(fx) = ev.forensics.as_mut() {
            let h = resp.headers();
            fx.resp_bytes = h
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok());
            fx.resp_type = h
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|v| truncate(v, 100));
        }
        // Scanner behaviour counts the application's answers only: a 403 Denali gave itself
        // (a detection, a rule) is already a finding, and counting it would turn one false
        // positive on an upload into a ban on every site.
        if !v.bypass && ev.upstream_ms.is_some() {
            state.bot.observe(
                client_ip,
                &ev.user_agent,
                ev.ja4.as_deref(),
                &path,
                ev.status,
                now,
            );
        }
        // Allowed although the bot guard had a (low) suspicion: counted separately; the event is
        // still recorded so the totals stay right.
        if ev.action == Action::Allow
            && !ev.monitored
            && !ev.findings.is_empty()
            && ev.findings.iter().all(is_low_signal)
        {
            state.audit.count_low_signal();
        }
        state.apis.observe(&ev);
        state.audit.record(ev);
        resp
    }

    /// The client's body broke a limit (size, deadline, rate) or the read failed.
    #[allow(clippy::too_many_arguments)]
    fn body_failed(
        &self,
        e: BodyError,
        parts: &http::request::Parts,
        path: &str,
        query: &str,
        client_ip: IpAddr,
        tls: &Option<Arc<TlsInfo>>,
        geo: &crate::geo::GeoInfo,
        now: u64,
        t0: Instant,
        received: u64,
    ) -> Response<RespBody> {
        let status = e.status();
        let (rule, msg): (&str, &'static str) = match e {
            BodyError::TooLarge => {
                self.counters.body_too_large.fetch_add(1, Relaxed);
                ("body-too-large", "request body too large")
            }
            BodyError::TimedOut | BodyError::TooSlow => {
                self.counters.body_timeouts.fetch_add(1, Relaxed);
                ("body-timeout", "request body too slow")
            }
            BodyError::Io(_) => {
                // Client went away or sent broken chunking: nothing worth an audit record.
                let mut r = simple(status, "bad request body");
                set_close(&mut r, parts.version);
                return r;
            }
        };
        let id = new_event_id();
        let ev = Event {
            id: id.clone(),
            ts_ms: now,
            client_ip,
            method: parts.method.to_string(),
            host: truncate(
                parts
                    .headers
                    .get(header::HOST)
                    .and_then(|h| h.to_str().ok())
                    .unwrap_or(""),
                255,
            ),
            path: truncate(path, 512),
            query: truncate(query, 512),
            user_agent: truncate(
                parts
                    .headers
                    .get(header::USER_AGENT)
                    .and_then(|h| h.to_str().ok())
                    .unwrap_or(""),
                256,
            ),
            ja4: tls.as_ref().and_then(|t| t.ja4.clone()),
            action: Action::Block,
            monitored: false,
            status: status.as_u16(),
            score: 0,
            findings: vec![Finding {
                rule_id: rule.into(),
                category: Category::Protocol,
                score: 0,
                location: Location::Body(String::new()),
                evidence: format!("{received} bytes received"),
                message: format!("{e}"),
            }],
            waf_us: t0.elapsed().as_micros() as u64,
            upstream_ms: None,
            bytes_in: received,
            country: geo.country.clone(),
            asn: geo.asn,
            as_org: geo.as_org.clone(),
            loc: geo.loc.clone(),
            service: None,
            forensics: None,
        };
        self.state.audit.record(ev);
        let api = wants_json(
            &parts.headers,
            path,
            &self.state.cfg.load().server.api_path_prefixes,
        );
        let mut r = if api {
            json_error(
                status,
                &id,
                serde_json::json!({ "error": rule.replace('-', "_"), "message": msg, "reference": id }),
            )
        } else {
            simple(status, msg)
        };
        set_close(&mut r, parts.version);
        if let Ok(v) = HeaderValue::from_str(&id) {
            r.headers_mut().insert("x-denali-event", v);
        }
        harden(r.headers_mut());
        r
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward(
        &self,
        d: &Derived,
        pool: &Pool,
        mut parts: http::request::Parts,
        body: OutBody,
        fwd: Fwd,
        on_upgrade: Option<hyper::upgrade::OnUpgrade>,
        ws: Option<crate::wsinspect::WsInspect>,
    ) -> Response<RespBody> {
        let cfg = &d.cfg.server;
        let pq = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string();
        let original_host = parts.headers.get(header::HOST).cloned().or_else(|| {
            parts
                .uri
                .authority()
                .and_then(|a| HeaderValue::from_str(a.as_str()).ok())
        });
        // A route may set its own timeouts (a slow export, a fast API).
        let route = original_host
            .as_ref()
            .and_then(|h| h.to_str().ok())
            .and_then(|h| d.cfg.route_for(h))
            .map(|i| &d.cfg.routes[i]);
        let wants_upgrade = on_upgrade.is_some() && is_upgrade(&parts.headers);
        strip_hop_headers(&mut parts.headers, wants_upgrade, true);
        if wants_upgrade && ws.is_some() {
            // Compressed frames cannot be read on the fly: ask the server for plain ones.
            parts.headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
        }
        set_forwarding_headers(&mut parts.headers, &fwd);
        let h = &mut parts.headers;
        if let Some(host) = original_host {
            h.insert(HeaderName::from_static("x-forwarded-host"), host.clone());
            h.insert(header::HOST, host);
        }

        let replayable = !matches!(body, OutBody::Stream(_));
        let (buffered, mut stream) = match body {
            OutBody::Empty => (Some((Bytes::new(), None)), None),
            OutBody::Buffered(b, t) => (Some((b, t)), None),
            OutBody::Stream(s) => (None, Some(s)),
        };
        let header_timeout = Duration::from_secs(
            route
                .and_then(|r| r.upstream_timeout_secs)
                .unwrap_or(cfg.upstream_timeout_secs)
                .max(1),
        );
        let total_timeout = route
            .and_then(|r| r.upstream_total_timeout_secs)
            .unwrap_or(cfg.upstream_total_timeout_secs);
        let policy = d.eject_policy();
        let mut tried: Vec<usize> = Vec::new();
        let (resp, h2_target) = loop {
            let Some(i) = pool.pick(now_ms(), &tried) else {
                self.counters.upstream_errors.fetch_add(1, Relaxed);
                return simple(StatusCode::BAD_GATEWAY, "upstream unavailable");
            };
            if !tried.is_empty() {
                self.counters.upstream_failovers.fetch_add(1, Relaxed);
            }
            tried.push(i);
            let t = &pool.targets[i];
            let Ok(uri) = format!("{}{}", t.base, pq).parse::<Uri>() else {
                return simple(StatusCode::BAD_GATEWAY, "bad upstream URL");
            };
            let up_body: UpBody = match (&buffered, stream.take()) {
                (_, Some(s)) => s.boxed(),
                (Some((b, None)), None) if b.is_empty() => {
                    Empty::new().map_err(|e| match e {}).boxed()
                }
                (Some((b, None)), None) => full(b.clone()),
                (Some((b, Some(tr))), None) => {
                    let tr = tr.clone();
                    Full::new(b.clone())
                        .map_err(|e| match e {})
                        .with_trailers(async move { Some(Ok(tr)) })
                        .boxed()
                }
                (None, None) => {
                    // A streamed body cannot be replayed to a second target.
                    return simple(StatusCode::BAD_GATEWAY, "upstream unavailable");
                }
            };
            let mut req = Request::new(up_body);
            *req.method_mut() = parts.method.clone();
            *req.uri_mut() = uri;
            *req.headers_mut() = parts.headers.clone();
            *req.version_mut() = if t.h2 {
                http::Version::HTTP_2
            } else {
                http::Version::HTTP_11
            };
            let client = if t.h2 { &self.h2 } else { &self.h1 };
            match tokio::time::timeout(header_timeout, client.request(req)).await {
                Err(_) => {
                    crate::metrics::error(crate::metrics::ErrorKind::UpstreamTimeout);
                    pool.report_status(i, 504, now_ms(), policy);
                    self.counters.upstream_errors.fetch_add(1, Relaxed);
                    return simple(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
                }
                Ok(Err(e)) => {
                    if let Some(be) = BodyError::find(&e) {
                        // The client's body failed mid-stream: its fault, not the upstream's.
                        let mut r = simple(be.status(), "request body failed");
                        set_close(&mut r, parts.version);
                        return r;
                    }
                    if e.is_connect() {
                        pool.report_connect_error(i, now_ms(), policy);
                        tracing::warn!(error = %e, upstream = %t.label, "upstream connect failed");
                        if replayable {
                            continue;
                        }
                    } else {
                        crate::metrics::error(crate::metrics::ErrorKind::UpstreamRequest);
                        tracing::warn!(error = %e, upstream = %t.label, "upstream request failed");
                    }
                    self.counters.upstream_errors.fetch_add(1, Relaxed);
                    return simple(StatusCode::BAD_GATEWAY, "upstream unavailable");
                }
                Ok(Ok(r)) => {
                    pool.report_status(i, r.status().as_u16(), now_ms(), policy);
                    break (r, t.h2);
                }
            }
        };

        if resp.status() == StatusCode::SWITCHING_PROTOCOLS
            && !h2_target
            && let Some(client_up) = on_upgrade
        {
            let (rparts, rbody) = resp.into_parts();
            let mut up_resp = Response::from_parts(rparts.clone(), rbody);
            let upstream_up = hyper::upgrade::on(&mut up_resp);
            let cancel = self.upgrades_cancel.clone();
            self.upgrades.spawn(async move {
                let relay = async {
                    match tokio::try_join!(client_up, upstream_up) {
                        Ok((c, u)) => {
                            let mut c = TokioIo::new(c);
                            let mut u = TokioIo::new(u);
                            match ws {
                                Some(ins) => crate::wsinspect::relay(c, u, ins).await,
                                None => {
                                    let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
                                }
                            }
                        }
                        Err(e) => tracing::debug!(error = %e, "websocket upgrade failed"),
                    }
                };
                tokio::select! {
                    _ = relay => {}
                    _ = cancel.cancelled() => {}
                }
            });
            return Response::from_parts(rparts, empty());
        }

        let (mut rparts, rbody) = resp.into_parts();
        strip_hop_headers(&mut rparts.headers, false, false);
        let rbody: RespBody = rbody.map_err(|e| Box::new(e) as BoxError).boxed();
        let rbody = if total_timeout > 0 {
            DeadlineBody::new(
                rbody,
                tokio::time::Instant::now() + Duration::from_secs(total_timeout),
            )
            .boxed()
        } else {
            rbody
        };
        Response::from_parts(rparts, rbody)
    }
}

/// Active health checks: GET `server.health_path` on every target every `health_interval_secs`.
async fn health_loop(px: Weak<Proxy>) {
    let mut last = tokio::time::Instant::now() - Duration::from_secs(3600);
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let Some(p) = px.upgrade() else { return };
        let d = p.derived();
        let Some(path) = d.cfg.server.health_path.clone() else {
            continue;
        };
        let every = Duration::from_secs(d.cfg.server.health_interval_secs.max(1));
        if last.elapsed() < every {
            continue;
        }
        last = tokio::time::Instant::now();
        let timeout = every.min(Duration::from_secs(5));
        let mut probes = tokio::task::JoinSet::new();
        for pool in d.pools() {
            for i in 0..pool.targets.len() {
                let pool = pool.clone();
                let client = if pool.targets[i].h2 {
                    p.h2.clone()
                } else {
                    p.h1.clone()
                };
                let url = format!("{}{}", pool.targets[i].base, path);
                probes.spawn(async move {
                    let ok = match url.parse::<Uri>() {
                        Ok(uri) => {
                            let mut req = Request::new(empty_up());
                            *req.uri_mut() = uri;
                            req.headers_mut().insert(
                                header::USER_AGENT,
                                HeaderValue::from_static("denali-health-check"),
                            );
                            matches!(
                                tokio::time::timeout(timeout, client.request(req)).await,
                                Ok(Ok(r)) if r.status().is_success() || r.status().is_redirection()
                            )
                        }
                        Err(_) => false,
                    };
                    pool.report_probe(i, ok);
                });
            }
        }
        drop(p);
        while probes.join_next().await.is_some() {}
    }
}

fn empty_up() -> UpBody {
    Empty::new().map_err(|e| match e {}).boxed()
}

/// Who sent the request and over what, for the forwarding headers.
struct Fwd {
    client_ip: IpAddr,
    peer: IpAddr,
    peer_trusted: bool,
    is_tls: bool,
}

/// One X-Forwarded-For hop: an IP, optionally with a port (`1.2.3.4:5678`, `[::1]:80`).
fn parse_hop(hop: &str) -> Option<IpAddr> {
    let hop = hop.trim().trim_matches('"');
    hop.parse::<IpAddr>()
        .ok()
        .or_else(|| hop.parse::<SocketAddr>().ok().map(|s| s.ip()))
}

/// Real client address: the socket peer, or — when the peer is a trusted proxy — the right-most
/// untrusted hop across every X-Forwarded-For line (then X-Real-IP).
pub(crate) fn client_ip(
    peer: IpAddr,
    peer_trusted: bool,
    trusted: &[IpNet],
    headers: &HeaderMap,
) -> IpAddr {
    if !peer_trusted {
        return peer;
    }
    let lines: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let mut leftmost_trusted: Option<IpAddr> = None;
    'walk: for line in lines.iter().rev() {
        for hop in line.rsplit(',') {
            if hop.trim().is_empty() {
                continue;
            }
            match parse_hop(hop) {
                Some(ip) if !trusted.iter().any(|n| n.contains(&ip)) => return ip,
                Some(ip) => leftmost_trusted = Some(ip),
                None => break 'walk,
            }
        }
    }
    if let Some(ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_hop)
    {
        return ip;
    }
    leftmost_trusted.unwrap_or(peer)
}

/// Categories of real attack payloads (not bots, limits, policy or protocol oddities).
fn is_attack(c: Category) -> bool {
    matches!(
        c,
        Category::Sqli
            | Category::Xss
            | Category::Rce
            | Category::Lfi
            | Category::Ssrf
            | Category::Ssti
            | Category::Jndi
            | Category::Xxe
            | Category::Nosqli
    )
}

fn forwarded_node(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("\"[{v6}]\""),
    }
}

fn joined(h: &HeaderMap, name: &str) -> String {
    h.get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// TLS details sent by a trusted TLS-terminating proxy in the configured headers. Values are
/// trimmed and capped; a JA4 must look like one (`t13d1516h2_8daaf6152771_02713d6af862`).
fn proxy_tls(names: &crate::config::ProxyTlsHeaders, h: &HeaderMap) -> Option<TlsInfo> {
    if names.is_empty() {
        return None;
    }
    let get = |n: &Option<String>, max: usize| {
        n.as_deref()
            .and_then(|n| h.get(n))
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty() && v.len() <= max)
            .map(str::to_string)
    };
    let ja4 = get(&names.ja4, 64).filter(|j| {
        let b = j.as_bytes();
        b.len() >= 20
            && matches!(b[0], b't' | b'q' | b'd')
            && j.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            && j.matches('_').count() == 2
    });
    let sni = get(&names.sni, 253).map(|s| s.to_ascii_lowercase());
    let alpn = get(&names.alpn, 32);
    (ja4.is_some() || sni.is_some() || alpn.is_some()).then_some(TlsInfo { ja4, sni, alpn })
}

/// Left-most `X-Forwarded-Proto` value across every header line, if it is `http` or `https`:
/// the scheme the client used at the first proxy.
pub(crate) fn forwarded_proto(h: &HeaderMap) -> Option<&'static str> {
    let first = h
        .get_all("x-forwarded-proto")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .find(|s| !s.is_empty())?;
    if first.eq_ignore_ascii_case("https") {
        Some("https")
    } else if first.eq_ignore_ascii_case("http") {
        Some("http")
    } else {
        None
    }
}

/// X-Forwarded-For / X-Real-IP / Forwarded / X-Forwarded-Proto for the upstream. From a trusted
/// proxy the incoming X-Forwarded-For chain is kept and the peer appended, and a valid
/// X-Forwarded-Proto is kept (a TLS-terminating load balancer talks plain HTTP to Denali); from
/// anyone else the incoming values are discarded and replaced by what Denali saw, so a client
/// cannot inject a fake origin or scheme.
///
/// `Forwarded` is never passed on: proxies in front (nginx and most load balancers) leave a
/// client's own `Forwarded: for=...` untouched, so it cannot be trusted. It is rebuilt as one
/// element from the resolved client address and the same scheme as X-Forwarded-Proto.
fn set_forwarding_headers(h: &mut HeaderMap, f: &Fwd) {
    let proto = if f.is_tls { "https" } else { "http" };
    let xfp = f
        .peer_trusted
        .then(|| forwarded_proto(h))
        .flatten()
        .unwrap_or(proto);
    h.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(xfp),
    );
    let fwd = format!("for={};proto={xfp}", forwarded_node(f.client_ip));
    let xff = if f.peer_trusted {
        let prev = joined(h, "x-forwarded-for");
        if prev.is_empty() {
            f.peer.to_string()
        } else {
            format!("{prev}, {}", f.peer)
        }
    } else {
        f.peer.to_string()
    };
    for n in ["x-forwarded-for", "x-real-ip", "forwarded"] {
        h.remove(n);
    }
    if let Ok(v) = HeaderValue::from_str(&xff) {
        h.insert(HeaderName::from_static("x-forwarded-for"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&f.client_ip.to_string()) {
        h.insert(HeaderName::from_static("x-real-ip"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&fwd) {
        h.insert(header::FORWARDED, v);
    }
}

/// Anomaly score and the action before `mode = monitor` is applied.
///
/// A request whose only findings are low-signal bot-suspicion notices is `Log` only when their
/// total reaches `waf.log_threshold`; any other finding (even with score 0) is logged.
/// The findings stay on the event either way, so the statistics still count them.
pub fn decide(
    findings: &[Finding],
    bypass: bool,
    forced: Option<Action>,
    waf: &WafConfig,
) -> (Action, u32) {
    let score: u32 = findings.iter().map(|f| f.score).sum();
    let mut action = if bypass {
        Action::Allow
    } else if score >= waf.block_threshold {
        Action::Block
    } else if score >= waf.log_threshold || findings.iter().any(|f| !is_low_signal(f)) {
        Action::Log
    } else {
        Action::Allow
    };
    if let Some(f) = forced {
        action = action.max(f);
    }
    (action, score)
}

/// Findings that alone do not justify an audit record.
pub fn is_low_signal(f: &Finding) -> bool {
    f.category == Category::Bot && f.rule_id == "bot-suspicion"
}

fn content_type(h: &HeaderMap) -> &str {
    h.get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// `application/grpc` or `application/grpc+<codec>`. gRPC-Web (`application/grpc-web*`) is not:
/// its request bodies are always complete messages.
fn is_grpc(h: &HeaderMap) -> bool {
    let ct = content_type(h);
    let main = ct.split(';').next().unwrap_or("").trim();
    main.get(..16)
        .is_some_and(|p| p.eq_ignore_ascii_case("application/grpc"))
        && (main.len() == 16 || main.as_bytes()[16] == b'+')
}

/// A real gRPC stream: gRPC content type, HTTP/2 from the client AND an upstream pool that speaks
/// HTTP/2 on every target. Only such a body is passed through as a long-lived stream. The
/// content type alone is the client's word: over HTTP/1, or towards an HTTP/1 upstream, it is
/// an ordinary body (inspected, deadline and rate floor on).
fn grpc_stream(version: http::Version, h: &HeaderMap, pool: Option<&Pool>) -> bool {
    version == http::Version::HTTP_2
        && is_grpc(h)
        && pool.is_some_and(|p| !p.targets.is_empty() && p.targets.iter().all(|t| t.h2))
}

/// Body types an application parses as structured input (and an attacker can pad past the
/// inspection limit). Multipart uploads and binary types are not.
fn is_parseable(h: &HeaderMap) -> bool {
    let ct = content_type(h).to_ascii_lowercase();
    let main = ct.split(';').next().unwrap_or("").trim();
    main.is_empty()
        || main.starts_with("text/")
        || main.contains("json")
        || main.contains("xml")
        || main.contains("graphql")
        || main == "application/x-www-form-urlencoded"
}

/// `Connection: close` for an HTTP/1.x client. HTTP/2 forbids connection-specific headers
/// (RFC 9113 section 8.2.2); hyper would strip it, but it must not be set in the first place.
fn set_close(r: &mut Response<RespBody>, version: http::Version) {
    if version <= http::Version::HTTP_11 {
        r.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
}

fn is_websocket(h: &HeaderMap) -> bool {
    h.get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"))
}

fn is_upgrade(h: &HeaderMap) -> bool {
    h.get(header::UPGRADE).is_some()
        && h.get(header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_ascii_lowercase().contains("upgrade"))
            .unwrap_or(false)
}

/// Remove hop-by-hop headers. On requests `TE: trailers` survives (gRPC needs it; it is the only
/// TE value HTTP/2 allows).
fn strip_hop_headers(h: &mut HeaderMap, keep_upgrade: bool, request: bool) {
    let te_trailers = request
        && h.get_all(header::TE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|t| {
                t.split(';')
                    .next()
                    .is_some_and(|x| x.trim().eq_ignore_ascii_case("trailers"))
            });
    // Headers named in Connection are hop-by-hop too.
    let named: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| HeaderName::from_bytes(n.trim().as_bytes()).ok())
        .collect();
    if !keep_upgrade {
        for n in named {
            h.remove(n);
        }
        h.remove(header::CONNECTION);
        h.remove(header::UPGRADE);
    }
    for n in [
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
    ] {
        h.remove(n);
    }
    if te_trailers {
        h.insert(header::TE, HeaderValue::from_static("trailers"));
    }
}

pub fn full(b: Bytes) -> RespBody {
    Full::new(b).map_err(|e| match e {}).boxed()
}

pub fn empty() -> RespBody {
    full(Bytes::new())
}

pub fn simple(status: StatusCode, msg: &'static str) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full(Bytes::from_static(msg.as_bytes())))
        .unwrap()
}

/// Security headers for pages Denali itself generates (block, rate limit, challenge).
fn harden(h: &mut HeaderMap) {
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    if !h.contains_key("content-security-policy") {
        h.insert(
            "content-security-policy",
            HeaderValue::from_static(
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
            ),
        );
    }
}

/// Shown to a JSON client whose request needs the browser check.
pub const CHALLENGE_JSON_MESSAGE: &str = "This request needs a short browser check. Open the site in a web browser, then retry; automated clients should use an exempt path or an allow-listed network.";

/// `application/json` or `<anything>/<anything>+json` (parameters ignored).
fn is_json_type(t: &str) -> bool {
    let main = t
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    main == "application/json" || (main.contains('/') && main.ends_with("+json"))
}

/// `Accept` ranks a JSON type at least as high as HTML (q-values honoured; `*/*` counts for
/// neither). `Accept: application/json, text/plain, */*` (axios, fetch wrappers) prefers JSON; a
/// browser navigation (`text/html,...,*/*;q=0.8`) does not.
fn accept_prefers_json(h: &HeaderMap) -> bool {
    let (mut json_q, mut html_q) = (0f32, 0f32);
    for item in h
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
    {
        let mut it = item.split(';');
        let t = it.next().unwrap_or("").trim();
        let q = it
            .filter_map(|p| {
                let (k, v) = p.split_once('=')?;
                k.trim()
                    .eq_ignore_ascii_case("q")
                    .then(|| v.trim().parse::<f32>().ok())?
            })
            .next()
            .unwrap_or(1.0);
        if is_json_type(t) {
            json_q = json_q.max(q);
        } else if t.eq_ignore_ascii_case("text/html")
            || t.eq_ignore_ascii_case("application/xhtml+xml")
        {
            html_q = html_q.max(q);
        }
    }
    json_q > 0.0 && json_q >= html_q
}

/// The caller is an API client that cannot show an HTML page: the path starts with one of
/// `server.api_path_prefixes`, the request body is JSON, or `Accept` prefers JSON.
pub(crate) fn wants_json(h: &HeaderMap, path: &str, api_prefixes: &[String]) -> bool {
    api_prefixes
        .iter()
        .any(|p| !p.is_empty() && path.starts_with(p.as_str()))
        || is_json_type(content_type(h))
        || accept_prefers_json(h)
}

/// A JSON error answer with the event reference (`x-denali-event`), never cached.
fn json_error(status: StatusCode, event_id: &str, body: serde_json::Value) -> Response<RespBody> {
    let mut b = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store");
    if let Ok(v) = HeaderValue::from_str(event_id) {
        b = b.header("x-denali-event", v);
    }
    b.body(full(Bytes::from(body.to_string()))).unwrap()
}

/// The JSON counterpart of [`block_page`].
fn blocked_json(event_id: &str, server: &str) -> Response<RespBody> {
    let mut r = json_error(
        StatusCode::FORBIDDEN,
        event_id,
        serde_json::json!({ "error": "blocked_by_waf", "reference": event_id }),
    );
    if let Ok(v) = HeaderValue::from_str(server) {
        r.headers_mut().insert(header::SERVER, v);
    }
    r
}

fn with_retry_after(mut r: Response<RespBody>, secs: u64) -> Response<RespBody> {
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(secs.max(1)));
    r
}

fn too_many(event_id: &str, retry_after: Option<u64>, api: bool) -> Response<RespBody> {
    if api {
        let mut body = serde_json::json!({ "error": "rate_limited", "reference": event_id });
        if let Some(s) = retry_after {
            body["retry_after"] = serde_json::json!(s.max(1));
        }
        let r = json_error(StatusCode::TOO_MANY_REQUESTS, event_id, body);
        return match retry_after {
            Some(s) => with_retry_after(r, s),
            None => r,
        };
    }
    let mut b = Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-denali-event", event_id);
    if let Some(s) = retry_after {
        b = b.header(header::RETRY_AFTER, s.max(1).to_string());
    }
    b.body(full(Bytes::from_static(b"too many requests")))
        .unwrap()
}

fn busy(event_id: &str, retry_after: Option<u64>, api: bool) -> Response<RespBody> {
    let secs = retry_after.unwrap_or(1).max(1);
    if api {
        return with_retry_after(
            json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                event_id,
                serde_json::json!({ "error": "waf_busy", "retry_after": secs, "reference": event_id }),
            ),
            secs,
        );
    }
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::RETRY_AFTER, secs.to_string())
        .header("x-denali-event", event_id)
        .body(full(Bytes::from_static(
            b"busy: the request could not be inspected, retry shortly",
        )))
        .unwrap()
}

fn block_page(event_id: &str, server: &str, html: String) -> Response<RespBody> {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::SERVER, server)
        .header("x-denali-event", event_id)
        .header(header::CONTENT_SECURITY_POLICY, crate::branding::page_csp())
        .body(full(Bytes::from(html)))
        .unwrap()
}

/// Single-pass percent decoding; invalid escapes are kept as-is.
/// Kept for callers outside the proxy; new code should use [`crate::net::path`].
pub fn percent_decode_lossy(s: &str) -> String {
    crate::net::path::percent_decode(s).into_owned()
}

/// Request headers for an event: at most 40, names up to 64 and values up to 256 characters.
/// Credentials never reach the event: `Authorization` / `Proxy-Authorization` are masked and
/// cookies keep their names only (other secret-looking names are masked by the redactor).
fn capture_headers(h: &http::HeaderMap) -> Vec<(String, String)> {
    const MARK: &str = crate::audit::redact::MARK;
    h.iter()
        .take(40)
        .map(|(k, v)| {
            let name = truncate(k.as_str(), 64);
            let raw = String::from_utf8_lossy(v.as_bytes());
            let value = match k.as_str() {
                "authorization" | "proxy-authorization" => match raw.split_once(' ') {
                    // Keep the scheme: "Bearer [REDACTED]".
                    Some((scheme, _)) if scheme.len() <= 20 => format!("{scheme} {MARK}"),
                    _ => MARK.to_string(),
                },
                "cookie" => raw
                    .split(';')
                    .map(|c| c.split_once('=').map_or(c.trim(), |(n, _)| n.trim()))
                    .filter(|n| !n.is_empty())
                    .map(|n| format!("{n}={MARK}"))
                    .collect::<Vec<_>>()
                    .join("; "),
                "set-cookie" => MARK.to_string(),
                _ => truncate(&raw, 256),
            };
            (name, value)
        })
        .collect()
}

/// A body that sends `prefix` first, then the rest of the original body.
struct ChainBody {
    prefix: Option<Bytes>,
    rest: RespBody,
}

impl hyper::body::Body for ChainBody {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        if let Some(p) = self.prefix.take() {
            return std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(p))));
        }
        std::pin::Pin::new(&mut self.rest).poll_frame(cx)
    }
}

/// Scan a text response for leaked data (`[dlp]`): mask, withhold or just record it. A response
/// larger than `max_bytes` (or with a stacked or unknown encoding) is passed on unscanned.
fn http_version(v: http::Version) -> &'static str {
    match v {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_11 => "HTTP/1.1",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP",
    }
}

/// The answer in place of a response `[dlp]` withheld.
fn withheld_response(
    event_id: &str,
    api: bool,
    cfg: &crate::config::Config,
    host: &str,
    client_ip: IpAddr,
    accept_language: &str,
) -> Response<RespBody> {
    let mut r = if api {
        json_error(
            StatusCode::BAD_GATEWAY,
            event_id,
            serde_json::json!({ "error": "response_withheld", "reference": event_id }),
        )
    } else {
        let brand = crate::branding::pick(&cfg.branding, host);
        let lang = crate::branding::lang(brand, accept_language);
        let mut r = block_page(
            event_id,
            &cfg.server.server_header,
            crate::branding::withheld_html(
                event_id,
                brand,
                lang,
                crate::branding::Visit {
                    host,
                    client_ip: &client_ip.to_string(),
                },
            ),
        );
        *r.status_mut() = StatusCode::BAD_GATEWAY;
        r
    };
    harden(r.headers_mut());
    r
}

/// A body that fails with `err`: an upstream error after the scanned prefix reaches the client as
/// a broken transfer, not as a short response that looks complete.
struct ErrBody(Option<BoxError>);

impl hyper::body::Body for ErrBody {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        std::task::Poll::Ready(self.0.take().map(Err))
    }
}

async fn apply_dlp(
    resp: Response<RespBody>,
    dlp: &crate::dlp::Dlp,
    apply: bool,
    ev: &mut Event,
    withheld: &(dyn Fn(&str) -> Response<RespBody> + Sync),
) -> Response<RespBody> {
    let status = resp.status();
    if matches!(status.as_u16(), 101 | 204 | 304) {
        return resp;
    }
    let max = dlp.cfg.max_bytes.max(1024);
    let declared = resp
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > max) {
        return resp;
    }
    let (mut parts, mut body) = resp.into_parts();
    let mut buf = bytes::BytesMut::new();
    let idle = std::time::Duration::from_millis(dlp.cfg.stream_idle_ms.max(1));
    let budget = dlp.cfg.max_inflight_mb.max(1) << 20;
    let mut held = crate::dlp::Reservation::new();
    loop {
        // A pause between chunks means a stream: send what was read and let the rest flow.
        let next = if buf.is_empty() {
            body.frame().await
        } else {
            match tokio::time::timeout(idle, body.frame()).await {
                Ok(f) => f,
                Err(_) => {
                    let chained = ChainBody {
                        prefix: Some(buf.freeze()),
                        rest: body,
                    };
                    return Response::from_parts(parts, chained.boxed());
                }
            }
        };
        match next {
            None => break,
            Some(Ok(f)) => {
                if let Ok(d) = f.into_data() {
                    // Over the memory budget for buffered responses: pass this one on unscanned.
                    if !held.take(d.len(), budget) {
                        let mut prefix = buf;
                        prefix.extend_from_slice(&d);
                        let chained = ChainBody {
                            prefix: Some(prefix.freeze()),
                            rest: body,
                        };
                        return Response::from_parts(parts, chained.boxed());
                    }
                    buf.extend_from_slice(&d);
                }
                if buf.len() > max {
                    // Too large to scan: send what was read, then the rest.
                    let chained = ChainBody {
                        prefix: Some(buf.freeze()),
                        rest: body,
                    };
                    return Response::from_parts(parts, chained.boxed());
                }
            }
            Some(Err(e)) => {
                tracing::debug!(error = %e, "upstream body failed during the DLP scan");
                let chained = ChainBody {
                    prefix: Some(buf.freeze()),
                    rest: ErrBody(Some(e)).boxed(),
                };
                return Response::from_parts(parts, chained.boxed());
            }
        }
    }
    let raw = buf.freeze();
    let coding = parts
        .headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "identity");
    let decoded: Option<Vec<u8>> = match &coding {
        None => None,
        Some(c) if !c.contains(',') => crate::detect::decode_bytes(c, &raw, max),
        Some(_) => return Response::from_parts(parts, full(raw)),
    };
    if coding.is_some() && decoded.is_none() {
        return Response::from_parts(parts, full(raw));
    }
    let text: &[u8] = decoded.as_deref().unwrap_or(&raw);
    let out = dlp.scan(text, apply);
    if out.findings.is_empty() {
        return Response::from_parts(parts, full(raw));
    }
    ev.findings.extend(out.findings);
    if ev.action == Action::Allow {
        ev.action = Action::Log;
    }
    if out.block {
        ev.action = Action::Block;
        return withheld(&ev.id);
    }
    match out.body {
        Some(masked) => {
            parts.headers.remove(header::CONTENT_ENCODING);
            parts.headers.remove(header::ETAG);
            parts
                .headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(masked.len()));
            Response::from_parts(parts, full(Bytes::from(masked)))
        }
        None => Response::from_parts(parts, full(raw)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode() {
        assert_eq!(percent_decode_lossy("/a%20b"), "/a b");
        assert_eq!(percent_decode_lossy("/a%2"), "/a%2");
        assert_eq!(percent_decode_lossy("%2e%2E/"), "../");
        assert_eq!(percent_decode_lossy("%zz"), "%zz");
    }

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn client_ip_walks_all_xff_lines() {
        let trusted = parse_nets(&["10.0.0.0/8".into()]).unwrap();
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        let h = hm(&[
            ("x-forwarded-for", "1.1.1.1, 10.0.0.7"),
            ("x-forwarded-for", "2.2.2.2:5555, 10.0.0.8"),
        ]);
        assert_eq!(
            client_ip(peer, true, &trusted, &h),
            "2.2.2.2".parse::<IpAddr>().unwrap()
        );
        // Untrusted peer: headers are ignored.
        assert_eq!(
            client_ip("8.8.8.8".parse().unwrap(), false, &trusted, &h),
            "8.8.8.8".parse::<IpAddr>().unwrap()
        );
        // Only trusted hops: the left-most one.
        let h = hm(&[("x-forwarded-for", "10.0.0.5, 10.0.0.6")]);
        assert_eq!(
            client_ip(peer, true, &trusted, &h),
            "10.0.0.5".parse::<IpAddr>().unwrap()
        );
        let h = hm(&[("x-forwarded-for", "[2001:db8::1]:443")]);
        assert_eq!(
            client_ip(peer, true, &trusted, &h),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn forwarding_headers_replace_or_append() {
        let mut h = hm(&[
            ("x-forwarded-for", "6.6.6.6"),
            ("x-real-ip", "6.6.6.6"),
            ("forwarded", "for=6.6.6.6"),
        ]);
        let f = Fwd {
            client_ip: "9.9.9.9".parse().unwrap(),
            peer: "9.9.9.9".parse().unwrap(),
            peer_trusted: false,
            is_tls: true,
        };
        set_forwarding_headers(&mut h, &f);
        assert_eq!(h["x-forwarded-for"], "9.9.9.9");
        assert_eq!(h["x-real-ip"], "9.9.9.9");
        assert_eq!(h["forwarded"], "for=9.9.9.9;proto=https");
        // Behind a trusted TLS-terminating proxy: the client's own Forwarded is dropped (the
        // proxy did not vouch for it) and the element matches X-Forwarded-Proto.
        let mut h = hm(&[
            ("x-forwarded-for", "1.1.1.1"),
            ("x-forwarded-proto", "https"),
            ("forwarded", "for=6.6.6.6"),
        ]);
        let f = Fwd {
            client_ip: "1.1.1.1".parse().unwrap(),
            peer: "::1".parse().unwrap(),
            peer_trusted: true,
            is_tls: false,
        };
        set_forwarding_headers(&mut h, &f);
        assert_eq!(h["x-forwarded-for"], "1.1.1.1, ::1");
        assert_eq!(h["x-real-ip"], "1.1.1.1");
        assert_eq!(h["x-forwarded-proto"], "https");
        assert_eq!(h["forwarded"], "for=1.1.1.1;proto=https");
        // IPv6 clients are quoted and bracketed.
        let mut h = hm(&[]);
        let f = Fwd {
            client_ip: "2001:db8::7".parse().unwrap(),
            peer: "2001:db8::7".parse().unwrap(),
            peer_trusted: false,
            is_tls: false,
        };
        set_forwarding_headers(&mut h, &f);
        assert_eq!(h["forwarded"], "for=\"[2001:db8::7]\";proto=http");
    }

    #[test]
    fn te_trailers_survives() {
        let mut h = hm(&[("te", "trailers, deflate"), ("connection", "keep-alive")]);
        strip_hop_headers(&mut h, false, true);
        assert_eq!(h["te"], "trailers");
        let mut h = hm(&[("te", "gzip")]);
        strip_hop_headers(&mut h, false, true);
        assert!(h.get("te").is_none());
    }

    fn f(rule: &str, cat: Category, score: u32) -> Finding {
        Finding {
            rule_id: rule.into(),
            category: cat,
            score,
            location: Location::Connection,
            evidence: String::new(),
            message: String::new(),
        }
    }

    #[test]
    fn low_signal_bot_notices() {
        let waf = WafConfig::default();
        assert_eq!(waf.log_threshold, 4);
        let bot = [f("bot-suspicion", Category::Bot, 3)];
        assert_eq!(decide(&bot, false, None, &waf).0, Action::Allow);
        let waf1 = WafConfig {
            log_threshold: 1,
            ..WafConfig::default()
        };
        assert_eq!(decide(&bot, false, None, &waf1).0, Action::Log);
        let mixed = [
            f("bot-suspicion", Category::Bot, 2),
            f("ai", Category::AiCrawler, 0),
        ];
        assert_eq!(decide(&mixed, false, None, &waf).0, Action::Log);
        let sqli = [f("sqli-1", Category::Sqli, 2)];
        assert_eq!(decide(&sqli, false, None, &waf).0, Action::Log);
        assert_eq!(
            decide(&bot, false, Some(Action::Challenge), &waf).0,
            Action::Challenge
        );
        assert_eq!(decide(&[], false, None, &waf).0, Action::Allow);
    }

    #[test]
    fn parseable_types() {
        for ct in [
            "application/json",
            "application/vnd.api+json; charset=utf-8",
            "application/x-www-form-urlencoded",
            "text/plain",
            "application/xml",
            "",
        ] {
            assert!(is_parseable(&hm(&[("content-type", ct)])), "{ct}");
        }
        for ct in [
            "multipart/form-data; boundary=x",
            "application/octet-stream",
            "image/png",
            "application/grpc",
        ] {
            assert!(!is_parseable(&hm(&[("content-type", ct)])), "{ct}");
        }
        assert!(is_grpc(&hm(&[("content-type", "application/grpc+proto")])));
    }

    #[test]
    fn grpc_stream_needs_h2_both_sides() {
        let pool = |urls: &[&str], http2: bool| {
            let urls: Vec<String> = urls.iter().map(|s| s.to_string()).collect();
            Pool::build(&urls, http2, &HashMap::new()).unwrap()
        };
        let h2c = pool(&["h2c://127.0.0.1:50051"], false);
        let h2cfg = pool(&["http://127.0.0.1:8080"], true);
        let h1 = pool(&["http://127.0.0.1:8080"], false);
        let mixed = pool(&["h2c://127.0.0.1:50051", "http://127.0.0.1:8080"], false);
        let grpc = hm(&[("content-type", "application/grpc")]);
        let v2 = http::Version::HTTP_2;
        let v11 = http::Version::HTTP_11;
        assert!(grpc_stream(v2, &grpc, Some(&h2c)));
        assert!(grpc_stream(v2, &grpc, Some(&h2cfg)));
        assert!(grpc_stream(
            v2,
            &hm(&[("content-type", "application/grpc+proto")]),
            Some(&h2c)
        ));
        assert!(!grpc_stream(v11, &grpc, Some(&h2c)));
        assert!(!grpc_stream(v2, &grpc, Some(&h1)));
        assert!(!grpc_stream(v2, &grpc, Some(&mixed)));
        assert!(!grpc_stream(v2, &grpc, None));
        assert!(!grpc_stream(
            v2,
            &hm(&[("content-type", "application/json")]),
            Some(&h2c)
        ));
        for ct in [
            "application/grpc-web",
            "application/grpc-web+proto",
            "application/grpcx",
        ] {
            assert!(!is_grpc(&hm(&[("content-type", ct)])), "{ct}");
        }
        assert!(is_grpc(&hm(&[(
            "content-type",
            "Application/GRPC; charset=x"
        )])));
    }

    fn test_proxy() -> Arc<Proxy> {
        let mut cfg = Config::parse(
            "[server]\nupstream = \"http://127.0.0.1:9\"\n[audit]\npath = \"\"\n[admin]\nenabled = false\n",
        )
        .unwrap();
        cfg.audit.path = None;
        Proxy::new(AppState::new(cfg, None).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn body_failure_sets_connection_close_only_on_h1() {
        let px = test_proxy();
        for (version, want_close) in [
            (http::Version::HTTP_10, true),
            (http::Version::HTTP_11, true),
            (http::Version::HTTP_2, false),
        ] {
            let (parts, ()) = Request::builder()
                .method("POST")
                .uri("/upload")
                .version(version)
                .body(())
                .unwrap()
                .into_parts();
            for e in [BodyError::TooLarge, BodyError::TimedOut] {
                let r = px.body_failed(
                    e,
                    &parts,
                    "/upload",
                    "",
                    "127.0.0.1".parse().unwrap(),
                    &None,
                    &Default::default(),
                    0,
                    Instant::now(),
                    0,
                );
                assert_eq!(
                    r.headers().get(header::CONNECTION).is_some(),
                    want_close,
                    "{version:?}"
                );
            }
        }
    }

    #[test]
    fn forwarded_proto_from_trusted_peer_only() {
        let fwd = |trusted: bool, tls: bool| Fwd {
            client_ip: "1.1.1.1".parse().unwrap(),
            peer: "10.0.0.1".parse().unwrap(),
            peer_trusted: trusted,
            is_tls: tls,
        };
        let xfp = |pairs: &[(&str, &str)], f: &Fwd| {
            let mut h = hm(pairs);
            set_forwarding_headers(&mut h, f);
            let all: Vec<_> = h.get_all("x-forwarded-proto").iter().cloned().collect();
            assert_eq!(all.len(), 1, "{all:?}");
            all[0].to_str().unwrap().to_string()
        };
        // Trusted load balancer terminated TLS and connects over plain HTTP.
        let p = [("x-forwarded-proto", "https")];
        assert_eq!(xfp(&p, &fwd(true, false)), "https");
        assert_eq!(
            xfp(&[("x-forwarded-proto", " HTTPS ")], &fwd(true, false)),
            "https"
        );
        assert_eq!(
            xfp(&[("x-forwarded-proto", "http")], &fwd(true, true)),
            "http"
        );
        // Left-most value across all lines.
        let multi = [
            ("x-forwarded-proto", "https, http"),
            ("x-forwarded-proto", "http"),
        ];
        assert_eq!(xfp(&multi, &fwd(true, false)), "https");
        // Invalid or missing: Denali's own view.
        for bad in ["wss", "", "https;x", "javascript"] {
            assert_eq!(
                xfp(&[("x-forwarded-proto", bad)], &fwd(true, false)),
                "http",
                "{bad}"
            );
        }
        assert_eq!(xfp(&[], &fwd(true, true)), "https");
        assert_eq!(xfp(&[], &fwd(true, false)), "http");
        // Untrusted peers cannot choose the scheme.
        assert_eq!(xfp(&p, &fwd(false, false)), "http");
        assert_eq!(
            xfp(&[("x-forwarded-proto", "http")], &fwd(false, true)),
            "https"
        );
    }

    #[test]
    fn api_callers_are_recognised() {
        let api = vec!["/api/".to_string(), "/graphql".to_string()];
        let w = |pairs: &[(&str, &str)], path: &str| wants_json(&hm(pairs), path, &api);
        // Browser navigation: HTML.
        let nav = [(
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        )];
        assert!(!w(&nav, "/search"));
        assert!(!w(&[], "/search"));
        assert!(!w(&[("accept", "*/*")], "/search"));
        // Accept that prefers JSON (fetch wrappers, axios, mobile SDKs).
        assert!(w(&[("accept", "application/json")], "/x"));
        assert!(w(&[("accept", "application/json, text/plain, */*")], "/x"));
        assert!(w(&[("accept", "application/problem+json")], "/x"));
        assert!(w(&[("accept", "text/html;q=0.5, application/json")], "/x"));
        assert!(!w(&[("accept", "text/html, application/json;q=0.9")], "/x"));
        assert!(!w(&[("accept", "application/json;q=0")], "/x"));
        // Tie: JSON wins (an XHR asking for either).
        assert!(w(&[("accept", "text/html, application/json")], "/x"));
        // A JSON body.
        assert!(w(
            &[("content-type", "application/json; charset=utf-8")],
            "/x"
        ));
        assert!(w(&[("content-type", "application/vnd.api+json")], "/x"));
        assert!(!w(
            &[("content-type", "application/x-www-form-urlencoded")],
            "/x"
        ));
        // Configured path prefixes, whatever the headers say.
        assert!(w(&nav, "/api/orders"));
        assert!(w(&nav, "/graphql"));
        assert!(!w(&nav, "/apiary"));
        assert!(!wants_json(&hm(&nav), "/api/orders", &[]));
    }

    #[tokio::test]
    async fn json_answers_keep_status_reference_and_retry_after() {
        async fn body(r: Response<RespBody>) -> serde_json::Value {
            let b = r.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&b).unwrap()
        }
        let r = blocked_json("ev1", "denali");
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(r.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(r.headers()["x-denali-event"], "ev1");
        assert_eq!(r.headers()[header::SERVER], "denali");
        assert_eq!(
            body(r).await,
            serde_json::json!({ "error": "blocked_by_waf", "reference": "ev1" })
        );
        let r = too_many("ev2", Some(7), true);
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.headers()[header::RETRY_AFTER], "7");
        assert_eq!(r.headers()["x-denali-event"], "ev2");
        let v = body(r).await;
        assert_eq!(v["error"], "rate_limited");
        assert_eq!(v["reference"], "ev2");
        assert_eq!(v["retry_after"], 7);
        let r = too_many("ev2", Some(7), false);
        assert_eq!(
            r.headers()[header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        let r = busy("ev3", None, true);
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.headers()[header::RETRY_AFTER], "1");
        assert_eq!(body(r).await["error"], "waf_busy");
    }
}
