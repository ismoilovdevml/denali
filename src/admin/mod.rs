//! Admin API, embedded dashboard and Prometheus /metrics on a separate listener.
//!
//! Auth model (see `crate::auth` and docs/sso.md):
//! * Sign-in methods: OIDC single sign-on, LDAP directories and the break-glass `admin.token`
//!   (login form or `Authorization: Bearer`). Each sign-in creates a server-side session with a role
//!   (viewer, operator, admin) and its own CSRF token; cookie-authenticated state changes must send
//!   `X-Denali-CSRF`. Every API call is checked against `auth::required_action`.
//! * No sign-in method at all: only allowed on a loopback listener, as admin. Requests must then
//!   carry a loopback `Host` (blocks DNS rebinding) and state changes still need the per-process
//!   CSRF header (blocks cross-site form posts from a browser on the same machine).
//! * `/cluster/*` is answered before any of this, with the cluster token (see `crate::cluster`).

mod alerts;
pub mod assets;
mod console;
pub(crate) mod explore;
mod export;
mod history;
mod http_util;
mod identity;
pub mod overrides;
mod report;
pub mod schedule;
pub(crate) mod scope;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_edge;
#[cfg(test)]
mod tests_explore;
#[cfg(test)]
mod tests_hosts;
#[cfg(test)]
mod tests_ops;
#[cfg(test)]
mod tests_scope;
#[cfg(test)]
mod tests_tokens;
#[cfg(test)]
mod tests_users;
#[cfg(test)]
mod tests_wire;
mod tokens;
mod traffic;
mod users;

use crate::audit::{EventFilter, chain::ct_eq};
use crate::auth;
use crate::core::{Mode, now_ms};
use crate::state::AppState;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use http_util::*;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminConfig {
    pub enabled: bool,
    pub listen: String,
    /// Bearer token for the API and dashboard login. Required when listen is not loopback.
    pub token: Option<String>,
    /// File holding the token (trailing whitespace trimmed). Preferred over `token`.
    pub token_file: Option<String>,
    /// Serve /metrics without auth (for a Prometheus scraper on a trusted network).
    pub metrics_public: bool,
    /// Not used any more: console sessions follow `auth.session_ttl_secs` / `auth.session_idle_secs`.
    /// Kept so existing files still parse.
    pub session_ttl_secs: u64,
    /// Concurrent live-event (SSE) streams.
    pub max_sse_clients: usize,
    /// JSON file for changes made in the console (bans, AI policy, rules, under-attack mode).
    /// Default: `denali-console.json` next to the audit log (or the config file).
    pub state_file: Option<String>,
    /// Location of this edge, for the arcs on the attack map (decimal degrees).
    pub edge_lat: Option<f64>,
    pub edge_lon: Option<f64>,
    /// Label for the edge marker, e.g. "fra-edge-01".
    pub edge_name: Option<String>,
    /// Reverse proxies in front of the admin listener (CIDRs) whose `X-Forwarded-For`,
    /// `X-Real-IP` and `X-Forwarded-Proto` are believed. Unset = the same list as
    /// `server.trusted_proxies`; `[]` = believe no proxy (use the socket address).
    pub trusted_proxies: Option<Vec<String>>,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "127.0.0.1:9090".into(),
            token: None,
            token_file: None,
            metrics_public: false,
            session_ttl_secs: 12 * 3600,
            max_sse_clients: 32,
            state_file: None,
            edge_lat: None,
            edge_lon: None,
            edge_name: None,
            trusted_proxies: None,
        }
    }
}

impl AdminConfig {
    /// The break-glass token from `token` or `token_file` (None when unset or empty).
    pub fn resolve_token(&self) -> anyhow::Result<Option<String>> {
        let t = match &self.token_file {
            Some(p) => Some(
                std::fs::read_to_string(p)
                    .map_err(|e| anyhow::anyhow!("admin.token_file {p}: {e}"))?
                    .trim_end()
                    .to_string(),
            ),
            None => self.token.clone(),
        };
        Ok(t.filter(|t| !t.is_empty()))
    }
}

struct Admin {
    state: Arc<AppState>,
    metrics_public: bool,
    max_sse: usize,
    /// CSRF value for open (no sign-in method, loopback) mode.
    open_csrf: String,
    sse_clients: Arc<AtomicUsize>,
}

/// Who is calling.
#[derive(Clone)]
enum Auth {
    /// No sign-in method configured (loopback only): admin.
    Open,
    /// `Authorization: Bearer <admin.token>`: admin, no CSRF (not a browser credential).
    Bearer,
    Session(Box<auth::Session>),
    /// `Authorization: Bearer dnl_...`: a personal API token, acting as its owner with the token's
    /// role. No CSRF (not a browser credential), roles still apply.
    Token(Box<TokenAuth>),
}

#[derive(Clone)]
struct TokenAuth {
    record: auth::tokens::TokenRecord,
    identity: auth::Identity,
}

impl Auth {
    /// Host scope (`role_map.hosts`, token hosts); `None` = every host.
    fn hosts(&self) -> Option<&[String]> {
        match self {
            Auth::Open | Auth::Bearer => None,
            Auth::Session(s) => s.identity.hosts.as_deref(),
            Auth::Token(t) => t.record.hosts.as_deref(),
        }
    }

    fn role(&self) -> auth::Role {
        match self {
            Auth::Open | Auth::Bearer => auth::Role::Admin,
            Auth::Session(s) => s.role,
            Auth::Token(t) => t.record.role,
        }
    }

    /// `ip (who, method)` for the admin audit trail.
    fn actor(&self, peer: &SocketAddr) -> String {
        match self {
            Auth::Open => format!("{} (open)", peer.ip()),
            Auth::Bearer => format!("{} (bearer)", peer.ip()),
            Auth::Session(s) => format!(
                "{} ({} via {}, {})",
                peer.ip(),
                s.identity.username,
                s.identity.provider,
                s.role
            ),
            Auth::Token(t) => format!(
                "{} ({} via {}, {}, token {})",
                peer.ip(),
                t.identity.username,
                t.identity.provider,
                t.record.role,
                t.record.id
            ),
        }
    }
}

/// Refuse to expose an unauthenticated admin API beyond loopback.
pub fn check_exposure(addr: &SocketAddr, has_auth: bool) -> anyhow::Result<()> {
    if !has_auth && !addr.ip().is_loopback() {
        anyhow::bail!(
            "admin.listen {addr} is not a loopback address and no sign-in method is configured: refusing to expose the \
             admin API without authentication. Set admin.token (or admin.token_file), configure [auth] OIDC or LDAP, \
             or listen on 127.0.0.1."
        );
    }
    Ok(())
}

pub async fn serve(state: Arc<AppState>) -> anyhow::Result<()> {
    let cfg = state.cfg.load().admin.clone();
    let has_auth = state.auth.has_providers();
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&cfg.listen)
        .await
        .map_err(|e| anyhow::anyhow!("admin.listen {}: {e}", cfg.listen))?
        .collect();
    for a in &addrs {
        check_exposure(a, has_auth)?;
    }
    let listener = TcpListener::bind(&cfg.listen)
        .await
        .map_err(|e| anyhow::anyhow!("admin.listen {}: {e}", cfg.listen))?;
    serve_on(listener, state).await
}

/// Serve the admin API on an already-bound listener (tests bind 127.0.0.1:0).
pub async fn serve_on(listener: TcpListener, state: Arc<AppState>) -> anyhow::Result<()> {
    let cfg = state.cfg.load().admin.clone();
    let token = cfg.resolve_token()?;
    let local = listener.local_addr()?;
    check_exposure(&local, state.auth.has_providers())?;
    if let Some(t) = &token
        && t.len() < 16
    {
        tracing::warn!("admin.token is shorter than 16 characters; use a long random token");
    }
    let methods: Vec<String> = state
        .auth
        .providers()
        .iter()
        .map(|p| format!("{}:{}", p.kind.as_str(), p.id))
        .collect();
    let admin = Arc::new(Admin {
        state,
        metrics_public: cfg.metrics_public,
        max_sse: cfg.max_sse_clients,
        open_csrf: random_hex(16),
        sse_clients: Arc::new(AtomicUsize::new(0)),
    });
    if methods.is_empty() {
        tracing::info!(addr = %local, auth = "none (loopback only)", "admin API and dashboard up");
    } else {
        tracing::info!(addr = %local, auth = %methods.join(", "), "admin API and dashboard up");
    }
    tokens::spawn_maintenance(admin.state.clone());
    let mut b = auto::Builder::new(TokioExecutor::new());
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .keep_alive(true);
    let b = Arc::new(b);
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "admin accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let admin = admin.clone();
        let b = b.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let a = admin.clone();
                async move { Ok::<_, std::convert::Infallible>(a.handle(req, peer).await) }
            });
            if let Err(e) = b.serve_connection(TokioIo::new(stream), svc).await {
                tracing::debug!(error = %e, %peer, "admin connection error");
            }
        });
    }
}

impl Admin {
    async fn handle(self: Arc<Self>, req: Request<Incoming>, peer: SocketAddr) -> Resp {
        let path = req.uri().path().to_string();
        let is_api = path.starts_with("/api/")
            || path.starts_with("/auth/")
            || path.starts_with("/cluster/")
            || path == "/metrics"
            || path == "/login"
            || path == "/logout";
        let mut resp = self.route(req, peer, &path).await;
        security_headers(resp.headers_mut(), is_api);
        if path == "/api/branding/preview" && resp.status() == StatusCode::OK {
            // Shown in a frame of the console, scripts off.
            let h = resp.headers_mut();
            h.insert(
                header::CONTENT_SECURITY_POLICY,
                http::HeaderValue::from_static(traffic::PREVIEW_CSP),
            );
            h.insert(
                header::X_FRAME_OPTIONS,
                http::HeaderValue::from_static("SAMEORIGIN"),
            );
        }
        resp
    }

    /// The caller's real address and whether it reached the console over HTTPS. A trusted proxy
    /// (`admin.trusted_proxies`, by default `server.trusted_proxies`) is believed about both,
    /// with the same right-most-untrusted-hop walk the proxy listener uses; anyone else gets its
    /// socket address and no HTTPS claim. Sessions, the audit trail and the failed-login lockout
    /// all key on this address.
    fn client(&self, req: &Request<Incoming>, peer: SocketAddr) -> (SocketAddr, bool) {
        let cfg = self.state.cfg.load();
        let list = cfg
            .admin
            .trusted_proxies
            .as_ref()
            .unwrap_or(&cfg.server.trusted_proxies);
        if list.is_empty() {
            return (peer, false);
        }
        // Validated when the config was loaded.
        let nets = crate::rules::parse_nets(list).unwrap_or_default();
        if !nets.iter().any(|n| n.contains(&peer.ip())) {
            return (peer, false);
        }
        let h = req.headers();
        let ip = crate::proxy::client_ip(peer.ip(), true, &nets, h);
        let secure = crate::proxy::forwarded_proto(h) == Some("https");
        (SocketAddr::new(ip, peer.port()), secure)
    }

    fn meta(req: &Request<Incoming>, client: SocketAddr, secure: bool) -> auth::RequestMeta {
        auth::RequestMeta {
            ip: client.ip(),
            user_agent: req
                .headers()
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(String::from),
            secure,
        }
    }

    async fn route(
        self: &Arc<Self>,
        mut req: Request<Incoming>,
        peer: SocketAddr,
        path: &str,
    ) -> Resp {
        // Cluster replication carries its own token and is answered before console sign-in.
        if crate::cluster::is_cluster_path(path) {
            let r = match self.state.cluster() {
                Some(c) => c.handle(req, false).await,
                None => crate::cluster::handle(req).await,
            };
            return r.map(|b| b.boxed());
        }
        let method = req.method().clone();
        // Public endpoints.
        match (&method, path) {
            (&Method::GET, "/healthz") => return text(StatusCode::OK, "ok"),
            (&Method::GET, "/" | "/index.html") => {
                return asset(assets::INDEX_HTML, "text/html; charset=utf-8");
            }
            (&Method::GET, "/favicon.svg") => return asset(assets::FAVICON, "image/svg+xml"),
            (&Method::GET, p) if p.starts_with("/assets/") => {
                return match assets::get(&p["/assets/".len()..]) {
                    Some((body, ctype)) => asset(body, ctype),
                    None => err(StatusCode::NOT_FOUND, "not found"),
                };
            }
            _ => {}
        }
        let open = !self.state.auth.has_providers();
        if open && !host_is_loopback(req.headers()) {
            return err(
                StatusCode::FORBIDDEN,
                "Host header must be a loopback name when no sign-in method is configured",
            );
        }
        // From here on `peer` is the real client (behind a trusted proxy: from X-Forwarded-For).
        let (peer, secure) = self.client(&req, peer);
        let meta = Self::meta(&req, peer, secure);
        match (&method, path) {
            (&Method::GET, "/auth/providers") => return self.providers_json(),
            (&Method::GET, p) if p.starts_with("/auth/oidc/") => {
                return self.oidc(&req, p, &meta).await;
            }
            (&Method::POST, "/login") => return self.login(req, &meta).await,
            (&Method::POST, "/logout") => return self.logout(&req, &meta).await,
            (&Method::GET, "/api/session") => return self.session_info(&req, peer).await,
            (&Method::GET, "/metrics") if self.metrics_public => return self.metrics(),
            _ => {}
        }
        let auth = match self.authenticate(&req, peer).await {
            Ok(a) => a,
            Err(r) => return r,
        };
        if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
            let got = req.headers().get("x-denali-csrf").map(|v| v.as_bytes());
            let ok = match &auth {
                Auth::Bearer | Auth::Token(_) => true,
                Auth::Open => ct_eq(got.unwrap_or(b""), self.open_csrf.as_bytes()),
                Auth::Session(s) => s.csrf_ok(got),
            };
            if !ok {
                return err(
                    StatusCode::FORBIDDEN,
                    "missing or invalid X-Denali-CSRF header",
                );
            }
        }
        // A local user changes their own password (any role).
        if method == Method::POST && path == "/api/session/password" {
            return match &auth {
                Auth::Session(s) => {
                    let actor = auth.actor(&peer);
                    users::change_own(&self.state, req, s, &actor).await
                }
                _ => err(
                    StatusCode::BAD_REQUEST,
                    "only a signed-in local user has a password to change",
                ),
            };
        }
        // Any signed-in user may end all of their own sessions.
        if method == Method::POST && path == "/api/session/logout-everywhere" {
            let q = req.uri().query().unwrap_or("").to_string();
            return self.logout_everywhere(&auth, &meta, &q, &peer).await;
        }
        let need = auth::required_action(method.as_str(), path);
        let role = auth.role();
        if !role.can(need) {
            return json_resp(
                StatusCode::FORBIDDEN,
                &json!({
                    "error": format!("your role ({role}) cannot do this; it needs {}", need.min_role()),
                    "role": role,
                    "required_role": need.min_role(),
                    "action": need,
                }),
            );
        }
        let actor = auth.actor(&peer);
        let st = &self.state;
        let mut query = req.uri().query().unwrap_or("").to_string();
        let host_scope: Option<Arc<[String]>> = auth.hosts().map(Arc::from);
        if let Some(sc) = &host_scope {
            match scope::gate(&method, path) {
                scope::Gate::Deny => {
                    return json_resp(
                        StatusCode::FORBIDDEN,
                        &json!({
                            "error": format!(
                                "your access is limited to {}; this is a setting for every host",
                                sc.join(", ")
                            ),
                            "hosts": &**sc,
                        }),
                    );
                }
                scope::Gate::Filter => query = scope::with_scope(&query, sc),
                scope::Gate::OneHost => match scope::one_host(&query, sc) {
                    Ok(q) => query = q,
                    Err(e) => return err(StatusCode::FORBIDDEN, &e),
                },
                scope::Gate::Pass => {
                    if let Err(e) = scope::check_target(&self.state, &method, path, sc) {
                        return err(StatusCode::FORBIDDEN, &e);
                    }
                }
            }
            req.extensions_mut().insert(scope::HostScope(sc.clone()));
        }
        let resp = match (&method, path) {
            (&Method::GET, "/metrics") => self.metrics(),
            (&Method::GET, "/api/stats") => self.stats(&query, host_scope.as_deref()),
            (&Method::GET, "/api/hosts") => match if query.contains("detail=1") {
                st.audit.hosts_detail_json(usize::MAX)
            } else {
                st.audit.hosts_json(usize::MAX)
            } {
                Some(mut v) => {
                    if let Some(sc) = &host_scope {
                        scope::retain_hosts(&mut v, sc);
                    }
                    json_ok(&v)
                }
                None => err(
                    StatusCode::NOT_FOUND,
                    "per-host statistics are off (audit.host_capacity = 0)",
                ),
            },
            (&Method::GET, "/api/anomalies") => json_ok(&st.audit.anomalies(host_scope.as_deref())),
            (&Method::GET, "/api/events") => explore::events(st, &query).await,
            (&Method::GET, "/api/events/facets") => explore::facets(st, &query).await,
            (&Method::GET, "/api/campaigns") => explore::campaigns(st, &query).await,
            (&Method::GET, "/api/readiness") => explore::readiness(st, &query).await,
            (&Method::GET, "/api/events/stream") => self.stream(&query, &req, &auth),
            (&Method::GET, p) if p.starts_with("/api/events/") => {
                let id = percent_decode(&p["/api/events/".len()..]);
                let found = match st.audit.get(&id) {
                    Some(e) => Some(e),
                    None => explore::event_from_index(st, &id).await,
                };
                match found {
                    Some(e)
                        if host_scope
                            .as_deref()
                            .is_some_and(|sc| !crate::audit::host_in_scope(sc, &e.host)) =>
                    {
                        err(StatusCode::NOT_FOUND, "no such event in your hosts")
                    }
                    Some(e) => json_ok(&json!(&*e)),
                    None => err(
                        StatusCode::NOT_FOUND,
                        "event not in the in-memory ring nor the event index (see the audit log)",
                    ),
                }
            }
            (&Method::GET, "/api/intel") => json_ok(&st.intel.status()),
            (&Method::GET, "/api/discovery") => {
                let params = parse_query(&query);
                let host = params
                    .iter()
                    .find(|(k, _)| k == "host")
                    .map(|(_, v)| v.as_str())
                    .filter(|s| !s.is_empty());
                json_ok(&st.apis.json(host, &st.apisec.load(), 1000))
            }
            (&Method::POST, "/api/intel/refresh") => {
                #[derive(Deserialize, Default)]
                struct B {
                    #[serde(default)]
                    name: Option<String>,
                }
                let b: B = read_json(req).await.unwrap_or_default();
                match st.intel.refresh_now(b.name.as_deref()).await {
                    Ok(n) => {
                        st.audit
                            .record_admin(
                                &actor,
                                "intel_refresh",
                                json!({ "feed": b.name, "feeds": n }),
                            )
                            .await;
                        json_ok(&st.intel.status())
                    }
                    Err(e) => err(StatusCode::BAD_REQUEST, &e),
                }
            }
            (&Method::GET, "/api/alerts") => alerts::status(st),
            (&Method::GET, "/api/reports/schedules") => json_ok(&schedule::status(st)),
            (&Method::POST, p)
                if p.starts_with("/api/reports/schedules/") && p.ends_with("/send") =>
            {
                let name =
                    percent_decode(&p["/api/reports/schedules/".len()..p.len() - "/send".len()]);
                match schedule::send_now(st, &name).await {
                    Ok(v) => {
                        st.audit
                            .record_admin(
                                &actor,
                                "report_send",
                                json!({ "name": name, "ok": true }),
                            )
                            .await;
                        json_ok(&v)
                    }
                    Err(e) => {
                        st.audit
                            .record_admin(
                                &actor,
                                "report_send",
                                json!({ "name": name, "ok": false, "error": e }),
                            )
                            .await;
                        err(StatusCode::BAD_GATEWAY, &e)
                    }
                }
            }
            (&Method::POST, "/api/alerts/test") => alerts::test(st, req, &actor).await,
            (&Method::POST, "/api/alerts/mute") => alerts::mute(st, req, &actor).await,
            (&Method::GET, "/api/alerts/config") => alerts::config(st),
            (&Method::PUT, p) if p.starts_with("/api/alerts/channels/") => {
                let name = percent_decode(&p["/api/alerts/channels/".len()..]);
                alerts::put_channel(st, &name, req, &actor).await
            }
            (&Method::PUT, p) if p.starts_with("/api/alerts/rules/") => {
                let name = percent_decode(&p["/api/alerts/rules/".len()..]);
                alerts::put_rule(st, &name, req, &actor).await
            }
            (&Method::DELETE, p) if p.starts_with("/api/alerts/channels/") => {
                let name = percent_decode(&p["/api/alerts/channels/".len()..]);
                alerts::delete(st, "channels", &name, &actor).await
            }
            (&Method::DELETE, p) if p.starts_with("/api/alerts/rules/") => {
                let name = percent_decode(&p["/api/alerts/rules/".len()..]);
                alerts::delete(st, "rules", &name, &actor).await
            }
            (&Method::GET, "/api/console/traffic") => traffic::list(st),
            (&Method::PUT, p) | (&Method::DELETE, p) if p.starts_with("/api/console/") => {
                let rest = &p["/api/console/".len()..];
                let Some((kind, key)) = rest.split_once('/') else {
                    return err(StatusCode::NOT_FOUND, "unknown list");
                };
                if !traffic::KINDS.contains(&kind) {
                    return err(StatusCode::NOT_FOUND, "unknown list");
                }
                let key = percent_decode(key);
                if req.method() == Method::PUT {
                    traffic::put(st, kind, &key, req, &actor).await
                } else {
                    traffic::delete(st, kind, &key, &actor).await
                }
            }
            (&Method::GET, "/api/branding/preview") | (&Method::POST, "/api/branding/preview") => {
                traffic::preview(st, req).await
            }
            (&Method::GET, "/api/bundles") => {
                json_ok(&st.bundles.load().json(&st.cfg.load().bundles))
            }
            (&Method::POST, "/api/bundles") => {
                let body = match read_body_max(req, 4 * 1024 * 1024).await {
                    Ok(b) => b,
                    Err(r) => return r,
                };
                let cfg = st.cfg.load();
                let current = st.bundles.load();
                match crate::detect::bundle::install(&cfg.bundles, &current, &body) {
                    Ok((name, version, n)) => {
                        let loaded = st.reload_bundles();
                        use sha2::Digest as _;
                        st.audit
                            .record_admin(
                                &actor,
                                "bundle_import",
                                json!({ "name": name, "version": version, "signatures": n,
                                        "sha256": hex::encode(sha2::Sha256::digest(&body)) }),
                            )
                            .await;
                        json_ok(&json!({ "ok": true, "name": name, "version": version,
                                          "signatures": n,
                                          "bundles": loaded.json(&cfg.bundles) }))
                    }
                    Err(e) => {
                        st.audit
                            .record_admin(&actor, "bundle_refused", json!({ "error": e }))
                            .await;
                        err(StatusCode::BAD_REQUEST, &e)
                    }
                }
            }
            (&Method::DELETE, p) if p.starts_with("/api/bundles/") => {
                let name = percent_decode(&p["/api/bundles/".len()..]);
                match crate::detect::bundle::remove(&st.bundles.load(), &name) {
                    Ok(true) => {
                        st.reload_bundles();
                        st.audit
                            .record_admin(&actor, "bundle_remove", json!({ "name": name }))
                            .await;
                        json_ok(&json!({ "ok": true }))
                    }
                    Ok(false) => err(StatusCode::NOT_FOUND, "no bundle with that name"),
                    Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e),
                }
            }
            (&Method::GET, "/api/bans") => self.list_bans(),
            (&Method::POST, "/api/bans") => self.add_ban(req, &actor).await,
            (&Method::GET, "/api/geo") => json_ok(&st.audit.geo(60)),
            (&Method::GET, "/api/system") => json_ok(&console::system(st)),
            (&Method::GET, "/api/bot") => json_ok(&console::bot(st)),
            (&Method::GET, "/api/health") => json_ok(&console::health(st)),
            (&Method::GET, "/api/ato") => json_ok(&st.ato.load().json(crate::core::now_ms(), 500)),
            (&Method::POST, "/api/ato/unblock") => {
                #[derive(Deserialize)]
                struct U {
                    #[serde(default)]
                    endpoint: String,
                    kind: String,
                    value: String,
                }
                let u: U = match read_json(req).await {
                    Ok(u) => u,
                    Err(r) => return r,
                };
                let lifted =
                    st.ato
                        .load()
                        .unblock(&u.endpoint, &u.kind, &u.value, crate::core::now_ms());
                for (ep, value) in &lifted {
                    crate::cluster::on_ato_unblock(ep, &u.kind, value);
                }
                if !lifted.is_empty() {
                    st.audit
                        .record_admin(
                            &actor,
                            "ato_unblock",
                            json!({ "endpoint": u.endpoint, "kind": u.kind, "value": u.value }),
                        )
                        .await;
                    json_ok(&json!({ "ok": true }))
                } else {
                    err(StatusCode::NOT_FOUND, "nothing blocked with that value")
                }
            }
            (&Method::GET, "/api/bot/client") => {
                let ip = parse_query(&query)
                    .into_iter()
                    .find(|(k, _)| k == "ip")
                    .map(|(_, v)| v)
                    .unwrap_or_default();
                match ip.trim().parse::<std::net::IpAddr>() {
                    Ok(ip) => json_ok(&st.bot.client_state(ip, crate::core::now_ms())),
                    Err(_) => err(StatusCode::BAD_REQUEST, "ip= must be an IP address"),
                }
            }
            (&Method::PUT, "/api/bot/policy") => console::bot_policy(st, req, &actor).await,
            (&Method::GET, "/api/rules") => json_ok(&console::rules(st)),
            (&Method::POST, "/api/rules") => console::create_rule(st, req, &actor).await,
            (&Method::POST, "/api/rules/dry-run") => console::dry_run(st, req).await,
            (&Method::POST, "/api/rules/toml") => console::toml_preview(req).await,
            (&Method::POST, p) if p.starts_with("/api/rules/") && p.ends_with("/toggle") => {
                let id = percent_decode(&p["/api/rules/".len()..p.len() - "/toggle".len()]);
                console::toggle_rule(st, &id, req, &actor).await
            }
            (&Method::POST, p) if p.starts_with("/api/rules/") && p.ends_with("/promote") => {
                let id = percent_decode(&p["/api/rules/".len()..p.len() - "/promote".len()]);
                console::promote_rule(st, &id, &actor).await
            }
            (&Method::POST, p) if p.starts_with("/api/rules/") && p.ends_with("/move") => {
                let id = percent_decode(&p["/api/rules/".len()..p.len() - "/move".len()]);
                console::move_rule(st, &id, req, &actor).await
            }
            (&Method::PUT, p) if p.starts_with("/api/detect/packs/") => {
                let name = percent_decode(&p["/api/detect/packs/".len()..]);
                console::set_pack(st, &name, req, &actor).await
            }
            (&Method::PUT, p) if p.starts_with("/api/detect/rules/") => {
                let id = percent_decode(&p["/api/detect/rules/".len()..]);
                console::toggle_detect_rule(st, &id, req, &actor).await
            }
            (&Method::DELETE, p) if p.starts_with("/api/rules/") => {
                let id = percent_decode(&p["/api/rules/".len()..]);
                console::delete_rule(st, &id, &actor).await
            }
            (&Method::PUT, p) if p.starts_with("/api/rules/") => {
                let id = percent_decode(&p["/api/rules/".len()..]);
                console::update_rule(st, &id, req, &actor).await
            }
            (&Method::POST, "/api/inspect") => console::inspect(st, req).await,
            (&Method::GET, "/api/export") => export::export(st, &query),
            (&Method::GET, "/api/report") => report::report(st, &query).await,
            (&Method::GET, "/api/sinks") => json_ok(&st.audit.sinks_json()),
            (&Method::GET, "/api/cluster") => {
                json_ok(&json!(crate::cluster::status_for(st.cluster())))
            }
            (_, "/api/tokens") => tokens::route(st, req, &method, path, &auth, &actor).await,
            (_, p) if p.starts_with("/api/tokens/") => {
                tokens::route(st, req, &method, path, &auth, &actor).await
            }
            (_, p) if p.starts_with("/api/identity/") => {
                identity::route(st, req, &method, p, &auth, &meta, &actor).await
            }
            (&Method::GET, "/api/overrides") => json_ok(&console::overrides_json(st)),
            (&Method::GET, "/api/overrides/history") => history::history(st),
            (&Method::POST, "/api/overrides/rollback") => history::rollback(st, req, &actor).await,
            (&Method::DELETE, "/api/overrides") => {
                let q = parse_query(&query);
                let get = |n: &str| q.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
                match get("key") {
                    Some(key) => console::reset_override(st, &key, &actor).await,
                    None => {
                        let section = get("section").unwrap_or_else(|| "all".into());
                        console::clear_overrides(st, &section, &actor).await
                    }
                }
            }
            (&Method::POST, "/api/exclusions") => console::create_exclusion(st, req, &actor).await,
            (&Method::POST, "/api/exclusions/dry-run") => console::exclusion_dry_run(st, req).await,
            (&Method::DELETE, p) if p.starts_with("/api/exclusions/") => {
                let id = percent_decode(&p["/api/exclusions/".len()..]);
                console::delete_exclusion(st, &id, &actor).await
            }
            (&Method::DELETE, p) if p.starts_with("/api/bans/") => {
                let raw = percent_decode(&p["/api/bans/".len()..]);
                let Ok(ip) = raw.parse::<IpAddr>() else {
                    return err(StatusCode::BAD_REQUEST, "invalid IP address");
                };
                let had_bot_state = st.bot.forget(ip);
                if let Err(e) = console::forget_ban(st, ip) {
                    return err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("could not save: {e}"),
                    );
                }
                if st.unban(&ip) || had_bot_state {
                    st.audit
                        .record_admin(&actor, "unban", json!({ "ip": ip }))
                        .await;
                    json_ok(&json!({ "ok": true, "ip": ip }))
                } else {
                    err(StatusCode::NOT_FOUND, "IP is not banned")
                }
            }
            (&Method::GET, "/api/mode") => json_ok(&console::mode_json(st)),
            (&Method::PUT, "/api/mode") => console::set_mode(st, req, &actor).await,
            (&Method::POST, "/api/reload") => {
                let s = st.clone();
                let r = tokio::task::spawn_blocking(move || s.reload()).await;
                match r {
                    Ok(Ok(())) => {
                        st.audit
                            .record_admin(&actor, "reload", json!({ "ok": true }))
                            .await;
                        json_ok(&json!({ "ok": true, "mode": st.mode() }))
                    }
                    Ok(Err(e)) => {
                        tracing::error!(error = %e, %actor, "config reload failed; keeping old config");
                        st.audit
                            .record_admin(
                                &actor,
                                "reload",
                                json!({ "ok": false, "error": e.to_string() }),
                            )
                            .await;
                        err(
                            StatusCode::BAD_REQUEST,
                            &format!("reload failed, old config kept: {e}"),
                        )
                    }
                    Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
                }
            }
            (&Method::GET, "/api/config") => {
                let cfg = st.cfg.load();
                let mut v = serde_json::to_value(&**cfg).unwrap_or(Value::Null);
                redact(&mut v);
                json_ok(&v)
            }
            (&Method::GET, "/api/audit") => json_ok(&json!({
                "audit": st.audit.audit_info(),
                "admin_actions": st.audit.admin_actions(),
            })),
            (_, p) if p.starts_with("/api/") => err(StatusCode::NOT_FOUND, "no such endpoint"),
            _ => err(StatusCode::NOT_FOUND, "not found"),
        };
        // A host-scoped caller sees only the rules, exceptions and modes of its hosts.
        match &host_scope {
            Some(sc)
                if path.starts_with("/api/rules")
                    || path.starts_with("/api/mode")
                    || path.starts_with("/api/exclusions") =>
            {
                scope::trim_response(resp, sc).await
            }
            _ => resp,
        }
    }

    /// Who is calling. `Authorization` wins over the session cookie. Failed bearer attempts are
    /// rate-limited per IP (429 while locked out); a refused API token whose id exists is written
    /// to the audit trail.
    async fn authenticate(&self, req: &Request<Incoming>, peer: SocketAddr) -> Result<Auth, Resp> {
        let svc = &self.state.auth;
        if !svc.has_providers() {
            return Ok(Auth::Open);
        }
        if let Some(a) = req.headers().get(header::AUTHORIZATION) {
            let a = a.to_str().unwrap_or("");
            let (out, flush) = auth::bearer_auth(svc, a, peer.ip());
            if flush {
                let st = self.state.clone();
                tokio::task::spawn_blocking(move || {
                    if let Err(e) = st.auth.tokens.save() {
                        tracing::warn!(error = %e, "saving API token usage failed");
                    }
                });
            }
            return match out {
                auth::BearerOutcome::BreakGlass(..) => Ok(Auth::Bearer),
                auth::BearerOutcome::Token(record, identity) => {
                    Ok(Auth::Token(Box::new(TokenAuth {
                        record: *record,
                        identity: *identity,
                    })))
                }
                auth::BearerOutcome::LockedOut => {
                    let mut r = err(
                        StatusCode::TOO_MANY_REQUESTS,
                        "too many failed bearer-token attempts from this address; try again later",
                    );
                    r.headers_mut()
                        .insert(header::RETRY_AFTER, http::HeaderValue::from(60u32));
                    Err(r)
                }
                auth::BearerOutcome::Invalid { reason, token } => {
                    tracing::warn!(target: "denali::auth", ip = %peer.ip(), reason, token_id = ?token.as_ref().map(|t| &t.id), "bearer authentication failed");
                    if let Some(t) = token {
                        let actor = format!(
                            "{} ({} via {}, token {})",
                            peer.ip(),
                            t.owner.username,
                            t.owner.provider,
                            t.id
                        );
                        self.state
                            .audit
                            .record_admin(
                                &actor,
                                "auth.token_rejected",
                                json!({ "token_id": t.id, "reason": reason, "owner": t.owner.subject }),
                            )
                            .await;
                    }
                    Err(err(StatusCode::UNAUTHORIZED, "unauthorized"))
                }
            };
        }
        let cookies = req
            .headers()
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok());
        auth::session_from_cookie(svc, cookies)
            .map(|s| Auth::Session(Box::new(s)))
            .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "unauthorized"))
    }

    async fn record(&self, ev: &auth::AuthEvent) {
        let (actor, action, detail) = ev.audit_parts();
        self.state.audit.record_admin(&actor, action, detail).await;
    }

    /// Sign-in options for the login screen (public).
    fn providers_json(&self) -> Resp {
        let p = self.state.auth.providers();
        json_ok(&json!({ "auth_required": !p.is_empty(), "providers": p }))
    }

    /// `GET /auth/oidc/{id}/login` and `GET /auth/oidc/{id}/callback`.
    async fn oidc(&self, req: &Request<Incoming>, path: &str, meta: &auth::RequestMeta) -> Resp {
        let rest = &path["/auth/oidc/".len()..];
        let Some((id, step)) = rest.split_once('/') else {
            return err(StatusCode::NOT_FOUND, "not found");
        };
        let id = percent_decode(id);
        let query = req.uri().query().unwrap_or("");
        let svc = &self.state.auth;
        match step {
            "login" => {
                let return_to = parse_query(query)
                    .into_iter()
                    .find(|(k, _)| k == "return_to")
                    .map(|(_, v)| v);
                match auth::login_redirect(svc, &id, return_to.as_deref(), meta).await {
                    Ok(r) => {
                        let mut resp = redirect(&r.location);
                        if let Ok(v) = r.set_cookie.parse() {
                            resp.headers_mut().append(header::SET_COOKIE, v);
                        }
                        resp
                    }
                    Err(e) => redirect(&format!("/?login_error={}", e.code())),
                }
            }
            "callback" => {
                let cookies = req
                    .headers()
                    .get(header::COOKIE)
                    .and_then(|v| v.to_str().ok());
                let out = auth::callback(svc, &id, query, cookies, meta).await;
                self.record(&out.audit).await;
                let to = match &out.result {
                    Ok(_) => auth::safe_return_to(Some(&out.redirect_to)),
                    Err(e) => format!("/?login_error={}", e.code()),
                };
                // A page (not a 302) so the browser's next request is same-site and carries the
                // SameSite=Strict session cookie.
                let mut resp = continue_page(&to);
                for c in &out.set_cookies {
                    if let Ok(v) = c.parse() {
                        resp.headers_mut().append(header::SET_COOKIE, v);
                    }
                }
                resp
            }
            _ => err(StatusCode::NOT_FOUND, "not found"),
        }
    }

    /// `POST /login`: `{provider, username, password}` (LDAP, or `break-glass` with the token as
    /// password), `{token}`, or the same as a form.
    async fn login(&self, req: Request<Incoming>, meta: &auth::RequestMeta) -> Resp {
        let svc = self.state.auth.clone();
        if !svc.has_providers() {
            return json_ok(
                &json!({ "ok": true, "auth_required": false, "csrf": self.open_csrf, "role": "admin" }),
            );
        }
        let ctype = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = match read_body(req).await {
            Ok(b) => b,
            Err(r) => return r,
        };
        let fields: Vec<(String, String)> = if ctype.starts_with("application/json") {
            match serde_json::from_slice::<Value>(&body) {
                Ok(Value::Object(m)) => m
                    .into_iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
                    .collect(),
                _ => return err(StatusCode::BAD_REQUEST, "expected a JSON object"),
            }
        } else {
            parse_query(&String::from_utf8_lossy(&body))
        };
        let get = |k: &str| fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        let (provider, username, password) = match (get("token"), get("provider")) {
            (Some(t), None) => (auth::BREAK_GLASS_ID, "", t),
            (_, Some(p)) => (
                p,
                get("username").unwrap_or(""),
                get("password").unwrap_or(""),
            ),
            _ => {
                return err(
                    StatusCode::BAD_REQUEST,
                    "provider and password are required",
                );
            }
        };
        let out = auth::password_login(&svc, provider, username, password, meta).await;
        self.record(&out.audit).await;
        let mut resp = match &out.result {
            Ok(s) => json_ok(&json!({
                "ok": true, "auth_required": true, "csrf": s.csrf, "role": s.role,
                "user": user_json(s),
            })),
            Err(e) => json_resp(
                StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::UNAUTHORIZED),
                &json!({ "error": e.public_message(), "code": e.code() }),
            ),
        };
        for c in &out.set_cookies {
            if let Ok(v) = c.parse() {
                resp.headers_mut().append(header::SET_COOKIE, v);
            }
        }
        resp
    }

    async fn logout(&self, req: &Request<Incoming>, meta: &auth::RequestMeta) -> Resp {
        let cookies = req
            .headers()
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok());
        let out = auth::logout(&self.state.auth, cookies, meta);
        if let Some(ev) = &out.audit {
            self.record(ev).await;
        }
        let mut r = json_ok(&json!({ "ok": true }));
        if let Ok(v) = out.set_cookie.parse() {
            r.headers_mut().insert(header::SET_COOKIE, v);
        }
        r
    }

    /// `POST /api/session/logout-everywhere[?revoke_tokens=1]`: end every session of the user and,
    /// with `revoke_tokens`, revoke every API token they own.
    async fn logout_everywhere(
        &self,
        a: &Auth,
        meta: &auth::RequestMeta,
        query: &str,
        peer: &SocketAddr,
    ) -> Resp {
        let Auth::Session(s) = a else {
            return err(
                StatusCode::BAD_REQUEST,
                "only a signed-in browser session can sign out everywhere",
            );
        };
        let revoke_tokens = parse_query(query)
            .iter()
            .any(|(k, v)| k == "revoke_tokens" && matches!(v.as_str(), "1" | "true" | "yes"));
        let out = auth::logout_everywhere(&self.state.auth, s, meta);
        if let Some(ev) = &out.audit {
            self.record(ev).await;
        }
        let revoked = if revoke_tokens {
            tokens::revoke_all_of(&self.state, &s.identity.subject, &a.actor(peer)).await
        } else {
            0
        };
        let mut r = json_ok(&json!({
            "ok": true,
            "ended": out.audit.as_ref().and_then(|e| e.count),
            "tokens_revoked": revoked,
        }));
        if let Ok(v) = out.set_cookie.parse() {
            r.headers_mut().insert(header::SET_COOKIE, v);
        }
        r
    }

    async fn session_info(&self, req: &Request<Incoming>, peer: SocketAddr) -> Resp {
        match self.authenticate(req, peer).await.ok() {
            Some(Auth::Open) => json_ok(&json!({
                "auth_required": false, "authenticated": true, "csrf": self.open_csrf,
                "role": "admin", "user": { "username": "local", "provider": "open" },
                "permissions": permissions(auth::Role::Admin, false),
            })),
            Some(Auth::Session(s)) => json_ok(&json!({
                "auth_required": true, "authenticated": true, "csrf": s.csrf, "role": s.role,
                "user": user_json(&s), "session_id": s.id, "expires_ms": s.expires_ms,
                "permissions": permissions(s.role, s.identity.hosts.is_some()), "hosts": s.identity.hosts,
            })),
            Some(Auth::Bearer) => json_ok(&json!({
                "auth_required": true, "authenticated": true, "role": "admin",
                "user": { "username": "bearer-token", "provider": auth::BREAK_GLASS_ID },
                "permissions": permissions(auth::Role::Admin, false),
            })),
            Some(Auth::Token(t)) => json_ok(&json!({
                "auth_required": true, "authenticated": true, "role": t.record.role,
                "user": {
                    "username": t.identity.username, "display_name": t.identity.display_name,
                    "provider": t.identity.provider, "kind": t.identity.kind,
                },
                "token": { "id": t.record.id, "name": t.record.name, "expires_ms": t.record.expires_ms },
                "permissions": permissions(t.record.role, t.record.hosts.is_some()), "hosts": t.record.hosts,
            })),
            None => json_ok(&json!({ "auth_required": true, "authenticated": false })),
        }
    }

    fn stats(&self, query: &str, host_scope: Option<&[String]>) -> Resp {
        let st = &self.state;
        let host = parse_query(query)
            .into_iter()
            .find(|(k, v)| k == "host" && !v.trim().is_empty())
            .map(|(_, v)| v);
        let mut v = match host {
            None => st.audit.stats(),
            Some(h) => match st.audit.stats_for_host(&h) {
                Ok(v) => v,
                Err(e) => return err(StatusCode::NOT_FOUND, e),
            },
        };
        v["mode"] = json!(st.mode());
        v["bans_active"] = json!(st.bans.list().len());
        v["uptime_secs"] = json!(st.started.elapsed().as_secs());
        v["version"] = json!(env!("CARGO_PKG_VERSION"));
        v["system"] = console::system(st);
        v["bot"] = json!({
            "ai_crawlers": st.bot.stats()["ai_crawlers"],
            "challenge_all": st.cfg.load().bot.under_attack(),
        });
        if let Some(sc) = host_scope {
            scope::trim_stats(&mut v, sc);
        }
        json_ok(&v)
    }

    fn metrics(&self) -> Resp {
        let st = &self.state;
        let mut out = String::with_capacity(8192);
        st.audit.prometheus(&mut out);
        crate::metrics::prometheus(&mut out);
        let mode = st.mode();
        out.push_str(&format!(
            "# HELP denali_bans_active IP bans currently in force.\n# TYPE denali_bans_active gauge\ndenali_bans_active {}\n\
             # HELP denali_mode Enforcement mode (1 for the active mode).\n# TYPE denali_mode gauge\n\
             denali_mode{{mode=\"block\"}} {}\ndenali_mode{{mode=\"monitor\"}} {}\n\
             # HELP denali_uptime_seconds Seconds since the process started.\n# TYPE denali_uptime_seconds gauge\ndenali_uptime_seconds {}\n\
             # HELP denali_info Build information.\n# TYPE denali_info gauge\ndenali_info{{version=\"{}\"}} 1\n",
            st.bans.list().len(),
            (mode == Mode::Block) as u8,
            (mode == Mode::Monitor) as u8,
            st.started.elapsed().as_secs(),
            env!("CARGO_PKG_VERSION"),
        ));
        let (dlp_bytes, dlp_over) = crate::dlp::inflight();
        out.push_str(&format!(
            "# HELP denali_dlp_buffered_bytes Response bytes held for a [dlp] scan right now.\n# TYPE denali_dlp_buffered_bytes gauge\ndenali_dlp_buffered_bytes {dlp_bytes}\n\
             # HELP denali_dlp_over_budget_total Responses passed on unscanned because max_inflight_mb was used up.\n# TYPE denali_dlp_over_budget_total counter\ndenali_dlp_over_budget_total {dlp_over}\n"
        ));
        if let Some(d) = st.bot.dist() {
            let v = d.status();
            let n = |k: &str| v[k].as_u64().unwrap_or(0);
            out.push_str(&format!(
                "# HELP denali_rate_store_healthy 1 when the shared rate-limit store ([rate_store]) answers.
# TYPE denali_rate_store_healthy gauge
denali_rate_store_healthy {}
                 # HELP denali_rate_store_limited_total Requests refused by the cluster-wide count.
# TYPE denali_rate_store_limited_total counter
denali_rate_store_limited_total {}
                 # HELP denali_rate_store_local_total Requests decided by the local limits only (store down or table full).
# TYPE denali_rate_store_local_total counter
denali_rate_store_local_total {}
                 # HELP denali_rate_store_syncs_total Successful sync rounds.
# TYPE denali_rate_store_syncs_total counter
denali_rate_store_syncs_total {}
",
                u8::from(v["healthy"] == true),
                n("limited"),
                n("decided_locally"),
                n("syncs"),
            ));
        }
        let mut r = Response::new(full(Bytes::from(out)));
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8".parse().unwrap(),
        );
        r
    }

    fn list_bans(&self) -> Resp {
        let now = now_ms();
        let mut v = self.state.bans.list();
        v.sort_by_key(|b| std::cmp::Reverse(b.1.created_ms));
        let bans: Vec<Value> = v
            .into_iter()
            .map(|(ip, b)| {
                json!({
                    "ip": ip, "created_ms": b.created_ms, "until_ms": b.until_ms, "reason": b.reason,
                    "permanent": b.until_ms == 0,
                    "remaining_secs": if b.until_ms == 0 { Value::Null } else { json!(b.until_ms.saturating_sub(now) / 1000) },
                })
            })
            .collect();
        // Automatic bans narrowed to one client on an address (bot.ban_scope = ip_ua / ip_ja4).
        let clients: Vec<Value> = self
            .state
            .soft_bans
            .list(now)
            .into_iter()
            .map(|(ip, b)| {
                json!({
                    "ip": ip, "client": b.client, "created_ms": b.created_ms, "until_ms": b.until_ms,
                    "reason": b.reason, "permanent": b.until_ms == 0,
                    "remaining_secs": if b.until_ms == 0 { Value::Null } else { json!(b.until_ms.saturating_sub(now) / 1000) },
                })
            })
            .collect();
        json_ok(&json!({ "bans": bans, "client_bans": clients, "now_ms": now }))
    }

    async fn add_ban(&self, req: Request<Incoming>, actor: &str) -> Resp {
        #[derive(Deserialize)]
        struct B {
            ip: String,
            #[serde(default = "default_ban_secs")]
            secs: u64,
            #[serde(default)]
            reason: String,
            /// Ban an address in a trusted or service network anyway.
            #[serde(default)]
            force: bool,
        }
        fn default_ban_secs() -> u64 {
            3600
        }
        let b: B = match read_json(req).await {
            Ok(b) => b,
            Err(r) => return r,
        };
        let Ok(ip) = b.ip.trim().parse::<IpAddr>() else {
            return err(StatusCode::BAD_REQUEST, "invalid IP address");
        };
        if b.secs > 10 * 365 * 86400 {
            return err(StatusCode::BAD_REQUEST, "secs too large (0 = permanent)");
        }
        // A trusted proxy carries everyone's traffic; a service network is our own servers.
        if !b.force
            && let Some(why) = ban_protected(&self.state.cfg.load(), ip)
        {
            return json_resp(
                StatusCode::CONFLICT,
                &json!({
                    "error": format!("{ip} is {why}: banning it would block that traffic. Send force=true to ban it anyway."),
                    "protected": why,
                    "ip": ip,
                }),
            );
        }
        let reason = if b.reason.trim().is_empty() {
            "manual ban".to_string()
        } else {
            crate::core::truncate(b.reason.trim(), 200)
        };
        if let Err(e) = console::persist_ban(&self.state, ip, b.secs, &reason) {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("could not save: {e}"),
            );
        }
        self.state.bans.ban(ip, b.secs, reason.clone());
        self.state
            .audit
            .record_admin(
                actor,
                "ban",
                json!({ "ip": ip, "secs": b.secs, "reason": reason }),
            )
            .await;
        json_ok(&json!({ "ok": true, "ip": ip, "secs": b.secs }))
    }

    fn stream(self: &Arc<Self>, query: &str, req: &Request<Incoming>, who: &Auth) -> Resp {
        if self.sse_clients.load(Ordering::Relaxed) >= self.max_sse {
            return err(StatusCode::SERVICE_UNAVAILABLE, "too many live streams");
        }
        let filter = filter_from_query(query);
        let mut sub = self.state.audit.subscribe();
        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(256);
        let guard = SseGuard::new(self.sse_clients.clone());
        // A logged-out or expired session stops its stream at the next heartbeat.
        let checker = SessionCheck {
            cookies: req
                .headers()
                .get(header::COOKIE)
                .and_then(|v| v.to_str().ok())
                .filter(|_| !req.headers().contains_key(header::AUTHORIZATION))
                .filter(|c| auth::cookie::get(Some(c), auth::cookie::SESSION_COOKIE).is_some())
                .map(String::from),
            token: match who {
                Auth::Token(t) => Some(t.record.id.clone()),
                _ => None,
            },
            admin: self.clone(),
        };
        tokio::spawn(async move {
            let _guard = guard;
            if tx
                .send(Bytes::from_static(b"retry: 3000\n: connected\n\n"))
                .await
                .is_err()
            {
                return;
            }
            let mut hb = tokio::time::interval(Duration::from_secs(15));
            hb.tick().await;
            loop {
                tokio::select! {
                    r = sub.recv() => match r {
                        Ok(ev) => {
                            if !filter.matches(&ev) { continue; }
                            let Ok(j) = serde_json::to_string(&*ev) else { continue };
                            let msg = format!("id: {}\nevent: event\ndata: {j}\n\n", ev.id);
                            if tx.send(Bytes::from(msg)).await.is_err() { break; }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            if tx.send(Bytes::from(format!("event: lagged\ndata: {n}\n\n"))).await.is_err() { break; }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                    _ = hb.tick() => {
                        if !checker.alive() { break; }
                        if tx.send(Bytes::from_static(b": hb\n\n")).await.is_err() { break; }
                    }
                    _ = tx.closed() => break,
                }
            }
        });
        let mut r = Response::new(SseBody { rx }.boxed());
        let h = r.headers_mut();
        h.insert(header::CONTENT_TYPE, "text/event-stream".parse().unwrap());
        h.insert("x-accel-buffering", "no".parse().unwrap());
        r
    }
}

struct SessionCheck {
    /// Cookie header of a session-authenticated stream (None for bearer / open mode).
    cookies: Option<String>,
    /// Id of the API token of a token-authenticated stream.
    token: Option<String>,
    admin: Arc<Admin>,
}

impl SessionCheck {
    fn alive(&self) -> bool {
        let svc = &self.admin.state.auth;
        if let Some(id) = &self.token {
            return svc.tokens_enabled()
                && svc
                    .tokens
                    .get(id)
                    .is_some_and(|r| r.active(now_ms()) && svc.provider_active(&r.owner.provider));
        }
        match &self.cookies {
            Some(c) => auth::session_alive(svc, Some(c)),
            None => true,
        }
    }
}

/// Every action and whether `role` may perform it (the console greys out the rest).
/// Why `ip` should not be banned without a second thought, if it should not.
fn ban_protected(cfg: &crate::config::Config, ip: IpAddr) -> Option<String> {
    let inside = |list: &[String]| {
        crate::rules::parse_nets(list)
            .unwrap_or_default()
            .iter()
            .any(|n| n.contains(&ip))
    };
    if inside(&cfg.server.trusted_proxies) {
        return Some(
            "a trusted proxy (server.trusted_proxies): every client behind it would be blocked"
                .into(),
        );
    }
    if cfg.admin.trusted_proxies.as_deref().is_some_and(inside) {
        return Some("a trusted proxy of the admin console (admin.trusted_proxies)".into());
    }
    for s in &cfg.bot.service_clients {
        if inside(&s.networks) {
            let name = if s.name.trim().is_empty() {
                "internal service"
            } else {
                s.name.trim()
            };
            return Some(format!(
                "in a service-client network ({name}, bot.service_clients)"
            ));
        }
    }
    if inside(&cfg.bot.trusted_networks) {
        return Some("in bot.trusted_networks".into());
    }
    None
}

/// What the console may offer: the role's actions, minus the global ones for a host-scoped caller.
fn permissions(role: auth::Role, scoped: bool) -> Value {
    use auth::Action as A;
    let all = [
        A::Read,
        A::ReadAudit,
        A::Export,
        A::Analyze,
        A::ManageBans,
        A::ManagePolicies,
        A::ManageRules,
        A::SetMode,
        A::ClearOverrides,
        A::ReadConfig,
        A::ReloadConfig,
        A::ManageAuth,
        A::ManageOwnTokens,
    ];
    Value::Object(
        all.iter()
            .map(|a| {
                (
                    serde_json::to_value(a)
                        .ok()
                        .and_then(|v| v.as_str().map(String::from))
                        .unwrap_or_default(),
                    json!(role.can(*a) && !(scoped && !scope::SCOPED_ACTIONS.contains(a))),
                )
            })
            .collect(),
    )
}

fn user_json(s: &auth::Session) -> Value {
    json!({
        "username": s.identity.username,
        "display_name": s.identity.display_name,
        "email": s.identity.email,
        "provider": s.identity.provider,
        "kind": s.identity.kind,
    })
}

fn redirect(to: &str) -> Resp {
    let mut r = Response::new(full(Bytes::new()));
    *r.status_mut() = StatusCode::FOUND;
    if let Ok(v) = to.parse() {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    r
}

/// Small page that sends the browser on to `to` (a local path) after the OIDC callback.
fn continue_page(to: &str) -> Resp {
    let esc: String = to
        .chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            c => c.to_string(),
        })
        .collect();
    let html = format!(
        "<!doctype html><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\">\
         <meta http-equiv=\"refresh\" content=\"0;url={esc}\"><title>Signing in…</title>\
         <p>Signing in… <a href=\"{esc}\">Continue</a></p>"
    );
    let mut r = Response::new(full(Bytes::from(html)));
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        "text/html; charset=utf-8".parse().unwrap(),
    );
    h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    r
}

struct SseGuard(Arc<AtomicUsize>);

impl SseGuard {
    fn new(c: Arc<AtomicUsize>) -> Self {
        c.fetch_add(1, Ordering::Relaxed);
        Self(c)
    }
}

impl Drop for SseGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The parameters of a query string (percent-decoded), for other modules.
pub(crate) fn parse_query_pub(q: &str) -> Vec<(String, String)> {
    parse_query(q)
}

/// The event filter of a query string, for tests outside this module.
#[cfg(test)]
pub(crate) fn filter_for_tests(q: &str) -> EventFilter {
    filter_from_query(q)
}

/// Fields the query syntax knows (`host:x`, `-ip:y`), as in the console's query bar.
const QUERY_FIELDS: &[&str] = &[
    "action", "ip", "category", "country", "host", "id", "path", "rule", "asn", "ja4", "status",
    "method", "ua", "intel", "client",
];

/// Split free text `q` written in the query syntax (`host:a -ip:10.0.0.0/8 score>=5 "union
/// select"`) into conditions; what is not a known `field:value` or bound stays free text.
fn split_query_syntax(q: &str, f: &mut EventFilter, not: &mut EventFilter) -> Option<String> {
    let mut words = Vec::new();
    let mut rest = q.trim();
    while !rest.is_empty() {
        // One token: a quoted phrase or up to the next space (quotes inside `field:"a b"` too).
        let mut end = 0;
        let mut quoted = false;
        for (i, c) in rest.char_indices() {
            if c == '"' {
                quoted = !quoted;
            } else if c.is_whitespace() && !quoted {
                break;
            }
            end = i + c.len_utf8();
        }
        let tok = &rest[..end];
        rest = rest[end..].trim_start();
        let (neg, body) = match tok.strip_prefix('-') {
            Some(b) if b.contains(':') => (true, b),
            _ => (false, tok),
        };
        let unq = |v: &str| v.trim_matches('"').to_string();
        if let Some((k, v)) = body.split_once(':')
            && QUERY_FIELDS.contains(&k.to_ascii_lowercase().as_str())
            && !v.is_empty()
        {
            let k = k.to_ascii_lowercase();
            set_condition(if neg { &mut *not } else { &mut *f }, &k, Some(unq(v)));
            continue;
        }
        let bound = |name: &str| {
            body.strip_prefix(name)
                .and_then(|r| r.strip_prefix(">="))
                .and_then(|n| n.parse::<u64>().ok())
        };
        if let Some(n) = bound("score") {
            f.min_score = Some(n as u32);
            continue;
        }
        if let Some(n) = bound("waf_us") {
            f.min_waf_us = Some(n);
            continue;
        }
        words.push(tok.trim_matches('"').to_string());
    }
    (!words.is_empty()).then(|| words.join(" "))
}

pub(crate) fn filter_from_query(q: &str) -> EventFilter {
    let mut f = EventFilter::default();
    let mut not = EventFilter::default();
    for (k, v) in parse_query(q) {
        let v = (!v.is_empty()).then_some(v);
        match k.as_str() {
            "limit" => f.limit = v.and_then(|x| x.parse().ok()),
            "offset" => f.offset = v.and_then(|x| x.parse().ok()),
            "since_ms" => f.since_ms = v.and_then(|x| x.parse().ok()),
            "until_ms" => f.until_ms = v.and_then(|x| x.parse().ok()),
            // Added by the dispatcher for host-scoped callers (user-supplied values are removed).
            scope::PARAM => f.allowed_hosts = Some(scope::parse_param(v.as_deref())),
            // Free text in the query syntax: its `field:value` parts become conditions.
            "q" => {
                if let Some(v) = v {
                    let text = split_query_syntax(&v, &mut f, &mut not);
                    f.q = match (f.q.take(), text) {
                        (Some(a), Some(b)) => Some(format!("{a} {b}")),
                        (a, b) => a.or(b),
                    };
                }
            }
            k => match k.strip_prefix("not_") {
                Some(k) => set_condition(&mut not, k, v),
                None => set_condition(&mut f, k, v),
            },
        }
    }
    if not.has_conditions() {
        f.exclude = Some(Box::new(not));
    }
    f
}

/// Set one match condition of an event filter from a query parameter (unknown keys are ignored).
fn set_condition(f: &mut EventFilter, k: &str, v: Option<String>) {
    match k {
        "action" => f.action = v,
        "ip" => f.ip = v,
        "category" => f.category = v,
        "q" => f.q = v,
        "country" => f.country = v,
        "host" => f.host = v,
        "id" => f.id = v,
        "path" => f.path = v,
        "rule" => f.rule = v,
        "asn" => f.asn = v,
        "ja4" => f.ja4 = v,
        "status" => f.status = v,
        "method" => f.method = v,
        "ua" => f.ua = v,
        "intel" => f.intel = v,
        "client" => f.client = v,
        "min_score" => f.min_score = v.and_then(|x| x.parse().ok()),
        "min_waf_us" => f.min_waf_us = v.and_then(|x| x.parse().ok()),
        "max_waf_us" => f.max_waf_us = v.and_then(|x| x.parse().ok()),
        _ => {}
    }
}

/// Replace secret-looking values in a serialized config.
pub fn redact(v: &mut Value) {
    const SECRET: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "hmac",
        "key",
        "credential",
        "authorization",
        "cookie",
    ];
    match v {
        Value::Object(m) => {
            for (k, val) in m.iter_mut() {
                let lk = k.to_ascii_lowercase();
                // `api_tokens` holds token settings (lifetimes, limits), not tokens.
                if SECRET.iter().any(|s| lk.contains(s)) && !val.is_null() && lk != "api_tokens" {
                    *val = Value::String("***redacted***".into());
                } else {
                    redact(val);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(redact),
        _ => {}
    }
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    for x in b.iter_mut() {
        *x = rand::random();
    }
    hex::encode(b)
}

/// The admin response type, for tests in other modules.
#[cfg(test)]
pub(crate) mod http_util_pub {
    pub use super::http_util::Resp;
}
