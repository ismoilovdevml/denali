//! Admin API, embedded dashboard and Prometheus /metrics on a separate listener.
//!
//! Auth model:
//! * `admin.token` set: every API call needs `Authorization: Bearer <token>` or the session cookie
//!   issued by `POST /login`. Cookie-authenticated state changes must also send `X-Denali-CSRF` with
//!   the value bound to that session (returned by `/login` and `/api/session`).
//! * No token: only allowed on a loopback listener. Requests must then carry a loopback `Host`
//!   (blocks DNS rebinding) and state changes still need the per-process CSRF header (blocks
//!   cross-site form posts from a browser on the same machine).

pub mod assets;
mod console;
mod export;
mod http_util;
pub mod overrides;
mod report;
#[cfg(test)]
mod tests;

use crate::audit::{EventFilter, chain::ct_eq};
use crate::core::{Mode, now_ms};
use crate::state::AppState;
use bytes::Bytes;
use dashmap::DashMap;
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
    /// Dashboard session lifetime.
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
        }
    }
}

impl AdminConfig {
    fn resolve_token(&self) -> anyhow::Result<Option<String>> {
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

const COOKIE: &str = "denali_session";
const MAX_SESSIONS: usize = 1000;
const LOGIN_MAX_FAILS: u32 = 10;
const LOGIN_WINDOW_MS: u64 = 5 * 60 * 1000;

struct Session {
    csrf: String,
    expires_ms: u64,
}

struct Admin {
    state: Arc<AppState>,
    token: Option<String>,
    metrics_public: bool,
    session_ttl_ms: u64,
    max_sse: usize,
    sessions: DashMap<String, Session>,
    login_fails: DashMap<IpAddr, (u32, u64)>,
    /// CSRF value for tokenless (loopback) mode.
    open_csrf: String,
    sse_clients: Arc<AtomicUsize>,
}

#[derive(Clone)]
enum Auth {
    Open,
    Bearer,
    Session { sid: String, csrf: String },
}

impl Auth {
    fn label(&self) -> &'static str {
        match self {
            Auth::Open => "open",
            Auth::Bearer => "bearer",
            Auth::Session { .. } => "session",
        }
    }
}

/// Refuse to expose an unauthenticated admin API beyond loopback.
pub fn check_exposure(addr: &SocketAddr, has_token: bool) -> anyhow::Result<()> {
    if !has_token && !addr.ip().is_loopback() {
        anyhow::bail!(
            "admin.listen {addr} is not a loopback address and admin.token is not set: refusing to expose the admin API \
             without authentication. Set admin.token (or admin.token_file), or listen on 127.0.0.1."
        );
    }
    Ok(())
}

pub async fn serve(state: Arc<AppState>) -> anyhow::Result<()> {
    let cfg = state.cfg.load().admin.clone();
    let has_token = cfg.resolve_token()?.is_some();
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&cfg.listen)
        .await
        .map_err(|e| anyhow::anyhow!("admin.listen {}: {e}", cfg.listen))?
        .collect();
    for a in &addrs {
        check_exposure(a, has_token)?;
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
    check_exposure(&local, token.is_some())?;
    if let Some(t) = &token
        && t.len() < 16
    {
        tracing::warn!("admin.token is shorter than 16 characters; use a long random token");
    }
    let admin = Arc::new(Admin {
        state,
        token,
        metrics_public: cfg.metrics_public,
        session_ttl_ms: cfg.session_ttl_secs.max(60) * 1000,
        max_sse: cfg.max_sse_clients,
        sessions: DashMap::new(),
        login_fails: DashMap::new(),
        open_csrf: random_hex(16),
        sse_clients: Arc::new(AtomicUsize::new(0)),
    });
    tracing::info!(addr = %local, auth = if admin.token.is_some() { "token" } else { "none (loopback only)" }, "admin API and dashboard up");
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
            || path == "/metrics"
            || path == "/login"
            || path == "/logout";
        let mut resp = self.route(req, peer, &path).await;
        security_headers(resp.headers_mut(), is_api);
        resp
    }

    async fn route(self: &Arc<Self>, req: Request<Incoming>, peer: SocketAddr, path: &str) -> Resp {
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
        if self.token.is_none() && !host_is_loopback(req.headers()) {
            return err(
                StatusCode::FORBIDDEN,
                "Host header must be a loopback name when admin.token is not set",
            );
        }
        match (&method, path) {
            (&Method::POST, "/login") => return self.login(req, peer).await,
            (&Method::POST, "/logout") => return self.logout(&req),
            (&Method::GET, "/api/session") => return self.session_info(&req),
            (&Method::GET, "/metrics") if self.metrics_public => return self.metrics(),
            _ => {}
        }
        let Some(auth) = self.authenticate(&req) else {
            return err(StatusCode::UNAUTHORIZED, "unauthorized");
        };
        if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
            let expected = match &auth {
                Auth::Bearer => None,
                Auth::Open => Some(self.open_csrf.as_str()),
                Auth::Session { csrf, .. } => Some(csrf.as_str()),
            };
            if let Some(exp) = expected {
                let got = req
                    .headers()
                    .get("x-denali-csrf")
                    .map(|v| v.as_bytes())
                    .unwrap_or(b"");
                if !ct_eq(got, exp.as_bytes()) {
                    return err(
                        StatusCode::FORBIDDEN,
                        "missing or invalid X-Denali-CSRF header",
                    );
                }
            }
        }
        let actor = format!("{} ({})", peer.ip(), auth.label());
        let st = &self.state;
        let query = req.uri().query().unwrap_or("").to_string();
        match (&method, path) {
            (&Method::GET, "/metrics") => self.metrics(),
            (&Method::GET, "/api/stats") => self.stats(),
            (&Method::GET, "/api/events") => {
                let f = filter_from_query(&query);
                let evs = st.audit.recent(&f);
                let refs: Vec<&crate::core::Event> = evs.iter().map(|e| &**e).collect();
                json_ok(&json!({ "events": refs, "count": refs.len() }))
            }
            (&Method::GET, "/api/events/stream") => self.stream(&query, &auth),
            (&Method::GET, p) if p.starts_with("/api/events/") => {
                let id = percent_decode(&p["/api/events/".len()..]);
                match st.audit.get(&id) {
                    Some(e) => json_ok(&json!(&*e)),
                    None => err(
                        StatusCode::NOT_FOUND,
                        "event not in the in-memory ring (see the audit log)",
                    ),
                }
            }
            (&Method::GET, "/api/bans") => self.list_bans(),
            (&Method::POST, "/api/bans") => self.add_ban(req, &actor).await,
            (&Method::GET, "/api/geo") => json_ok(&st.audit.geo(60)),
            (&Method::GET, "/api/system") => json_ok(&console::system(st)),
            (&Method::GET, "/api/bot") => json_ok(&console::bot(st)),
            (&Method::PUT, "/api/bot/policy") => console::bot_policy(st, req, &actor).await,
            (&Method::GET, "/api/rules") => json_ok(&console::rules(st)),
            (&Method::POST, "/api/rules") => console::create_rule(st, req, &actor).await,
            (&Method::POST, "/api/rules/dry-run") => console::dry_run(st, req).await,
            (&Method::POST, "/api/rules/toml") => console::toml_preview(req).await,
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
            (&Method::GET, "/api/overrides") => json_ok(&console::overrides_json(st)),
            (&Method::DELETE, "/api/overrides") => {
                let section = parse_query(&query)
                    .into_iter()
                    .find(|(k, _)| k == "section")
                    .map(|(_, v)| v)
                    .unwrap_or_else(|| "all".into());
                console::clear_overrides(st, &section, &actor).await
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
                if st.bans.unban(&ip) || had_bot_state {
                    st.audit
                        .record_admin(&actor, "unban", json!({ "ip": ip }))
                        .await;
                    json_ok(&json!({ "ok": true, "ip": ip }))
                } else {
                    err(StatusCode::NOT_FOUND, "IP is not banned")
                }
            }
            (&Method::GET, "/api/mode") => json_ok(&json!({ "mode": st.mode() })),
            (&Method::PUT, "/api/mode") => {
                #[derive(Deserialize)]
                struct M {
                    mode: Mode,
                }
                let m: M = match read_json(req).await {
                    Ok(m) => m,
                    Err(r) => return r,
                };
                let old = st.mode();
                if let Err(e) = st.update_overrides(|o| o.mode = Some(m.mode)) {
                    return err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("could not save: {e}"),
                    );
                }
                st.audit
                    .record_admin(&actor, "mode", json!({ "from": old, "to": m.mode }))
                    .await;
                json_ok(&json!({ "mode": st.mode() }))
            }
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
        }
    }

    fn authenticate(&self, req: &Request<Incoming>) -> Option<Auth> {
        let Some(token) = &self.token else {
            return Some(Auth::Open);
        };
        if let Some(b) = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        {
            return token_eq(b.trim(), token).then_some(Auth::Bearer);
        }
        let sid = cookie(req.headers(), COOKIE)?;
        let s = self.sessions.get(&sid)?;
        if s.expires_ms <= now_ms() {
            drop(s);
            self.sessions.remove(&sid);
            return None;
        }
        let csrf = s.csrf.clone();
        Some(Auth::Session { sid, csrf })
    }

    async fn login(&self, req: Request<Incoming>, peer: SocketAddr) -> Resp {
        let Some(token) = self.token.clone() else {
            return json_ok(&json!({ "ok": true, "auth_required": false, "csrf": self.open_csrf }));
        };
        let ip = peer.ip();
        let now = now_ms();
        if let Some(f) = self.login_fails.get(&ip)
            && f.0 >= LOGIN_MAX_FAILS
            && now - f.1 < LOGIN_WINDOW_MS
        {
            return err(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed logins; try again in a few minutes",
            );
        }
        let secure = req
            .headers()
            .get("x-forwarded-proto")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"https"));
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
        let given = if ctype.starts_with("application/json") {
            serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v.get("token").and_then(|t| t.as_str()).map(String::from))
        } else {
            parse_query(&String::from_utf8_lossy(&body))
                .into_iter()
                .find(|(k, _)| k == "token")
                .map(|(_, v)| v)
        };
        let ok = given.as_deref().is_some_and(|g| token_eq(g, &token));
        if !ok {
            let mut e = self.login_fails.entry(ip).or_insert((0, now));
            if now - e.1 >= LOGIN_WINDOW_MS {
                *e = (0, now);
            }
            e.0 += 1;
            drop(e);
            tracing::warn!(target: "denali::admin", %ip, "dashboard login failed");
            // Flat delay blunts online guessing a little more.
            tokio::time::sleep(Duration::from_millis(300)).await;
            return err(StatusCode::UNAUTHORIZED, "invalid token");
        }
        self.login_fails.remove(&ip);
        self.sessions.retain(|_, s| s.expires_ms > now);
        if self.sessions.len() >= MAX_SESSIONS {
            return err(StatusCode::SERVICE_UNAVAILABLE, "too many active sessions");
        }
        let sid = random_hex(32);
        let csrf = random_hex(16);
        self.sessions.insert(
            sid.clone(),
            Session {
                csrf: csrf.clone(),
                expires_ms: now + self.session_ttl_ms,
            },
        );
        self.state
            .audit
            .record_admin(&format!("{ip} (login)"), "login", json!({}))
            .await;
        let mut r = json_ok(&json!({ "ok": true, "auth_required": true, "csrf": csrf }));
        let c = format!(
            "{COOKIE}={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
            self.session_ttl_ms / 1000,
            if secure { "; Secure" } else { "" }
        );
        r.headers_mut()
            .insert(header::SET_COOKIE, c.parse().unwrap());
        r
    }

    fn logout(&self, req: &Request<Incoming>) -> Resp {
        if let Some(sid) = cookie(req.headers(), COOKIE) {
            self.sessions.remove(&sid);
        }
        let mut r = json_ok(&json!({ "ok": true }));
        r.headers_mut().insert(
            header::SET_COOKIE,
            format!("{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
                .parse()
                .unwrap(),
        );
        r
    }

    fn session_info(&self, req: &Request<Incoming>) -> Resp {
        match self.authenticate(req) {
            Some(Auth::Open) => json_ok(
                &json!({ "auth_required": false, "authenticated": true, "csrf": self.open_csrf }),
            ),
            Some(Auth::Session { csrf, .. }) => {
                json_ok(&json!({ "auth_required": true, "authenticated": true, "csrf": csrf }))
            }
            Some(Auth::Bearer) => json_ok(&json!({ "auth_required": true, "authenticated": true })),
            None => json_ok(&json!({ "auth_required": true, "authenticated": false })),
        }
    }

    fn stats(&self) -> Resp {
        let st = &self.state;
        let mut v = st.audit.stats();
        v["mode"] = json!(st.mode());
        v["bans_active"] = json!(st.bans.list().len());
        v["uptime_secs"] = json!(st.started.elapsed().as_secs());
        v["version"] = json!(env!("CARGO_PKG_VERSION"));
        v["system"] = console::system(st);
        v["bot"] = json!({
            "ai_crawlers": st.bot.stats()["ai_crawlers"],
            "challenge_all": st.cfg.load().bot.challenge_all,
        });
        json_ok(&v)
    }

    fn metrics(&self) -> Resp {
        let st = &self.state;
        let mut out = String::with_capacity(8192);
        st.audit.prometheus(&mut out);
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
        json_ok(&json!({ "bans": bans, "now_ms": now }))
    }

    async fn add_ban(&self, req: Request<Incoming>, actor: &str) -> Resp {
        #[derive(Deserialize)]
        struct B {
            ip: String,
            #[serde(default = "default_ban_secs")]
            secs: u64,
            #[serde(default)]
            reason: String,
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

    fn stream(self: &Arc<Self>, query: &str, auth: &Auth) -> Resp {
        if self.sse_clients.load(Ordering::Relaxed) >= self.max_sse {
            return err(StatusCode::SERVICE_UNAVAILABLE, "too many live streams");
        }
        let filter = filter_from_query(query);
        let mut sub = self.state.audit.subscribe();
        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(256);
        let guard = SseGuard::new(self.sse_clients.clone());
        // A logged-out or expired session stops its stream at the next heartbeat.
        let checker = SessionCheck {
            sid: match auth {
                Auth::Session { sid, .. } => Some(sid.clone()),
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
    sid: Option<String>,
    admin: Arc<Admin>,
}

impl SessionCheck {
    fn alive(&self) -> bool {
        match &self.sid {
            Some(sid) => self
                .admin
                .sessions
                .get(sid)
                .is_some_and(|s| s.expires_ms > now_ms()),
            None => true,
        }
    }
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

pub(super) fn filter_from_query(q: &str) -> EventFilter {
    let mut f = EventFilter::default();
    for (k, v) in parse_query(q) {
        let v = (!v.is_empty()).then_some(v);
        match k.as_str() {
            "action" => f.action = v,
            "ip" => f.ip = v,
            "category" => f.category = v,
            "q" => f.q = v,
            "country" => f.country = v,
            "limit" => f.limit = v.and_then(|x| x.parse().ok()),
            _ => {}
        }
    }
    f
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
                if SECRET.iter().any(|s| lk.contains(s)) && !val.is_null() {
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

/// Compare tokens without leaking where they differ (hash first so the length is not leaked either).
fn token_eq(given: &str, expected: &str) -> bool {
    use sha2::{Digest, Sha256};
    ct_eq(
        &Sha256::digest(given.as_bytes()),
        &Sha256::digest(expected.as_bytes()),
    )
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    for x in b.iter_mut() {
        *x = rand::random();
    }
    hex::encode(b)
}
