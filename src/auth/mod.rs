//! Console sign-in: OIDC single sign-on, LDAP / FreeIPA / Active Directory passwords, the
//! break-glass admin token, roles, and server-side sessions.
//!
//! This module is HTTP-framework agnostic: the admin listener extracts the method, path, query,
//! `Cookie` header, client IP and scheme, calls the functions below, and turns the results into
//! responses. Nothing here writes to the audit chain: every sign-in, failure and logout returns an
//! [`AuthEvent`] that the caller records (`AuthEvent::audit_parts` fits `AuditLog::record_admin`).
//!
//! Integration sketch (admin listener):
//! ```text
//! GET  /auth/providers               -> svc.providers()                      (public, login screen)
//! GET  /auth/oidc/{id}/login?return_to=/x -> login_redirect()  -> 302 Location + Set-Cookie
//! GET  /auth/oidc/{id}/callback?...   -> callback()          -> Set-Cookie(s) + small HTML page that
//!                                                                navigates to redirect_to (see docs/sso.md)
//! POST /login {provider,username,password} -> password_login() -> Set-Cookie + {csrf, role}
//! POST /logout                        -> logout()
//! POST /api/session/logout-everywhere -> logout_everywhere()
//! every /api/* request                -> session_from_cookie() (or bearer()), then CSRF check with
//!                                        session.csrf_ok(header), then
//!                                        session.role.can(required_action(method, path))
//! ```

pub mod audit;
pub mod config;
pub mod cookie;
pub mod http;
pub mod jwt;
pub mod ldap;
pub mod local;
pub mod oidc;
pub mod roles;
pub mod session;
#[cfg(test)]
pub(crate) mod tests_ldap;
#[cfg(test)]
pub(crate) mod tests_oidc;
#[cfg(test)]
mod tests_tokens;
pub mod tokens;

pub use audit::{AuthEvent, AuthEventKind};
pub use config::AuthConfig;
pub use roles::{Action, ENDPOINTS, EndpointRule, Role, required_action};
pub use session::{Identity, ProviderKind, Session};

use crate::core::now_ms;
use arc_swap::ArcSwap;
use config::Secret;
use dashmap::DashMap;
use ldap::LdapProvider;
use oidc::OidcProvider;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use session::SessionStore;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Provider id of the `admin.token` login.
pub const BREAK_GLASS_ID: &str = "break-glass";

/// Why a sign-in failed. `Display` is for server logs (never contains secrets);
/// [`AuthError::public_message`] is what the user may see.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthError {
    UnknownProvider,
    /// Wrong username or password, or no such user (deliberately indistinguishable).
    InvalidCredentials,
    /// Too many failures for this IP or username.
    LockedOut,
    /// Authenticated, but no role mapping matched and there is no default role.
    NoRole,
    /// Email missing, unverified or outside `allowed_email_domains`.
    EmailNotAllowed,
    /// Flow cookie missing, expired or not matching `state`.
    StateMismatch,
    /// The IdP answered with an OAuth error code.
    IdpError(String),
    /// The ID token failed validation.
    TokenInvalid(String),
    /// IdP or directory unreachable / misbehaving.
    ProviderUnavailable(String),
    TooManySessions,
    BadRequest(&'static str),
}

impl AuthError {
    /// Stable reason code (audit events, `?login_error=` on the console).
    pub fn code(&self) -> &'static str {
        match self {
            AuthError::UnknownProvider => "unknown_provider",
            AuthError::InvalidCredentials => "invalid_credentials",
            AuthError::LockedOut => "locked_out",
            AuthError::NoRole => "no_role",
            AuthError::EmailNotAllowed => "email_not_allowed",
            AuthError::StateMismatch => "state_mismatch",
            AuthError::IdpError(_) => "idp_error",
            AuthError::TokenInvalid(_) => "token_invalid",
            AuthError::ProviderUnavailable(_) => "provider_unavailable",
            AuthError::TooManySessions => "too_many_sessions",
            AuthError::BadRequest(_) => "bad_request",
        }
    }

    pub fn public_message(&self) -> &'static str {
        match self {
            AuthError::UnknownProvider => "Unknown sign-in method.",
            AuthError::InvalidCredentials => "Invalid username or password.",
            AuthError::LockedOut => "Too many failed sign-ins. Try again in a few minutes.",
            AuthError::NoRole => {
                "You signed in, but your account has no Denali role. Ask an administrator."
            }
            AuthError::EmailNotAllowed => "This account's email address is not allowed to sign in.",
            AuthError::StateMismatch => {
                "The sign-in took too long or was started elsewhere. Please try again."
            }
            AuthError::IdpError(_) => "The identity provider refused the sign-in.",
            AuthError::TokenInvalid(_) => "The identity provider's answer could not be verified.",
            AuthError::ProviderUnavailable(_) => {
                "The identity provider or directory is unavailable."
            }
            AuthError::TooManySessions => "Too many active sessions. Try again later.",
            AuthError::BadRequest(_) => "Bad sign-in request.",
        }
    }

    pub fn http_status(&self) -> u16 {
        match self {
            AuthError::UnknownProvider => 404,
            AuthError::BadRequest(_) => 400,
            AuthError::NoRole | AuthError::EmailNotAllowed => 403,
            AuthError::LockedOut => 429,
            AuthError::ProviderUnavailable(_) | AuthError::TooManySessions => 503,
            _ => 401,
        }
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::IdpError(d)
            | AuthError::TokenInvalid(d)
            | AuthError::ProviderUnavailable(d) => {
                write!(f, "{}: {d}", self.code())
            }
            AuthError::BadRequest(d) => write!(f, "bad_request: {d}"),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for AuthError {}

/// What the admin listener knows about the request.
#[derive(Clone, Debug)]
pub struct RequestMeta {
    /// Client address (after trusted-proxy handling).
    pub ip: IpAddr,
    pub user_agent: Option<String>,
    /// The browser reached the console over HTTPS (TLS listener or trusted `X-Forwarded-Proto: https`):
    /// cookies get the `Secure` attribute.
    pub secure: bool,
}

/// An OIDC login redirect: send `302 Location: location` with `Set-Cookie: set_cookie`.
#[derive(Clone, Debug)]
pub struct Redirect {
    pub location: String,
    pub set_cookie: String,
}

/// Result of a sign-in attempt (OIDC callback or password).
#[derive(Debug)]
pub struct LoginOutcome {
    /// The new session on success (its `csrf` goes to the console; the cookie is in `set_cookies`).
    pub result: Result<Session, AuthError>,
    /// `Set-Cookie` headers to send in every case (new session cookie; clearing the flow cookie).
    pub set_cookies: Vec<String>,
    /// Local path to send the browser to (OIDC). On failure `/`.
    pub redirect_to: String,
    /// Record this in the audit chain.
    pub audit: AuthEvent,
}

#[derive(Debug)]
pub struct LogoutOutcome {
    pub set_cookie: String,
    /// `None` when there was no live session.
    pub audit: Option<AuthEvent>,
}

/// One sign-in option for the login screen.
#[derive(Clone, Debug, Serialize)]
pub struct ProviderInfo {
    pub id: String,
    pub name: String,
    pub kind: ProviderKind,
    /// For OIDC: where the "Sign in with ..." link points.
    pub login_url: Option<String>,
}

struct Providers {
    oidc: HashMap<String, Arc<OidcProvider>>,
    ldap: HashMap<String, Arc<LdapProvider>>,
    order: Vec<ProviderInfo>,
    break_glass: Option<Secret>,
}

impl Providers {
    fn build(cfg: &AuthConfig, break_glass_token: Option<String>) -> anyhow::Result<Self> {
        cfg.validate()?;
        let mut p = Providers {
            oidc: HashMap::new(),
            ldap: HashMap::new(),
            order: vec![],
            break_glass: None,
        };
        for o in &cfg.oidc {
            p.oidc.insert(
                o.id.clone(),
                Arc::new(OidcProvider::new(o, cfg.public_url.as_deref())?),
            );
            p.order.push(ProviderInfo {
                id: o.id.clone(),
                name: o.name.clone().unwrap_or_else(|| o.id.clone()),
                kind: ProviderKind::Oidc,
                login_url: Some(format!("/auth/oidc/{}/login", o.id)),
            });
        }
        for l in &cfg.ldap {
            p.ldap.insert(l.id.clone(), Arc::new(LdapProvider::new(l)?));
            p.order.push(ProviderInfo {
                id: l.id.clone(),
                name: l.name.clone().unwrap_or_else(|| l.id.clone()),
                kind: ProviderKind::Ldap,
                login_url: None,
            });
        }
        if cfg.break_glass
            && let Some(t) = break_glass_token.filter(|t| !t.is_empty())
        {
            p.break_glass = Some(Secret::new(t));
            p.order.push(ProviderInfo {
                id: BREAK_GLASS_ID.into(),
                name: "Break-glass token".into(),
                kind: ProviderKind::BreakGlass,
                login_url: None,
            });
        }
        Ok(p)
    }
}

/// Failed-login counters per IP and per (provider, username). Bounded.
struct Limiter {
    ip: DashMap<IpAddr, (u32, u64)>,
    user: DashMap<String, (u32, u64)>,
    max_ip: u32,
    max_user: u32,
    window_ms: u64,
}

const LIMITER_MAX_KEYS: usize = 10_000;

impl Limiter {
    /// `user` is `None` for the break-glass token: a per-account lockout there would let anyone
    /// lock the last-resort login; the token is long and random, the per-IP limit is enough.
    fn blocked(&self, ip: IpAddr, user: Option<&str>, now: u64) -> bool {
        let over = |e: Option<(u32, u64)>, max: u32| {
            e.is_some_and(|(n, t)| n >= max && now.saturating_sub(t) < self.window_ms)
        };
        over(self.ip.get(&ip).map(|e| *e), self.max_ip)
            || user.is_some_and(|u| over(self.user.get(u).map(|e| *e), self.max_user))
    }

    fn fail(&self, ip: IpAddr, user: Option<&str>, now: u64) {
        let bump = |e: &mut (u32, u64)| {
            if now.saturating_sub(e.1) >= self.window_ms {
                *e = (0, now);
            }
            e.0 += 1;
            e.1 = now;
        };
        if self.ip.len() > LIMITER_MAX_KEYS {
            self.ip
                .retain(|_, e| now.saturating_sub(e.1) < self.window_ms);
        }
        if self.user.len() > LIMITER_MAX_KEYS {
            self.user
                .retain(|_, e| now.saturating_sub(e.1) < self.window_ms);
        }
        bump(&mut self.ip.entry(ip).or_insert((0, now)));
        if let Some(u) = user {
            bump(&mut self.user.entry(u.to_string()).or_insert((0, now)));
        }
    }

    fn success(&self, user: Option<&str>) {
        if let Some(u) = user {
            self.user.remove(u);
        }
    }
}

/// The sign-in service. Build once at startup; [`AuthService::reload`] swaps providers on a
/// config reload while keeping sessions.
pub struct AuthService {
    providers: ArcSwap<Providers>,
    pub sessions: SessionStore,
    sealer: cookie::Sealer,
    limiter: Limiter,
    /// Failed `Authorization: Bearer` attempts per client IP (break-glass token and API tokens).
    bearer_limiter: Limiter,
    /// Personal API access tokens.
    pub tokens: tokens::TokenStore,
    /// Local console users (username and password kept by Denali).
    pub users: local::UserStore,
    /// `auth.api_tokens.enabled` of the running config.
    tokens_enabled: std::sync::atomic::AtomicBool,
    /// Failed password logins take at least this long (blunts username probing by timing).
    failure_floor: Duration,
}

impl AuthService {
    /// `break_glass_token` is the resolved `admin.token` (None = no break-glass login).
    pub fn new(cfg: &AuthConfig, break_glass_token: Option<String>) -> anyhow::Result<Arc<Self>> {
        let providers = Providers::build(cfg, break_glass_token)?;
        Ok(Arc::new(Self {
            providers: ArcSwap::from_pointee(providers),
            sessions: SessionStore::new(
                cfg.session_ttl_secs,
                cfg.session_idle_secs,
                cfg.max_sessions,
                cfg.max_sessions_per_user,
            ),
            sealer: cookie::Sealer::new(),
            limiter: Limiter {
                ip: DashMap::new(),
                user: DashMap::new(),
                max_ip: cfg.max_failures_per_ip.max(1),
                max_user: cfg.max_failures_per_user.max(1),
                window_ms: cfg.lockout_secs.max(1) * 1000,
            },
            bearer_limiter: Limiter {
                ip: DashMap::new(),
                user: DashMap::new(),
                max_ip: cfg.max_failures_per_ip.max(1),
                max_user: u32::MAX,
                window_ms: cfg.lockout_secs.max(1) * 1000,
            },
            tokens: tokens::TokenStore::default(),
            users: local::UserStore::new(),
            tokens_enabled: std::sync::atomic::AtomicBool::new(cfg.api_tokens.enabled),
            failure_floor: Duration::from_millis(400),
        }))
    }

    /// Swap providers and role maps. Sessions of providers that no longer exist are dropped;
    /// other sessions keep the role they signed in with until they expire (or are revoked).
    /// Session limits (TTL, idle, caps) apply from the next restart.
    pub fn reload(
        &self,
        cfg: &AuthConfig,
        break_glass_token: Option<String>,
    ) -> anyhow::Result<()> {
        let p = Providers::build(cfg, break_glass_token)?;
        let keep: Vec<String> = p.order.iter().map(|i| i.id.clone()).collect();
        let gone: Vec<String> = self
            .providers
            .load()
            .order
            .iter()
            .map(|i| i.id.clone())
            .filter(|id| !keep.contains(id))
            .collect();
        self.providers.store(Arc::new(p));
        self.tokens_enabled
            .store(cfg.api_tokens.enabled, std::sync::atomic::Ordering::Relaxed);
        for id in gone {
            self.sessions.remove_provider(&id);
        }
        self.revalidate_sessions();
        Ok(())
    }

    /// Drop the sessions whose role or host scope the current configuration would no longer give:
    /// a `role_map` changed in denali.toml, a local user removed, disabled or given another role.
    /// Run at start (after loading saved sessions) and on every reload. Returns how many went.
    pub fn revalidate_sessions(&self) -> usize {
        let p = self.providers.load();
        let n = self.sessions.retain(|s| {
            let id = &s.identity;
            let email = id.email.as_deref();
            let expected = match id.kind {
                ProviderKind::Oidc => p.oidc.get(&id.provider).map(|o| {
                    let role =
                        roles::map_role(&o.cfg.role_map, o.cfg.default_role, &id.groups, email);
                    (
                        role,
                        role.and_then(|r| roles::map_hosts(&o.cfg.role_map, r, &id.groups, email)),
                    )
                }),
                ProviderKind::Ldap => p.ldap.get(&id.provider).map(|l| {
                    let role =
                        roles::map_role(&l.cfg.role_map, l.cfg.default_role, &id.groups, email);
                    (
                        role,
                        role.and_then(|r| roles::map_hosts(&l.cfg.role_map, r, &id.groups, email)),
                    )
                }),
                ProviderKind::Local => self
                    .users
                    .get(&id.username)
                    .filter(|u| !u.disabled)
                    .map(|u| (Some(u.role), u.hosts.clone())),
                ProviderKind::BreakGlass => return true,
            };
            matches!(expected, Some((Some(role), hosts)) if role == s.role && hosts == id.hosts)
        });
        if n > 0 {
            self.sessions.save(crate::core::now_ms());
            tracing::info!(
                dropped = n,
                "console sessions ended: role or access changed"
            );
        }
        n
    }

    /// Sign-in options for the login screen: the configured providers, plus a username and
    /// password form while any local user is enabled (before the break-glass token).
    pub fn providers(&self) -> Vec<ProviderInfo> {
        let mut out = self.providers.load().order.clone();
        if self.users.any_enabled() {
            let at = out
                .iter()
                .position(|p| p.kind == ProviderKind::BreakGlass)
                .unwrap_or(out.len());
            out.insert(
                at,
                ProviderInfo {
                    id: local::LOCAL_ID.into(),
                    name: "Username and password".into(),
                    kind: ProviderKind::Local,
                    login_url: None,
                },
            );
        }
        out
    }

    /// Read-only provider status for the identity screen (no secrets): OIDC issuer, discovery and
    /// JWKS cache ages; LDAP servers; whether break-glass is on.
    pub async fn providers_status_json(&self) -> Vec<serde_json::Value> {
        let p = self.providers.load_full();
        let mut out = Vec::new();
        for info in &p.order {
            let mut v = serde_json::to_value(info).unwrap_or_default();
            match info.kind {
                ProviderKind::Oidc => {
                    if let Some(o) = p.oidc.get(&info.id) {
                        v["oidc"] = o.status().await;
                    }
                }
                ProviderKind::Ldap => {
                    if let Some(l) = p.ldap.get(&info.id) {
                        v["ldap"] = l.status();
                    }
                }
                ProviderKind::BreakGlass | ProviderKind::Local => {}
            }
            out.push(v);
        }
        out
    }

    /// Whether a sign-in method with this provider id is configured right now (API tokens of a
    /// removed provider stop working).
    pub fn provider_active(&self, id: &str) -> bool {
        if id == local::LOCAL_ID {
            return self.users.any_enabled();
        }
        self.providers.load().order.iter().any(|p| p.id == id)
    }

    /// `auth.api_tokens.enabled` of the running config.
    pub fn tokens_enabled(&self) -> bool {
        self.tokens_enabled
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether any sign-in method exists (otherwise the console is open on loopback only).
    pub fn has_providers(&self) -> bool {
        !self.providers.load().order.is_empty() || self.users.any_enabled()
    }

    /// LDAP "Test connection".
    pub async fn test_ldap(&self, provider: &str) -> Option<Vec<ldap::ServerCheck>> {
        let p = self.providers.load().ldap.get(provider).cloned()?;
        Some(p.test_connection().await)
    }

    #[cfg(test)]
    pub(crate) fn oidc_provider(&self, id: &str) -> Arc<OidcProvider> {
        self.providers.load().oidc[id].clone()
    }

    #[cfg(test)]
    pub(crate) fn set_failure_floor(self: &mut Arc<Self>, d: Duration) {
        Arc::get_mut(self).expect("unshared").failure_floor = d;
    }

    fn start_session(
        &self,
        identity: Identity,
        role: Role,
        meta: &RequestMeta,
        ev: &mut AuthEvent,
        set_cookies: &mut Vec<String>,
    ) -> Result<Session, AuthError> {
        ev.username = Some(audit::clean(&identity.username, 128));
        ev.subject = Some(identity.subject.clone());
        ev.role = Some(role);
        let n = self
            .sessions
            .create(identity, role, meta.ip, meta.user_agent.clone(), now_ms())
            .ok_or(AuthError::TooManySessions)?;
        ev.session_id = Some(n.session.id.clone());
        set_cookies.push(cookie::session_set(
            &n.sid,
            self.sessions.ttl_secs(),
            meta.secure,
        ));
        Ok(n.session)
    }
}

/// Random URL-safe token of `bytes` random bytes.
pub(crate) fn random_token(bytes: usize) -> String {
    use base64::Engine;
    let mut b = vec![0u8; bytes];
    SystemRandom::new().fill(&mut b).expect("system RNG");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Only local absolute paths are allowed as a post-login destination (no open redirects).
pub fn safe_return_to(r: Option<&str>) -> String {
    match r {
        Some(p)
            if p.starts_with('/')
                && !p.starts_with("//")
                && p.len() <= 512
                && !p.chars().any(|c| c.is_control() || c == '\\') =>
        {
            p.to_string()
        }
        _ => "/".into(),
    }
}

/// Start an OIDC sign-in: where to send the browser, and the flow cookie to set.
pub async fn login_redirect(
    svc: &AuthService,
    provider: &str,
    return_to: Option<&str>,
    meta: &RequestMeta,
) -> Result<Redirect, AuthError> {
    let p = svc
        .providers
        .load()
        .oidc
        .get(provider)
        .cloned()
        .ok_or(AuthError::UnknownProvider)?;
    let (location, value) = p
        .start(&svc.sealer, &safe_return_to(return_to), now_ms())
        .await
        .inspect_err(|e| {
            tracing::warn!(target: "denali::auth", provider, error = %e, "OIDC login could not start");
        })?;
    Ok(Redirect {
        location,
        set_cookie: cookie::flow_set(&value, meta.secure),
    })
}

/// Finish an OIDC sign-in (`/auth/oidc/{provider}/callback?{query}`).
pub async fn callback(
    svc: &AuthService,
    provider: &str,
    query: &str,
    cookie_header: Option<&str>,
    meta: &RequestMeta,
) -> LoginOutcome {
    let mut ev = AuthEvent::new(
        AuthEventKind::LoginFailure,
        provider,
        Some(ProviderKind::Oidc),
        meta.ip,
        meta.user_agent.as_deref(),
    );
    let mut set_cookies = vec![cookie::flow_clear(meta.secure)];
    let p = svc.providers.load().oidc.get(provider).cloned();
    let mut username = None;
    let result = match p {
        None => Err(AuthError::UnknownProvider),
        Some(p) => {
            let flow = cookie::get(cookie_header, cookie::FLOW_COOKIE);
            p.finish(&svc.sealer, query, flow.as_deref(), now_ms(), &mut username)
                .await
        }
    };
    if let Some(u) = &username {
        ev = ev.user(u);
    }
    let (result, redirect_to) = match result {
        Ok(login) => {
            match svc.start_session(login.identity, login.role, meta, &mut ev, &mut set_cookies) {
                Ok(s) => (Ok(s), login.return_to),
                Err(e) => (Err(e), "/".to_string()),
            }
        }
        Err(e) => (Err(e), "/".to_string()),
    };
    finish_event(&mut ev, &result);
    LoginOutcome {
        result,
        set_cookies,
        redirect_to,
        audit: ev,
    }
}

/// Username + password sign-in against an LDAP provider, or the break-glass token
/// (`provider = "break-glass"`, token in `password`, username ignored).
pub async fn password_login(
    svc: &AuthService,
    provider: &str,
    username: &str,
    password: &str,
    meta: &RequestMeta,
) -> LoginOutcome {
    let started = Instant::now();
    let providers = svc.providers.load_full();
    let is_break_glass = provider == BREAK_GLASS_ID;
    let kind = if is_break_glass {
        Some(ProviderKind::BreakGlass)
    } else if provider == local::LOCAL_ID && !svc.users.is_empty() {
        Some(ProviderKind::Local)
    } else if providers.ldap.contains_key(provider) {
        Some(ProviderKind::Ldap)
    } else {
        None
    };
    let mut ev = AuthEvent::new(
        AuthEventKind::LoginFailure,
        if kind.is_some() { provider } else { "unknown" },
        kind,
        meta.ip,
        meta.user_agent.as_deref(),
    );
    if !is_break_glass {
        ev = ev.user(username);
    }
    let mut set_cookies = vec![];
    let user_key = (!is_break_glass).then(|| format!("{provider}\u{0}{}", username.to_lowercase()));
    let user_key = user_key.as_deref();
    let now = now_ms();
    let result = if kind.is_none() {
        Err(AuthError::UnknownProvider)
    } else if svc.limiter.blocked(meta.ip, user_key, now) {
        Err(AuthError::LockedOut)
    } else {
        let checked = if is_break_glass {
            match &providers.break_glass {
                Some(t) if token_eq(password, t.expose()) => Ok((
                    Identity {
                        subject: BREAK_GLASS_ID.into(),
                        username: BREAK_GLASS_ID.into(),
                        display_name: Some("Break-glass admin".into()),
                        email: None,
                        provider: BREAK_GLASS_ID.into(),
                        kind: ProviderKind::BreakGlass,
                        groups: vec![],
                        hosts: None,
                    },
                    Role::Admin,
                )),
                Some(_) => Err(AuthError::InvalidCredentials),
                None => Err(AuthError::UnknownProvider),
            }
        } else if kind == Some(ProviderKind::Local) {
            local_login(svc, username, password).await
        } else {
            let p = providers
                .ldap
                .get(provider)
                .cloned()
                .expect("checked above");
            p.login(username, password)
                .await
                .map(|l| (l.identity, l.role))
        };
        match checked {
            Ok((identity, role)) => {
                svc.limiter.success(user_key);
                svc.start_session(identity, role, meta, &mut ev, &mut set_cookies)
            }
            Err(e) => {
                if matches!(e, AuthError::InvalidCredentials | AuthError::NoRole) {
                    svc.limiter.fail(meta.ip, user_key, now);
                }
                Err(e)
            }
        }
    };
    finish_event(&mut ev, &result);
    if result.is_err() {
        tokio::time::sleep_until((started + svc.failure_floor).into()).await;
    }
    LoginOutcome {
        result,
        set_cookies,
        redirect_to: "/".into(),
        audit: ev,
    }
}

/// A local user's sign-in (the hash check runs on a blocking thread).
/// Concurrent password hashes: a quarter of the cores, 1 to 4.
fn hash_permits() -> &'static tokio::sync::Semaphore {
    static P: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
        tokio::sync::Semaphore::new((cores / 4).clamp(1, 4))
    })
}

async fn local_login(
    svc: &AuthService,
    username: &str,
    password: &str,
) -> Result<(Identity, Role), AuthError> {
    let Ok(name) = local::clean_username(username) else {
        return Err(AuthError::InvalidCredentials);
    };
    if password.is_empty() || password.len() > 1024 {
        return Err(AuthError::InvalidCredentials);
    }
    let (user, pw) = (name.clone(), password.to_string());
    let hash_of = svc.users.get(&name).map(|u| u.hash);
    // A password check costs ~0.2 s of CPU (PBKDF2, 600,000 rounds): only a few run at once, so a
    // flood of sign-ins cannot take every core from the proxy. The rest wait briefly, then fail.
    let _permit =
        match tokio::time::timeout(std::time::Duration::from_secs(3), hash_permits().acquire())
            .await
        {
            Ok(Ok(p)) => p,
            _ => {
                return Err(AuthError::ProviderUnavailable(
                    "too many sign-ins at once, try again".into(),
                ));
            }
        };
    // Verify against a copy of the hash: the store lock is not held while hashing.
    let ok = tokio::task::spawn_blocking(move || {
        local::verify_password(&pw, hash_of.as_deref().unwrap_or(local::dummy_hash()))
    })
    .await
    .unwrap_or(false);
    let u = svc
        .users
        .get(&user)
        .filter(|u| ok && !u.disabled)
        .ok_or(AuthError::InvalidCredentials)?;
    Ok((
        Identity {
            subject: format!("{}:{}", local::LOCAL_ID, u.username),
            username: u.username.clone(),
            display_name: u.display_name.clone(),
            email: u.email.clone(),
            provider: local::LOCAL_ID.into(),
            kind: ProviderKind::Local,
            groups: vec![],
            hosts: u.hosts.clone(),
        },
        u.role,
    ))
}

fn finish_event(ev: &mut AuthEvent, result: &Result<Session, AuthError>) {
    match result {
        Ok(s) => {
            ev.kind = AuthEventKind::LoginSuccess;
            tracing::info!(target: "denali::auth", provider = %ev.provider, user = %s.identity.username, role = %s.role, ip = %ev.ip, "console sign-in");
        }
        Err(e) => {
            ev.reason = Some(e.code());
            ev.role = None;
            ev.session_id = None;
            tracing::warn!(target: "denali::auth", provider = %ev.provider, user = ?ev.username, ip = %ev.ip, error = %e, "console sign-in failed");
        }
    }
}

/// The session for a request's `Cookie` header, if it is live (refreshes the idle timer).
pub fn session_from_cookie(svc: &AuthService, cookie_header: Option<&str>) -> Option<Session> {
    let sid = cookie::get(cookie_header, cookie::SESSION_COOKIE)?;
    svc.sessions.get(&sid, now_ms())
}

/// Whether the cookie's session still exists, without touching the idle timer (live streams).
pub fn session_alive(svc: &AuthService, cookie_header: Option<&str>) -> bool {
    cookie::get(cookie_header, cookie::SESSION_COOKIE)
        .is_some_and(|sid| svc.sessions.alive(&sid, now_ms()))
}

/// `Authorization: Bearer <admin.token>` for scripts: the break-glass identity with `admin`.
pub fn bearer(svc: &AuthService, authorization: Option<&str>) -> Option<(Identity, Role)> {
    let token = authorization?.strip_prefix("Bearer ")?.trim();
    let p = svc.providers.load();
    let t = p.break_glass.as_ref()?;
    token_eq(token, t.expose()).then(|| {
        (
            Identity {
                subject: BREAK_GLASS_ID.into(),
                username: "bearer-token".into(),
                display_name: None,
                email: None,
                provider: BREAK_GLASS_ID.into(),
                kind: ProviderKind::BreakGlass,
                groups: vec![],
                hosts: None,
            },
            Role::Admin,
        )
    })
}

/// Result of checking an `Authorization: Bearer` header.
#[derive(Debug)]
pub enum BearerOutcome {
    /// The break-glass `admin.token`.
    BreakGlass(Identity, Role),
    /// A personal API token: the owner's identity and the token's own role.
    Token(Box<tokens::TokenRecord>, Box<Identity>),
    /// Too many failed bearer attempts from this IP: refused without checking.
    LockedOut,
    /// Wrong or unusable credential, with a reason code. The token record when its id was known
    /// (for the audit trail).
    Invalid {
        reason: &'static str,
        token: Option<Box<tokens::TokenRecord>>,
    },
}

/// Check `Authorization: Bearer <admin.token | dnl_...>` from `ip`. Failures count against the
/// per-IP bearer limit; while it is exceeded every bearer request from that IP is refused.
/// The bool says the token file should be saved (usage changed); do it off the request path.
pub fn bearer_auth(svc: &AuthService, authorization: &str, ip: IpAddr) -> (BearerOutcome, bool) {
    let now = now_ms();
    if svc.bearer_limiter.blocked(ip, None, now) {
        return (BearerOutcome::LockedOut, false);
    }
    let Some(token) = authorization.strip_prefix("Bearer ").map(str::trim) else {
        let out = BearerOutcome::Invalid {
            reason: "not_bearer",
            token: None,
        };
        return (out, false);
    };
    let fail = |reason: &'static str, token: Option<Box<tokens::TokenRecord>>| {
        svc.bearer_limiter.fail(ip, None, now);
        (BearerOutcome::Invalid { reason, token }, false)
    };
    if tokens::looks_like_token(token) {
        if !svc.tokens_enabled() {
            return fail("tokens_disabled", None);
        }
        return match svc.tokens.verify(token, ip, now) {
            Ok((rec, flush)) => {
                if !svc.provider_active(&rec.owner.provider) {
                    return fail("provider_removed", Some(Box::new(rec)));
                }
                // A local user's token stops with the user (deleted or disabled).
                if rec.owner.kind == ProviderKind::Local
                    && svc
                        .users
                        .get(&rec.owner.username)
                        .is_none_or(|u| u.disabled)
                {
                    return fail("user_removed", Some(Box::new(rec)));
                }
                let id = Identity {
                    subject: rec.owner.subject.clone(),
                    username: rec.owner.username.clone(),
                    display_name: rec.owner.display_name.clone(),
                    email: None,
                    provider: rec.owner.provider.clone(),
                    kind: rec.owner.kind,
                    groups: vec![],
                    hosts: rec.hosts.clone(),
                };
                (BearerOutcome::Token(Box::new(rec), Box::new(id)), flush)
            }
            Err(e) => {
                let known = match e {
                    tokens::VerifyError::Malformed | tokens::VerifyError::Unknown => None,
                    _ => tokens::parse(token)
                        .and_then(|(id, _)| svc.tokens.get(id))
                        .map(Box::new),
                };
                fail(e.code(), known)
            }
        };
    }
    match bearer(svc, Some(authorization)) {
        Some((identity, role)) => (BearerOutcome::BreakGlass(identity, role), false),
        None => fail("invalid_token", None),
    }
}

/// End the session named by the cookie.
pub fn logout(svc: &AuthService, cookie_header: Option<&str>, meta: &RequestMeta) -> LogoutOutcome {
    let removed = cookie::get(cookie_header, cookie::SESSION_COOKIE)
        .and_then(|sid| svc.sessions.remove(&sid));
    let audit = removed.map(|s| {
        let mut ev = AuthEvent::new(
            AuthEventKind::Logout,
            &s.identity.provider,
            Some(s.identity.kind),
            meta.ip,
            meta.user_agent.as_deref(),
        )
        .user(&s.identity.username);
        ev.subject = Some(s.identity.subject.clone());
        ev.role = Some(s.role);
        ev.session_id = Some(s.id.clone());
        ev
    });
    LogoutOutcome {
        set_cookie: cookie::session_clear(meta.secure),
        audit,
    }
}

/// "Sign out everywhere": end every session of the signed-in user (including this one).
pub fn logout_everywhere(
    svc: &AuthService,
    current: &Session,
    meta: &RequestMeta,
) -> LogoutOutcome {
    let n = svc.sessions.remove_subject(&current.identity.subject);
    let mut ev = AuthEvent::new(
        AuthEventKind::LogoutEverywhere,
        &current.identity.provider,
        Some(current.identity.kind),
        meta.ip,
        meta.user_agent.as_deref(),
    )
    .user(&current.identity.username);
    ev.subject = Some(current.identity.subject.clone());
    ev.count = Some(n);
    LogoutOutcome {
        set_cookie: cookie::session_clear(meta.secure),
        audit: Some(ev),
    }
}

/// Admin revokes another session by its public id (needs [`Action::ManageAuth`]).
pub fn revoke_session(
    svc: &AuthService,
    public_id: &str,
    by: &Session,
    meta: &RequestMeta,
) -> Option<AuthEvent> {
    let s = svc.sessions.revoke(public_id)?;
    let mut ev = AuthEvent::new(
        AuthEventKind::SessionRevoked,
        &s.identity.provider,
        Some(s.identity.kind),
        meta.ip,
        meta.user_agent.as_deref(),
    )
    .user(&by.identity.username);
    ev.subject = Some(s.identity.subject);
    ev.session_id = Some(s.id);
    Some(ev)
}

/// Live sessions for the identity screen (no cookie values, no CSRF tokens).
pub fn list_sessions(svc: &AuthService) -> Vec<Session> {
    svc.sessions.list(now_ms())
}

/// Compare secrets without leaking where they differ (hash first so the length is not leaked either).
fn token_eq(given: &str, expected: &str) -> bool {
    use sha2::{Digest, Sha256};
    crate::audit::chain::ct_eq(
        &Sha256::digest(given.as_bytes()),
        &Sha256::digest(expected.as_bytes()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn meta() -> RequestMeta {
        RequestMeta {
            ip: "192.0.2.10".parse().unwrap(),
            user_agent: Some("test".into()),
            secure: true,
        }
    }

    fn svc(token: Option<&str>) -> Arc<AuthService> {
        let mut s = AuthService::new(&AuthConfig::default(), token.map(String::from)).unwrap();
        s.set_failure_floor(Duration::from_millis(1));
        s
    }

    #[test]
    fn return_to_is_local_only() {
        assert_eq!(safe_return_to(Some("/events?x=1")), "/events?x=1");
        for bad in [
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "javascript:alert(1)",
            "events",
            "/a\nb",
        ] {
            assert_eq!(safe_return_to(Some(bad)), "/", "{bad}");
        }
        assert_eq!(safe_return_to(None), "/");
    }

    #[tokio::test]
    async fn break_glass_login_session_and_logout() {
        let s = svc(Some("a-long-break-glass-token"));
        assert!(s.providers().iter().any(|p| p.id == BREAK_GLASS_ID));
        let out = password_login(&s, BREAK_GLASS_ID, "", "a-long-break-glass-token", &meta()).await;
        let sess = out.result.unwrap();
        assert_eq!(sess.role, Role::Admin);
        assert_eq!(out.audit.kind, AuthEventKind::LoginSuccess);
        assert_eq!(out.audit.role, Some(Role::Admin));
        let set = &out.set_cookies[0];
        assert!(set.contains("Secure") && set.contains("HttpOnly"));
        let sid = set
            .strip_prefix("denali_session=")
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let hdr = format!("denali_session={sid}");
        // Never in the audit event.
        assert!(!serde_json::to_string(&out.audit).unwrap().contains(sid));
        let got = session_from_cookie(&s, Some(&hdr)).unwrap();
        assert_eq!(got.id, sess.id);
        assert!(session_alive(&s, Some(&hdr)));
        let lo = logout(&s, Some(&hdr), &meta());
        assert!(lo.set_cookie.contains("Max-Age=0"));
        assert_eq!(lo.audit.unwrap().kind, AuthEventKind::Logout);
        assert!(session_from_cookie(&s, Some(&hdr)).is_none());
        assert!(logout(&s, Some(&hdr), &meta()).audit.is_none());
        // Bearer.
        assert!(bearer(&s, Some("Bearer a-long-break-glass-token")).is_some());
        assert!(bearer(&s, Some("Bearer wrong")).is_none());
        assert!(bearer(&s, Some("a-long-break-glass-token")).is_none());
    }

    #[tokio::test]
    async fn break_glass_can_be_disabled() {
        let cfg = AuthConfig {
            break_glass: false,
            ..Default::default()
        };
        let s = AuthService::new(&cfg, Some("tok".into())).unwrap();
        assert!(s.providers().is_empty());
        let out = password_login(&s, BREAK_GLASS_ID, "", "tok", &meta()).await;
        assert_eq!(out.result.unwrap_err(), AuthError::UnknownProvider);
        assert!(bearer(&s, Some("Bearer tok")).is_none());
    }

    #[tokio::test]
    async fn lockout_per_ip_and_failure_events() {
        let s = svc(Some("right-token"));
        for _ in 0..10 {
            let out = password_login(&s, BREAK_GLASS_ID, "", "wrong", &meta()).await;
            assert_eq!(out.result.unwrap_err(), AuthError::InvalidCredentials);
            assert_eq!(out.audit.kind, AuthEventKind::LoginFailure);
            assert_eq!(out.audit.reason, Some("invalid_credentials"));
            assert!(out.set_cookies.is_empty());
        }
        // Even the right token is refused while locked out.
        let out = password_login(&s, BREAK_GLASS_ID, "", "right-token", &meta()).await;
        assert_eq!(out.result.unwrap_err(), AuthError::LockedOut);
        // Another IP is not affected.
        let mut m2 = meta();
        m2.ip = "198.51.100.1".parse().unwrap();
        assert!(
            password_login(&s, BREAK_GLASS_ID, "", "right-token", &m2)
                .await
                .result
                .is_ok()
        );
        let out = password_login(&s, "nope", "u", "p", &meta()).await;
        assert_eq!(out.result.unwrap_err(), AuthError::UnknownProvider);
        assert_eq!(out.audit.provider, "unknown");
    }

    #[tokio::test]
    async fn failure_floor_pads_fast_failures() {
        let mut s = AuthService::new(&AuthConfig::default(), Some("t".into())).unwrap();
        s.set_failure_floor(Duration::from_millis(150));
        let t0 = Instant::now();
        let _ = password_login(&s, BREAK_GLASS_ID, "", "wrong", &meta()).await;
        assert!(t0.elapsed() >= Duration::from_millis(150));
    }

    #[tokio::test]
    async fn logout_everywhere_ends_all_sessions_of_user() {
        let s = svc(Some("tok"));
        let a = password_login(&s, BREAK_GLASS_ID, "", "tok", &meta())
            .await
            .result
            .unwrap();
        let b = password_login(&s, BREAK_GLASS_ID, "", "tok", &meta())
            .await
            .result
            .unwrap();
        assert_eq!(list_sessions(&s).len(), 2);
        let out = logout_everywhere(&s, &a, &meta());
        assert_eq!(out.audit.unwrap().count, Some(2));
        assert!(list_sessions(&s).is_empty());
        let _ = b;
    }

    #[test]
    fn error_codes_and_statuses() {
        assert_eq!(AuthError::LockedOut.http_status(), 429);
        assert_eq!(AuthError::NoRole.http_status(), 403);
        assert_eq!(AuthError::InvalidCredentials.http_status(), 401);
        let e = AuthError::ProviderUnavailable("ldap x: timed out".into());
        assert_eq!(e.code(), "provider_unavailable");
        assert!(e.to_string().contains("timed out"));
        assert!(!e.public_message().contains("timed out"));
    }
}
