//! Bearer token verification for API traffic (`[[jwt]]`): the signature against the identity
//! provider's JWKS, then `iss`, `aud`, `exp` and `nbf`.
//!
//! A WAF in front of an API sees every request before the application does, so a forged, expired
//! or foreign token can be stopped there, and the identity the rest of Denali keys on (`jwt_sub`
//! rate limits, BOLA tracks, ATO) is then always a verified one: a client cannot invent a new
//! `sub` per request to get a fresh budget.
//!
//! Keys come from `jwks_file` (read at load) or `jwks_url` (fetched in the background, refreshed
//! every `refresh_secs`; an unknown `kid` triggers one early refetch, at most every 30 s). Until
//! the first fetch succeeds tokens cannot be checked: the request passes with a `jwt-000` note
//! instead of locking everyone out. The same algorithm allow-list as console sign-in applies
//! (RS256, ES256, EdDSA): `alg: none`, HMAC and keys embedded in the token are refused.

use crate::auth::config::JwsAlg;
use crate::auth::http::HttpClient;
use crate::auth::jwt::{self, Jwk, JwkSet};
use crate::core::{Action, Category, Finding, Location, ReqView};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

const FORCED_REFRESH_GAP_MS: u64 = 30_000;
const RETRY_AFTER_FAILURE_MS: u64 = 30_000;

/// One `[[jwt]]` policy.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JwtPolicy {
    /// Short name, shown in findings and on the Health page.
    pub name: String,
    /// Hosts it covers (exact or `*.` wildcards); empty = every host.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Path globs it covers (`/api/*`); empty = every path.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Path globs inside `paths` that need no token (`/api/auth/*`, `/api/health`).
    #[serde(default)]
    pub except_paths: Vec<String>,
    /// Expected `iss`, exactly.
    pub issuer: String,
    /// Accepted `aud` values; the token must name at least one. Empty = not checked.
    #[serde(default)]
    pub audience: Vec<String>,
    /// JWKS endpoint (https; plain http only on loopback).
    #[serde(default)]
    pub jwks_url: Option<String>,
    /// JWKS document on disk, for air-gapped sites (read at start and on reload).
    #[serde(default)]
    pub jwks_file: Option<String>,
    /// CA bundle for `jwks_url` (an internal identity provider).
    #[serde(default)]
    pub ca_file: Option<String>,
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<JwsAlg>,
    /// A request without a token is a finding (`jwt-001`). Off: only tokens that are present are
    /// checked (an API that also serves anonymous calls).
    #[serde(default = "yes")]
    pub required: bool,
    /// `log` (default) or `block`.
    #[serde(default = "default_action")]
    pub action: Action,
    /// Clock skew allowed on `exp` / `nbf`.
    #[serde(default = "default_leeway")]
    pub leeway_secs: u64,
    #[serde(default = "default_refresh")]
    pub refresh_secs: u64,
    /// Where the token is: `authorization` (a `Bearer` token, default), `header:<name>` or
    /// `cookie:<name>`.
    #[serde(default = "default_source")]
    pub token: String,
}

fn default_algorithms() -> Vec<JwsAlg> {
    vec![JwsAlg::RS256, JwsAlg::ES256, JwsAlg::EdDSA]
}
fn yes() -> bool {
    true
}
fn default_action() -> Action {
    Action::Log
}
fn default_leeway() -> u64 {
    60
}
fn default_refresh() -> u64 {
    3600
}
fn default_source() -> String {
    "authorization".into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokenSource {
    Bearer,
    Header(String),
    Cookie(String),
}

#[derive(Default)]
struct Counters {
    valid: AtomicU64,
    missing: AtomicU64,
    invalid: AtomicU64,
    claims: AtomicU64,
    unchecked: AtomicU64,
}

struct Policy {
    cfg: JwtPolicy,
    source: TokenSource,
    paths: Vec<regex::Regex>,
    except: Vec<regex::Regex>,
    keys: ArcSwap<Vec<Jwk>>,
    fetched_ms: AtomicU64,
    attempt_ms: AtomicU64,
    forced_ms: AtomicU64,
    refreshing: AtomicBool,
    last_error: std::sync::Mutex<Option<String>>,
    http: Option<Arc<HttpClient>>,
    n: Counters,
}

/// All `[[jwt]]` policies, compiled.
#[derive(Default)]
pub struct JwtGate {
    policies: Vec<Arc<Policy>>,
}

/// Verified claims of the request's token.
pub type Claims = Map<String, Value>;

fn glob(g: &str, field: &str) -> anyhow::Result<regex::Regex> {
    regex::Regex::new(&format!("^{}$", regex::escape(g).replace(r"\*", ".*")))
        .map_err(|e| anyhow::anyhow!("{field} {g:?}: {e}"))
}

fn loopback(url: &str) -> bool {
    url.parse::<http::Uri>().ok().and_then(|u| {
        u.host().map(|h| {
            let h = h.trim_start_matches('[').trim_end_matches(']');
            h == "localhost"
                || h.parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        })
    }) == Some(true)
}

impl JwtGate {
    pub fn compile(policies: &[JwtPolicy]) -> anyhow::Result<Self> {
        let mut out = Vec::new();
        for (i, p) in policies.iter().enumerate() {
            let at = format!("jwt[{i}] {:?}", p.name);
            if p.name.is_empty() {
                anyhow::bail!("jwt[{i}]: name is empty");
            }
            if policies[..i].iter().any(|q| q.name == p.name) {
                anyhow::bail!("{at}: name used twice");
            }
            if p.issuer.is_empty() {
                anyhow::bail!("{at}: issuer is empty");
            }
            if p.algorithms.is_empty() {
                anyhow::bail!("{at}: algorithms is empty");
            }
            if !matches!(p.action, Action::Log | Action::Block) {
                anyhow::bail!("{at}: action is log or block");
            }
            let source = match p.token.split_once(':') {
                None if p.token == "authorization" => TokenSource::Bearer,
                Some(("header", n)) if !n.is_empty() => TokenSource::Header(n.to_ascii_lowercase()),
                Some(("cookie", n)) if !n.is_empty() => TokenSource::Cookie(n.to_string()),
                _ => anyhow::bail!("{at}: token is authorization, header:<name> or cookie:<name>"),
            };
            let mut keys = Vec::new();
            match (&p.jwks_url, &p.jwks_file) {
                (Some(_), Some(_)) | (None, None) => {
                    anyhow::bail!("{at}: set one of jwks_url and jwks_file")
                }
                (Some(u), None) => {
                    if !u.starts_with("https://") && !(u.starts_with("http://") && loopback(u)) {
                        anyhow::bail!("{at}: jwks_url must be https (http only on loopback)");
                    }
                }
                (None, Some(f)) => {
                    let raw = std::fs::read(f)
                        .map_err(|e| anyhow::anyhow!("{at}: jwks_file {f}: {e}"))?;
                    let set: JwkSet = serde_json::from_slice(&raw)
                        .map_err(|e| anyhow::anyhow!("{at}: jwks_file {f}: {e}"))?;
                    keys = set.usable();
                    if keys.is_empty() {
                        anyhow::bail!("{at}: jwks_file {f} has no signing key");
                    }
                }
            }
            let http = match &p.jwks_url {
                Some(_) => Some(Arc::new(HttpClient::new(
                    p.ca_file.as_deref(),
                    Duration::from_secs(10),
                )?)),
                None => None,
            };
            let globs = |list: &[String], field: &str| {
                list.iter()
                    .map(|g| glob(g, &format!("{at}: {field}")))
                    .collect::<anyhow::Result<Vec<_>>>()
            };
            let from_file = !keys.is_empty();
            out.push(Arc::new(Policy {
                source,
                paths: globs(&p.paths, "paths")?,
                except: globs(&p.except_paths, "except_paths")?,
                keys: ArcSwap::from_pointee(keys),
                fetched_ms: AtomicU64::new(if from_file { crate::core::now_ms() } else { 0 }),
                attempt_ms: AtomicU64::new(0),
                forced_ms: AtomicU64::new(0),
                refreshing: AtomicBool::new(false),
                last_error: std::sync::Mutex::new(None),
                http,
                n: Counters::default(),
                cfg: p.clone(),
            }));
        }
        Ok(Self { policies: out })
    }

    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }

    /// Fetch every `jwks_url` now (at start, so the first requests can already be checked).
    pub async fn prime(&self) {
        for p in &self.policies {
            if p.http.is_some() {
                p.clone().fetch().await;
            }
        }
    }

    /// Check the token of a request covered by a policy. Returns a finding with the action to
    /// force when the token is missing or bad, and the verified claims when it is good.
    pub fn check(
        &self,
        req: &ReqView,
        path: &str,
        host: &str,
        now_ms: u64,
    ) -> (Option<(Finding, Action)>, Option<Claims>) {
        let host = crate::net::host::normalized_host(host);
        let Some(p) = self.policies.iter().find(|p| p.covers(&host, path)) else {
            return (None, None);
        };
        p.check(req, now_ms)
    }

    /// Per-policy state for the Health page.
    pub fn status(&self, now_ms: u64) -> Value {
        Value::Array(
            self.policies
                .iter()
                .map(|p| {
                    let fetched = p.fetched_ms.load(Relaxed);
                    json!({
                        "name": p.cfg.name,
                        "issuer": p.cfg.issuer,
                        "hosts": p.cfg.hosts,
                        "paths": p.cfg.paths,
                        "action": p.cfg.action.as_str(),
                        "required": p.cfg.required,
                        "source": if p.cfg.jwks_file.is_some() { "file" } else { "url" },
                        "keys": p.keys.load().len(),
                        "keys_age_secs": (fetched > 0).then(|| now_ms.saturating_sub(fetched) / 1000),
                        "error": p.last_error.lock().ok().and_then(|e| e.clone()),
                        "valid": p.n.valid.load(Relaxed),
                        "missing": p.n.missing.load(Relaxed),
                        "invalid": p.n.invalid.load(Relaxed),
                        "bad_claims": p.n.claims.load(Relaxed),
                        "unchecked": p.n.unchecked.load(Relaxed),
                    })
                })
                .collect(),
        )
    }
}

fn finding(rule: &str, policy: &str, evidence: String, message: String, block: bool) -> Finding {
    Finding {
        rule_id: rule.into(),
        category: Category::Protocol,
        score: if block {
            crate::detect::rules::CRITICAL
        } else {
            0
        },
        location: Location::Header("authorization".into()),
        evidence: crate::core::truncate(&evidence, 120),
        message: format!("[jwt {policy}] {message}"),
    }
}

impl Policy {
    fn covers(&self, host: &str, path: &str) -> bool {
        (self.cfg.hosts.is_empty()
            || self
                .cfg
                .hosts
                .iter()
                .any(|h| crate::config::host_matches(h, host)))
            && (self.paths.is_empty() || self.paths.iter().any(|r| r.is_match(path)))
            && !self.except.iter().any(|r| r.is_match(path))
    }

    fn token<'r>(&self, req: &ReqView<'r>) -> Option<&'r str> {
        match &self.source {
            TokenSource::Bearer => {
                let v = req.header("authorization")?.trim();
                let (scheme, tok) = v.split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then(|| tok.trim())
            }
            TokenSource::Header(n) => req.header(n).map(str::trim),
            TokenSource::Cookie(n) => req
                .headers
                .get_all(http::header::COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|c| c.split(';'))
                .find_map(|kv| {
                    kv.trim()
                        .split_once('=')
                        .filter(|(k, _)| k.trim() == n)
                        .map(|(_, v)| v.trim())
                }),
        }
        .filter(|t| !t.is_empty())
    }

    fn check(
        self: &Arc<Self>,
        req: &ReqView,
        now_ms: u64,
    ) -> (Option<(Finding, Action)>, Option<Claims>) {
        let block = self.cfg.action == Action::Block;
        let name = &self.cfg.name;
        let bad = |rule: &str, ev: String, msg: String| {
            Some((finding(rule, name, ev, msg, block), self.cfg.action))
        };
        self.maybe_refresh(now_ms, false);
        let Some(token) = self.token(req) else {
            if !self.cfg.required {
                return (None, None);
            }
            self.n.missing.fetch_add(1, Relaxed);
            return (
                bad(
                    "jwt-001",
                    req.path.to_string(),
                    "no token on a path that requires one".into(),
                ),
                None,
            );
        };
        let unverified = match jwt::parse(token, &self.cfg.algorithms) {
            Ok(u) => u,
            Err(e) => {
                self.n.invalid.fetch_add(1, Relaxed);
                return (
                    bad("jwt-002", token_head(token), format!("token refused: {e}")),
                    None,
                );
            }
        };
        let keys = self.keys.load_full();
        if keys.is_empty() {
            self.n.unchecked.fetch_add(1, Relaxed);
            let f = finding(
                "jwt-000",
                name,
                self.cfg.jwks_url.clone().unwrap_or_default(),
                "signing keys not loaded yet; token not checked".into(),
                false,
            );
            return (Some((f, Action::Log)), None);
        }
        if unverified.candidates(&keys).is_empty() {
            // A key the IdP rotated in since the last fetch.
            self.maybe_refresh(now_ms, true);
        }
        let claims = match unverified.verify(&keys) {
            Ok(c) => c,
            Err(e) => {
                self.n.invalid.fetch_add(1, Relaxed);
                return (
                    bad("jwt-002", token_head(token), format!("token refused: {e}")),
                    None,
                );
            }
        };
        if let Err(why) = self.claims_ok(&claims, now_ms) {
            self.n.claims.fetch_add(1, Relaxed);
            let sub = claims
                .get("sub")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            return (bad("jwt-003", format!("sub={sub}"), why), None);
        }
        self.n.valid.fetch_add(1, Relaxed);
        (None, Some(claims))
    }

    fn claims_ok(&self, c: &Claims, now_ms: u64) -> Result<(), String> {
        let now = now_ms as f64 / 1000.0;
        let leeway = self.cfg.leeway_secs as f64;
        if c.get("iss").and_then(|v| v.as_str()) != Some(self.cfg.issuer.as_str()) {
            return Err(format!(
                "issuer {:?} is not {:?}",
                c.get("iss").and_then(|v| v.as_str()).unwrap_or(""),
                self.cfg.issuer
            ));
        }
        if !self.cfg.audience.is_empty() {
            let auds: Vec<&str> = match c.get("aud") {
                Some(Value::String(s)) => vec![s.as_str()],
                Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str()).collect(),
                _ => vec![],
            };
            if !auds
                .iter()
                .any(|a| self.cfg.audience.iter().any(|x| x == a))
            {
                return Err(format!("audience {auds:?} is not accepted here"));
            }
        }
        let num = |k: &str| c.get(k).and_then(|v| v.as_f64());
        match num("exp") {
            Some(exp) if now < exp + leeway => {}
            Some(_) => return Err("token expired".into()),
            None => return Err("token has no exp".into()),
        }
        if let Some(nbf) = num("nbf")
            && nbf > now + leeway
        {
            return Err("token not valid yet (nbf)".into());
        }
        Ok(())
    }

    /// Start a background JWKS fetch when the keys are due (or `force`d by an unknown `kid`).
    fn maybe_refresh(self: &Arc<Self>, now_ms: u64, force: bool) {
        if self.http.is_none() || self.refreshing.load(Relaxed) {
            return;
        }
        let fetched = self.fetched_ms.load(Relaxed);
        let due = if force {
            now_ms >= self.forced_ms.load(Relaxed) + FORCED_REFRESH_GAP_MS
        } else {
            now_ms >= fetched + self.cfg.refresh_secs.max(60) * 1000
        };
        // After a failed fetch: retry soon while no key was ever loaded, else every 30 s.
        let retry_gap = if fetched == 0 {
            5_000
        } else {
            RETRY_AFTER_FAILURE_MS
        };
        if !due || now_ms < self.attempt_ms.load(Relaxed) + retry_gap {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self
            .refreshing
            .compare_exchange(false, true, Relaxed, Relaxed)
            .is_err()
        {
            return;
        }
        if force {
            self.forced_ms.store(now_ms, Relaxed);
        }
        let me = self.clone();
        rt.spawn(async move { me.fetch().await });
    }

    async fn fetch(self: Arc<Self>) {
        self.refreshing.store(true, Relaxed);
        self.attempt_ms.store(crate::core::now_ms(), Relaxed);
        let (Some(http), Some(url)) = (&self.http, &self.cfg.jwks_url) else {
            self.refreshing.store(false, Relaxed);
            return;
        };
        let got = async {
            let r = http.get(url).await.map_err(|e| e.to_string())?;
            if !r.status.is_success() {
                return Err(format!("HTTP {}", r.status));
            }
            let set: JwkSet = serde_json::from_slice(&r.body).map_err(|e| e.to_string())?;
            let keys = set.usable();
            if keys.is_empty() {
                return Err("no signing key in the JWKS".into());
            }
            Ok(keys)
        }
        .await;
        match got {
            Ok(keys) => {
                self.keys.store(Arc::new(keys));
                self.fetched_ms.store(crate::core::now_ms(), Relaxed);
                if let Ok(mut e) = self.last_error.lock() {
                    *e = None;
                }
            }
            Err(e) => {
                tracing::warn!(target: "denali::jwt", policy = %self.cfg.name, error = %e, "JWKS fetch failed; keeping the last keys");
                if let Ok(mut le) = self.last_error.lock() {
                    *le = Some(e);
                }
            }
        }
        self.refreshing.store(false, Relaxed);
    }
}

/// The header part of a token as evidence: never the signature, never claims.
fn token_head(token: &str) -> String {
    token
        .split('.')
        .next()
        .unwrap_or("")
        .chars()
        .take(80)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::jwt::testkeys::TestKey;

    struct Tmp(std::path::PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn policy(jwks: &str, extra: &str) -> (JwtGate, Tmp) {
        let f = std::env::temp_dir().join(format!(
            "denali-jwks-{}-{}.json",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&f, jwks).unwrap();
        let dir = Tmp(f.clone());
        let toml = format!(
            "name = \"api\"\nissuer = \"https://sso.bank.test\"\naudience = [\"mobile\"]\npaths = [\"/api/*\"]\nexcept_paths = [\"/api/auth/*\"]\njwks_file = {:?}\naction = \"block\"\n{extra}",
            f.display().to_string()
        );
        let p: JwtPolicy = toml::from_str(&toml).unwrap();
        (JwtGate::compile(&[p]).unwrap(), dir)
    }

    fn rule(g: &JwtGate, path: &str, auth: Option<&str>) -> Option<String> {
        let mut h = http::HeaderMap::new();
        if let Some(a) = auth {
            h.insert("authorization", a.parse().unwrap());
        }
        let m = http::Method::GET;
        let u: http::Uri = path.parse().unwrap();
        let req = ReqView {
            client_ip: "203.0.113.7".parse().unwrap(),
            method: &m,
            uri: &u,
            path,
            query: "",
            headers: &h,
            body: b"",
            body_truncated: false,
            tls: None,
        };
        let (f, claims) = g.check(&req, path, "api.bank.test", crate::core::now_ms());
        match f {
            Some((f, a)) => {
                assert_eq!(a, Action::Block);
                assert!(claims.is_none());
                Some(f.rule_id)
            }
            None => None,
        }
    }

    #[test]
    fn tokens_are_checked_against_the_jwks() {
        let key = TestKey::es256("k1");
        let other = TestKey::es256("k1");
        let jwks = json!({ "keys": [key.jwk] }).to_string();
        let (g, _dir) = policy(&jwks, "");
        let now = (crate::core::now_ms() / 1000) as i64;
        let claims = |iss: &str, aud: &str, exp: i64| json!({ "iss": iss, "aud": aud, "sub": "client-42", "exp": exp, "iat": now });
        let good = key.sign(&claims("https://sso.bank.test", "mobile", now + 300));
        assert_eq!(
            rule(&g, "/api/accounts/1", Some(&format!("Bearer {good}"))),
            None
        );
        // Outside the policy, or an excepted path: nothing is required.
        assert_eq!(rule(&g, "/public", None), None);
        assert_eq!(rule(&g, "/api/auth/login", None), None);
        assert_eq!(
            rule(&g, "/api/accounts/1", None).as_deref(),
            Some("jwt-001")
        );
        assert_eq!(
            rule(&g, "/api/accounts/1", Some("Basic YTpi")).as_deref(),
            Some("jwt-001")
        );
        // Signed by someone else, tampered, alg none.
        let forged = other.sign(&claims("https://sso.bank.test", "mobile", now + 300));
        assert_eq!(
            rule(&g, "/api/a", Some(&format!("Bearer {forged}"))).as_deref(),
            Some("jwt-002")
        );
        let mut parts: Vec<String> = good.split('.').map(String::from).collect();
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        parts[1] = b64.encode(
            claims("https://sso.bank.test", "mobile", now + 300)
                .to_string()
                .replace("client-42", "client-43"),
        );
        assert_eq!(
            rule(&g, "/api/a", Some(&format!("Bearer {}", parts.join(".")))).as_deref(),
            Some("jwt-002")
        );
        let none = format!(
            "{}.{}.",
            b64.encode(r#"{"alg":"none"}"#),
            b64.encode(claims("https://sso.bank.test", "mobile", now + 300).to_string())
        );
        assert_eq!(
            rule(&g, "/api/a", Some(&format!("Bearer {none}"))).as_deref(),
            Some("jwt-002")
        );
        // Good signature, wrong claims.
        for t in [
            key.sign(&claims("https://evil.test", "mobile", now + 300)),
            key.sign(&claims("https://sso.bank.test", "web", now + 300)),
            key.sign(&claims("https://sso.bank.test", "mobile", now - 600)),
        ] {
            assert_eq!(
                rule(&g, "/api/a", Some(&format!("Bearer {t}"))).as_deref(),
                Some("jwt-003")
            );
        }
        let s = g.status(crate::core::now_ms());
        assert_eq!(s[0]["valid"], 1);
        assert_eq!(s[0]["missing"], 2);
        assert_eq!(s[0]["invalid"], 3);
        assert_eq!(s[0]["bad_claims"], 3);
    }

    #[test]
    fn optional_tokens_and_config_errors() {
        let key = TestKey::es256("k1");
        let jwks = json!({ "keys": [key.jwk] }).to_string();
        let (g, _dir) = policy(&jwks, "required = false\n");
        assert_eq!(rule(&g, "/api/a", None), None);
        assert_eq!(
            rule(&g, "/api/a", Some("Bearer x.y.z")).as_deref(),
            Some("jwt-002")
        );
        let bad = |extra: &str| {
            let p: JwtPolicy =
                toml::from_str(&format!("name = \"x\"\nissuer = \"https://i\"\n{extra}")).unwrap();
            JwtGate::compile(&[p]).is_err()
        };
        assert!(bad(""));
        assert!(bad("jwks_url = \"http://sso.example.com/certs\""));
        assert!(!bad("jwks_url = \"http://127.0.0.1:9/certs\""));
        assert!(bad("jwks_url = \"https://a/c\"\naction = \"challenge\""));
        assert!(bad("jwks_url = \"https://a/c\"\ntoken = \"query:t\""));
        assert!(bad("jwks_url = \"https://a/c\"\nalgorithms = []"));
    }
}
