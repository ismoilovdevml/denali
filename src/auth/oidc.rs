//! OpenID Connect relying party: authorization code flow with PKCE (S256).
//!
//! * Discovery from `{issuer}/.well-known/openid-configuration`; the document's `issuer` must equal
//!   the configured one; endpoints must be https (plain http only for a loopback issuer, i.e. tests).
//!   Cached 24 h; a failed refresh keeps the last good copy.
//! * JWKS cached 1 h. A token whose `kid` is not in the cache triggers one refetch (key rotation),
//!   at most every 30 s so a stream of garbage tokens cannot hammer the IdP.
//! * ID token: signature (see `jwt`), `iss`, `aud` (+ `azp` when several audiences), `exp`, `nbf`,
//!   `iat`, `nonce` (constant-time), `sub`, with 60 s clock leeway.
//! * Groups from a configurable (dotted) claim mapped to roles; optional email-domain allow-list
//!   that only trusts verified emails.

use super::AuthError;
use super::audit::clean;
use super::config::{JwsAlg, OidcConfig, Secret, resolve_secret};
use super::cookie::{FLOW_TTL_SECS, FlowState, Sealer};
use super::http::{HttpClient, form_encode, parse_query};
use super::jwt::{self, Jwk, JwkSet};
use super::roles::{Role, map_hosts, map_role};
use super::session::{Identity, ProviderKind};
use crate::audit::chain::ct_eq;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

const META_TTL: Duration = Duration::from_secs(24 * 3600);
const JWKS_TTL: Duration = Duration::from_secs(3600);
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(30);
const LEEWAY_SECS: f64 = 60.0;

#[derive(Clone, Debug, Deserialize)]
pub struct Metadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,
}

#[derive(Default)]
struct JwksCache {
    keys: Arc<Vec<Jwk>>,
    fetched: Option<Instant>,
}

pub struct OidcProvider {
    pub cfg: OidcConfig,
    secret: Option<Secret>,
    pub redirect_uri: String,
    http: HttpClient,
    loopback_issuer: bool,
    meta: Mutex<Option<(Arc<Metadata>, Instant)>>,
    jwks: Mutex<JwksCache>,
    /// Minimum gap between forced JWKS refetches (unknown `kid`).
    pub(crate) jwks_min_refresh: std::sync::atomic::AtomicU64,
}

/// Result of a successful callback.
pub struct OidcLogin {
    pub identity: Identity,
    pub role: Role,
    pub return_to: String,
}

impl OidcProvider {
    pub fn new(cfg: &OidcConfig, public_url: Option<&str>) -> anyhow::Result<Self> {
        let secret = resolve_secret(
            &format!("auth.oidc {} client_secret", cfg.id),
            &cfg.client_secret,
            &cfg.client_secret_file,
        )?;
        let redirect_uri = match (&cfg.redirect_uri, public_url) {
            (Some(r), _) => r.clone(),
            (None, Some(base)) => format!(
                "{}/auth/oidc/{}/callback",
                base.trim_end_matches('/'),
                cfg.id
            ),
            (None, None) => anyhow::bail!("auth.oidc {}: no redirect URI", cfg.id),
        };
        let http = HttpClient::new(
            cfg.ca_file.as_deref(),
            Duration::from_secs(cfg.timeout_secs.clamp(1, 60)),
        )?;
        Ok(Self {
            loopback_issuer: super::config::url_host_is_loopback(&cfg.issuer)
                && cfg.issuer.starts_with("http://"),
            cfg: cfg.clone(),
            secret,
            redirect_uri,
            http,
            meta: Mutex::new(None),
            jwks: Mutex::new(JwksCache::default()),
            jwks_min_refresh: std::sync::atomic::AtomicU64::new(JWKS_MIN_REFRESH.as_millis() as u64),
        })
    }

    fn unavailable(&self, what: &str, e: impl std::fmt::Display) -> AuthError {
        AuthError::ProviderUnavailable(format!("oidc {}: {what}: {e}", self.cfg.id))
    }

    fn check_endpoint(&self, name: &str, url: &str) -> Result<(), AuthError> {
        let ok = url.starts_with("https://")
            || (self.loopback_issuer
                && url.starts_with("http://")
                && super::config::url_host_is_loopback(url));
        if ok && url.parse::<http::Uri>().is_ok() {
            Ok(())
        } else {
            Err(self.unavailable("discovery", format!("{name} {url:?} is not an https URL")))
        }
    }

    /// Read-only status for the identity screen: issuer, discovery and key-set cache ages.
    pub async fn status(&self) -> serde_json::Value {
        let meta = self.meta.lock().await;
        let jwks = self.jwks.lock().await;
        let age = |i: Option<Instant>| i.map(|t| t.elapsed().as_secs());
        serde_json::json!({
            "issuer": self.cfg.issuer,
            "client_id": self.cfg.client_id,
            "redirect_uri": self.redirect_uri,
            "client_secret_set": self.secret.is_some(),
            "discovery_age_secs": age(meta.as_ref().map(|m| m.1)),
            "jwks_age_secs": age(jwks.fetched),
            "jwks_keys": jwks.keys.len(),
        })
    }

    /// Discovery document (cached).
    pub async fn metadata(&self) -> Result<Arc<Metadata>, AuthError> {
        let mut g = self.meta.lock().await;
        if let Some((m, at)) = &*g
            && at.elapsed() < META_TTL
        {
            return Ok(m.clone());
        }
        match self.fetch_metadata().await {
            Ok(m) => {
                let m = Arc::new(m);
                *g = Some((m.clone(), Instant::now()));
                Ok(m)
            }
            Err(e) => match &*g {
                Some((m, _)) => {
                    tracing::warn!(target: "denali::auth", provider = %self.cfg.id, error = %e, "OIDC discovery refresh failed; using the cached document");
                    Ok(m.clone())
                }
                None => Err(e),
            },
        }
    }

    async fn fetch_metadata(&self) -> Result<Metadata, AuthError> {
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.cfg.issuer.trim_end_matches('/')
        );
        let r = self
            .http
            .get(&url)
            .await
            .map_err(|e| self.unavailable("discovery", e))?;
        if !r.status.is_success() {
            return Err(self.unavailable("discovery", format!("HTTP {}", r.status)));
        }
        let m: Metadata =
            serde_json::from_slice(&r.body).map_err(|e| self.unavailable("discovery", e))?;
        if m.issuer != self.cfg.issuer {
            return Err(self.unavailable(
                "discovery",
                format!(
                    "issuer mismatch: configured {:?}, document says {:?}",
                    self.cfg.issuer, m.issuer
                ),
            ));
        }
        self.check_endpoint("authorization_endpoint", &m.authorization_endpoint)?;
        self.check_endpoint("token_endpoint", &m.token_endpoint)?;
        self.check_endpoint("jwks_uri", &m.jwks_uri)?;
        Ok(m)
    }

    /// Signing keys (cached). `force` refetches unless the last fetch was under 30 s ago.
    async fn keys(&self, force: bool) -> Result<Arc<Vec<Jwk>>, AuthError> {
        let mut g = self.jwks.lock().await;
        if let Some(at) = g.fetched {
            let age = at.elapsed();
            let min_refresh = Duration::from_millis(
                self.jwks_min_refresh
                    .load(std::sync::atomic::Ordering::Relaxed),
            );
            if (!force && age < JWKS_TTL) || (force && age < min_refresh) {
                return Ok(g.keys.clone());
            }
        }
        let meta = self.metadata().await?;
        let fetched = async {
            let r = self
                .http
                .get(&meta.jwks_uri)
                .await
                .map_err(|e| self.unavailable("jwks", e))?;
            if !r.status.is_success() {
                return Err(self.unavailable("jwks", format!("HTTP {}", r.status)));
            }
            let set: JwkSet =
                serde_json::from_slice(&r.body).map_err(|e| self.unavailable("jwks", e))?;
            Ok(set.usable())
        }
        .await;
        match fetched {
            Ok(keys) => {
                g.keys = Arc::new(keys);
                g.fetched = Some(Instant::now());
                Ok(g.keys.clone())
            }
            Err(e) if !g.keys.is_empty() => {
                tracing::warn!(target: "denali::auth", provider = %self.cfg.id, error = %e, "JWKS refresh failed; using cached keys");
                Ok(g.keys.clone())
            }
            Err(e) => Err(e),
        }
    }

    /// Build the authorization redirect. Returns `(location, sealed flow cookie value)`.
    pub async fn start(
        &self,
        sealer: &Sealer,
        return_to: &str,
        now_ms: u64,
    ) -> Result<(String, String), AuthError> {
        let meta = self.metadata().await?;
        let state = super::random_token(24);
        let nonce = super::random_token(24);
        let verifier = super::random_token(32);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut scopes: Vec<&str> = vec!["openid"];
        for s in &self.cfg.scopes {
            if !scopes.contains(&s.as_str()) {
                scopes.push(s);
            }
        }
        let params = [
            ("response_type", "code"),
            ("client_id", self.cfg.client_id.as_str()),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("scope", &scopes.join(" ")),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ];
        let q = params
            .iter()
            .map(|(k, v)| format!("{k}={}", form_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let sep = if meta.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        let location = format!("{}{sep}{q}", meta.authorization_endpoint);
        let cookie = sealer.seal(&FlowState {
            p: self.cfg.id.clone(),
            s: state,
            n: nonce,
            v: verifier,
            r: return_to.to_string(),
            e: now_ms + FLOW_TTL_SECS * 1000,
        });
        Ok((location, cookie))
    }

    /// Handle the redirect back from the IdP: check state, redeem the code, validate the ID token,
    /// map the role.
    pub async fn finish(
        &self,
        sealer: &Sealer,
        query: &str,
        flow_cookie: Option<&str>,
        now_ms: u64,
        username_out: &mut Option<String>,
    ) -> Result<OidcLogin, AuthError> {
        let q = parse_query(query);
        let param = |k: &str| q.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        if let Some(e) = param("error") {
            return Err(AuthError::IdpError(clean(e, 64)));
        }
        let flow = flow_cookie
            .and_then(|c| sealer.open(c, now_ms))
            .ok_or(AuthError::StateMismatch)?;
        let state = param("state").unwrap_or("");
        if flow.p != self.cfg.id || !ct_eq(state.as_bytes(), flow.s.as_bytes()) {
            return Err(AuthError::StateMismatch);
        }
        let code = param("code")
            .filter(|c| !c.is_empty() && c.len() <= 4096)
            .ok_or(AuthError::BadRequest("missing code"))?;
        let id_token = self.redeem(code, &flow.v).await?;
        let claims = self.verify_id_token(&id_token, &flow.n, now_ms).await?;
        let login = self.login_from_claims(&claims, username_out)?;
        Ok(OidcLogin {
            return_to: flow.r,
            ..login
        })
    }

    async fn redeem(&self, code: &str, verifier: &str) -> Result<String, AuthError> {
        let meta = self.metadata().await?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("code_verifier", verifier),
        ];
        let methods = &meta.token_endpoint_auth_methods_supported;
        let basic = match &self.secret {
            Some(s) if methods.is_empty() || methods.iter().any(|m| m == "client_secret_basic") => {
                Some((self.cfg.client_id.as_str(), s.expose()))
            }
            Some(s) => {
                form.push(("client_id", self.cfg.client_id.as_str()));
                form.push(("client_secret", s.expose()));
                None
            }
            None => {
                form.push(("client_id", self.cfg.client_id.as_str()));
                None
            }
        };
        let r = self
            .http
            .post_form(&meta.token_endpoint, &form, basic)
            .await
            .map_err(|e| self.unavailable("token endpoint", e))?;
        let body: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        if !r.status.is_success() {
            return Err(match body.get("error").and_then(|e| e.as_str()) {
                Some(e) => AuthError::IdpError(clean(e, 64)),
                None => self.unavailable("token endpoint", format!("HTTP {}", r.status)),
            });
        }
        body.get("id_token")
            .and_then(|t| t.as_str())
            .map(String::from)
            .ok_or_else(|| AuthError::TokenInvalid("token response has no id_token".into()))
    }

    /// Verify signature and claims of an ID token.
    pub async fn verify_id_token(
        &self,
        token: &str,
        expected_nonce: &str,
        now_ms: u64,
    ) -> Result<Map<String, Value>, AuthError> {
        let bad = |e: jwt::JwtError| AuthError::TokenInvalid(e.to_string());
        let allowed: Vec<JwsAlg> = self.cfg.algorithms.clone();
        let unverified = jwt::parse(token, &allowed).map_err(bad)?;
        let mut keys = self.keys(false).await?;
        if unverified.candidates(&keys).is_empty() {
            // Unknown kid: the IdP may have rotated its keys.
            keys = self.keys(true).await?;
        }
        let claims = unverified.verify(&keys).map_err(bad)?;
        self.check_claims(&claims, expected_nonce, now_ms)?;
        Ok(claims)
    }

    fn check_claims(
        &self,
        c: &Map<String, Value>,
        expected_nonce: &str,
        now_ms: u64,
    ) -> Result<(), AuthError> {
        let bad = |m: &str| Err(AuthError::TokenInvalid(m.to_string()));
        let now = now_ms as f64 / 1000.0;
        if c.get("iss").and_then(|v| v.as_str()) != Some(self.cfg.issuer.as_str()) {
            return bad("iss does not match the issuer");
        }
        let auds: Vec<&str> = match c.get("aud") {
            Some(Value::String(s)) => vec![s.as_str()],
            Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str()).collect(),
            _ => vec![],
        };
        if !auds.contains(&self.cfg.client_id.as_str()) {
            return bad("aud does not contain the client_id");
        }
        match c.get("azp").and_then(|v| v.as_str()) {
            Some(azp) if azp != self.cfg.client_id => return bad("azp is another client"),
            None if auds.len() > 1 => return bad("several audiences and no azp"),
            _ => {}
        }
        let num = |k: &str| c.get(k).and_then(|v| v.as_f64());
        match num("exp") {
            Some(exp) if now < exp + LEEWAY_SECS => {}
            Some(_) => return bad("token expired"),
            None => return bad("no exp"),
        }
        match num("iat") {
            Some(iat) if iat <= now + LEEWAY_SECS => {}
            Some(_) => return bad("iat is in the future"),
            None => return bad("no iat"),
        }
        if let Some(nbf) = num("nbf")
            && nbf > now + LEEWAY_SECS
        {
            return bad("token not yet valid (nbf)");
        }
        let nonce = c.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
        if nonce.is_empty() || !ct_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
            return bad("nonce mismatch");
        }
        match c.get("sub").and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() && s.len() <= 255 => Ok(()),
            _ => bad("missing or oversized sub"),
        }
    }

    /// Identity, email policy and role from validated claims.
    fn login_from_claims(
        &self,
        c: &Map<String, Value>,
        username_out: &mut Option<String>,
    ) -> Result<OidcLogin, AuthError> {
        let s = |k: &str| {
            c.get(k)
                .and_then(|v| v.as_str())
                .filter(|v| !v.is_empty())
                .map(|v| clean(v, 256))
        };
        let sub = s("sub").unwrap_or_default();
        let email = s("email");
        let verified = match c.get("email_verified") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(v)) => v == "true",
            _ => false,
        };
        let trusted_email = email
            .as_deref()
            .filter(|_| verified || !self.cfg.require_verified_email);
        let username = s(&self.cfg.username_claim)
            .or_else(|| email.clone())
            .unwrap_or_else(|| sub.clone());
        *username_out = Some(username.clone());
        if !self.cfg.allowed_email_domains.is_empty() {
            let domain = trusted_email
                .and_then(|e| e.rsplit_once('@'))
                .map(|(_, d)| d.to_ascii_lowercase());
            let ok = domain.is_some_and(|d| {
                self.cfg
                    .allowed_email_domains
                    .iter()
                    .any(|a| a.trim_start_matches('@').eq_ignore_ascii_case(&d))
            });
            if !ok {
                return Err(AuthError::EmailNotAllowed);
            }
        }
        let groups = claim_strings(c, &self.cfg.groups_claim);
        let role = map_role(
            &self.cfg.role_map,
            self.cfg.default_role,
            &groups,
            trusted_email,
        )
        .ok_or(AuthError::NoRole)?;
        let hosts = map_hosts(&self.cfg.role_map, role, &groups, trusted_email);
        Ok(OidcLogin {
            identity: Identity {
                subject: format!("oidc:{}:{}", self.cfg.id, sub),
                username,
                display_name: s("name"),
                email,
                provider: self.cfg.id.clone(),
                kind: ProviderKind::Oidc,
                groups,
                hosts,
            },
            role,
            return_to: "/".into(),
        })
    }
}

/// Strings at a dotted claim path: an array of strings, or one string.
fn claim_strings(c: &Map<String, Value>, path: &str) -> Vec<String> {
    let mut cur: Option<&Value> = None;
    for (i, seg) in path.split('.').enumerate() {
        cur = if i == 0 {
            c.get(seg)
        } else {
            cur.and_then(|v| v.get(seg))
        };
    }
    let take = |v: &Value| v.as_str().map(|s| clean(s, 256));
    match cur {
        Some(Value::Array(a)) => a.iter().filter_map(take).take(1000).collect(),
        Some(v @ Value::String(_)) => take(v).into_iter().collect(),
        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dotted_claims() {
        let c = json!({"groups": ["a", "b", 3], "realm_access": {"roles": ["admin"]}, "one": "x"});
        let c = c.as_object().unwrap();
        assert_eq!(claim_strings(c, "groups"), vec!["a", "b"]);
        assert_eq!(claim_strings(c, "realm_access.roles"), vec!["admin"]);
        assert_eq!(claim_strings(c, "one"), vec!["x"]);
        assert!(claim_strings(c, "missing.path").is_empty());
    }
}
