//! LDAP / FreeIPA / Active Directory password sign-in over LDAPS or StartTLS (pure-Rust `ldap3` + rustls).
//!
//! Flow per server, in `urls` order:
//! 1. connect (LDAPS, or StartTLS on `ldap://`), bounded by `connect_timeout_secs`;
//! 2. bind as the service account (or stay anonymous) and find exactly one entry with
//!    `user_filter` (`{username}` escaped per RFC 4515);
//! 3. bind as that DN with the user's password;
//! 4. read groups (`memberOf`, AD in-chain rule, or a group search), as the service account.
//!
//! Connection problems in steps 1-2 move on to the next server. Once the user's password has been
//! sent, the answer is final: no retry on another server (no doubled lockout counters).
//! An empty password is refused before any network traffic: LDAP treats a bind with a DN and
//! an empty password as an anonymous bind that "succeeds" (RFC 4513 5.1.2).

use super::AuthError;
use super::audit::clean;
use super::config::{GroupMode, LdapConfig, LdapEffective, Secret, resolve_secret};
use super::roles::{Role, map_hosts, map_role};
use super::session::{Identity, ProviderKind};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, ldap_escape};
use std::sync::Arc;
use std::time::{Duration, Instant};

const RC_INVALID_CREDENTIALS: u32 = 49;
const MAX_GROUPS: usize = 1000;
/// AD LDAP_MATCHING_RULE_IN_CHAIN: transitive group membership.
pub const AD_IN_CHAIN: &str = "1.2.840.113556.1.4.1941";

pub struct LdapProvider {
    pub cfg: LdapConfig,
    eff: LdapEffective,
    bind_pw: Option<Secret>,
    tls: Arc<rustls::ClientConfig>,
}

pub struct LdapLogin {
    pub identity: Identity,
    pub role: Role,
}

/// Outcome of a connectivity check for one server (`Test connection` in the console).
#[derive(Clone, Debug, serde::Serialize)]
pub struct ServerCheck {
    pub url: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub detail: String,
}

enum Step {
    /// Try the next server.
    Retry(String),
    Final(AuthError),
}

impl LdapProvider {
    pub fn new(cfg: &LdapConfig) -> anyhow::Result<Self> {
        let bind_pw = resolve_secret(
            &format!("auth.ldap {} bind_password", cfg.id),
            &cfg.bind_password,
            &cfg.bind_password_file,
        )?;
        Ok(Self {
            eff: cfg.effective(),
            cfg: cfg.clone(),
            bind_pw,
            tls: Arc::new(super::http::tls_config(cfg.ca_file.as_deref())?),
        })
    }

    /// Read-only status for the identity screen (no bind password).
    pub fn status(&self) -> serde_json::Value {
        serde_json::json!({
            "urls": self.cfg.urls,
            "starttls": self.cfg.starttls,
            "base_dn": self.cfg.base_dn,
            "user_base_dn": self.eff.user_base_dn,
            "user_filter": self.eff.user_filter,
            "group_mode": self.eff.group_mode,
            "bind_dn": self.cfg.bind_dn,
            "bind_password_set": self.bind_pw.is_some(),
            "ca_file": self.cfg.ca_file,
        })
    }

    fn op_timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.timeout_secs.clamp(1, 120))
    }

    async fn connect(&self, url: &str) -> Result<Ldap, String> {
        let ct = Duration::from_secs(self.cfg.connect_timeout_secs.clamp(1, 60));
        let plain = url.to_ascii_lowercase().starts_with("ldap://");
        let settings = LdapConnSettings::new()
            .set_conn_timeout(ct)
            .set_config(self.tls.clone())
            .set_starttls(plain && self.cfg.starttls);
        // Outer bound covers TCP, TLS and StartTLS together.
        match tokio::time::timeout(ct * 2, LdapConnAsync::with_settings(settings, url)).await {
            Ok(Ok((conn, ldap))) => {
                ldap3::drive!(conn);
                Ok(ldap)
            }
            Ok(Err(e)) => Err(format!("{url}: {e}")),
            Err(_) => Err(format!("{url}: connect timed out")),
        }
    }

    /// Bind; `Ok(rc)` on a protocol answer, `Err` on transport failure or timeout.
    async fn bind(&self, ldap: &mut Ldap, dn: &str, pw: &str) -> Result<u32, String> {
        let t = self.op_timeout();
        match tokio::time::timeout(t, ldap.with_timeout(t).simple_bind(dn, pw)).await {
            Ok(Ok(r)) => Ok(r.rc),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("bind timed out".into()),
        }
    }

    async fn search(
        &self,
        ldap: &mut Ldap,
        base: &str,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<SearchEntry>, String> {
        let t = self.op_timeout();
        let fut = ldap
            .with_timeout(t)
            .search(base, Scope::Subtree, filter, attrs.to_vec());
        match tokio::time::timeout(t, fut).await {
            Ok(Ok(res)) => match res.success() {
                Ok((entries, _)) => Ok(entries.into_iter().map(SearchEntry::construct).collect()),
                // noSuchObject: the base does not exist, i.e. nothing found.
                Err(ldap3::LdapError::LdapResult { result }) if result.rc == 32 => Ok(vec![]),
                Err(e) => Err(e.to_string()),
            },
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("search timed out".into()),
        }
    }

    async fn service_bind(&self, ldap: &mut Ldap) -> Result<(), Step> {
        let Some(dn) = &self.cfg.bind_dn else {
            return Ok(());
        };
        let pw = self.bind_pw.as_ref().map(|s| s.expose()).unwrap_or("");
        if pw.is_empty() {
            return Err(Step::Final(AuthError::ProviderUnavailable(format!(
                "ldap {}: bind_dn set without a password",
                self.cfg.id
            ))));
        }
        match self.bind(ldap, dn, pw).await {
            Ok(0) => Ok(()),
            Ok(rc) => Err(Step::Final(AuthError::ProviderUnavailable(format!(
                "ldap {}: service account bind refused (rc={rc})",
                self.cfg.id
            )))),
            Err(e) => Err(Step::Retry(e)),
        }
    }

    /// Check a username and password; on success return the identity and mapped role.
    pub async fn login(&self, username: &str, password: &str) -> Result<LdapLogin, AuthError> {
        if username.is_empty()
            || username.len() > 256
            || username.chars().any(|c| c.is_control())
            || password.is_empty()
            || password.len() > 1024
        {
            return Err(AuthError::InvalidCredentials);
        }
        let mut errors = Vec::new();
        for url in &self.cfg.urls {
            let mut ldap = match self.connect(url).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!(target: "denali::auth", provider = %self.cfg.id, error = %e, "LDAP server unreachable, trying the next one");
                    errors.push(e);
                    continue;
                }
            };
            let r = self.login_on(&mut ldap, username, password).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), ldap.unbind()).await;
            match r {
                Ok(l) => return Ok(l),
                Err(Step::Final(e)) => return Err(e),
                Err(Step::Retry(e)) => {
                    tracing::warn!(target: "denali::auth", provider = %self.cfg.id, %url, error = %e, "LDAP server failed, trying the next one");
                    errors.push(format!("{url}: {e}"));
                }
            }
        }
        Err(AuthError::ProviderUnavailable(format!(
            "ldap {}: no server answered: {}",
            self.cfg.id,
            errors.join("; ")
        )))
    }

    async fn login_on(
        &self,
        ldap: &mut Ldap,
        username: &str,
        password: &str,
    ) -> Result<LdapLogin, Step> {
        let eff = &self.eff;
        self.service_bind(ldap).await?;
        let filter = eff
            .user_filter
            .replace("{username}", &ldap_escape(username));
        let mut attrs = vec![
            eff.display_name_attr.as_str(),
            eff.email_attr.as_str(),
            "uid",
            "sAMAccountName",
        ];
        if eff.group_mode == GroupMode::MemberOf {
            attrs.push(eff.group_attr.as_str());
        }
        let found = self
            .search(ldap, &eff.user_base_dn, &filter, &attrs)
            .await
            .map_err(Step::Retry)?;
        let user = match <[SearchEntry; 1]>::try_from(found) {
            Ok([u]) => u,
            Err(v) => {
                if v.len() > 1 {
                    tracing::warn!(target: "denali::auth", provider = %self.cfg.id, matches = v.len(), "user_filter matched several entries; refusing");
                }
                return Err(Step::Final(AuthError::InvalidCredentials));
            }
        };
        match self.bind(ldap, &user.dn, password).await {
            Ok(0) => {}
            Ok(RC_INVALID_CREDENTIALS) => return Err(Step::Final(AuthError::InvalidCredentials)),
            Ok(rc) => {
                // e.g. 53 unwillingToPerform (locked / disabled / password expired on some servers).
                tracing::info!(target: "denali::auth", provider = %self.cfg.id, rc, "LDAP user bind refused");
                return Err(Step::Final(AuthError::InvalidCredentials));
            }
            Err(e) => {
                return Err(Step::Final(AuthError::ProviderUnavailable(format!(
                    "ldap {}: user bind: {e}",
                    self.cfg.id
                ))));
            }
        }
        // Group lookups run as the service account when there is one (directory ACLs often
        // hide group membership from ordinary users).
        let unavailable = |e: String| {
            AuthError::ProviderUnavailable(format!("ldap {}: groups: {e}", self.cfg.id))
        };
        if self.cfg.bind_dn.is_some() {
            match self.service_bind(ldap).await {
                Ok(()) => {}
                Err(Step::Final(e)) => return Err(Step::Final(e)),
                Err(Step::Retry(e)) => return Err(Step::Final(unavailable(e))),
            }
        }
        let mut groups: Vec<String> = match eff.group_mode {
            GroupMode::MemberOf => attr_values(&user, &eff.group_attr),
            GroupMode::AdRecursive => {
                let f = format!("(member:{AD_IN_CHAIN}:={})", ldap_escape(user.dn.as_str()));
                self.search(ldap, &eff.group_base_dn, &f, &["cn"])
                    .await
                    .map_err(|e| Step::Final(unavailable(e)))?
                    .into_iter()
                    .map(|e| e.dn)
                    .collect()
            }
            GroupMode::GroupSearch => {
                let f = eff
                    .group_filter
                    .replace("{dn}", &ldap_escape(user.dn.as_str()))
                    .replace("{username}", &ldap_escape(username));
                self.search(ldap, &eff.group_base_dn, &f, &["cn"])
                    .await
                    .map_err(|e| Step::Final(unavailable(e)))?
                    .into_iter()
                    .map(|e| e.dn)
                    .collect()
            }
        };
        groups.truncate(MAX_GROUPS);
        let groups: Vec<String> = groups.iter().map(|g| clean(g, 512)).collect();
        let email = attr_values(&user, &eff.email_attr).into_iter().next();
        let canonical = attr_values(&user, "uid")
            .into_iter()
            .chain(attr_values(&user, "sAMAccountName"))
            .next()
            .unwrap_or_else(|| username.to_string());
        let role = map_role(
            &self.cfg.role_map,
            self.cfg.default_role,
            &groups,
            email.as_deref(),
        )
        .ok_or(Step::Final(AuthError::NoRole))?;
        let hosts = map_hosts(&self.cfg.role_map, role, &groups, email.as_deref());
        Ok(LdapLogin {
            identity: Identity {
                subject: format!("ldap:{}:{}", self.cfg.id, user.dn.to_ascii_lowercase()),
                username: clean(&canonical, 256),
                display_name: attr_values(&user, &eff.display_name_attr)
                    .into_iter()
                    .next()
                    .map(|d| clean(&d, 256)),
                email: email.map(|e| clean(&e, 256)),
                provider: self.cfg.id.clone(),
                kind: ProviderKind::Ldap,
                groups,
                hosts,
            },
            role,
        })
    }

    /// Connect to every server and bind as the service account; report latency per server.
    pub async fn test_connection(&self) -> Vec<ServerCheck> {
        let mut out = Vec::new();
        for url in &self.cfg.urls {
            let t0 = Instant::now();
            let res = async {
                let mut ldap = self.connect(url).await?;
                let r = match self.service_bind(&mut ldap).await {
                    Ok(()) if self.cfg.bind_dn.is_some() => {
                        Ok("bound as the service account".to_string())
                    }
                    Ok(()) => Ok("connected (anonymous)".to_string()),
                    Err(Step::Retry(e)) => Err(e),
                    Err(Step::Final(e)) => Err(e.to_string()),
                };
                let _ = tokio::time::timeout(Duration::from_secs(2), ldap.unbind()).await;
                r
            }
            .await;
            out.push(ServerCheck {
                url: url.clone(),
                ok: res.is_ok(),
                latency_ms: t0.elapsed().as_millis() as u64,
                detail: res.unwrap_or_else(|e| e),
            });
        }
        out
    }
}

/// Attribute values, attribute name compared case-insensitively.
fn attr_values(e: &SearchEntry, name: &str) -> Vec<String> {
    e.attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}
