//! `[auth]` configuration: sessions, OIDC providers, LDAP providers.
//!
//! Secrets (`client_secret`, `bind_password`) are write-only: they deserialize, but never
//! serialize (so `/api/config` and any config dump never contain them) and their `Debug` output
//! is redacted (so they never reach a log line). Prefer the `*_file` variants.

use super::roles::{Role, RoleMapEntry};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// A secret string. Deserializes from a plain TOML string; never serialized, never printed.
#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_empty() {
            "Secret(<empty>)"
        } else {
            "Secret(<redacted>)"
        })
    }
}

/// Read a secret from `inline` or `file` (file wins; trailing whitespace trimmed).
pub fn resolve_secret(
    what: &str,
    inline: &Option<Secret>,
    file: &Option<String>,
) -> anyhow::Result<Option<Secret>> {
    let s = match file {
        Some(p) => Some(Secret(
            std::fs::read_to_string(p)
                .map_err(|e| anyhow::anyhow!("{what}_file {p}: {e}"))?
                .trim_end()
                .to_string(),
        )),
        None => inline.clone(),
    };
    Ok(s.filter(|s| !s.is_empty()))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// Base URL of the admin console as browsers reach it, e.g. `https://waf-admin.example.com`.
    /// Needed for OIDC (the redirect URI is `{public_url}/auth/oidc/{id}/callback`).
    pub public_url: Option<String>,
    /// Absolute session lifetime.
    pub session_ttl_secs: u64,
    /// Sign out after this long without a request.
    pub session_idle_secs: u64,
    /// Upper bound on live sessions (all users).
    pub max_sessions: usize,
    /// Per user; the oldest session of that user is dropped when exceeded.
    pub max_sessions_per_user: usize,
    /// Keep the `admin.token` login as a break-glass `admin` account.
    pub break_glass: bool,
    /// Failed password logins per client IP before a lockout window.
    pub max_failures_per_ip: u32,
    /// Failed password logins per username (any IP) before a lockout window.
    pub max_failures_per_user: u32,
    /// Lockout window.
    pub lockout_secs: u64,
    #[serde(deserialize_with = "one_or_many")]
    pub oidc: Vec<OidcConfig>,
    #[serde(deserialize_with = "one_or_many")]
    pub ldap: Vec<LdapConfig>,
    /// Personal API access tokens (`[auth.api_tokens]`).
    pub api_tokens: super::tokens::TokensConfig,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            public_url: None,
            session_ttl_secs: 8 * 3600,
            session_idle_secs: 3600,
            max_sessions: 1000,
            max_sessions_per_user: 10,
            break_glass: true,
            max_failures_per_ip: 10,
            max_failures_per_user: 5,
            lockout_secs: 300,
            oidc: vec![],
            ldap: vec![],
            api_tokens: Default::default(),
        }
    }
}

/// Accept both `[auth.oidc]` (one table) and `[[auth.oidc]]` (array of tables).
fn one_or_many<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        Many(Vec<T>),
        One(T),
    }
    Ok(match OneOrMany::<T>::deserialize(d)? {
        OneOrMany::Many(v) => v,
        OneOrMany::One(x) => vec![x],
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JwsAlg {
    RS256,
    ES256,
    EdDSA,
}

impl JwsAlg {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "RS256" => Some(Self::RS256),
            "ES256" => Some(Self::ES256),
            "EdDSA" => Some(Self::EdDSA),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Short id used in URLs: `/auth/oidc/{id}/login`. Letters, digits, `-`, `_`.
    pub id: String,
    /// Button label on the login screen.
    #[serde(default)]
    pub name: Option<String>,
    /// Issuer URL exactly as the IdP puts it in `iss` (discovery is `{issuer}/.well-known/openid-configuration`).
    pub issuer: String,
    pub client_id: String,
    #[serde(default, skip_serializing)]
    pub client_secret: Option<Secret>,
    #[serde(default)]
    pub client_secret_file: Option<String>,
    /// Default `["openid", "profile", "email"]`; `openid` is always added.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// Claim holding the user's groups. Dotted paths reach nested claims (`realm_access.roles`).
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Claim used as the display username (falls back to `email`, then `sub`).
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    /// If non-empty, only these email domains may sign in.
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
    /// Require `email_verified = true` for the email used by `allowed_email_domains` and
    /// `role_map.email`. Default true.
    #[serde(default = "yes")]
    pub require_verified_email: bool,
    /// Override the redirect URI (default `{public_url}/auth/oidc/{id}/callback`).
    #[serde(default)]
    pub redirect_uri: Option<String>,
    /// PEM CA bundle to trust instead of the public web roots (internal IdPs).
    #[serde(default)]
    pub ca_file: Option<String>,
    /// Signature algorithms accepted on ID tokens; subset of RS256, ES256, EdDSA.
    #[serde(default = "default_algs")]
    pub algorithms: Vec<JwsAlg>,
    /// Role for users that match no `role_map` entry. Unset = refuse them.
    #[serde(default)]
    pub default_role: Option<Role>,
    #[serde(default)]
    pub role_map: Vec<RoleMapEntry>,
    /// HTTP timeout for discovery, JWKS and token calls.
    #[serde(default = "default_http_timeout")]
    pub timeout_secs: u64,
}

fn default_scopes() -> Vec<String> {
    vec!["openid".into(), "profile".into(), "email".into()]
}
fn default_groups_claim() -> String {
    "groups".into()
}
fn default_username_claim() -> String {
    "preferred_username".into()
}
fn default_algs() -> Vec<JwsAlg> {
    vec![JwsAlg::RS256, JwsAlg::ES256, JwsAlg::EdDSA]
}
fn default_http_timeout() -> u64 {
    10
}
fn yes() -> bool {
    true
}

/// Built-in defaults for common directories. Every field they set can still be overridden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LdapPreset {
    /// FreeIPA / Red Hat IdM: `uid` under `cn=users,cn=accounts`, `memberOf` (includes nested groups).
    Freeipa,
    /// Active Directory: `sAMAccountName` or UPN, nested groups through LDAP_MATCHING_RULE_IN_CHAIN.
    ActiveDirectory,
    /// OpenLDAP / 389-DS: `uid`, `memberOf` overlay.
    Openldap,
}

/// How a user's groups are found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupMode {
    /// Read the `group_attr` attribute (default `memberOf`) of the user entry.
    MemberOf,
    /// Active Directory nested groups: search `(member:1.2.840.113556.1.4.1941:=<user DN>)`.
    AdRecursive,
    /// Search `group_base_dn` with `group_filter` (`{dn}` and `{username}` are substituted).
    GroupSearch,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LdapConfig {
    /// Short id (`corp-ad`), used by the login form to pick the directory.
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub preset: Option<LdapPreset>,
    /// Servers tried in order: `ldaps://dc1.example.com`, `ldap://ipa1.example.com` (StartTLS).
    pub urls: Vec<String>,
    /// Use StartTLS on `ldap://` URLs. Default true. Plain LDAP is refused except to loopback.
    #[serde(default = "yes")]
    pub starttls: bool,
    /// PEM CA bundle to trust instead of the public web roots (FreeIPA CA, AD CS root).
    #[serde(default)]
    pub ca_file: Option<String>,
    pub base_dn: String,
    /// Where users live (default: preset, else `base_dn`). `{base_dn}` is substituted.
    #[serde(default)]
    pub user_base_dn: Option<String>,
    /// Service account used to find the user's DN. Unset = anonymous search.
    #[serde(default)]
    pub bind_dn: Option<String>,
    #[serde(default, skip_serializing)]
    pub bind_password: Option<Secret>,
    #[serde(default)]
    pub bind_password_file: Option<String>,
    /// Filter with `{username}` (escaped per RFC 4515). Default from the preset.
    #[serde(default)]
    pub user_filter: Option<String>,
    #[serde(default)]
    pub group_mode: Option<GroupMode>,
    /// Attribute for `member_of` mode. Default `memberOf`.
    #[serde(default)]
    pub group_attr: Option<String>,
    /// Base for group searches (default `base_dn`). `{base_dn}` is substituted.
    #[serde(default)]
    pub group_base_dn: Option<String>,
    /// Filter for `group_search` mode. Default `(&(objectClass=groupOfNames)(member={dn}))`.
    #[serde(default)]
    pub group_filter: Option<String>,
    /// Attributes for the display name and email.
    #[serde(default)]
    pub display_name_attr: Option<String>,
    #[serde(default)]
    pub email_attr: Option<String>,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,
    /// Per-operation timeout (bind, search).
    #[serde(default = "default_http_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub default_role: Option<Role>,
    #[serde(default)]
    pub role_map: Vec<RoleMapEntry>,
}

fn default_connect_timeout() -> u64 {
    5
}

/// LDAP settings with the preset applied.
#[derive(Clone, Debug)]
pub struct LdapEffective {
    pub user_base_dn: String,
    pub user_filter: String,
    pub group_mode: GroupMode,
    pub group_attr: String,
    pub group_base_dn: String,
    pub group_filter: String,
    pub display_name_attr: String,
    pub email_attr: String,
}

impl LdapConfig {
    pub fn effective(&self) -> LdapEffective {
        let base = self.base_dn.as_str();
        let sub = |s: &str| s.replace("{base_dn}", base);
        let (user_base, filter, mode, display, email) = match self.preset {
            Some(LdapPreset::Freeipa) => (
                format!("cn=users,cn=accounts,{base}"),
                "(&(objectClass=person)(uid={username}))",
                GroupMode::MemberOf,
                "displayName",
                "mail",
            ),
            Some(LdapPreset::ActiveDirectory) => (
                base.to_string(),
                "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={username})(userPrincipalName={username})))",
                GroupMode::AdRecursive,
                "displayName",
                "mail",
            ),
            Some(LdapPreset::Openldap) | None => (
                base.to_string(),
                "(&(objectClass=inetOrgPerson)(uid={username}))",
                GroupMode::MemberOf,
                "cn",
                "mail",
            ),
        };
        LdapEffective {
            user_base_dn: self.user_base_dn.as_deref().map_or(user_base, sub),
            user_filter: self.user_filter.clone().unwrap_or_else(|| filter.into()),
            group_mode: self.group_mode.unwrap_or(mode),
            group_attr: self.group_attr.clone().unwrap_or_else(|| "memberOf".into()),
            group_base_dn: self
                .group_base_dn
                .as_deref()
                .map_or_else(|| base.to_string(), sub),
            group_filter: self
                .group_filter
                .clone()
                .unwrap_or_else(|| "(&(objectClass=groupOfNames)(member={dn}))".into()),
            display_name_attr: self
                .display_name_attr
                .clone()
                .unwrap_or_else(|| display.into()),
            email_attr: self.email_attr.clone().unwrap_or_else(|| email.into()),
        }
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `true` when the URL's host is a loopback name or address (used to allow plain transports in tests).
pub(crate) fn url_host_is_loopback(url: &str) -> bool {
    let Ok(uri) = url.parse::<http::Uri>() else {
        return false;
    };
    let Some(h) = uri.host() else { return false };
    let h = h.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

impl AuthConfig {
    /// Check the section for mistakes that would otherwise surface at sign-in time.
    pub fn validate(&self) -> anyhow::Result<()> {
        use anyhow::bail;
        if self.session_ttl_secs < 60 {
            bail!("auth.session_ttl_secs must be at least 60");
        }
        if self.session_idle_secs < 60 {
            bail!("auth.session_idle_secs must be at least 60");
        }
        if self.max_sessions == 0 || self.max_sessions_per_user == 0 {
            bail!("auth.max_sessions and auth.max_sessions_per_user must be positive");
        }
        self.api_tokens.validate()?;
        let mut ids = std::collections::HashSet::new();
        ids.insert(super::BREAK_GLASS_ID.to_string());
        if let Some(u) = &self.public_url {
            check_base_url("auth.public_url", u)?;
        }
        for o in &self.oidc {
            if !valid_id(&o.id) {
                bail!("auth.oidc id {:?}: use letters, digits, '-' or '_'", o.id);
            }
            if !ids.insert(o.id.clone()) {
                bail!("auth provider id {:?} is used twice (or is reserved)", o.id);
            }
            check_base_url(&format!("auth.oidc {} issuer", o.id), &o.issuer)?;
            if o.client_id.is_empty() {
                bail!("auth.oidc {}: client_id is empty", o.id);
            }
            if o.algorithms.is_empty() {
                bail!("auth.oidc {}: algorithms is empty", o.id);
            }
            match &o.redirect_uri {
                Some(r) => check_base_url(&format!("auth.oidc {} redirect_uri", o.id), r)?,
                None if self.public_url.is_none() => {
                    bail!(
                        "auth.oidc {}: set auth.public_url (or redirect_uri) so the callback URL is known",
                        o.id
                    )
                }
                None => {}
            }
            check_role_map(&format!("auth.oidc {}", o.id), &o.role_map)?;
        }
        for l in &self.ldap {
            if !valid_id(&l.id) {
                bail!("auth.ldap id {:?}: use letters, digits, '-' or '_'", l.id);
            }
            if !ids.insert(l.id.clone()) {
                bail!("auth provider id {:?} is used twice (or is reserved)", l.id);
            }
            if l.urls.is_empty() {
                bail!("auth.ldap {}: urls is empty", l.id);
            }
            for u in &l.urls {
                let lower = u.to_ascii_lowercase();
                if lower.starts_with("ldaps://") {
                    continue;
                }
                if !lower.starts_with("ldap://") {
                    bail!(
                        "auth.ldap {}: {u}: use ldaps:// or ldap:// (StartTLS)",
                        l.id
                    );
                }
                if !l.starttls && !url_host_is_loopback(u) {
                    bail!(
                        "auth.ldap {}: {u}: refusing plain LDAP (passwords would cross the network in clear). \
                         Use ldaps:// or keep starttls = true.",
                        l.id
                    );
                }
            }
            if l.base_dn.trim().is_empty() {
                bail!("auth.ldap {}: base_dn is empty", l.id);
            }
            let eff = l.effective();
            if !eff.user_filter.contains("{username}") {
                bail!("auth.ldap {}: user_filter must contain {{username}}", l.id);
            }
            if eff.group_mode == GroupMode::GroupSearch
                && !eff.group_filter.contains("{dn}")
                && !eff.group_filter.contains("{username}")
            {
                bail!(
                    "auth.ldap {}: group_filter must contain {{dn}} or {{username}}",
                    l.id
                );
            }
            if l.bind_dn.is_some() && l.bind_password.is_none() && l.bind_password_file.is_none() {
                bail!(
                    "auth.ldap {}: bind_dn is set but bind_password(_file) is not",
                    l.id
                );
            }
            check_role_map(&format!("auth.ldap {}", l.id), &l.role_map)?;
        }
        Ok(())
    }

    /// JSON for an identity settings screen: everything except secrets, plus `*_set` flags.
    pub fn redacted_view(&self) -> serde_json::Value {
        let mut v = serde_json::to_value(self).unwrap_or_default();
        if let Some(list) = v.get_mut("oidc").and_then(|x| x.as_array_mut()) {
            for (item, o) in list.iter_mut().zip(&self.oidc) {
                item["client_secret_set"] = serde_json::Value::Bool(
                    o.client_secret.as_ref().is_some_and(|s| !s.is_empty())
                        || o.client_secret_file.is_some(),
                );
            }
        }
        if let Some(list) = v.get_mut("ldap").and_then(|x| x.as_array_mut()) {
            for (item, l) in list.iter_mut().zip(&self.ldap) {
                item["bind_password_set"] = serde_json::Value::Bool(
                    l.bind_password.as_ref().is_some_and(|s| !s.is_empty())
                        || l.bind_password_file.is_some(),
                );
            }
        }
        v
    }
}

fn check_base_url(what: &str, u: &str) -> anyhow::Result<()> {
    let uri: http::Uri = u
        .parse()
        .map_err(|e| anyhow::anyhow!("{what} {u:?}: {e}"))?;
    match uri.scheme_str() {
        Some("https") => {}
        Some("http") if url_host_is_loopback(u) => {}
        _ => anyhow::bail!("{what} {u:?}: must be an https:// URL"),
    }
    if uri.host().is_none() {
        anyhow::bail!("{what} {u:?}: no host");
    }
    if uri.query().is_some() {
        anyhow::bail!("{what} {u:?}: must not have a query string");
    }
    Ok(())
}

fn check_role_map(what: &str, m: &[RoleMapEntry]) -> anyhow::Result<()> {
    for e in m {
        if e.group.as_deref().is_none_or(|g| g.trim().is_empty())
            && e.email.as_deref().is_none_or(|g| g.trim().is_empty())
        {
            anyhow::bail!("{what}: every role_map entry needs `group` or `email`");
        }
        for h in &e.hosts {
            crate::config::normalize_host_pattern(h)
                .map_err(|err| anyhow::anyhow!("{what}: role_map hosts: {err}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> anyhow::Result<AuthConfig> {
        #[derive(Deserialize)]
        struct W {
            auth: AuthConfig,
        }
        let w: W = toml::from_str(s)?;
        w.auth.validate()?;
        Ok(w.auth)
    }

    const FULL: &str = r#"
[auth]
public_url = "https://waf-admin.example.com"

[[auth.oidc]]
id = "keycloak"
issuer = "https://kc.example.com/realms/ops"
client_id = "denali"
client_secret = "s3cr3t-value"
allowed_email_domains = ["example.com"]

[[auth.oidc.role_map]]
group = "waf-admins"
role = "admin"

[[auth.oidc.role_map]]
group = "waf-ops"
role = "operator"

[[auth.ldap]]
id = "corp-ad"
preset = "active_directory"
urls = ["ldaps://dc1.corp.example.com", "ldaps://dc2.corp.example.com"]
base_dn = "dc=corp,dc=example,dc=com"
bind_dn = "cn=svc-denali,ou=svc,dc=corp,dc=example,dc=com"
bind_password = "bind-pass-value"

[[auth.ldap.role_map]]
group = "WAF-Viewers"
role = "viewer"
"#;

    #[test]
    fn parses_arrays_and_single_tables() {
        let c = parse(FULL).unwrap();
        assert_eq!(c.oidc.len(), 1);
        assert_eq!(c.oidc[0].role_map.len(), 2);
        assert_eq!(c.oidc[0].role_map[0].role, Role::Admin);
        assert_eq!(c.ldap[0].role_map[0].role, Role::Viewer);
        assert_eq!(c.oidc[0].scopes, vec!["openid", "profile", "email"]);
        // The single-table form from the task brief also works.
        let single = r#"
[auth]
public_url = "https://waf.example.com"
[auth.oidc]
id = "kc"
issuer = "https://kc.example.com/realms/ops"
client_id = "denali"
[[auth.oidc.role_map]]
group = "waf-admins"
role = "admin"
"#;
        let c = parse(single).unwrap();
        assert_eq!(c.oidc.len(), 1);
        assert_eq!(c.oidc[0].role_map.len(), 1);
    }

    #[test]
    fn secrets_never_serialize_or_print() {
        let c = parse(FULL).unwrap();
        let json = serde_json::to_string(&c).unwrap();
        assert!(!json.contains("s3cr3t-value"), "{json}");
        assert!(!json.contains("bind-pass-value"), "{json}");
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("s3cr3t-value") && !dbg.contains("bind-pass-value"));
        let view = c.redacted_view();
        assert_eq!(view["oidc"][0]["client_secret_set"], true);
        assert_eq!(view["ldap"][0]["bind_password_set"], true);
        assert!(!view.to_string().contains("s3cr3t-value"));
    }

    #[test]
    fn secret_from_file() {
        let dir = std::env::temp_dir().join(format!("denali-auth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("secret");
        std::fs::write(&p, "from-file\n").unwrap();
        let s = resolve_secret(
            "x",
            &Some(Secret::new("inline")),
            &Some(p.display().to_string()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(s.expose(), "from-file");
        assert!(resolve_secret("x", &None, &Some("/nonexistent/x".into())).is_err());
        assert!(
            resolve_secret("x", &Some(Secret::new("")), &None)
                .unwrap()
                .is_none()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_unsafe_settings() {
        let bad = [
            // plain http issuer
            r#"[auth]
public_url = "https://w.example.com"
[[auth.oidc]]
id = "x"
issuer = "http://kc.example.com/realms/a"
client_id = "c""#,
            // plain LDAP to a remote host
            r#"[auth]
[[auth.ldap]]
id = "l"
urls = ["ldap://ipa.example.com"]
starttls = false
base_dn = "dc=example,dc=com""#,
            // no public_url and no redirect_uri
            r#"[auth]
[[auth.oidc]]
id = "x"
issuer = "https://kc.example.com"
client_id = "c""#,
            // duplicate / reserved ids
            r#"[auth]
[[auth.ldap]]
id = "break-glass"
urls = ["ldaps://a.example.com"]
base_dn = "dc=x""#,
            // filter without placeholder
            r#"[auth]
[[auth.ldap]]
id = "l"
urls = ["ldaps://a.example.com"]
base_dn = "dc=x"
user_filter = "(uid=alice)""#,
            // empty role map entry
            r#"[auth]
[[auth.ldap]]
id = "l"
urls = ["ldaps://a.example.com"]
base_dn = "dc=x"
[[auth.ldap.role_map]]
role = "admin""#,
            // bad id
            r#"[auth]
[[auth.ldap]]
id = "a b"
urls = ["ldaps://a.example.com"]
base_dn = "dc=x""#,
            // unknown field (typo) is an error, not silently ignored
            r#"[auth]
[[auth.ldap]]
id = "l"
urls = ["ldaps://a.example.com"]
base_dn = "dc=x"
bind_pasword = "oops""#,
        ];
        for b in bad {
            assert!(parse(b).is_err(), "accepted:\n{b}");
        }
        // Plain LDAP to loopback is allowed (local tests, a sidecar on the same host).
        assert!(
            parse(
                r#"[auth]
[[auth.ldap]]
id = "l"
urls = ["ldap://127.0.0.1:3389"]
starttls = false
base_dn = "dc=x""#
            )
            .is_ok()
        );
    }

    #[test]
    fn presets() {
        let mk = |p: Option<LdapPreset>| LdapConfig {
            id: "x".into(),
            name: None,
            preset: p,
            urls: vec!["ldaps://a".into()],
            starttls: true,
            ca_file: None,
            base_dn: "dc=example,dc=com".into(),
            user_base_dn: None,
            bind_dn: None,
            bind_password: None,
            bind_password_file: None,
            user_filter: None,
            group_mode: None,
            group_attr: None,
            group_base_dn: None,
            group_filter: None,
            display_name_attr: None,
            email_attr: None,
            connect_timeout_secs: 5,
            timeout_secs: 10,
            default_role: None,
            role_map: vec![],
        };
        let ipa = mk(Some(LdapPreset::Freeipa)).effective();
        assert_eq!(ipa.user_base_dn, "cn=users,cn=accounts,dc=example,dc=com");
        assert_eq!(ipa.group_mode, GroupMode::MemberOf);
        let ad = mk(Some(LdapPreset::ActiveDirectory)).effective();
        assert_eq!(ad.group_mode, GroupMode::AdRecursive);
        assert!(ad.user_filter.contains("sAMAccountName={username}"));
        let ol = mk(Some(LdapPreset::Openldap)).effective();
        assert!(ol.user_filter.contains("uid={username}"));
        let mut over = mk(Some(LdapPreset::Freeipa));
        over.user_base_dn = Some("ou=people,{base_dn}".into());
        assert_eq!(over.effective().user_base_dn, "ou=people,dc=example,dc=com");
    }
}
