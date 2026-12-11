//! Personal API access tokens bound to an account.
//!
//! * Format: `dnl_<id>_<secret>`. `id` is 12 lowercase hex characters (public, used for listing,
//!   revocation and the audit trail); `secret` is 43 base62 characters (256 bits from the system
//!   RNG). The fixed `dnl_` prefix lets secret scanners and the audit redactor find leaked tokens.
//! * The token is shown once, when it is created. The store keeps only SHA-256 of the whole token
//!   (a high-entropy secret needs no slow hash) and compares it in constant time.
//! * Each token carries the owner identity (subject, provider, username) and a role no higher than
//!   the creator's role at creation time. It stops working when it expires, is revoked, or the
//!   owner's sign-in method is removed from the config.
//! * Records are saved to `denali-tokens.json` next to the console state file (mode 0600, atomic
//!   replace). `last_used_ms` / `last_ip` are kept per node and written at most once a minute.
//! * With `[cluster]` the records (without the per-node usage fields) are replicated as `tok/<id>`
//!   keys, so creation and revocation reach every node. A revocation is never undone by a merge.

use super::roles::Role;
use super::session::ProviderKind;
use crate::audit::chain::ct_eq;
use parking_lot::{Mutex, RwLock};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Every Denali API token starts with this.
pub const PREFIX: &str = "dnl_";
/// File name next to `denali-console.json`.
pub const FILE_NAME: &str = "denali-tokens.json";
pub const ID_LEN: usize = 12;
pub const SECRET_LEN: usize = 43;
/// Usage (`last_used_ms`) is written to disk at most this often per token.
const TOUCH_EVERY_MS: u64 = 60_000;
/// Expired tokens are dropped from the list this long after they expired.
const KEEP_EXPIRED_MS: u64 = 30 * 86_400_000;
const DAY_MS: u64 = 86_400_000;

/// `[auth.api_tokens]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokensConfig {
    /// Allow personal API tokens (creating them and signing in with them).
    pub enabled: bool,
    /// Lifetime when the request does not say.
    pub default_expiry_days: u64,
    /// Longest lifetime a user may ask for.
    pub max_expiry_days: u64,
    /// Allow `expires_in_days = 0` (never expires). Off by default.
    pub allow_non_expiring: bool,
    /// Active (not expired, not revoked) tokens per account.
    pub max_per_user: usize,
}

impl Default for TokensConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_expiry_days: 90,
            max_expiry_days: 365,
            allow_non_expiring: false,
            max_per_user: 50,
        }
    }
}

impl TokensConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.max_expiry_days == 0 {
            anyhow::bail!(
                "auth.api_tokens.max_expiry_days must be at least 1 (use allow_non_expiring for tokens without expiry)"
            );
        }
        if self.default_expiry_days == 0 || self.default_expiry_days > self.max_expiry_days {
            anyhow::bail!(
                "auth.api_tokens.default_expiry_days must be between 1 and max_expiry_days"
            );
        }
        if self.max_expiry_days > 3650 {
            anyhow::bail!("auth.api_tokens.max_expiry_days must be at most 3650");
        }
        if self.max_per_user == 0 {
            anyhow::bail!("auth.api_tokens.max_per_user must be positive");
        }
        Ok(())
    }

    /// Expiry for a request (`None` = default; `Some(0)` = never, if allowed).
    pub fn expiry_ms(&self, expires_in_days: Option<u64>, now: u64) -> Result<Option<u64>, String> {
        match expires_in_days {
            None => Ok(Some(now + self.default_expiry_days * DAY_MS)),
            Some(0) if self.allow_non_expiring => Ok(None),
            Some(0) => Err(
                "tokens must expire: expires_in_days must be between 1 and the maximum (set auth.api_tokens.allow_non_expiring to allow 0)"
                    .into(),
            ),
            Some(d) if d > self.max_expiry_days => Err(format!(
                "expires_in_days is at most {} (auth.api_tokens.max_expiry_days)",
                self.max_expiry_days
            )),
            Some(d) => Ok(Some(now + d * DAY_MS)),
        }
    }
}

/// Who a token belongs to (copied from the creator's sign-in).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenOwner {
    /// Stable subject, as in sessions (`oidc:<provider>:<sub>`, `ldap:<provider>:<dn>`, `break-glass`).
    pub subject: String,
    pub provider: String,
    pub kind: ProviderKind,
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

/// One stored token. Never contains the token itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRecord {
    pub id: String,
    pub name: String,
    pub role: Role,
    pub owner: TokenOwner,
    pub created_ms: u64,
    /// None = never expires.
    pub expires_ms: Option<u64>,
    #[serde(default)]
    pub revoked_ms: Option<u64>,
    #[serde(default)]
    pub revoked_by: Option<String>,
    /// Last change of the replicated fields (creation, revocation).
    pub updated_ms: u64,
    /// Hex SHA-256 of the whole `dnl_..._...` token.
    pub hash: String,
    /// Last successful use on this node (not replicated).
    #[serde(default)]
    pub last_used_ms: Option<u64>,
    #[serde(default)]
    pub last_ip: Option<IpAddr>,
    /// Hosts the token may see and change (a host-scoped owner's tokens always carry the owner's
    /// scope or a part of it); `None` = every host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<String>>,
}

impl TokenRecord {
    pub fn expired(&self, now: u64) -> bool {
        self.expires_ms.is_some_and(|e| e <= now)
    }

    pub fn active(&self, now: u64) -> bool {
        self.revoked_ms.is_none() && !self.expired(now)
    }

    pub fn status(&self, now: u64) -> &'static str {
        if self.revoked_ms.is_some() {
            "revoked"
        } else if self.expired(now) {
            "expired"
        } else {
            "active"
        }
    }

    /// The record for listings: no hash.
    pub fn public_json(&self, now: u64) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "role": self.role,
            "owner": {
                "subject": self.owner.subject,
                "provider": self.owner.provider,
                "kind": self.owner.kind,
                "username": self.owner.username,
                "display_name": self.owner.display_name,
            },
            "created_ms": self.created_ms,
            "expires_ms": self.expires_ms,
            "last_used_ms": self.last_used_ms,
            "last_ip": self.last_ip,
            "revoked_ms": self.revoked_ms,
            "revoked_by": self.revoked_by,
            "status": self.status(now),
            "prefix": format!("{PREFIX}{}_", self.id),
            "hosts": self.hosts,
        })
    }

    /// The replicated value: everything except the per-node usage fields.
    pub fn replicated_json(&self) -> Value {
        let mut r = self.clone();
        r.last_used_ms = None;
        r.last_ip = None;
        serde_json::to_value(&r).unwrap_or(Value::Null)
    }
}

/// Returned once by [`TokenStore::create`]: the only place the token exists in clear.
pub struct NewToken {
    pub token: String,
    pub record: TokenRecord,
}

/// Why a presented token was refused. Never contains the token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// Not `dnl_<12 hex>_<43 base62>`.
    Malformed,
    /// Well formed, but no token with this id.
    Unknown,
    /// The id exists but the secret is wrong.
    BadSecret,
    Expired,
    Revoked,
}

impl VerifyError {
    pub fn code(self) -> &'static str {
        match self {
            VerifyError::Malformed => "malformed",
            VerifyError::Unknown => "unknown",
            VerifyError::BadSecret => "bad_secret",
            VerifyError::Expired => "expired",
            VerifyError::Revoked => "revoked",
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct TokenFile {
    version: u32,
    tokens: Vec<TokenRecord>,
}

/// `dnl_<id>_<secret>` -> `(id, secret)` when the shape is right.
pub fn parse(token: &str) -> Option<(&str, &str)> {
    let rest = token.strip_prefix(PREFIX)?;
    let (id, secret) = rest.split_once('_')?;
    let ok = id.len() == ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && secret.len() == SECRET_LEN
        && secret.bytes().all(|b| b.is_ascii_alphanumeric());
    ok.then_some((id, secret))
}

/// True when `s` looks like a Denali token (any length variant), for routing a bearer header.
pub fn looks_like_token(s: &str) -> bool {
    s.starts_with(PREFIX)
}

fn hash_hex(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn random_base62(n: usize) -> String {
    const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let rng = SystemRandom::new();
    let mut out = String::with_capacity(n);
    let mut buf = [0u8; 64];
    while out.len() < n {
        rng.fill(&mut buf).expect("system RNG");
        for &b in &buf {
            // 248 = 4 * 62: rejection keeps every character equally likely.
            if b < 248 && out.len() < n {
                out.push(ALPHABET[(b % 62) as usize] as char);
            }
        }
    }
    out
}

fn random_id() -> String {
    let mut b = [0u8; ID_LEN / 2];
    SystemRandom::new().fill(&mut b).expect("system RNG");
    hex::encode(b)
}

/// Token name: 1-64 characters, no control characters.
pub fn clean_name(name: &str) -> Result<String, &'static str> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 64 || n.chars().any(char::is_control) {
        return Err("name: 1-64 characters, no control characters");
    }
    Ok(n.to_string())
}

/// All API tokens of this node.
#[derive(Default)]
pub struct TokenStore {
    inner: RwLock<HashMap<String, TokenRecord>>,
    path: Mutex<Option<PathBuf>>,
    save_lock: Mutex<()>,
}

impl TokenStore {
    /// Load the token file (missing = none) and remember where to save.
    pub fn open(&self, path: Option<PathBuf>) -> anyhow::Result<()> {
        let mut map = HashMap::new();
        if let Some(p) = &path {
            match std::fs::read(p) {
                Ok(b) => {
                    let f: TokenFile = serde_json::from_slice(&b).map_err(|e| {
                        anyhow::anyhow!(
                            "API tokens {}: {e} (fix or move the file away)",
                            p.display()
                        )
                    })?;
                    for t in f.tokens {
                        map.insert(t.id.clone(), t);
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if let Ok(m) = std::fs::metadata(p)
                            && m.permissions().mode() & 0o077 != 0
                        {
                            tracing::warn!(path = %p.display(), "API token file is readable by group/others; chmod 600 it");
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => anyhow::bail!("API tokens {}: {e}", p.display()),
            }
        }
        if !map.is_empty() {
            tracing::info!(path = ?path, tokens = map.len(), "API tokens loaded");
        }
        *self.inner.write() = map;
        *self.path.lock() = path;
        Ok(())
    }

    pub fn path(&self) -> Option<PathBuf> {
        self.path.lock().clone()
    }

    /// Write the file (atomic replace, 0600). A no-op without a path.
    pub fn save(&self) -> anyhow::Result<()> {
        let Some(p) = self.path() else {
            return Ok(());
        };
        let _g = self.save_lock.lock();
        let mut tokens: Vec<TokenRecord> = self.inner.read().values().cloned().collect();
        tokens.sort_by(|a, b| (a.created_ms, &a.id).cmp(&(b.created_ms, &b.id)));
        let data = serde_json::to_vec_pretty(&TokenFile { version: 1, tokens })?;
        crate::persist::write_private_atomic(&p, &data)
    }

    /// Create a token. The caller has checked the role ceiling, name and expiry.
    pub fn create(
        &self,
        owner: TokenOwner,
        name: String,
        role: Role,
        expires_ms: Option<u64>,
        now: u64,
    ) -> anyhow::Result<NewToken> {
        self.create_scoped(owner, name, role, expires_ms, now, None)
    }

    /// [`create`](Self::create) with a host scope.
    pub fn create_scoped(
        &self,
        owner: TokenOwner,
        name: String,
        role: Role,
        expires_ms: Option<u64>,
        now: u64,
        hosts: Option<Vec<String>>,
    ) -> anyhow::Result<NewToken> {
        let mut map = self.inner.write();
        let id = loop {
            let id = random_id();
            if !map.contains_key(&id) {
                break id;
            }
        };
        let token = format!("{PREFIX}{id}_{}", random_base62(SECRET_LEN));
        let record = TokenRecord {
            id: id.clone(),
            name,
            role,
            owner,
            created_ms: now,
            expires_ms,
            revoked_ms: None,
            revoked_by: None,
            updated_ms: now,
            hash: hash_hex(&token),
            last_used_ms: None,
            last_ip: None,
            hosts,
        };
        map.insert(id.clone(), record.clone());
        drop(map);
        if let Err(e) = self.save() {
            self.inner.write().remove(&id);
            return Err(e);
        }
        Ok(NewToken { token, record })
    }

    /// Check a presented token. On success the usage is recorded in memory; the bool says the
    /// caller should save the file (first use, or the last save of this token's usage is old).
    pub fn verify(
        &self,
        token: &str,
        ip: IpAddr,
        now: u64,
    ) -> Result<(TokenRecord, bool), VerifyError> {
        let (id, _) = parse(token).ok_or(VerifyError::Malformed)?;
        let mut map = self.inner.write();
        let rec = map.get_mut(id).ok_or(VerifyError::Unknown)?;
        let want = hex::decode(&rec.hash).unwrap_or_default();
        if !ct_eq(&Sha256::digest(token.as_bytes()), &want) {
            return Err(VerifyError::BadSecret);
        }
        if rec.revoked_ms.is_some() {
            return Err(VerifyError::Revoked);
        }
        if rec.expired(now) {
            return Err(VerifyError::Expired);
        }
        let flush = rec
            .last_used_ms
            .is_none_or(|t| now.saturating_sub(t) >= TOUCH_EVERY_MS)
            || rec.last_ip != Some(ip);
        rec.last_used_ms = Some(now);
        rec.last_ip = Some(ip);
        Ok((rec.clone(), flush))
    }

    /// Still usable (live streams re-check this).
    pub fn is_active(&self, id: &str, now: u64) -> bool {
        self.inner.read().get(id).is_some_and(|r| r.active(now))
    }

    pub fn get(&self, id: &str) -> Option<TokenRecord> {
        self.inner.read().get(id).cloned()
    }

    /// Every record, newest first.
    pub fn list(&self) -> Vec<TokenRecord> {
        let mut v: Vec<TokenRecord> = self.inner.read().values().cloned().collect();
        v.sort_by(|a, b| (b.created_ms, &b.id).cmp(&(a.created_ms, &a.id)));
        v
    }

    pub fn active_count(&self, subject: &str, now: u64) -> usize {
        self.inner
            .read()
            .values()
            .filter(|r| r.owner.subject == subject && r.active(now))
            .count()
    }

    /// Revoke one token. Returns the record after the change (or as it was when it was already
    /// revoked) and whether it changed; None when there is no such id.
    pub fn revoke(&self, id: &str, by: &str, now: u64) -> Option<(TokenRecord, bool)> {
        let mut map = self.inner.write();
        let r = map.get_mut(id)?;
        if r.revoked_ms.is_some() {
            return Some((r.clone(), false));
        }
        r.revoked_ms = Some(now);
        r.revoked_by = Some(crate::auth::audit::clean(by, 200));
        r.updated_ms = now.max(r.updated_ms + 1);
        let out = r.clone();
        drop(map);
        if let Err(e) = self.save() {
            // The revocation holds in memory; only the file is stale.
            tracing::error!(error = %e, "saving API tokens after a revocation failed");
        }
        Some((out, true))
    }

    /// Revoke every active token of `subject` (sign out everywhere). Returns the revoked records.
    pub fn revoke_subject(&self, subject: &str, by: &str, now: u64) -> Vec<TokenRecord> {
        let ids: Vec<String> = self
            .inner
            .read()
            .values()
            .filter(|r| r.owner.subject == subject && r.revoked_ms.is_none())
            .map(|r| r.id.clone())
            .collect();
        ids.iter()
            .filter_map(|id| self.revoke(id, by, now))
            .filter(|(_, changed)| *changed)
            .map(|(r, _)| r)
            .collect()
    }

    /// Drop tokens that expired more than 30 days ago. Returns their ids. Revoked tokens that have
    /// not expired are kept, so a replica that missed the revocation can never bring them back.
    pub fn purge(&self, now: u64) -> Vec<String> {
        let mut map = self.inner.write();
        let gone: Vec<String> = map
            .values()
            .filter(|r| {
                r.expires_ms
                    .is_some_and(|e| e.saturating_add(KEEP_EXPIRED_MS) <= now)
            })
            .map(|r| r.id.clone())
            .collect();
        for id in &gone {
            map.remove(id);
        }
        drop(map);
        if !gone.is_empty()
            && let Err(e) = self.save()
        {
            tracing::warn!(error = %e, "saving API tokens after purge failed");
        }
        gone
    }

    /// Apply a record replicated from another node (`Value::Null` = deleted). Revocation is sticky
    /// and the per-node usage fields are kept. Returns true when the local list changed.
    pub fn apply_replicated(&self, id: &str, value: &Value) -> bool {
        let mut map = self.inner.write();
        let changed = if value.is_null() {
            map.remove(id).is_some()
        } else {
            let Ok(mut rec) = serde_json::from_value::<TokenRecord>(value.clone()) else {
                return false;
            };
            if rec.id != id {
                return false;
            }
            match map.get(id) {
                Some(cur) => {
                    rec.last_used_ms = cur.last_used_ms;
                    rec.last_ip = cur.last_ip;
                    if cur.revoked_ms.is_some() && rec.revoked_ms.is_none() {
                        rec.revoked_ms = cur.revoked_ms;
                        rec.revoked_by = cur.revoked_by.clone();
                    }
                    if *cur == rec {
                        false
                    } else {
                        map.insert(id.to_string(), rec);
                        true
                    }
                }
                None => {
                    rec.last_used_ms = None;
                    rec.last_ip = None;
                    map.insert(id.to_string(), rec);
                    true
                }
            }
        };
        drop(map);
        if changed && let Err(e) = self.save() {
            tracing::warn!(error = %e, "saving replicated API tokens failed");
        }
        changed
    }
}

/// Shape check for a replicated `tok/<id>` change (cluster).
pub fn validate_replicated(id: &str, value: &Value) -> Result<(), String> {
    if id.len() != ID_LEN || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("tok/{id}: not a token id"));
    }
    if value.is_null() {
        return Ok(());
    }
    let r: TokenRecord =
        serde_json::from_value(value.clone()).map_err(|e| format!("tok/{id}: {e}"))?;
    if r.id != id {
        return Err(format!("tok/{id}: record id {} does not match", r.id));
    }
    if r.hash.len() != 64 || !r.hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("tok/{id}: malformed hash"));
    }
    Ok(())
}

/// Where tokens are stored: next to the console overrides file.
pub fn path_next_to(overrides: Option<&Path>) -> Option<PathBuf> {
    overrides.map(|p| p.with_file_name(FILE_NAME))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(sub: &str) -> TokenOwner {
        TokenOwner {
            subject: sub.into(),
            provider: "corp".into(),
            kind: ProviderKind::Ldap,
            username: "alice".into(),
            display_name: None,
        }
    }

    fn tmp(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "denali-tok-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ))
    }

    #[test]
    fn format_entropy_and_parse() {
        let s = TokenStore::default();
        let n = s
            .create(owner("u1"), "ci".into(), Role::Operator, None, 1000)
            .unwrap();
        let (id, secret) = parse(&n.token).unwrap();
        assert_eq!(id, n.record.id);
        assert_eq!(secret.len(), SECRET_LEN);
        // 43 base62 characters carry more than 256 bits.
        assert!(SECRET_LEN as f64 * 62f64.log2() >= 256.0);
        assert!(n.token.starts_with("dnl_"));
        assert_eq!(n.token.len(), 4 + ID_LEN + 1 + SECRET_LEN);
        // The record never holds the token or the secret.
        let stored = serde_json::to_string(&n.record).unwrap();
        assert!(!stored.contains(secret));
        assert_eq!(n.record.hash, hash_hex(&n.token));
        for bad in [
            "dnl_",
            "dnl_abc_def",
            "dnl_0123456789AB_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "dnl_0123456789ab_aaaa",
            "xyz_0123456789ab_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "dnl_0123456789ab_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
        // Two tokens never share a secret.
        let m = s
            .create(owner("u1"), "ci2".into(), Role::Viewer, None, 1000)
            .unwrap();
        assert_ne!(parse(&m.token).unwrap().1, secret);
    }

    #[test]
    fn verify_expiry_revoke_and_usage() {
        let s = TokenStore::default();
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        let n = s
            .create(owner("u1"), "ci".into(), Role::Viewer, Some(5000), 1000)
            .unwrap();
        let (r, flush) = s.verify(&n.token, ip, 2000).unwrap();
        assert!(flush);
        assert_eq!(r.last_used_ms, Some(2000));
        assert_eq!(r.last_ip, Some(ip));
        let (_, flush) = s.verify(&n.token, ip, 3000).unwrap();
        assert!(!flush, "usage is written at most once a minute");
        // Wrong secret, same id.
        let mut wrong = n.token.clone();
        let last = wrong.pop().unwrap();
        wrong.push(if last == 'a' { 'b' } else { 'a' });
        assert_eq!(
            s.verify(&wrong, ip, 2000).unwrap_err(),
            VerifyError::BadSecret
        );
        assert_eq!(
            s.verify(
                "dnl_000000000000_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ip,
                1
            )
            .unwrap_err(),
            VerifyError::Unknown
        );
        assert_eq!(
            s.verify("dnl_x", ip, 1).unwrap_err(),
            VerifyError::Malformed
        );
        assert_eq!(
            s.verify(&n.token, ip, 5000).unwrap_err(),
            VerifyError::Expired
        );
        assert!(!s.is_active(&n.record.id, 5000));
        let m = s
            .create(owner("u1"), "two".into(), Role::Viewer, None, 1000)
            .unwrap();
        assert!(s.is_active(&m.record.id, u64::MAX));
        let (r, changed) = s.revoke(&m.record.id, "admin", 4000).unwrap();
        assert!(changed && r.revoked_ms == Some(4000));
        assert!(!s.revoke(&m.record.id, "admin", 4001).unwrap().1);
        assert_eq!(
            s.verify(&m.token, ip, 4002).unwrap_err(),
            VerifyError::Revoked
        );
        assert!(s.revoke("nope", "admin", 1).is_none());
    }

    #[test]
    fn expiry_rules() {
        let c = TokensConfig::default();
        c.validate().unwrap();
        assert_eq!(c.expiry_ms(None, 0).unwrap(), Some(90 * DAY_MS));
        assert_eq!(c.expiry_ms(Some(7), 0).unwrap(), Some(7 * DAY_MS));
        assert!(c.expiry_ms(Some(366), 0).is_err());
        assert!(c.expiry_ms(Some(0), 0).is_err());
        let open = TokensConfig {
            allow_non_expiring: true,
            ..Default::default()
        };
        assert_eq!(open.expiry_ms(Some(0), 0).unwrap(), None);
        assert!(
            TokensConfig {
                default_expiry_days: 400,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(clean_name("  ci deploy ").is_ok());
        assert!(clean_name("").is_err());
        assert!(clean_name("a\nb").is_err());
        assert!(clean_name(&"x".repeat(65)).is_err());
    }

    #[test]
    fn persisted_0600_atomic_and_reloaded() {
        let dir = tmp("persist");
        let p = dir.join(FILE_NAME);
        let s = TokenStore::default();
        s.open(Some(p.clone())).unwrap();
        let n = s
            .create(owner("u1"), "ci".into(), Role::Admin, None, 1000)
            .unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains(parse(&n.token).unwrap().1));
        assert!(text.contains(&n.record.hash));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let leftovers = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .count();
        assert_eq!(leftovers, 0);
        let t = TokenStore::default();
        t.open(Some(p.clone())).unwrap();
        assert!(
            t.verify(&n.token, "192.0.2.1".parse().unwrap(), 2000)
                .is_ok()
        );
        std::fs::write(&p, b"{broken").unwrap();
        assert!(TokenStore::default().open(Some(p)).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn replication_merge_keeps_revocation_and_usage() {
        let a = TokenStore::default();
        let b = TokenStore::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let n = a
            .create(owner("u1"), "ci".into(), Role::Viewer, None, 1000)
            .unwrap();
        let id = n.record.id.clone();
        assert!(validate_replicated(&id, &n.record.replicated_json()).is_ok());
        assert!(b.apply_replicated(&id, &n.record.replicated_json()));
        assert!(!b.apply_replicated(&id, &n.record.replicated_json()));
        b.verify(&n.token, ip, 2000).unwrap();
        // Revocation on a reaches b; b keeps its usage.
        let (rev, _) = a.revoke(&id, "x", 3000).unwrap();
        assert!(b.apply_replicated(&id, &rev.replicated_json()));
        assert_eq!(b.get(&id).unwrap().last_used_ms, Some(2000));
        assert_eq!(
            b.verify(&n.token, ip, 4000).unwrap_err(),
            VerifyError::Revoked
        );
        // An older, unrevoked copy never un-revokes.
        b.apply_replicated(&id, &n.record.replicated_json());
        assert!(b.get(&id).unwrap().revoked_ms.is_some());
        // Tombstone.
        assert!(b.apply_replicated(&id, &Value::Null));
        assert!(b.get(&id).is_none());
        // Garbage is refused.
        assert!(validate_replicated("zz", &Value::Null).is_err());
        assert!(validate_replicated(&id, &json!({"id": id})).is_err());
        let mut other = n.record.replicated_json();
        other["id"] = json!("000000000000");
        assert!(validate_replicated(&id, &other).is_err());
    }

    #[test]
    fn purge_drops_only_long_expired() {
        let s = TokenStore::default();
        let old = s
            .create(owner("u"), "old".into(), Role::Viewer, Some(10), 1)
            .unwrap();
        let rev = s
            .create(owner("u"), "rev".into(), Role::Viewer, None, 1)
            .unwrap();
        s.revoke(&rev.record.id, "x", 2);
        assert!(s.purge(5).is_empty());
        let gone = s.purge(10 + KEEP_EXPIRED_MS);
        assert_eq!(gone, vec![old.record.id]);
        assert!(s.get(&rev.record.id).is_some());
        assert_eq!(s.revoke_subject("u", "x", 3).len(), 0);
    }
}
