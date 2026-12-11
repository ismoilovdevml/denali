//! Local console users: a username and password kept by Denali (`provider = "local"`), next to
//! or instead of single sign-on and LDAP. Admins create them in the console (or with the API);
//! each has a role and, like `role_map` entries, an optional host scope.
//!
//! Passwords are stored as PBKDF2-HMAC-SHA256 with a random 16-byte salt and 600,000 iterations
//! (`$pbkdf2-sha256$i=600000$<salt>$<hash>`, base64), checked in constant time on a blocking
//! thread. A sign-in for an unknown user still runs one hash, so timing does not tell which names
//! exist. The users file (`denali-users.json`, next to the console state) is written 0600, and
//! in a cluster every change replicates (`usr/<name>`).

use super::roles::Role;
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD as B64;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const LOCAL_ID: &str = "local";
pub const FILE_NAME: &str = "denali-users.json";
pub const MIN_PASSWORD: usize = 12;
const MAX_PASSWORD: usize = 1024;
/// OWASP's figure for PBKDF2-HMAC-SHA256 (unit tests use fewer: the count is in every hash).
const ITERATIONS: u32 = if cfg!(test) { 2_000 } else { 600_000 };

/// A hash that matches no password, checked when the user does not exist so the time taken does
/// not tell which names exist.
pub fn dummy_hash() -> &'static str {
    static D: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "$pbkdf2-sha256$i={ITERATIONS}${}${}",
            B64.encode([7u8; 16]),
            B64.encode([0u8; 32])
        )
    });
    &D
}
const MAX_USERS: usize = 10_000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalUser {
    /// Lower case; the key.
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    pub role: Role,
    /// Hosts this user may see and change; None = every host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<String>>,
    /// `$pbkdf2-sha256$i=<n>$<salt>$<hash>`.
    pub hash: String,
    #[serde(default)]
    pub disabled: bool,
    pub created_ms: u64,
    /// Last change of any field (replication: the newer record wins).
    pub updated_ms: u64,
    #[serde(default)]
    pub password_changed_ms: u64,
    #[serde(default)]
    pub created_by: Option<String>,
}

impl LocalUser {
    /// For listings: everything but the hash.
    pub fn public_json(&self) -> Value {
        json!({
            "username": self.username,
            "display_name": self.display_name,
            "email": self.email,
            "role": self.role,
            "hosts": self.hosts,
            "disabled": self.disabled,
            "created_ms": self.created_ms,
            "updated_ms": self.updated_ms,
            "password_changed_ms": self.password_changed_ms,
            "created_by": self.created_by,
        })
    }
}

/// PBKDF2-HMAC-SHA256, one 32-byte block (RFC 8018).
fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    type H = Hmac<sha2::Sha256>;
    let mac = <H as KeyInit>::new_from_slice(password).expect("HMAC takes any key length");
    let mut m = mac.clone();
    m.update(salt);
    m.update(&1u32.to_be_bytes());
    let mut u = [0u8; 32];
    u.copy_from_slice(&m.finalize().into_bytes());
    let mut out = u;
    for _ in 1..iterations {
        let mut m = mac.clone();
        m.update(&u);
        u.copy_from_slice(&m.finalize().into_bytes());
        for (o, x) in out.iter_mut().zip(u) {
            *o ^= x;
        }
    }
    out
}

/// A new password hash (slow: run on a blocking thread).
pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new()
        .fill(&mut salt)
        .expect("system RNG");
    let h = pbkdf2(password.as_bytes(), &salt, ITERATIONS);
    format!(
        "$pbkdf2-sha256$i={ITERATIONS}${}${}",
        B64.encode(salt),
        B64.encode(h)
    )
}

/// Whether `password` matches `hash` (slow, constant time in the comparison).
pub fn verify_password(password: &str, hash: &str) -> bool {
    let parts: Vec<&str> = hash.split('$').collect();
    // ["", "pbkdf2-sha256", "i=600000", salt, hash]
    if parts.len() != 5 || parts[1] != "pbkdf2-sha256" {
        return false;
    }
    let Some(iters) = parts[2]
        .strip_prefix("i=")
        .and_then(|n| n.parse::<u32>().ok())
        .filter(|n| (1..=10_000_000).contains(n))
    else {
        return false;
    };
    let (Ok(salt), Ok(want)) = (B64.decode(parts[3]), B64.decode(parts[4])) else {
        return false;
    };
    let got = pbkdf2(password.as_bytes(), &salt, iters);
    crate::audit::chain::ct_eq(&got, &want)
}

/// A password meets the policy: 12 characters or more, not just one repeated character, not the
/// username.
pub fn check_password(username: &str, password: &str) -> Result<(), String> {
    let n = password.chars().count();
    if n < MIN_PASSWORD {
        return Err(format!(
            "the password needs at least {MIN_PASSWORD} characters"
        ));
    }
    if password.len() > MAX_PASSWORD {
        return Err("the password is too long".into());
    }
    let mut chars = password.chars();
    let first = chars.next();
    if chars.all(|c| Some(c) == first) {
        return Err("the password is one repeated character".into());
    }
    if password.to_lowercase().contains(&username.to_lowercase()) {
        return Err("the password contains the username".into());
    }
    Ok(())
}

/// A username: 2-64 of `a-z 0-9 . _ - @`, lower case.
pub fn clean_username(u: &str) -> Result<String, String> {
    let u = u.trim().to_lowercase();
    if u.len() < 2
        || u.len() > 64
        || !u
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
    {
        return Err("username: 2-64 characters, letters, digits, . _ - @".into());
    }
    if u == super::BREAK_GLASS_ID {
        return Err("this username is reserved".into());
    }
    Ok(u)
}

#[derive(Default)]
pub struct UserStore {
    users: RwLock<BTreeMap<String, LocalUser>>,
    path: RwLock<Option<PathBuf>>,
}

impl UserStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// `denali-users.json` next to the console overrides file.
    pub fn path_next_to(overrides: Option<&Path>) -> Option<PathBuf> {
        overrides.map(|p| p.with_file_name(FILE_NAME))
    }

    pub fn load(&self, path: Option<PathBuf>) -> anyhow::Result<()> {
        if let Some(p) = &path
            && let Ok(text) = std::fs::read_to_string(p)
        {
            let list: Vec<LocalUser> =
                serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
            let mut m = self.users.write();
            for u in list {
                m.insert(u.username.clone(), u);
            }
        }
        *self.path.write() = path;
        Ok(())
    }

    fn save(&self) -> anyhow::Result<()> {
        let Some(p) = self.path.read().clone() else {
            return Ok(());
        };
        let list: Vec<LocalUser> = self.users.read().values().cloned().collect();
        let body = serde_json::to_vec_pretty(&list)?;
        let tmp = p.with_extension("json.tmp");
        {
            use std::io::Write;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &p)?;
        Ok(())
    }

    pub fn persisted(&self) -> bool {
        self.path.read().is_some()
    }

    pub fn list(&self) -> Vec<LocalUser> {
        self.users.read().values().cloned().collect()
    }

    pub fn get(&self, username: &str) -> Option<LocalUser> {
        self.users.read().get(&username.to_lowercase()).cloned()
    }

    /// Whether any local user exists (enabled or not).
    pub fn is_empty(&self) -> bool {
        self.users.read().is_empty()
    }

    /// Whether anyone can sign in with a password here.
    pub fn any_enabled(&self) -> bool {
        self.users.read().values().any(|u| !u.disabled)
    }

    /// Insert or replace (saved). Returns the stored record.
    pub fn put(&self, u: LocalUser) -> anyhow::Result<LocalUser> {
        {
            let mut m = self.users.write();
            if !m.contains_key(&u.username) && m.len() >= MAX_USERS {
                anyhow::bail!("too many local users ({MAX_USERS})");
            }
            m.insert(u.username.clone(), u.clone());
        }
        self.save()?;
        Ok(u)
    }

    pub fn remove(&self, username: &str) -> anyhow::Result<bool> {
        let had = self.users.write().remove(username).is_some();
        if had {
            self.save()?;
        }
        Ok(had)
    }

    /// The user when the password is right and the account enabled. Slow; call off the runtime.
    pub fn verify(&self, username: &str, password: &str) -> Option<LocalUser> {
        let u = self.get(username);
        let hash = u.as_ref().map_or(dummy_hash(), |u| u.hash.as_str());
        let ok = verify_password(password, hash);
        u.filter(|u| ok && !u.disabled)
    }

    /// A replicated record (`Value::Null` = deleted). The newer record wins. True when changed.
    pub fn apply_replicated(&self, username: &str, value: &Value) -> bool {
        let changed = {
            let mut m = self.users.write();
            if value.is_null() {
                m.remove(username).is_some()
            } else {
                let Ok(u) = serde_json::from_value::<LocalUser>(value.clone()) else {
                    return false;
                };
                if u.username != username {
                    return false;
                }
                match m.get(username) {
                    Some(cur) if cur.updated_ms > u.updated_ms || *cur == u => false,
                    _ => {
                        m.insert(username.to_string(), u);
                        true
                    }
                }
            }
        };
        if changed && let Err(e) = self.save() {
            tracing::warn!(error = %e, "could not save the local users");
        }
        changed
    }
}

/// Check a replicated `usr/<name>` entry before it is applied.
pub fn validate_replicated(name: &str, value: &Value) -> Result<(), String> {
    clean_username(name).map_err(|e| format!("usr/{name}: {e}"))?;
    if value.is_null() {
        return Ok(());
    }
    let u: LocalUser =
        serde_json::from_value(value.clone()).map_err(|e| format!("usr/{name}: {e}"))?;
    if u.username != name {
        return Err(format!(
            "usr/{name}: record name {} does not match",
            u.username
        ));
    }
    if !u.hash.starts_with("$pbkdf2-sha256$i=") {
        return Err(format!("usr/{name}: unknown password hash"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn pbkdf2_matches_the_published_vectors() {
        // RFC 7914 section 11 / the common PBKDF2-HMAC-SHA256 test vectors.
        assert_eq!(
            hex(&pbkdf2(b"password", b"salt", 1)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            hex(&pbkdf2(b"password", b"salt", 2)),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        assert_eq!(
            hex(&pbkdf2(b"password", b"salt", 4096)),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
    }

    #[test]
    fn hashes_verify_and_policy_holds() {
        let h = hash_password("correct horse battery");
        assert!(h.starts_with(&format!("$pbkdf2-sha256$i={ITERATIONS}$")));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("correct horse batterY", &h));
        assert!(!verify_password("x", "garbage"));
        assert_ne!(h, hash_password("correct horse battery"), "salted");
        assert!(check_password("ali", "short").is_err());
        assert!(check_password("ali", "aaaaaaaaaaaaaaaa").is_err());
        assert!(check_password("ali", "my-ali-password-1").is_err());
        assert!(check_password("ali", "a long enough secret").is_ok());
        assert_eq!(clean_username(" Ali.Valiyev ").unwrap(), "ali.valiyev");
        assert!(clean_username("break-glass").is_err());
        assert!(clean_username("a b").is_err());
    }

    #[test]
    fn store_verifies_saves_0600_and_replicates() {
        let dir = std::env::temp_dir().join(format!("denali-users-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE_NAME);
        let s = UserStore::new();
        s.load(Some(path.clone())).unwrap();
        let u = LocalUser {
            username: "ali".into(),
            display_name: Some("Ali".into()),
            email: None,
            role: Role::Operator,
            hosts: Some(vec!["pay.example.com".into()]),
            hash: hash_password("a long enough secret"),
            disabled: false,
            created_ms: 1,
            updated_ms: 1,
            password_changed_ms: 1,
            created_by: None,
        };
        s.put(u.clone()).unwrap();
        assert!(s.verify("ALI", "a long enough secret").is_some());
        assert!(s.verify("ali", "wrong password!!").is_none());
        assert!(s.verify("nobody", "a long enough secret").is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("a long enough secret"));
        // Reloaded from the file.
        let s2 = UserStore::new();
        s2.load(Some(path.clone())).unwrap();
        assert_eq!(s2.get("ali").unwrap().role, Role::Operator);
        // Replication: older records lose, newer win, null deletes.
        let mut older = u.clone();
        older.role = Role::Admin;
        older.updated_ms = 0;
        assert!(!s2.apply_replicated("ali", &serde_json::to_value(&older).unwrap()));
        let mut newer = u.clone();
        newer.disabled = true;
        newer.updated_ms = 5;
        assert!(s2.apply_replicated("ali", &serde_json::to_value(&newer).unwrap()));
        assert!(
            s2.verify("ali", "a long enough secret").is_none(),
            "disabled"
        );
        assert!(s2.apply_replicated("ali", &Value::Null));
        assert!(s2.get("ali").is_none());
        assert!(validate_replicated("ali", &serde_json::to_value(&u).unwrap()).is_ok());
        assert!(validate_replicated("Bad Name", &Value::Null).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
