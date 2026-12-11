//! Server-side session store: bounded, absolute TTL, idle timeout, per-user cap.
//!
//! The cookie carries a 256-bit random session id. The store keys sessions by SHA-256 of that
//! id, so neither a listing nor a memory dump of the map yields a usable cookie. Listings and
//! revocation use a short public id derived from the same hash.
//!
//! **Restarts.** With a state directory the store is saved to `denali-sessions.json` (mode 0600)
//! when a session is created or removed, at most once a minute for activity, and at shutdown, and
//! loaded at start: an upgrade or restart no longer signs everyone out. The file holds the hashes,
//! never a cookie value. Break-glass sessions are not saved: a restart ends them.

use super::roles::Role;
use crate::audit::chain::ct_eq;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;

/// What kind of sign-in produced a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Oidc,
    Ldap,
    BreakGlass,
    /// A local user (`auth::local`).
    Local,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ProviderKind::Oidc => "oidc",
            ProviderKind::Ldap => "ldap",
            ProviderKind::BreakGlass => "break_glass",
            ProviderKind::Local => "local",
        }
    }
}

/// Who signed in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    /// Stable, provider-qualified id: `oidc:<provider>:<sub>`, `ldap:<provider>:<dn>`, `break-glass`.
    /// "Sign out everywhere" works on this.
    pub subject: String,
    /// Human username (preferred_username / uid / sAMAccountName).
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    /// Provider id from the config (`keycloak`, `corp-ad`, `break-glass`).
    pub provider: String,
    pub kind: ProviderKind,
    /// Groups as the provider returned them (names, paths or DNs).
    pub groups: Vec<String>,
    /// Hosts this user may see and change (from `role_map.hosts`); `None` = every host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<String>>,
}

/// A live session. `csrf` must come back in `X-Denali-CSRF` on state-changing requests.
#[derive(Clone, Debug, Serialize)]
pub struct Session {
    /// Public id for listings and revocation. Not usable as a cookie.
    pub id: String,
    pub identity: Identity,
    pub role: Role,
    #[serde(skip_serializing)]
    pub csrf: String,
    pub created_ms: u64,
    pub expires_ms: u64,
    pub last_seen_ms: u64,
    pub ip: IpAddr,
    pub user_agent: Option<String>,
}

impl Session {
    /// Constant-time check of the CSRF header value.
    pub fn csrf_ok(&self, header: Option<&[u8]>) -> bool {
        header.is_some_and(|h| ct_eq(h, self.csrf.as_bytes()))
    }
}

type Key = [u8; 32];

pub(crate) fn hash_sid(sid: &str) -> Key {
    Sha256::digest(sid.as_bytes()).into()
}

fn public_id(k: &Key) -> String {
    hex::encode(&k[..12])
}

pub struct SessionStore {
    inner: Mutex<HashMap<Key, Session>>,
    ttl_ms: u64,
    idle_ms: u64,
    max: usize,
    max_per_user: usize,
    /// `denali-sessions.json`; None = memory only.
    path: Mutex<Option<std::path::PathBuf>>,
    /// Last save (ms); activity is saved at most once a minute.
    saved_ms: std::sync::atomic::AtomicU64,
    /// Background writer: file writes (with fsync) never run on a request thread.
    writer: std::sync::OnceLock<std::sync::mpsc::Sender<WriteMsg>>,
}

enum WriteMsg {
    Write(std::path::PathBuf, Vec<Saved>),
    /// Everything sent before has been written.
    Flush(std::sync::mpsc::SyncSender<()>),
}

/// File name of the saved sessions, next to the console state.
pub const FILE_NAME: &str = "denali-sessions.json";
/// Activity (last_seen) is written at most this often.
const SAVE_EVERY_MS: u64 = 60_000;

/// One saved session: the store key (SHA-256 of the cookie, hex) and everything but the cookie.
#[derive(Serialize, Deserialize)]
struct Saved {
    key: String,
    id: String,
    identity: Identity,
    role: Role,
    csrf: String,
    created_ms: u64,
    expires_ms: u64,
    last_seen_ms: u64,
    ip: IpAddr,
    #[serde(default)]
    user_agent: Option<String>,
}

/// Returned by [`SessionStore::create`]: the cookie value is only ever in this struct.
pub struct NewSession {
    pub sid: String,
    pub session: Session,
}

impl SessionStore {
    pub fn new(ttl_secs: u64, idle_secs: u64, max: usize, max_per_user: usize) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            ttl_ms: ttl_secs * 1000,
            idle_ms: idle_secs * 1000,
            max,
            max_per_user,
            path: Mutex::new(None),
            saved_ms: std::sync::atomic::AtomicU64::new(0),
            writer: std::sync::OnceLock::new(),
        }
    }

    fn writer(&self) -> &std::sync::mpsc::Sender<WriteMsg> {
        self.writer.get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::channel::<WriteMsg>();
            let _ = std::thread::Builder::new()
                .name("denali-sessions".into())
                .spawn(move || {
                    while let Ok(m) = rx.recv() {
                        // Only the newest pending snapshot matters.
                        let mut latest = None;
                        let mut acks = Vec::new();
                        for m in std::iter::once(m).chain(rx.try_iter()) {
                            match m {
                                WriteMsg::Write(p, v) => latest = Some((p, v)),
                                WriteMsg::Flush(a) => acks.push(a),
                            }
                        }
                        if let Some((p, v)) = latest
                            && let Err(e) = write_private(&p, &v)
                        {
                            tracing::warn!(file = %p.display(), error = %e, "could not save console sessions");
                        }
                        for a in acks {
                            let _ = a.send(());
                        }
                    }
                });
            tx
        })
    }

    /// Wait (up to 2 s) until every save requested so far is on disk (shutdown, tests).
    pub fn flush(&self) {
        if self.path.lock().is_none() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        if self.writer().send(WriteMsg::Flush(tx)).is_ok() {
            let _ = rx.recv_timeout(std::time::Duration::from_secs(2));
        }
    }

    /// Load saved sessions (expired ones and unreadable entries are skipped) and save to `path`
    /// from now on. None = memory only.
    pub fn open(&self, path: Option<std::path::PathBuf>, now: u64) -> usize {
        let mut n = 0;
        if let Some(p) = &path
            && let Ok(text) = std::fs::read_to_string(p)
        {
            let list: Vec<Saved> = serde_json::from_str(&text).unwrap_or_else(|e| {
                tracing::warn!(file = %p.display(), error = %e, "saved console sessions unreadable, ignored");
                Vec::new()
            });
            let mut m = self.inner.lock();
            for s in list {
                let Ok(raw) = hex::decode(&s.key) else {
                    continue;
                };
                let Ok(key) = <Key>::try_from(raw.as_slice()) else {
                    continue;
                };
                let session = Session {
                    id: public_id(&key),
                    identity: s.identity,
                    role: s.role,
                    csrf: s.csrf,
                    created_ms: s.created_ms,
                    expires_ms: s.expires_ms.min(s.created_ms + self.ttl_ms),
                    last_seen_ms: s.last_seen_ms,
                    ip: s.ip,
                    user_agent: s.user_agent,
                };
                if self.live(&session, now)
                    && session.identity.kind != ProviderKind::BreakGlass
                    && m.len() < self.max
                {
                    m.insert(key, session);
                    n += 1;
                }
            }
        }
        *self.path.lock() = path;
        n
    }

    /// Write the sessions now (no-op without a path). Errors are logged, never fatal.
    pub fn save(&self, now: u64) {
        let Some(p) = self.path.lock().clone() else {
            return;
        };
        self.saved_ms
            .store(now, std::sync::atomic::Ordering::Relaxed);
        let list: Vec<Saved> = self
            .inner
            .lock()
            .iter()
            .filter(|(_, s)| s.identity.kind != ProviderKind::BreakGlass && self.live(s, now))
            .map(|(k, s)| Saved {
                key: hex::encode(k),
                id: s.id.clone(),
                identity: s.identity.clone(),
                role: s.role,
                csrf: s.csrf.clone(),
                created_ms: s.created_ms,
                expires_ms: s.expires_ms,
                last_seen_ms: s.last_seen_ms,
                ip: s.ip,
                user_agent: s.user_agent.clone(),
            })
            .collect();
        let _ = self.writer().send(WriteMsg::Write(p, list));
    }

    /// Save when activity has not been written for a minute.
    fn save_soon(&self, now: u64) {
        let last = self.saved_ms.load(std::sync::atomic::Ordering::Relaxed);
        if now >= last + SAVE_EVERY_MS && self.path.lock().is_some() {
            self.save(now);
        }
    }

    /// Keep only the sessions `keep` accepts (e.g. local users still enabled after a restart).
    pub fn retain(&self, keep: impl Fn(&Session) -> bool) -> usize {
        let mut m = self.inner.lock();
        let before = m.len();
        m.retain(|_, s| keep(s));
        before - m.len()
    }

    pub fn ttl_secs(&self) -> u64 {
        self.ttl_ms / 1000
    }

    fn live(&self, s: &Session, now: u64) -> bool {
        s.expires_ms > now && now.saturating_sub(s.last_seen_ms) < self.idle_ms
    }

    /// Create a session. `None` when the store is full of live sessions.
    pub fn create(
        &self,
        identity: Identity,
        role: Role,
        ip: IpAddr,
        user_agent: Option<String>,
        now: u64,
    ) -> Option<NewSession> {
        let sid = super::random_token(32);
        let key = hash_sid(&sid);
        let mut m = self.inner.lock();
        m.retain(|_, s| self.live(s, now));
        // Per-user cap: drop that user's oldest sessions.
        let mut mine: Vec<(Key, u64)> = m
            .iter()
            .filter(|(_, s)| s.identity.subject == identity.subject)
            .map(|(k, s)| (*k, s.created_ms))
            .collect();
        if mine.len() >= self.max_per_user {
            mine.sort_by_key(|x| x.1);
            for (k, _) in mine.iter().take(mine.len() + 1 - self.max_per_user) {
                m.remove(k);
            }
        }
        if m.len() >= self.max {
            return None;
        }
        let session = Session {
            id: public_id(&key),
            identity,
            role,
            csrf: super::random_token(16),
            created_ms: now,
            expires_ms: now + self.ttl_ms,
            last_seen_ms: now,
            ip,
            user_agent,
        };
        m.insert(key, session.clone());
        drop(m);
        self.save(now);
        Some(NewSession { sid, session })
    }

    /// Look up by cookie value and mark it used. Expired or idle sessions are removed.
    pub fn get(&self, sid: &str, now: u64) -> Option<Session> {
        let key = hash_sid(sid);
        let mut m = self.inner.lock();
        let s = m.get_mut(&key)?;
        if !self.live(s, now) {
            m.remove(&key);
            return None;
        }
        s.last_seen_ms = now;
        let out = s.clone();
        drop(m);
        self.save_soon(now);
        Some(out)
    }

    /// Whether the session still exists (no idle-timer update; for long-lived streams).
    pub fn alive(&self, sid: &str, now: u64) -> bool {
        let key = hash_sid(sid);
        let m = self.inner.lock();
        m.get(&key).is_some_and(|s| s.expires_ms > now)
    }

    /// Remove by cookie value.
    pub fn remove(&self, sid: &str) -> Option<Session> {
        let r = self.inner.lock().remove(&hash_sid(sid));
        self.saved_if(r.is_some());
        r
    }

    /// Remove by public id (admin "revoke").
    pub fn revoke(&self, public: &str) -> Option<Session> {
        let r = {
            let mut m = self.inner.lock();
            let k = *m.iter().find(|(_, s)| s.id == public)?.0;
            m.remove(&k)
        };
        self.saved_if(r.is_some());
        r
    }

    /// Save when something was removed.
    fn saved_if(&self, changed: bool) {
        if changed {
            self.save(crate::core::now_ms());
        }
    }

    /// Remove every session of one subject. Returns how many.
    pub fn remove_subject(&self, subject: &str) -> usize {
        let n = self.retain(|s| s.identity.subject != subject);
        self.saved_if(n > 0);
        n
    }

    /// Remove every session of one subject but `keep_id` (the caller's). Returns how many.
    pub fn remove_subject_except(&self, subject: &str, keep_id: &str) -> usize {
        let n = self.retain(|s| s.identity.subject != subject || s.id == keep_id);
        self.saved_if(n > 0);
        n
    }

    /// Remove every session of one provider (e.g. after it is disabled). Returns how many.
    pub fn remove_provider(&self, provider: &str) -> usize {
        let n = self.retain(|s| s.identity.provider != provider);
        self.saved_if(n > 0);
        n
    }

    /// Live sessions, newest first.
    pub fn list(&self, now: u64) -> Vec<Session> {
        let mut m = self.inner.lock();
        m.retain(|_, s| self.live(s, now));
        let mut v: Vec<Session> = m.values().cloned().collect();
        v.sort_by_key(|s| std::cmp::Reverse(s.created_ms));
        v
    }

    pub fn len(&self) -> usize {
        self.inner.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Write `v` as JSON to `p` through a 0600 temporary file and a rename.
fn write_private<T: Serialize>(p: &std::path::Path, v: &T) -> anyhow::Result<()> {
    use std::io::Write;
    let body = serde_json::to_vec(v)?;
    let tmp = p.with_extension("json.tmp");
    {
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
    std::fs::rename(&tmp, p)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ident(sub: &str) -> Identity {
        Identity {
            subject: sub.into(),
            username: sub.into(),
            display_name: None,
            email: None,
            provider: "p".into(),
            kind: ProviderKind::Ldap,
            groups: vec![],
            hosts: None,
        }
    }
    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    #[test]
    fn ttl_and_idle() {
        let st = SessionStore::new(100, 10, 10, 5);
        let n = st.create(ident("a"), Role::Viewer, IP, None, 0).unwrap();
        assert!(st.get(&n.sid, 5_000).is_some());
        // Activity keeps it alive past the idle window...
        assert!(st.get(&n.sid, 14_000).is_some());
        // ...but not past it with no activity.
        assert!(st.get(&n.sid, 24_500).is_none());
        let n = st.create(ident("a"), Role::Viewer, IP, None, 0).unwrap();
        let mut t = 0;
        while t < 99_000 {
            t += 9_000;
            if t < 100_000 {
                assert!(st.get(&n.sid, t).is_some(), "t={t}");
            }
        }
        // Absolute TTL wins over activity.
        assert!(st.get(&n.sid, 100_000).is_none());
        assert!(st.get("not-a-session", 0).is_none());
    }

    #[test]
    fn bounded_and_per_user_cap() {
        let st = SessionStore::new(1000, 1000, 3, 2);
        let a1 = st.create(ident("a"), Role::Viewer, IP, None, 1).unwrap();
        let a2 = st.create(ident("a"), Role::Viewer, IP, None, 2).unwrap();
        let a3 = st.create(ident("a"), Role::Viewer, IP, None, 3).unwrap();
        // a's oldest session was dropped to keep a at 2.
        assert!(st.get(&a1.sid, 4).is_none());
        assert!(st.get(&a2.sid, 4).is_some() && st.get(&a3.sid, 4).is_some());
        assert!(st.create(ident("b"), Role::Viewer, IP, None, 4).is_some());
        // Store full (3 live): a new user is refused rather than evicting others.
        assert!(st.create(ident("c"), Role::Viewer, IP, None, 5).is_none());
    }

    #[test]
    fn logout_everywhere_and_revoke() {
        let st = SessionStore::new(1000, 1000, 10, 10);
        let a1 = st.create(ident("a"), Role::Admin, IP, None, 1).unwrap();
        let a2 = st.create(ident("a"), Role::Admin, IP, None, 1).unwrap();
        let b = st.create(ident("b"), Role::Viewer, IP, None, 1).unwrap();
        assert_ne!(a1.sid, a2.sid);
        assert_ne!(a1.session.id, a1.sid);
        assert_eq!(st.remove_subject("a"), 2);
        assert!(st.get(&a1.sid, 2).is_none() && st.get(&a2.sid, 2).is_none());
        assert!(st.revoke(&b.session.id).is_some());
        assert!(st.get(&b.sid, 2).is_none());
        assert!(st.is_empty());
    }

    #[test]
    fn sessions_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("denali-sess-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE_NAME);
        let st = SessionStore::new(1000, 100, 10, 10);
        st.open(Some(path.clone()), 0);
        let a = st.create(ident("a"), Role::Admin, IP, None, 1_000).unwrap();
        let mut bg = ident("bg");
        bg.kind = ProviderKind::BreakGlass;
        let g = st.create(bg, Role::Admin, IP, None, 1_000).unwrap();
        st.flush();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&a.sid), "the file never holds a cookie");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // A new process: the same cookie works, with the same CSRF token; break-glass does not.
        let st2 = SessionStore::new(1000, 100, 10, 10);
        assert_eq!(st2.open(Some(path.clone()), 2_000), 1);
        let s = st2.get(&a.sid, 2_000).expect("restored");
        assert_eq!(s.csrf, a.session.csrf);
        assert_eq!(s.id, a.session.id);
        assert!(st2.get(&g.sid, 2_000).is_none());
        // Removal is saved: a third process does not see it.
        st2.remove(&a.sid);
        st2.flush();
        let st3 = SessionStore::new(1000, 100, 10, 10);
        assert_eq!(st3.open(Some(path.clone()), 3_000), 0);
        // Expired sessions are not restored.
        let b = st3
            .create(ident("b"), Role::Viewer, IP, None, 3_000)
            .unwrap();
        st3.flush();
        let st4 = SessionStore::new(1000, 100, 10, 10);
        assert_eq!(st4.open(Some(path), 3_000 + 1_000_000), 0);
        assert!(st4.get(&b.sid, 3_000 + 1_000_000).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listing_never_exposes_cookie_or_csrf() {
        let st = SessionStore::new(1000, 1000, 10, 10);
        let n = st.create(ident("a"), Role::Admin, IP, None, 1).unwrap();
        let j = serde_json::to_string(&st.list(2)).unwrap();
        assert!(!j.contains(&n.sid));
        assert!(!j.contains(&n.session.csrf));
        assert!(n.session.csrf_ok(Some(n.session.csrf.as_bytes())));
        assert!(!n.session.csrf_ok(Some(b"nope")));
        assert!(!n.session.csrf_ok(None));
    }
}
