//! Account-takeover and credential-stuffing detection (`[[ato.endpoint]]`).
//!
//! On login endpoints Denali reads the account name from the request body (JSON or form) and,
//! after the upstream answered, counts failed logins (`failure_status`, 401 / 403 by default):
//!
//! * one account tried from many IPs (`max_ips_per_user`): a distributed attack on that account;
//!   further attempts on it get `action` for `block_secs`;
//! * one IP trying many accounts (`max_users_per_ip`): credential stuffing; the IP is banned for
//!   `ban_ip_secs`;
//! * one TLS fingerprint (JA4) trying many accounts across IPs (`max_users_per_ja4`): a botnet
//!   with one client; further attempts from that JA4 on the endpoint get `action`.
//!
//! Account names are kept hashed with a per-process seed, never in clear, except in the finding
//! that names the attacked account (redacted by the audit redactor like any evidence).

use crate::core::{Action, Category, Finding, Location, ReqView};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::hash::Hasher;
use std::net::IpAddr;

/// `[ato]`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AtoConfig {
    #[serde(rename = "endpoint")]
    pub endpoints: Vec<AtoEndpoint>,
}

/// `[[ato.endpoint]]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AtoEndpoint {
    pub name: String,
    /// Path globs of the login endpoint.
    pub paths: Vec<String>,
    /// Only these hosts; empty = every host.
    pub hosts: Vec<String>,
    pub methods: Vec<String>,
    /// Body fields holding the account name (the first present is used).
    pub user_fields: Vec<String>,
    /// Response statuses that mean "wrong credentials".
    pub failure_status: Vec<u16>,
    pub window_secs: u64,
    pub max_ips_per_user: u32,
    pub max_users_per_ip: u32,
    pub max_users_per_ja4: u32,
    /// What further attempts on an attacked account or from a stuffing JA4 get.
    pub action: Action,
    pub block_secs: u64,
    /// Ban for an IP that tries many accounts (0 = no ban, only the finding).
    pub ban_ip_secs: u64,
}

impl Default for AtoEndpoint {
    fn default() -> Self {
        Self {
            name: "login".into(),
            paths: vec!["/login".into()],
            hosts: Vec::new(),
            methods: vec!["POST".into()],
            user_fields: vec![
                "username".into(),
                "email".into(),
                "login".into(),
                "user".into(),
                "phone".into(),
            ],
            failure_status: vec![401, 403],
            window_secs: 600,
            max_ips_per_user: 5,
            max_users_per_ip: 10,
            max_users_per_ja4: 30,
            action: Action::Challenge,
            block_secs: 900,
            ban_ip_secs: 3600,
        }
    }
}

#[derive(Default)]
struct Track {
    /// (ms of the latest failure, hashed value): distinct values only, oldest first, at most
    /// the limit of this kind (counting further than the limit tells nothing more).
    seen: VecDeque<(u64, u64)>,
    blocked_until: u64,
    /// What is blocked, for the console (account name, IP or JA4); set when blocked.
    label: Option<Box<str>>,
    /// Distinct values when it was blocked (IPs on an account, accounts from an IP or JA4).
    blocked_at_count: u32,
}

impl Track {
    fn distinct(&mut self, now: u64, window_ms: u64) -> u32 {
        while self
            .seen
            .front()
            .is_some_and(|(t, _)| now.saturating_sub(*t) > window_ms)
        {
            self.seen.pop_front();
        }
        self.seen.len() as u32
    }

    /// Record a failure for `val`, keeping one entry per value and at most `cap` of them.
    fn push(&mut self, now: u64, val: u64, cap: usize) {
        if let Some(p) = self.seen.iter().position(|x| x.1 == val) {
            self.seen.remove(p);
        }
        self.seen.push_back((now, val));
        while self.seen.len() > cap {
            self.seen.pop_front();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    User,
    Ip,
    Ja4,
}

fn kind_of(s: &str) -> Option<Kind> {
    match s {
        "account" => Some(Kind::User),
        "ip" => Some(Kind::Ip),
        "ja4" => Some(Kind::Ja4),
        _ => None,
    }
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::User => "account",
        Kind::Ip => "ip",
        Kind::Ja4 => "ja4",
    }
}

const MAX_TRACKS: usize = 200_000;
/// Values kept per track at most (limits above it count as this).
const MAX_SEEN: usize = 64;
/// Idle tracks are swept at most this often once the table is full.
const SWEEP_MS: u64 = 5_000;

/// One login request in flight: which endpoint, whose account.
pub struct Login {
    pub endpoint: usize,
    pub user: String,
    user_hash: u64,
}

pub struct Ato {
    cfg: Vec<(AtoEndpoint, Vec<regex::Regex>)>,
    tracks: DashMap<(usize, Kind, u64), Track>,
    /// Entries in `tracks` (`DashMap::len` locks every shard).
    count: std::sync::atomic::AtomicUsize,
    swept_ms: std::sync::atomic::AtomicU64,
    seed: u64,
}

fn glob(g: &str) -> anyhow::Result<regex::Regex> {
    Ok(regex::Regex::new(&format!(
        "^{}$",
        regex::escape(g).replace(r"\*", ".*")
    ))?)
}

impl Ato {
    pub fn compile(cfg: &AtoConfig) -> anyhow::Result<Self> {
        let mut out = Vec::new();
        for e in &cfg.endpoints {
            if e.paths.is_empty() || e.user_fields.is_empty() {
                anyhow::bail!("ato.endpoint {:?}: set paths and user_fields", e.name);
            }
            if e.name.is_empty() || e.name.contains('/') {
                anyhow::bail!(
                    "ato.endpoint {:?}: name must be set and have no '/'",
                    e.name
                );
            }
            out.push((
                e.clone(),
                e.paths
                    .iter()
                    .map(|p| glob(p))
                    .collect::<anyhow::Result<_>>()?,
            ));
        }
        Ok(Self {
            cfg: out,
            tracks: DashMap::new(),
            count: std::sync::atomic::AtomicUsize::new(0),
            swept_ms: std::sync::atomic::AtomicU64::new(0),
            seed: rand::random(),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.cfg.is_empty()
    }

    fn hash(&self, s: &str) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        h.write_u64(self.seed);
        h.write(s.as_bytes());
        h.finish()
    }

    /// A login attempt on a configured endpoint, with the account name from the body.
    pub fn login(
        &self,
        req: &ReqView,
        body: &crate::core::DecodedBody,
        path: &str,
    ) -> Option<Login> {
        let (i, (e, _)) = self.cfg.iter().enumerate().find(|(_, (e, paths))| {
            (e.methods.is_empty()
                || e.methods
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(req.method.as_str())))
                && paths.iter().any(|r| r.is_match(path))
                && (e.hosts.is_empty()
                    || e.hosts
                        .iter()
                        .any(|h| crate::audit::host_stats::host_matches(h, req.host())))
        })?;
        let user = account(req, body, &e.user_fields)?;
        Some(Login {
            endpoint: i,
            user_hash: self.hash(&user),
            user,
        })
    }

    /// Before forwarding: refuse attempts on an attacked account or from a stuffing JA4.
    pub fn check(&self, l: &Login, req: &ReqView, now: u64) -> Option<(Finding, Action)> {
        let e = &self.cfg[l.endpoint].0;
        let blocked = |k: Kind, h: u64| {
            self.tracks
                .get(&(l.endpoint, k, h))
                .is_some_and(|t| t.blocked_until > now)
        };
        if blocked(Kind::User, l.user_hash) {
            return Some((
                finding(
                    "ato-account-attack",
                    &l.user,
                    format!(
                        "account under a distributed login attack on {}; attempts get {}",
                        e.name,
                        e.action.as_str()
                    ),
                ),
                e.action,
            ));
        }
        if let Some(j) = req.ja4()
            && blocked(Kind::Ja4, self.hash(j))
        {
            return Some((
                finding(
                    "ato-ja4-stuffing",
                    j,
                    format!("TLS fingerprint used for credential stuffing on {}", e.name),
                ),
                e.action,
            ));
        }
        None
    }

    /// Record a failed login for track (ep, k, key) with value `val`; the distinct values within
    /// the endpoint's window.
    fn note(&self, ep: usize, k: Kind, key: u64, val: u64, now: u64) -> u32 {
        use std::sync::atomic::Ordering::Relaxed;
        let e = &self.cfg[ep].0;
        let window_ms = e.window_secs.max(10) * 1000;
        let limit = match k {
            Kind::User => e.max_ips_per_user,
            Kind::Ip => e.max_users_per_ip,
            Kind::Ja4 => e.max_users_per_ja4,
        };
        let cap = (limit as usize).clamp(1, MAX_SEEN);
        if let Some(mut t) = self.tracks.get_mut(&(ep, k, key)) {
            t.push(now, val, cap);
            return t.distinct(now, window_ms);
        }
        if self.count.load(Relaxed) >= MAX_TRACKS {
            // Full: sweep stale tracks at most once per SWEEP_MS, never per request.
            let last = self.swept_ms.load(Relaxed);
            if now.saturating_sub(last) >= SWEEP_MS
                && self
                    .swept_ms
                    .compare_exchange(last, now, Relaxed, Relaxed)
                    .is_ok()
            {
                self.tracks.retain(|_, t| {
                    t.blocked_until > now
                        || t.seen
                            .back()
                            .is_some_and(|(x, _)| now.saturating_sub(*x) <= window_ms)
                });
                self.count.store(self.tracks.len(), Relaxed);
            }
            if self.count.load(Relaxed) >= MAX_TRACKS {
                return 0;
            }
        }
        let mut t = match self.tracks.entry((ep, k, key)) {
            dashmap::Entry::Occupied(o) => o.into_ref(),
            dashmap::Entry::Vacant(v) => {
                self.count.fetch_add(1, Relaxed);
                v.insert(Track::default())
            }
        };
        t.push(now, val, cap);
        t.distinct(now, window_ms)
    }

    /// Block `key` until `until`; true when it was not blocked already (report once).
    #[allow(clippy::too_many_arguments)]
    fn block(
        &self,
        ep: usize,
        k: Kind,
        key: u64,
        now: u64,
        until: u64,
        label: &str,
        count: u32,
    ) -> bool {
        let mut t = match self.tracks.entry((ep, k, key)) {
            dashmap::Entry::Occupied(o) => o.into_ref(),
            dashmap::Entry::Vacant(v) => {
                self.count
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                v.insert(Track::default())
            }
        };
        let fresh = t.blocked_until <= now;
        t.blocked_until = t.blocked_until.max(until);
        if fresh {
            t.label = Some(crate::core::truncate(label, 128).into());
            t.blocked_at_count = count;
        }
        fresh
    }

    /// Endpoints and what is blocked right now (`GET /api/ato`): accounts under attack, IPs and
    /// TLS fingerprints used for credential stuffing, newest first (at most `limit`).
    pub fn json(&self, now: u64, limit: usize) -> serde_json::Value {
        let mut blocked: Vec<(u64, serde_json::Value)> = self
            .tracks
            .iter()
            .filter(|t| t.value().blocked_until > now)
            .map(|t| {
                let (ep, k, _) = *t.key();
                let v = t.value();
                (
                    v.blocked_until,
                    serde_json::json!({
                        "endpoint": self.cfg.get(ep).map(|e| e.0.name.as_str()),
                        "kind": kind_name(k),
                        "value": v.label.as_deref(),
                        "count": v.blocked_at_count,
                        "until_ms": v.blocked_until,
                    }),
                )
            })
            .collect();
        blocked.sort_by_key(|b| std::cmp::Reverse(b.0));
        let n = blocked.len();
        serde_json::json!({
            "endpoints": self.cfg.iter().map(|(e, _)| serde_json::json!({
                "name": e.name, "paths": e.paths, "hosts": e.hosts,
                "window_secs": e.window_secs, "max_ips_per_user": e.max_ips_per_user,
                "max_users_per_ip": e.max_users_per_ip, "max_users_per_ja4": e.max_users_per_ja4,
                "action": e.action.as_str(), "block_secs": e.block_secs, "ban_ip_secs": e.ban_ip_secs,
            })).collect::<Vec<_>>(),
            "tracked": self.count.load(std::sync::atomic::Ordering::Relaxed),
            "blocked_total": n,
            "blocked": blocked.into_iter().take(limit).map(|b| b.1).collect::<Vec<_>>(),
        })
    }

    /// Lift a block: `kind` is account, ip or ja4, `value` as listed. Returns the endpoints and
    /// the normalized value where one was lifted.
    pub fn unblock(
        &self,
        endpoint: &str,
        kind: &str,
        value: &str,
        now: u64,
    ) -> Vec<(String, String)> {
        let Some(k) = kind_of(kind) else {
            return Vec::new();
        };
        let value = match k {
            Kind::User => value.trim().to_lowercase(),
            _ => value.trim().to_string(),
        };
        let key = self.hash(&value);
        let mut lifted = Vec::new();
        for (i, (e, _)) in self.cfg.iter().enumerate() {
            if !endpoint.is_empty() && e.name != endpoint {
                continue;
            }
            if let Some(mut t) = self.tracks.get_mut(&(i, k, key))
                && t.blocked_until > now
            {
                t.blocked_until = 0;
                t.seen.clear();
                lifted.push((e.name.clone(), value.clone()));
            }
        }
        lifted
    }

    /// A block or a lift from another node (`ato/` cluster keys): `until_ms` at or before `now`
    /// lifts it. Not replicated again.
    pub fn restore(
        &self,
        endpoint: &str,
        kind: &str,
        value: &str,
        until_ms: u64,
        count: u32,
        now: u64,
    ) {
        let (Some(ep), Some(k)) = (
            self.cfg.iter().position(|(e, _)| e.name == endpoint),
            kind_of(kind),
        ) else {
            return;
        };
        let key = self.hash(value);
        if until_ms <= now {
            if let Some(mut t) = self.tracks.get_mut(&(ep, k, key)) {
                t.blocked_until = 0;
                t.seen.clear();
            }
            return;
        }
        self.block(ep, k, key, now, until_ms, value, count);
    }

    /// Tell the other cluster nodes about a block made here.
    fn replicate(&self, ep: usize, k: Kind, value: &str, until_ms: u64, count: u32) {
        crate::cluster::on_ato_block(&self.cfg[ep].0.name, kind_name(k), value, until_ms, count);
    }

    /// After the upstream answered: count a failed login and say what tripped.
    /// Returns findings for this event and an IP ban (seconds, reason) when one is due.
    pub fn observe(
        &self,
        l: &Login,
        ip: IpAddr,
        ja4: Option<&str>,
        status: u16,
        now: u64,
    ) -> (Vec<Finding>, Option<(u64, String)>) {
        let e = &self.cfg[l.endpoint].0;
        if !e.failure_status.contains(&status) {
            return (Vec::new(), None);
        }
        let iph = self.hash(&ip.to_string());
        let mut f = Vec::new();
        let mut ban = None;
        let ips = self.note(l.endpoint, Kind::User, l.user_hash, iph, now);
        if e.max_ips_per_user > 0
            && ips >= e.max_ips_per_user
            && self.block(
                l.endpoint,
                Kind::User,
                l.user_hash,
                now,
                now + e.block_secs * 1000,
                &l.user,
                ips,
            )
        {
            self.replicate(
                l.endpoint,
                Kind::User,
                &l.user,
                now + e.block_secs * 1000,
                ips,
            );
            f.push(finding(
                "ato-account-attack",
                &l.user,
                format!(
                    "failed logins to one account from {ips} IPs within {} s on {}",
                    e.window_secs, e.name
                ),
            ));
        }
        let users = self.note(l.endpoint, Kind::Ip, iph, l.user_hash, now);
        if e.max_users_per_ip > 0
            && users >= e.max_users_per_ip
            && self.block(
                l.endpoint,
                Kind::Ip,
                iph,
                now,
                now + e.ban_ip_secs.max(1) * 1000,
                &ip.to_string(),
                users,
            )
        {
            self.replicate(
                l.endpoint,
                Kind::Ip,
                &ip.to_string(),
                now + e.ban_ip_secs.max(1) * 1000,
                users,
            );
            let msg = format!(
                "credential stuffing: failed logins to {users} accounts from one IP within {} s on {}",
                e.window_secs, e.name
            );
            f.push(finding("ato-ip-stuffing", &ip.to_string(), msg.clone()));
            if e.ban_ip_secs > 0 {
                ban = Some((e.ban_ip_secs, msg));
            }
        }
        if let Some(j) = ja4 {
            let jh = self.hash(j);
            let users = self.note(l.endpoint, Kind::Ja4, jh, l.user_hash, now);
            if e.max_users_per_ja4 > 0
                && users >= e.max_users_per_ja4
                && self.block(
                    l.endpoint,
                    Kind::Ja4,
                    jh,
                    now,
                    now + e.block_secs * 1000,
                    j,
                    users,
                )
            {
                self.replicate(l.endpoint, Kind::Ja4, j, now + e.block_secs * 1000, users);
                f.push(finding("ato-ja4-stuffing", j, format!("failed logins to {users} accounts from one TLS fingerprint within {} s on {}", e.window_secs, e.name)));
            }
        }
        (f, ban)
    }
}

fn finding(id: &str, evidence: &str, message: String) -> Finding {
    Finding {
        rule_id: id.into(),
        category: Category::Bot,
        score: 0,
        location: Location::Body("login".into()),
        evidence: crate::core::truncate(evidence, 120),
        message,
    }
}

/// The account name from a JSON or form body (lowercased, trimmed, at most 128 characters).
fn account(req: &ReqView, body: &crate::core::DecodedBody, fields: &[String]) -> Option<String> {
    let ct = req.content_type().to_ascii_lowercase();
    let v = if ct.contains("json") {
        let j = body.json()?;
        fields.iter().find_map(|f| match &j[f.as_str()] {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })?
    } else {
        let body = std::str::from_utf8(&body.bytes).ok()?;
        fields
            .iter()
            .find_map(|f| crate::bot::glob::query_param(body, f))?
    };
    let v = v.trim().to_lowercase();
    (!v.is_empty()).then(|| v.chars().take(128).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Ato {
        fn login_plain(&self, req: &ReqView, path: &str) -> Option<Login> {
            self.login(req, &crate::core::DecodedBody::plain(req.body, false), path)
        }
    }

    fn req<'a>(
        m: &'a http::Method,
        u: &'a http::Uri,
        h: &'a http::HeaderMap,
        body: &'a [u8],
    ) -> ReqView<'a> {
        ReqView {
            client_ip: "192.0.2.1".parse().unwrap(),
            method: m,
            uri: u,
            path: "/login",
            query: "",
            headers: h,
            body,
            body_truncated: false,
            tls: None,
        }
    }

    #[test]
    fn detects_the_three_patterns() {
        let a = Ato::compile(&AtoConfig {
            endpoints: vec![AtoEndpoint {
                max_ips_per_user: 3,
                max_users_per_ip: 4,
                max_users_per_ja4: 5,
                ..Default::default()
            }],
        })
        .unwrap();
        let m = http::Method::POST;
        let u: http::Uri = "/login".parse().unwrap();
        let mut h = http::HeaderMap::new();
        h.insert("content-type", "application/json".parse().unwrap());
        let t = 1_800_000_000_000;
        let login = |user: &str| {
            let body = format!(r#"{{"email":"{user}","password":"x"}}"#);
            a.login_plain(&req(&m, &u, &h, body.as_bytes()), "/login")
                .unwrap()
        };
        // One account from 3 IPs: an attack on the account.
        let l = login("Alice@Example.com");
        assert_eq!(l.user, "alice@example.com");
        let mut hits = Vec::new();
        for i in 0..3 {
            let (f, _) = a.observe(
                &l,
                format!("198.51.100.{i}").parse().unwrap(),
                None,
                401,
                t + i,
            );
            hits.extend(f.into_iter().map(|x| x.rule_id));
        }
        assert_eq!(hits, ["ato-account-attack"]);
        let (f, act) = a.check(&l, &req(&m, &u, &h, b""), t + 10).unwrap();
        assert_eq!(
            (f.rule_id.as_str(), act),
            ("ato-account-attack", Action::Challenge)
        );
        assert!(
            a.check(&login("bob"), &req(&m, &u, &h, b""), t + 10)
                .is_none()
        );
        // One IP trying 4 accounts: stuffing, with a ban.
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let mut ban = None;
        for i in 0..4 {
            let (_, b) = a.observe(&login(&format!("user{i}")), ip, None, 401, t + 100 + i);
            ban = ban.or(b);
        }
        assert_eq!(ban.unwrap().0, 3600);
        // The console lists what is blocked, with the account and the IP, and can lift it.
        let j = a.json(t + 300, 50);
        assert_eq!(j["blocked_total"], 2, "{j}");
        let vals: Vec<&str> = j["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["value"].as_str().unwrap())
            .collect();
        assert!(
            vals.contains(&"alice@example.com") && vals.contains(&"203.0.113.9"),
            "{vals:?}"
        );
        assert_eq!(
            a.unblock("", "account", "Alice@Example.com", t + 300),
            [("login".to_string(), "alice@example.com".to_string())]
        );
        assert!(
            a.check(&l, &req(&m, &u, &h, b""), t + 300).is_none(),
            "lifted"
        );
        assert!(a.unblock("", "account", "nobody", t + 300).is_empty());
        assert_eq!(a.json(t + 300, 50)["blocked_total"], 1);
        // Successful logins do not count.
        assert!(
            a.observe(&login("carol"), ip, None, 200, t + 200)
                .0
                .is_empty()
        );
        // Outside the window the counts start again.
        let l = login("dave");
        for i in 0..2 {
            a.observe(&l, format!("192.0.2.{i}").parse().unwrap(), None, 401, t);
        }
        let (f, _) = a.observe(&l, "192.0.2.9".parse().unwrap(), None, 401, t + 700_000);
        assert!(f.is_empty(), "the first two are older than the window");
    }

    #[test]
    fn reads_form_bodies_and_skips_other_paths() {
        let a = Ato::compile(&AtoConfig {
            endpoints: vec![AtoEndpoint {
                paths: vec!["/auth/*".into()],
                ..Default::default()
            }],
        })
        .unwrap();
        let m = http::Method::POST;
        let u: http::Uri = "/auth/login".parse().unwrap();
        let mut h = http::HeaderMap::new();
        h.insert(
            "content-type",
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        let r = req(&m, &u, &h, b"username=Bob%40x.uz&password=1");
        assert_eq!(a.login_plain(&r, "/auth/login").unwrap().user, "bob@x.uz");
        assert!(a.login_plain(&r, "/other").is_none());
        let g = http::Method::GET;
        assert!(
            a.login_plain(&req(&g, &u, &h, b"username=bob"), "/auth/login")
                .is_none(),
            "POST only"
        );
    }

    #[test]
    fn tracks_keep_distinct_values_up_to_the_limit() {
        let mut t = Track::default();
        for n in 0..10_000u64 {
            t.push(n, n % 7, 5);
        }
        assert_eq!(t.seen.len(), 5, "bounded by the limit");
        let mut t = Track::default();
        for n in 0..100u64 {
            t.push(n, 42, 5);
        }
        assert_eq!(
            t.distinct(100, 1_000),
            1,
            "repeats of one value are one entry"
        );
    }
}
