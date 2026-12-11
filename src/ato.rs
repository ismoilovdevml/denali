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
    /// (ms, hashed value) of recent failures.
    seen: VecDeque<(u64, u64)>,
    blocked_until: u64,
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
        let mut v: Vec<u64> = self.seen.iter().map(|x| x.1).collect();
        v.sort_unstable();
        v.dedup();
        v.len() as u32
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    User,
    Ip,
    Ja4,
}

const MAX_TRACKS: usize = 200_000;
const MAX_SEEN: usize = 512;

/// One login request in flight: which endpoint, whose account.
pub struct Login {
    pub endpoint: usize,
    pub user: String,
    user_hash: u64,
}

pub struct Ato {
    cfg: Vec<(AtoEndpoint, Vec<regex::Regex>)>,
    tracks: DashMap<(usize, Kind, u64), Track>,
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

    fn note(&self, ep: usize, k: Kind, key: u64, val: u64, now: u64, window_ms: u64) -> u32 {
        if self.tracks.len() >= MAX_TRACKS && !self.tracks.contains_key(&(ep, k, key)) {
            self.tracks.retain(|_, t| {
                t.blocked_until > now
                    || t.seen
                        .back()
                        .is_some_and(|(x, _)| now.saturating_sub(*x) <= window_ms)
            });
            if self.tracks.len() >= MAX_TRACKS {
                return 0;
            }
        }
        let mut t = self.tracks.entry((ep, k, key)).or_default();
        t.seen.push_back((now, val));
        if t.seen.len() > MAX_SEEN {
            t.seen.pop_front();
        }
        t.distinct(now, window_ms)
    }

    /// Block `key` until `until`; true when it was not blocked already (report once).
    fn block(&self, ep: usize, k: Kind, key: u64, now: u64, until: u64) -> bool {
        let mut t = self.tracks.entry((ep, k, key)).or_default();
        let fresh = t.blocked_until <= now;
        t.blocked_until = t.blocked_until.max(until);
        fresh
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
        let w = e.window_secs.max(10) * 1000;
        let iph = self.hash(&ip.to_string());
        let mut f = Vec::new();
        let mut ban = None;
        let ips = self.note(l.endpoint, Kind::User, l.user_hash, iph, now, w);
        if e.max_ips_per_user > 0
            && ips >= e.max_ips_per_user
            && self.block(
                l.endpoint,
                Kind::User,
                l.user_hash,
                now,
                now + e.block_secs * 1000,
            )
        {
            f.push(finding(
                "ato-account-attack",
                &l.user,
                format!(
                    "failed logins to one account from {ips} IPs within {} s on {}",
                    e.window_secs, e.name
                ),
            ));
        }
        let users = self.note(l.endpoint, Kind::Ip, iph, l.user_hash, now, w);
        if e.max_users_per_ip > 0
            && users >= e.max_users_per_ip
            && self.block(
                l.endpoint,
                Kind::Ip,
                iph,
                now,
                now + e.ban_ip_secs.max(1) * 1000,
            )
        {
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
            let users = self.note(l.endpoint, Kind::Ja4, jh, l.user_hash, now, w);
            if e.max_users_per_ja4 > 0
                && users >= e.max_users_per_ja4
                && self.block(l.endpoint, Kind::Ja4, jh, now, now + e.block_secs * 1000)
            {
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
}
