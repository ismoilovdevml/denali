//! Object enumeration (BOLA / IDOR): one client walking through other people's objects.
//!
//! The request is clean (valid JSON, a real token, no injection), so no signature sees it. What
//! gives it away is the pattern: one identity asking for `/api/accounts/{id}` with 10001, 10002,
//! 10003 ... An ordinary customer touches a handful of their own objects. For every identity
//! (`key`: a JWT subject, an API-key header, a session cookie, or the IP) and route template
//! (`/api/accounts/{id}`, per host), the distinct ids within `window_secs` are counted; past
//! `max_ids` the identity is flagged (and, with `action = "block"` or `"challenge"`, stopped on
//! that route for `block_secs`). Memory is bounded: ids are kept as hashes, at most `max_ids + 1`
//! per track and 100,000 tracks.

use crate::bot::LimitKey;
use crate::core::{Action, Category, Finding, Location, ReqView};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::hash::Hasher;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

/// `[bola]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct BolaConfig {
    pub enabled: bool,
    /// Who is counted: `jwt_sub`, `header:<name>`, `cookie:<name>`, `ja4` or `ip`. Requests
    /// without that identity are counted by IP.
    pub key: String,
    /// Distinct object ids one identity may touch on one route within the window.
    pub max_ids: u32,
    pub window_secs: u64,
    /// `log` (default: flag only), `challenge` or `block`.
    pub action: Action,
    /// How long a flagged identity stays blocked or challenged on that route.
    pub block_secs: u64,
    /// Path globs to watch (`/api/accounts/*`); empty = every path with an id in it.
    pub paths: Vec<String>,
    /// Hosts to watch; empty = every host.
    pub hosts: Vec<String>,
}

impl Default for BolaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            key: "jwt_sub".into(),
            max_ids: 30,
            window_secs: 300,
            action: Action::Log,
            block_secs: 900,
            paths: Vec::new(),
            hosts: Vec::new(),
        }
    }
}

#[derive(Default)]
struct Track {
    /// (unix seconds, id hash), distinct ids only, oldest first.
    ids: VecDeque<(u32, u64)>,
    blocked_until: u64,
    /// Set once flagged: who, where, when and how often, for the Health page.
    flagged: Option<Box<Flagged>>,
}

struct Flagged {
    who: String,
    host: String,
    template: String,
    at_ms: u64,
    times: u32,
}

const MAX_TRACKS: usize = 100_000;

pub struct Bola {
    cfg: BolaConfig,
    key: LimitKey,
    paths: Vec<regex::Regex>,
    tracks: DashMap<u64, Track>,
    count: AtomicUsize,
    swept_ms: AtomicU64,
    seed: u64,
}

impl Bola {
    pub fn compile(cfg: &BolaConfig) -> anyhow::Result<Self> {
        let key = LimitKey::parse(&cfg.key).map_err(|e| anyhow::anyhow!("bola.key: {e}"))?;
        if cfg.enabled && cfg.max_ids == 0 {
            anyhow::bail!("bola.max_ids must be at least 1");
        }
        let paths = cfg
            .paths
            .iter()
            .map(|g| {
                regex::Regex::new(&format!("^{}$", regex::escape(g).replace(r"\*", ".*")))
                    .map_err(|e| anyhow::anyhow!("bola.paths {g:?}: {e}"))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            cfg: cfg.clone(),
            key,
            paths,
            tracks: DashMap::new(),
            count: AtomicUsize::new(0),
            swept_ms: AtomicU64::new(0),
            seed: rand::random(),
        })
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    /// Settings, tracked identities and the most recent flagged ones (Health page).
    pub fn status(&self, now_ms: u64, limit: usize) -> serde_json::Value {
        let mut flagged: Vec<serde_json::Value> = Vec::new();
        let mut all: Vec<(u64, serde_json::Value)> = self
            .tracks
            .iter()
            .filter_map(|t| {
                let f = t.flagged.as_ref()?;
                Some((
                    f.at_ms,
                    serde_json::json!({
                        "who": f.who,
                        "host": f.host,
                        "route": f.template,
                        "at_ms": f.at_ms,
                        "times": f.times,
                        "blocked_until_ms": (t.blocked_until > now_ms).then_some(t.blocked_until),
                    }),
                ))
            })
            .collect();
        let total = all.len();
        all.sort_by_key(|x| std::cmp::Reverse(x.0));
        flagged.extend(all.into_iter().take(limit).map(|(_, v)| v));
        serde_json::json!({
            "enabled": self.cfg.enabled,
            "key": self.cfg.key,
            "max_ids": self.cfg.max_ids,
            "window_secs": self.cfg.window_secs,
            "action": self.cfg.action.as_str(),
            "tracked": self.count.load(Relaxed),
            "flagged_total": total,
            "flagged": flagged,
        })
    }

    fn hash(&self, parts: &[&str]) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        h.write_u64(self.seed);
        for p in parts {
            h.write(p.as_bytes());
            h.write_u8(0xff);
        }
        h.finish()
    }

    /// Count this request's object id; a finding (and the action) when its identity is
    /// enumerating, or already flagged, on this route.
    pub fn check(
        &self,
        req: &ReqView,
        path: &str,
        host: &str,
        now_ms: u64,
    ) -> Option<(Finding, Action)> {
        if !self.cfg.enabled {
            return None;
        }
        let template = crate::audit::host_stats::route_template(path);
        let std::borrow::Cow::Owned(template) = template else {
            return None; // no id in the path
        };
        if !self.paths.is_empty() && !self.paths.iter().any(|p| p.is_match(path)) {
            return None;
        }
        let host = crate::net::host::normalized_host(host);
        if !self.cfg.hosts.is_empty()
            && !self
                .cfg
                .hosts
                .iter()
                .any(|h| crate::config::host_matches(h, &host))
        {
            return None;
        }
        let (who_kind, who) = match self.key.identity(req) {
            Some(id) => (self.key.label(), id),
            None => ("ip".to_string(), req.client_ip.to_string()),
        };
        // The id: the path segments the template replaced.
        let id: Vec<&str> = path
            .split('/')
            .zip(template.split('/'))
            .filter(|(p, t)| p != t)
            .map(|(p, _)| p)
            .collect();
        let tk = self.hash(&[&who_kind, &who, &host, &template]);
        let idh = self.hash(&id);
        let now_s = (now_ms / 1000) as u32;
        let window = self.cfg.window_secs.max(10);
        let cap = (self.cfg.max_ids as usize).saturating_add(1).min(1024);
        if self.count.load(Relaxed) >= MAX_TRACKS && !self.tracks.contains_key(&tk) {
            let last = self.swept_ms.load(Relaxed);
            if now_ms >= last + 5_000
                && self
                    .swept_ms
                    .compare_exchange(last, now_ms, Relaxed, Relaxed)
                    .is_ok()
            {
                let horizon = now_s.saturating_sub(window as u32);
                self.tracks.retain(|_, t| {
                    t.blocked_until > now_ms
                        || t.ids.back().is_some_and(|(s, _)| *s >= horizon)
                        || t.flagged
                            .as_ref()
                            .is_some_and(|f| f.at_ms + 3_600_000 > now_ms)
                });
                self.count.store(self.tracks.len(), Relaxed);
            }
            if self.count.load(Relaxed) >= MAX_TRACKS {
                return None;
            }
        }
        let mut t = match self.tracks.entry(tk) {
            dashmap::Entry::Occupied(o) => o.into_ref(),
            dashmap::Entry::Vacant(v) => {
                self.count.fetch_add(1, Relaxed);
                v.insert(Track::default())
            }
        };
        let who_short = crate::core::truncate(&who, 64);
        if t.blocked_until > now_ms {
            return Some((
                finding(
                    &template,
                    &who_short,
                    format!(
                        "{who_kind} {who_short} is enumerating {template}; requests there get {}",
                        self.cfg.action.as_str()
                    ),
                ),
                self.cfg.action,
            ));
        }
        let horizon = now_s.saturating_sub(window as u32);
        while t.ids.front().is_some_and(|(s, _)| *s < horizon) {
            t.ids.pop_front();
        }
        if let Some(p) = t.ids.iter().position(|(_, h)| *h == idh) {
            t.ids.remove(p);
        }
        t.ids.push_back((now_s, idh));
        while t.ids.len() > cap {
            t.ids.pop_front();
        }
        let n = t.ids.len();
        if n > self.cfg.max_ids as usize {
            if self.cfg.action != Action::Log {
                t.blocked_until = now_ms + self.cfg.block_secs.max(1) * 1000;
            }
            t.ids.clear();
            let times = t.flagged.as_ref().map_or(0, |f| f.times) + 1;
            t.flagged = Some(Box::new(Flagged {
                who: format!("{who_kind} {who_short}"),
                host: host.clone(),
                template: template.clone(),
                at_ms: now_ms,
                times,
            }));
            return Some((
                finding(
                    &template,
                    &who_short,
                    format!(
                        "{who_kind} {who_short} touched more than {} different {template} objects within {window} s (object enumeration, BOLA/IDOR)",
                        self.cfg.max_ids
                    ),
                ),
                self.cfg.action,
            ));
        }
        None
    }
}

fn finding(template: &str, who: &str, message: String) -> Finding {
    Finding {
        rule_id: "bola-enumeration".into(),
        category: Category::Bot,
        score: 0,
        location: Location::Path,
        evidence: crate::core::truncate(&format!("{who} {template}"), 120),
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req<'a>(
        m: &'a http::Method,
        u: &'a http::Uri,
        h: &'a http::HeaderMap,
        ip: &str,
    ) -> ReqView<'a> {
        ReqView {
            client_ip: ip.parse().unwrap(),
            method: m,
            uri: u,
            path: u.path(),
            query: "",
            headers: h,
            body: b"",
            body_truncated: false,
            tls: None,
        }
    }

    fn bearer(sub: &str) -> http::HeaderMap {
        use base64::Engine as _;
        let p = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!(r#"{{"sub":"{sub}"}}"#));
        let mut h = http::HeaderMap::new();
        h.insert("authorization", format!("Bearer x.{p}.y").parse().unwrap());
        h
    }

    #[test]
    fn one_user_walking_through_account_ids() {
        let b = Bola::compile(&BolaConfig {
            enabled: true,
            max_ids: 5,
            action: Action::Block,
            ..Default::default()
        })
        .unwrap();
        let m = http::Method::GET;
        let alice = bearer("alice");
        let t0 = 1_800_000_000_000u64;
        // Alice opens her 3 accounts again and again: fine.
        for round in 0..4 {
            for id in [10001, 10002, 10003] {
                let u: http::Uri = format!("/api/v1/accounts/{id}").parse().unwrap();
                assert!(
                    b.check(
                        &req(&m, &u, &alice, "10.0.0.5"),
                        u.path(),
                        "bank.uz",
                        t0 + round * 1000
                    )
                    .is_none()
                );
            }
        }
        // Mallory walks through ids: the sixth distinct one is flagged and the route is blocked.
        let mallory = bearer("mallory");
        let mut hit = None;
        for id in 20000..20006 {
            let u: http::Uri = format!("/api/v1/accounts/{id}").parse().unwrap();
            if let Some(x) = b.check(
                &req(&m, &u, &mallory, "10.0.0.6"),
                u.path(),
                "bank.uz",
                t0 + 5000,
            ) {
                hit = Some((id, x));
                break;
            }
        }
        let (at, (f, a)) = hit.expect("flagged");
        assert_eq!((at, a), (20005, Action::Block));
        assert!(f.message.contains("/api/v1/accounts/{id}"), "{}", f.message);
        let u: http::Uri = "/api/v1/accounts/1".parse().unwrap();
        assert!(
            b.check(
                &req(&m, &u, &mallory, "10.0.0.6"),
                u.path(),
                "bank.uz",
                t0 + 6000
            )
            .is_some(),
            "still blocked"
        );
        // Alice is not affected, and another route of Mallory's is counted apart.
        let u: http::Uri = "/api/v1/accounts/10001".parse().unwrap();
        assert!(
            b.check(
                &req(&m, &u, &alice, "10.0.0.5"),
                u.path(),
                "bank.uz",
                t0 + 6000
            )
            .is_none()
        );
        let u: http::Uri = "/api/v1/cards/77".parse().unwrap();
        assert!(
            b.check(
                &req(&m, &u, &mallory, "10.0.0.6"),
                u.path(),
                "bank.uz",
                t0 + 6000
            )
            .is_none()
        );
        let st = b.status(t0 + 6000, 10);
        assert_eq!(st["flagged_total"], 1);
        assert_eq!(st["flagged"][0]["who"], "JWT sub mallory");
        assert_eq!(st["flagged"][0]["route"], "/api/v1/accounts/{id}");
        assert!(st["flagged"][0]["blocked_until_ms"].is_u64());
        // Paths without an id are never counted; without a token the IP is the identity.
        let u: http::Uri = "/api/v1/accounts".parse().unwrap();
        assert!(
            b.check(
                &req(&m, &u, &http::HeaderMap::new(), "10.0.0.7"),
                u.path(),
                "bank.uz",
                t0
            )
            .is_none()
        );
        let anon = http::HeaderMap::new();
        let flagged = (30000..30010).any(|id| {
            let u: http::Uri = format!("/api/v1/accounts/{id}").parse().unwrap();
            b.check(&req(&m, &u, &anon, "198.51.100.9"), u.path(), "bank.uz", t0)
                .is_some()
        });
        assert!(flagged);
        // Disabled: nothing.
        let off = Bola::compile(&BolaConfig::default()).unwrap();
        let u: http::Uri = "/api/v1/accounts/1".parse().unwrap();
        assert!(
            off.check(&req(&m, &u, &alice, "10.0.0.5"), u.path(), "bank.uz", t0)
                .is_none()
        );
    }
}
