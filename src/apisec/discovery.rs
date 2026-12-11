//! API discovery: every endpoint seen in the traffic as host + method + route template
//! (`/api/v1/users/{id}`), with its traffic, errors, attacks and upstream time. Compared with an
//! `[[api.schema]]`, an endpoint is *documented* or *shadow* (served but not in the schema), and a
//! schema operation never seen is a *zombie* candidate.

use crate::audit::host_stats::route_template;
use crate::core::{Action, Event};
use dashmap::DashMap;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// One endpoint: its key in text and counters updated without a write lock.
struct Ep {
    host: String,
    method: String,
    template: String,
    requests: AtomicU64,
    s4xx: AtomicU64,
    s5xx: AtomicU64,
    flagged: AtomicU64,
    first_ms: AtomicU64,
    last_ms: AtomicU64,
    /// Upstream time, microseconds.
    up_us_sum: AtomicU64,
    up_n: AtomicU64,
}

impl Ep {
    fn new(host: &str, method: &str, template: &str) -> Self {
        Self {
            host: host.to_ascii_lowercase(),
            method: method.to_string(),
            template: template.to_string(),
            requests: AtomicU64::new(0),
            s4xx: AtomicU64::new(0),
            s5xx: AtomicU64::new(0),
            flagged: AtomicU64::new(0),
            first_ms: AtomicU64::new(0),
            last_ms: AtomicU64::new(0),
            up_us_sum: AtomicU64::new(0),
            up_n: AtomicU64::new(0),
        }
    }

    fn is(&self, host: &str, method: &str, template: &str) -> bool {
        self.host.eq_ignore_ascii_case(host) && self.method == method && self.template == template
    }

    fn record(&self, ev: &Event) {
        self.requests.fetch_add(1, Relaxed);
        match ev.status / 100 {
            4 => {
                self.s4xx.fetch_add(1, Relaxed);
            }
            5 => {
                self.s5xx.fetch_add(1, Relaxed);
            }
            _ => {}
        }
        if ev.action != Action::Allow || ev.monitored {
            self.flagged.fetch_add(1, Relaxed);
        }
        let _ = self
            .first_ms
            .compare_exchange(0, ev.ts_ms, Relaxed, Relaxed);
        self.last_ms.fetch_max(ev.ts_ms, Relaxed);
        if let Some(u) = ev.upstream_ms {
            self.up_us_sum.fetch_add((u * 1000.0) as u64, Relaxed);
            self.up_n.fetch_add(1, Relaxed);
        }
    }
}

/// Bounded catalog; endpoints past the capacity are counted as `other`.
///
/// Called for every request: a known endpoint costs one hash and a read lock on one shard (its
/// counters are atomics), with no allocation unless the path holds ids to template.
pub struct Catalog {
    map: DashMap<u64, Ep>,
    count: AtomicU64,
    cap: AtomicU64,
    other: AtomicU64,
}

impl Default for Catalog {
    fn default() -> Self {
        Self {
            map: DashMap::new(),
            count: AtomicU64::new(0),
            cap: AtomicU64::new(5000),
            other: AtomicU64::new(0),
        }
    }
}

const STATIC: &[&str] = &[
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".avif", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".mp3", ".pdf", ".zip",
];

/// Whether the path ends in a static-asset extension (any case), without allocating.
fn is_static(path: &str) -> bool {
    let b = path.as_bytes();
    STATIC
        .iter()
        .any(|x| b.len() >= x.len() && b[b.len() - x.len()..].eq_ignore_ascii_case(x.as_bytes()))
}

fn key(host: &str, method: &str, template: &str) -> u64 {
    use std::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for b in host.bytes() {
        h.write_u8(b.to_ascii_lowercase());
    }
    h.write_u8(0);
    h.write(method.as_bytes());
    h.write_u8(0);
    h.write(template.as_bytes());
    h.finish()
}

impl Catalog {
    pub fn set_capacity(&self, n: usize) {
        self.cap.store(n as u64, Relaxed);
    }

    pub fn observe(&self, ev: &Event) {
        let cap = self.cap.load(Relaxed);
        if cap == 0 || is_static(&ev.path) {
            return;
        }
        let host = ev
            .host
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.');
        let template = route_template(&ev.path);
        let k = key(host, &ev.method, &template);
        if let Some(e) = self.map.get(&k) {
            if e.is(host, &ev.method, &template) {
                e.record(ev);
            } else {
                // A hash collision: rare enough to count with the overflow.
                self.other.fetch_add(1, Relaxed);
            }
            return;
        }
        if self.count.load(Relaxed) >= cap {
            self.other.fetch_add(1, Relaxed);
            return;
        }
        let e = match self.map.entry(k) {
            dashmap::Entry::Occupied(o) => o.into_ref().downgrade(),
            dashmap::Entry::Vacant(v) => {
                self.count.fetch_add(1, Relaxed);
                v.insert(Ep::new(host, &ev.method, &template)).downgrade()
            }
        };
        if e.is(host, &ev.method, &template) {
            e.record(ev);
        } else {
            self.other.fetch_add(1, Relaxed);
        }
    }

    /// Endpoints (optionally of one host), busiest first, with their schema status, plus the
    /// schema operations never seen.
    pub fn json(&self, host: Option<&str>, api: &super::ApiSec, limit: usize) -> Value {
        let mut rows: Vec<Value> = Vec::new();
        let mut seen: std::collections::HashSet<(usize, String, String)> = Default::default();
        for e in self.map.iter() {
            let v = e.value();
            let (h, m, t) = (&v.host, &v.method, &v.template);
            if host.is_some_and(|x| !crate::audit::host_stats::host_matches(x, h)) {
                continue;
            }
            // The template's own path stands for the endpoint in the schema check.
            let probe = t.replace("{id}", "1");
            let schema = api.schemas.iter().enumerate().find(|(_, s)| {
                api.schema_for(h, &probe)
                    .is_some_and(|x| std::ptr::eq(x, *s))
            });
            let status = match schema {
                None => Value::Null,
                Some((i, s)) => match s.routes.iter().find(|r| r.matches(&probe)) {
                    Some(r)
                        if r.methods.iter().any(|x| x == m)
                            || m == "OPTIONS"
                            || (m == "HEAD" && r.methods.iter().any(|x| x == "GET")) =>
                    {
                        seen.insert((i, r.template.clone(), m.clone()));
                        json!("documented")
                    }
                    Some(_) => json!("wrong method"),
                    None => json!("shadow"),
                },
            };
            let up_n = v.up_n.load(Relaxed);
            rows.push(json!({
                "host": h, "method": m, "route": t,
                "requests": v.requests.load(Relaxed), "s4xx": v.s4xx.load(Relaxed),
                "s5xx": v.s5xx.load(Relaxed), "flagged": v.flagged.load(Relaxed),
                "first_ms": v.first_ms.load(Relaxed), "last_ms": v.last_ms.load(Relaxed),
                "upstream_ms": (up_n > 0).then(|| v.up_us_sum.load(Relaxed) as f64 / 1000.0 / up_n as f64),
                "schema": status,
            }));
        }
        rows.sort_by(|a, b| b["requests"].as_u64().cmp(&a["requests"].as_u64()));
        let total = rows.len();
        rows.truncate(limit);
        let mut zombies = Vec::new();
        for (i, s) in api.schemas.iter().enumerate() {
            if host.is_some_and(|x| {
                !s.hosts.is_empty()
                    && !s
                        .hosts
                        .iter()
                        .any(|h| crate::audit::host_stats::host_matches(h, x))
            }) {
                continue;
            }
            for r in &s.routes {
                for m in &r.methods {
                    if !seen.contains(&(i, r.template.clone(), m.clone())) {
                        zombies.push(json!({ "schema": s.file, "method": m, "route": r.template }));
                    }
                }
            }
        }
        json!({
            "endpoints": rows,
            "total": total,
            "other": self.other.load(Relaxed),
            "capacity": self.cap.load(Relaxed),
            "zombies": zombies,
            "schemas": api.schemas.iter().map(super::schema_json).collect::<Vec<_>>(),
        })
    }
}
