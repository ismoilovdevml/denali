//! API discovery: every endpoint seen in the traffic as host + method + route template
//! (`/api/v1/users/{id}`), with its traffic, errors, attacks and upstream time. Compared with an
//! `[[api.schema]]`, an endpoint is *documented* or *shadow* (served but not in the schema), and a
//! schema operation never seen is a *zombie* candidate.

use crate::audit::host_stats::route_template;
use crate::core::{Action, Event};
use dashmap::DashMap;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Default)]
struct Ep {
    requests: u64,
    s4xx: u64,
    s5xx: u64,
    flagged: u64,
    first_ms: u64,
    last_ms: u64,
    up_ms_sum: f64,
    up_n: u64,
}

/// Bounded catalog; endpoints past the capacity are counted as `other`.
pub struct Catalog {
    map: DashMap<(String, String, String), Ep>,
    cap: AtomicU64,
    other: AtomicU64,
}

impl Default for Catalog {
    fn default() -> Self {
        Self {
            map: DashMap::new(),
            cap: AtomicU64::new(5000),
            other: AtomicU64::new(0),
        }
    }
}

const STATIC: &[&str] = &[
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".avif", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".mp3", ".pdf", ".zip",
];

impl Catalog {
    pub fn set_capacity(&self, n: usize) {
        self.cap.store(n as u64, Relaxed);
    }

    pub fn observe(&self, ev: &Event) {
        let cap = self.cap.load(Relaxed);
        if cap == 0 {
            return;
        }
        let lower = ev.path.to_ascii_lowercase();
        if STATIC.iter().any(|x| lower.ends_with(x)) {
            return;
        }
        let host = ev
            .host
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let key = (
            host,
            ev.method.clone(),
            route_template(&ev.path).into_owned(),
        );
        if !self.map.contains_key(&key) && self.map.len() as u64 >= cap {
            self.other.fetch_add(1, Relaxed);
            return;
        }
        let mut e = self.map.entry(key).or_default();
        e.requests += 1;
        match ev.status / 100 {
            4 => e.s4xx += 1,
            5 => e.s5xx += 1,
            _ => {}
        }
        if ev.action != Action::Allow || ev.monitored {
            e.flagged += 1;
        }
        if e.first_ms == 0 {
            e.first_ms = ev.ts_ms;
        }
        e.last_ms = e.last_ms.max(ev.ts_ms);
        if let Some(u) = ev.upstream_ms {
            e.up_ms_sum += u;
            e.up_n += 1;
        }
    }

    /// Endpoints (optionally of one host), busiest first, with their schema status, plus the
    /// schema operations never seen.
    pub fn json(&self, host: Option<&str>, api: &super::ApiSec, limit: usize) -> Value {
        let mut rows: Vec<Value> = Vec::new();
        let mut seen: std::collections::HashSet<(usize, String, String)> = Default::default();
        for e in self.map.iter() {
            let (h, m, t) = e.key();
            if host.is_some_and(|x| !crate::audit::host_stats::host_matches(x, h)) {
                continue;
            }
            let v = e.value();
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
            rows.push(json!({
                "host": h, "method": m, "route": t,
                "requests": v.requests, "s4xx": v.s4xx, "s5xx": v.s5xx, "flagged": v.flagged,
                "first_ms": v.first_ms, "last_ms": v.last_ms,
                "upstream_ms": if v.up_n > 0 { Some(v.up_ms_sum / v.up_n as f64) } else { None },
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
