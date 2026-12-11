//! Attack campaigns: hostile events grouped by what they attack and how, split where they pause.
//!
//! A campaign is a run of non-allowed events with the same category, host and route template
//! (`/api/v1/items/{id}`) in which no two consecutive events are further apart than `gap_ms`.
//! "14:02-14:09: SQL injection on api.example.com/api/v1/items/{id}: 48 IPs, 12,400 requests,
//! 100% blocked" instead of 12,400 rows.

use super::host_stats::route_template;
use crate::core::{Action, Event};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

#[derive(Default)]
struct Run {
    first_ms: u64,
    last_ms: u64,
    events: u64,
    blocked: u64,
    challenged: u64,
    monitored: u64,
    ips: HashMap<String, u64>,
    rules: HashMap<String, u64>,
    countries: HashSet<String>,
    paths: HashSet<String>,
}

/// Group events (any order) into campaigns. `min_events` drops small runs; the result is sorted
/// by events, largest first, at most `limit`.
pub fn group<'a>(
    events: impl Iterator<Item = &'a Event>,
    gap_ms: u64,
    min_events: u64,
    limit: usize,
) -> Vec<Value> {
    // Newest-first input is common (the ring); sort by time within each key instead of globally.
    let mut by_key: HashMap<(String, String, String), Vec<&Event>> = HashMap::new();
    for e in events {
        if e.action == Action::Allow && !e.monitored {
            continue;
        }
        let Some(f) = e.findings.iter().max_by_key(|f| f.score) else {
            continue;
        };
        // Low bot hints are not attacks.
        if f.rule_id == "bot-suspicion" && e.findings.iter().all(|x| x.rule_id == "bot-suspicion") {
            continue;
        }
        let host = e.host.to_ascii_lowercase();
        let host = host.split(':').next().unwrap_or("").to_string();
        let key = (
            f.category.as_str().to_string(),
            host,
            route_template(&e.path).into_owned(),
        );
        by_key.entry(key).or_default().push(e);
    }
    let mut out: Vec<(Run, (String, String, String))> = Vec::new();
    for (key, mut evs) in by_key {
        evs.sort_by_key(|e| e.ts_ms);
        let mut cur: Option<Run> = None;
        for e in evs {
            if let Some(r) = &cur
                && e.ts_ms.saturating_sub(r.last_ms) > gap_ms
            {
                out.push((cur.take().unwrap(), key.clone()));
            }
            let r = cur.get_or_insert_with(|| Run {
                first_ms: e.ts_ms,
                ..Default::default()
            });
            r.last_ms = e.ts_ms;
            r.events += 1;
            if e.monitored {
                r.monitored += 1;
            } else if e.action == Action::Block {
                r.blocked += 1;
            } else if e.action == Action::Challenge {
                r.challenged += 1;
            }
            *r.ips.entry(e.client_ip.to_string()).or_default() += 1;
            for f in &e.findings {
                *r.rules.entry(f.rule_id.clone()).or_default() += 1;
            }
            if let Some(c) = &e.country {
                r.countries.insert(c.clone());
            }
            if r.paths.len() < 1000 {
                r.paths.insert(e.path.clone());
            }
        }
        if let Some(r) = cur {
            out.push((r, key));
        }
    }
    out.retain(|(r, _)| r.events >= min_events);
    out.sort_by(|a, b| {
        b.0.events
            .cmp(&a.0.events)
            .then(b.0.last_ms.cmp(&a.0.last_ms))
    });
    out.truncate(limit);
    out.into_iter()
        .map(|(r, (cat, host, tpl))| {
            let top = |m: &HashMap<String, u64>, n: usize| {
                let mut v: Vec<(&String, &u64)> = m.iter().collect();
                v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
                v.into_iter()
                    .take(n)
                    .map(|(k, c)| json!({ "value": k, "count": c }))
                    .collect::<Vec<_>>()
            };
            json!({
                "category": cat,
                "host": host,
                "route": tpl,
                "first_ms": r.first_ms,
                "last_ms": r.last_ms,
                "events": r.events,
                "blocked": r.blocked,
                "challenged": r.challenged,
                "monitored": r.monitored,
                "ips": r.ips.len(),
                "paths": r.paths.len(),
                "countries": r.countries.len(),
                "top_ips": top(&r.ips, 5),
                "top_rules": top(&r.rules, 5),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::host_stats::test_event;

    fn at(ip: &str, path: &str, ts: u64, action: Action) -> Event {
        let mut e = test_event(ip, "API.example.com:443", path, action);
        e.ts_ms = ts;
        e
    }

    #[test]
    fn groups_by_target_and_splits_on_pauses() {
        let t = 1_800_000_000_000;
        let mut evs = Vec::new();
        // Run 1: 30 events on /api/v1/items/{id} from 3 IPs within 3 minutes.
        for i in 0..30u64 {
            evs.push(at(
                &format!("203.0.113.{}", i % 3),
                &format!("/api/v1/items/{}", 100 + i),
                t + i * 6_000,
                Action::Block,
            ));
        }
        // A 20-minute pause, then run 2 on the same target.
        for i in 0..5u64 {
            evs.push(at(
                "198.51.100.9",
                "/api/v1/items/7",
                t + 1_400_000 + i * 1_000,
                Action::Challenge,
            ));
        }
        // Another target; and allowed traffic that is not a campaign.
        for i in 0..4u64 {
            evs.push(at("192.0.2.1", "/login", t + i * 1_000, Action::Block));
        }
        for i in 0..50u64 {
            evs.push(at("192.0.2.2", "/", t + i, Action::Allow));
        }
        evs.reverse();
        let g = group(evs.iter(), 300_000, 3, 10);
        assert_eq!(g.len(), 3, "{g:#?}");
        assert_eq!(g[0]["events"], 30);
        assert_eq!(g[0]["route"], "/api/v1/items/{id}");
        assert_eq!(g[0]["host"], "api.example.com");
        assert_eq!(g[0]["ips"], 3);
        assert_eq!(g[0]["blocked"], 30);
        assert_eq!(g[0]["paths"], 30);
        assert_eq!(
            g[0]["last_ms"].as_u64().unwrap() - g[0]["first_ms"].as_u64().unwrap(),
            29 * 6_000
        );
        assert_eq!(g[1]["events"], 5);
        assert_eq!(g[1]["challenged"], 5);
        assert_eq!(g[2]["route"], "/login");
        assert!(group(evs.iter(), 300_000, 31, 10).is_empty());
    }
}
