//! Block-mode readiness: what block mode would stop, per host and rule, and which of it looks like
//! a false positive.
//!
//! Input is the would-block events of monitor mode (`monitored`). For every host and rule the
//! report counts events and distinct clients, splits them into internal (private, CGNAT, loopback),
//! service-client and external sources, and lists the busiest paths. A row is marked for review
//! when block mode would hit the operator's own infrastructure (internal or service clients), or
//! when many different clients trip the same rule with none of them dominating and the
//! application answered them normally, in a category that misfires on ordinary input (SQL
//! injection, XSS, protocol, custom rules, limits): that is what ordinary users look like. A host
//! with no such row is ready.

use super::host_stats::{host_key, route_template};
use crate::core::Event;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

/// Distinct clients from which a widespread hit on one path looks like real users.
const SPREAD_CLIENTS: usize = 20;

#[derive(Default)]
struct RuleAgg {
    events: u64,
    clients: HashMap<std::net::IpAddr, u64>,
    internal: u64,
    service: u64,
    /// Upstream answered 2xx/3xx: the application served the request as ordinary.
    served: u64,
    paths: HashMap<String, u64>,
    category: String,
}

#[derive(Default)]
struct HostAgg {
    events: u64,
    clients: HashSet<std::net::IpAddr>,
    rules: HashMap<String, RuleAgg>,
}

/// The report built one event at a time (no event is kept): feed it with [`Readiness::offer`],
/// read it with [`Readiness::finish`].
#[derive(Default)]
pub struct Readiness {
    hosts: HashMap<String, HostAgg>,
    total: u64,
}

impl Readiness {
    /// Count one event (non-monitored ones are ignored).
    pub fn offer(&mut self, e: &Event) {
        if !e.monitored {
            return;
        }
        self.total += 1;
        let h = self
            .hosts
            .entry(host_key(&e.host).into_owned())
            .or_default();
        h.events += 1;
        h.clients.insert(e.client_ip);
        // The rule that decided: the strongest finding.
        let Some(f) = e.findings.iter().max_by_key(|f| f.score) else {
            return;
        };
        let r = h.rules.entry(f.rule_id.clone()).or_default();
        if r.category.is_empty() {
            r.category = f.category.as_str().to_string();
        }
        r.events += 1;
        *r.clients.entry(e.client_ip).or_default() += 1;
        if internal(&e.client_ip) {
            r.internal += 1;
        }
        if e.service.is_some() {
            r.service += 1;
        }
        if (200..400).contains(&e.status) {
            r.served += 1;
        }
        *r.paths
            .entry(route_template(&e.path).into_owned())
            .or_default() += 1;
    }

    pub fn finish(self, limit: usize) -> Value {
        finish(self.hosts, self.total, limit)
    }
}

fn internal(ip: &std::net::IpAddr) -> bool {
    !crate::geo::is_public(ip)
}

/// The report over `events` (any order; non-monitored events are ignored). At most `limit` hosts,
/// busiest first, each with up to ten rules.
pub fn report<'a>(events: impl Iterator<Item = &'a Event>, limit: usize) -> Value {
    let mut r = Readiness::default();
    for e in events {
        r.offer(e);
    }
    r.finish(limit)
}

fn finish(hosts: HashMap<String, HostAgg>, total: u64, limit: usize) -> Value {
    let mut rows: Vec<(u64, Value)> = hosts
        .into_iter()
        .map(|(host, h)| {
            let mut rules: Vec<(u64, Value, bool)> = h
                .rules
                .into_iter()
                .map(|(id, r)| {
                    let clients = r.clients.len();
                    let top_client = r.clients.values().copied().max().unwrap_or(0);
                    let mut reasons: Vec<&str> = Vec::new();
                    if r.internal * 2 > r.events {
                        reasons.push("mostly internal clients (private, CGNAT or loopback addresses)");
                    }
                    if r.service * 2 > r.events {
                        reasons.push("mostly configured service clients");
                    }
                    // Only categories that misfire on ordinary input (quotes and angle brackets in
                    // text, odd but harmless protocol use, own rules, limits): a Log4Shell lookup or
                    // a traversal to /etc/passwd from many addresses is a botnet, not users.
                    let fp_prone = matches!(
                        r.category.as_str(),
                        "sqli" | "xss" | "protocol" | "custom" | "rate_limit" | "bot" | "nosqli"
                            | "prompt_injection"
                    );
                    if fp_prone
                        && clients >= SPREAD_CLIENTS
                        && top_client * 5 < r.events
                        && r.served * 2 > r.events
                    {
                        reasons.push("many different clients, none dominating, and the application answered them normally");
                    }
                    let mut paths: Vec<(String, u64)> = r.paths.into_iter().collect();
                    paths.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                    let review = !reasons.is_empty();
                    (
                        r.events,
                        json!({
                            "rule": id,
                            "category": r.category,
                            "events": r.events,
                            "clients": clients,
                            "internal": r.internal,
                            "service": r.service,
                            "served": r.served,
                            "top_paths": paths.into_iter().take(3).map(|(p, n)| json!({"path": p, "events": n})).collect::<Vec<_>>(),
                            "review": review,
                            "reasons": reasons,
                        }),
                        review,
                    )
                })
                .collect();
            rules.sort_by(|a, b| b.2.cmp(&a.2).then(b.0.cmp(&a.0)));
            let review_rules = rules.iter().filter(|r| r.2).count();
            let review_events: u64 = rules.iter().filter(|r| r.2).map(|r| r.0).sum();
            (
                h.events,
                json!({
                    "host": host,
                    "events": h.events,
                    "clients": h.clients.len(),
                    "verdict": if review_rules == 0 { "ready" } else { "review" },
                    "review_rules": review_rules,
                    "review_events": review_events,
                    "rules": rules.into_iter().take(10).map(|r| r.1).collect::<Vec<_>>(),
                }),
            )
        })
        .collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    let n_hosts = rows.len();
    json!({
        "events": total,
        "hosts_total": n_hosts,
        "hosts": rows.into_iter().take(limit).map(|r| r.1).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::host_stats::test_event;
    use crate::core::Action;

    fn mon(ip: &str, host: &str, path: &str, rule: &str, status: u16) -> Event {
        let mut e = test_event(ip, host, path, Action::Log);
        e.monitored = true;
        e.status = status;
        e.findings[0].rule_id = rule.into();
        e
    }

    #[test]
    fn internal_pollers_and_spread_users_need_review_scanners_do_not() {
        let mut evs = Vec::new();
        // k8s nodes polling: internal.
        for i in 0..30 {
            evs.push(mon(
                &format!("172.17.4.{}", 10 + i % 2),
                "imzo.example.uz",
                "/api/v1/signing-processes/1",
                "bot-scanner-behaviour",
                404,
            ));
        }
        // 40 different users on a form, the app answered 200: looks like a false positive.
        for i in 0..40 {
            evs.push(mon(
                &format!("84.54.{}.{}", i / 10, i),
                "shop.example.uz",
                "/checkout",
                "sqli-004",
                200,
            ));
        }
        // One external scanner: blocking it is the point.
        for _ in 0..25 {
            let mut e = mon(
                "185.220.101.4",
                "shop.example.uz",
                "/.env",
                "bot-trap-path",
                404,
            );
            e.findings[0].category = crate::core::Category::Trap;
            evs.push(e);
        }
        // Log4Shell from 40 addresses that the app answered: a botnet, not users.
        for i in 0..40 {
            let mut e = mon(
                &format!("91.{}.0.{}", i / 10, i),
                "shop.example.uz",
                "/api",
                "jndi-001",
                200,
            );
            e.findings[0].category = crate::core::Category::Jndi;
            evs.push(e);
        }
        // A real attack from a few addresses on another host.
        for i in 0..10 {
            evs.push(mon(
                &format!("45.155.205.{}", i % 3),
                "api.example.uz",
                "/items",
                "sqli-001",
                403,
            ));
        }
        // Not monitored: ignored.
        evs.push(test_event("1.2.3.4", "api.example.uz", "/", Action::Block));
        let v = report(evs.iter(), 10);
        assert_eq!(v["events"], 145);
        let host = |h: &str| {
            v["hosts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["host"] == h)
                .unwrap()
                .clone()
        };
        let imzo = host("imzo.example.uz");
        assert_eq!(imzo["verdict"], "review");
        assert!(
            imzo["rules"][0]["reasons"][0]
                .as_str()
                .unwrap()
                .contains("internal")
        );
        let shop = host("shop.example.uz");
        assert_eq!(shop["verdict"], "review");
        assert_eq!(shop["review_rules"], 1);
        assert_eq!(shop["rules"][0]["rule"], "sqli-004");
        let trap = shop["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["rule"] == "bot-trap-path")
            .unwrap();
        assert_eq!(trap["review"], false);
        let jndi = shop["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["rule"] == "jndi-001")
            .unwrap();
        assert_eq!(jndi["review"], false, "a botnet is not users");
        assert_eq!(host("api.example.uz")["verdict"], "ready");
    }
}
