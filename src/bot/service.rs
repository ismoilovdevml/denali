//! Service clients: known machine-to-machine callers (application servers, cluster nodes, batch
//! jobs) that are not visitors and must not be judged by browser heuristics.
//!
//! A matched request still goes through what looks for attacks: trap paths, attack-tool user
//! agents, custom rules and the detection engine. What it skips is the automation guesswork: the
//! user-agent / header / JA4 suspicion score and (for a network match) the proof-of-work
//! challenge. A network match also skips scanner behaviour (a poller that gets 404s for deleted
//! ids is not a scanner) and the rate limits, unless the entry sets `scanner = true` or
//! `rate_limits = true`. It is reported as its own class, "internal service", instead of
//! "suspected automation".
//!
//! Matching:
//!
//! * `networks` only: the resolved client IP (after `server.trusted_proxies`) is in one of the CIDRs.
//! * `user_agents` only: the User-Agent contains one of the substrings (case-insensitive). A
//!   User-Agent is chosen by the client, so this form is a reporting label and a heuristics
//!   exemption only (like `allow_agents`); it does not lift challenges.
//! * both: the client IP must be in `networks` **and** the User-Agent must match.
//!
//! The first matching entry wins.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;

/// `[[bot.service_clients]]` entry.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ServiceClient {
    /// Label shown in statistics, events and reports (default "internal service").
    pub name: String,
    /// CIDRs (or single addresses) of the callers, matched against the resolved client IP.
    pub networks: Vec<String>,
    /// User-Agent substrings (case-insensitive). With `networks` set, both must match.
    pub user_agents: Vec<String>,
    /// Keep scanner behaviour (many 404/403 on distinct paths) on for this entry. Default off for a
    /// network match: services polling ids that no longer exist look exactly like that.
    pub scanner: bool,
    /// Keep the per-client and path rate limits on for this entry. Default off for a network
    /// match.
    pub rate_limits: bool,
}

pub const DEFAULT_NAME: &str = "internal service";

/// A request matched a service-client entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceMatch {
    pub name: Arc<str>,
    /// The match includes the client network (not only the spoofable User-Agent).
    pub by_network: bool,
    /// Scanner behaviour is skipped for this request.
    pub skip_scanner: bool,
    /// Rate limits are skipped for this request.
    pub skip_rate_limits: bool,
}

pub(super) struct CompiledService {
    name: Arc<str>,
    nets: Vec<ipnet::IpNet>,
    ua: Option<aho_corasick::AhoCorasick>,
    scanner: bool,
    rate_limits: bool,
}

pub(super) fn compile(list: &[ServiceClient]) -> Vec<CompiledService> {
    list.iter()
        .filter_map(|s| {
            let nets: Vec<ipnet::IpNet> = s
                .networks
                .iter()
                .filter_map(|n| {
                    let t = n.trim();
                    t.parse::<ipnet::IpNet>()
                        .or_else(|_| t.parse::<IpAddr>().map(ipnet::IpNet::from))
                        .map_err(|_| {
                            tracing::warn!(network = t, "bot.service_clients: not a CIDR, ignored")
                        })
                        .ok()
                })
                .collect();
            let pats: Vec<&str> = s
                .user_agents
                .iter()
                .map(|u| u.trim())
                .filter(|u| !u.is_empty())
                .collect();
            // An entry whose networks were all invalid must not widen to "any IP with this UA".
            if nets.is_empty() && !s.networks.iter().all(|n| n.trim().is_empty()) {
                tracing::warn!(
                    name = s.name,
                    "bot.service_clients: no valid network in this entry, entry ignored"
                );
                return None;
            }
            if nets.is_empty() && pats.is_empty() {
                return None;
            }
            let ua = (!pats.is_empty()).then(|| {
                aho_corasick::AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(&pats)
                    .expect("literal patterns compile")
            });
            let name = s.name.trim();
            Some(CompiledService {
                name: Arc::from(if name.is_empty() { DEFAULT_NAME } else { name }),
                nets,
                ua,
                scanner: s.scanner,
                rate_limits: s.rate_limits,
            })
        })
        .collect()
}

/// First entry matching this client IP and User-Agent.
pub(super) fn find(list: &[CompiledService], ip: IpAddr, ua: &str) -> Option<ServiceMatch> {
    list.iter().find_map(|s| {
        let net_ok = s.nets.is_empty() || s.nets.iter().any(|n| n.contains(&ip));
        let ua_ok = s.ua.as_ref().is_none_or(|a| a.is_match(ua));
        let by_network = !s.nets.is_empty();
        (net_ok && ua_ok).then(|| ServiceMatch {
            name: s.name.clone(),
            by_network,
            // A User-Agent alone is the client's claim: it never lifts a limit.
            skip_scanner: by_network && !s.scanner,
            skip_rate_limits: by_network && !s.rate_limits,
        })
    })
}
