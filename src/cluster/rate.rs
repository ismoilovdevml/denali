//! Rate limits across N nodes.
//!
//! `rate_scale = "none"` (default): every node enforces the configured limits on its own. Correct
//! when the load balancer pins a client to one node (IP hash, consistent hash, sticky sessions);
//! with round-robin a client gets up to N times the limit.
//!
//! `rate_scale = "divide"`: every node enforces limit / N, where N is the number of live nodes
//! from the heartbeat (this node plus peers answering within `peer_timeout_secs`). Correct when the
//! load balancer spreads each client's requests evenly (round-robin, least-connections). With a
//! pinning balancer it makes the limit N times stricter, so do not combine the two.

use crate::bot::BotConfig;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RateScale {
    #[default]
    None,
    Divide,
}

/// Smallest burst a divided limit gets, so one request always fits in an empty bucket.
const MIN_BURST: f64 = 1.0;

/// The bot config a node should run with when `live_nodes` nodes share the traffic.
pub fn scale_bot(cfg: &BotConfig, scale: RateScale, live_nodes: usize) -> BotConfig {
    let mut out = cfg.clone();
    if scale == RateScale::None || live_nodes <= 1 {
        return out;
    }
    let n = live_nodes as f64;
    out.rate_rps = cfg.rate_rps / n;
    out.rate_burst = (cfg.rate_burst / n).max(MIN_BURST);
    for l in &mut out.path_limits {
        l.rps /= n;
        l.burst = (l.burst / n).max(MIN_BURST);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn divide_splits_every_limit_and_keeps_a_minimum_burst() {
        let cfg = BotConfig::default();
        assert_eq!(scale_bot(&cfg, RateScale::Divide, 1), cfg);
        assert_eq!(scale_bot(&cfg, RateScale::None, 4), cfg);
        let s = scale_bot(&cfg, RateScale::Divide, 4);
        assert_eq!(s.rate_rps, cfg.rate_rps / 4.0);
        assert_eq!(s.rate_burst, cfg.rate_burst / 4.0);
        for (a, b) in s.path_limits.iter().zip(&cfg.path_limits) {
            assert_eq!(a.rps, b.rps / 4.0);
            assert!(a.burst >= 1.0 && a.burst <= b.burst);
        }
        let mut tiny = cfg.clone();
        tiny.rate_burst = 2.0;
        assert_eq!(scale_bot(&tiny, RateScale::Divide, 8).rate_burst, 1.0);
        // Everything that is not a limit is untouched.
        assert_eq!(s.rate_ban_after, cfg.rate_ban_after);
        assert_eq!(s.challenge_secret, cfg.challenge_secret);
    }

    /// Divided limits enforced by real token buckets on 3 nodes behind a round-robin balancer
    /// admit about the same number of requests as one node with the full limit.
    #[test]
    fn round_robin_over_divided_nodes_matches_one_node() {
        use crate::bot::BotGuard;
        use crate::core::ReqView;
        let mut cfg = BotConfig {
            rate_rps: 10.0,
            rate_burst: 30.0,
            path_limits: vec![],
            rate_ban_after: 0,
            heuristics_enabled: false,
            challenge_enabled: false,
            trap_enabled: false,
            scanner_enabled: false,
            ..Default::default()
        };
        cfg.ai_default_action = crate::core::Action::Allow;
        let admitted = |guards: &[BotGuard]| {
            let uri: http::Uri = "/".parse().unwrap();
            let m = http::Method::GET;
            let h = http::HeaderMap::new();
            let mut ok = 0;
            // 300 requests over 3 seconds from one client.
            for i in 0..300u64 {
                let view = ReqView {
                    client_ip: "203.0.113.9".parse().unwrap(),
                    method: &m,
                    uri: &uri,
                    path: "/",
                    query: "",
                    headers: &h,
                    body: b"",
                    body_truncated: false,
                    tls: None,
                };
                let g = &guards[i as usize % guards.len()];
                if g.check(&view, 1_000_000 + i * 10).status != Some(429) {
                    ok += 1;
                }
            }
            ok
        };
        let single = admitted(&[BotGuard::new(&cfg)]);
        let scaled = scale_bot(&cfg, RateScale::Divide, 3);
        let three = admitted(&[
            BotGuard::new(&scaled),
            BotGuard::new(&scaled),
            BotGuard::new(&scaled),
        ]);
        let unscaled = admitted(&[
            BotGuard::new(&cfg),
            BotGuard::new(&cfg),
            BotGuard::new(&cfg),
        ]);
        // One node, full limit: burst 30 + 10 rps * 3 s = ~60.
        assert!((55..=65).contains(&single), "single {single}");
        assert!(
            (single as i64 - three as i64).abs() <= 3,
            "divided {three} vs single {single}"
        );
        assert!(unscaled >= 2 * single, "unscaled {unscaled}");
    }
}
