//! Upstream pools: round-robin over healthy targets with passive ejection (connect errors,
//! bursts of 5xx) and optional active health probes.

use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};

/// Mutable health of one target; survives config reloads (keyed by URL).
#[derive(Default)]
pub struct TargetHealth {
    ejected_until_ms: AtomicU64,
    consecutive_5xx: AtomicU32,
    /// Set by a failed active probe, cleared by a successful one.
    probe_down: AtomicBool,
    ejections: AtomicU64,
}

pub struct Target {
    /// Base URL for requests: scheme + authority (+ optional path prefix), no trailing slash.
    /// `h2c://` is rewritten to `http://`.
    pub base: String,
    /// Speak HTTP/2 to this target (h2c prior knowledge for http, ALPN h2 for https).
    pub h2: bool,
    /// The URL as configured.
    pub label: String,
    pub health: Arc<TargetHealth>,
}

#[derive(Clone, Copy, Debug)]
pub struct EjectPolicy {
    pub eject_ms: u64,
    /// Consecutive 5xx responses that eject a target; 0 = never on 5xx.
    pub after_5xx: u32,
}

pub struct Pool {
    pub targets: Vec<Target>,
    rr: AtomicUsize,
}

#[derive(Serialize)]
pub struct TargetStats {
    pub url: String,
    pub healthy: bool,
    pub ejected_for_ms: u64,
    pub probe_down: bool,
    pub ejections: u64,
}

/// Parse and validate one upstream URL. Returns (base, h2).
pub fn parse_target(url: &str, http2: bool) -> anyhow::Result<(String, bool)> {
    let u = url.trim();
    let (base, h2) = if let Some(rest) = u.strip_prefix("h2c://") {
        (format!("http://{rest}"), true)
    } else {
        (u.to_string(), http2)
    };
    let parsed: http::Uri = base
        .parse()
        .map_err(|e| anyhow::anyhow!("bad upstream URL {url:?}: {e}"))?;
    match parsed.scheme_str() {
        Some("http") | Some("https") => {}
        _ => anyhow::bail!("upstream {url:?}: scheme must be http, https or h2c"),
    }
    if parsed.authority().is_none() {
        anyhow::bail!("upstream {url:?} has no host");
    }
    Ok((base.trim_end_matches('/').to_string(), h2))
}

impl Pool {
    /// `old` carries health state over from the previous config generation.
    pub fn build(
        urls: &[String],
        http2: bool,
        old: &HashMap<String, Arc<TargetHealth>>,
    ) -> anyhow::Result<Self> {
        let mut targets = Vec::with_capacity(urls.len());
        for u in urls {
            let (base, h2) = parse_target(u, http2)?;
            let label = u.trim().to_string();
            let health = old
                .get(&health_key(&label, h2))
                .cloned()
                .unwrap_or_default();
            targets.push(Target {
                base,
                h2,
                label,
                health,
            });
        }
        if targets.is_empty() {
            anyhow::bail!("empty upstream list");
        }
        Ok(Self {
            targets,
            rr: AtomicUsize::new(0),
        })
    }

    pub fn health_entries(&self) -> impl Iterator<Item = (String, Arc<TargetHealth>)> + '_ {
        self.targets
            .iter()
            .map(|t| (health_key(&t.label, t.h2), t.health.clone()))
    }

    fn healthy(&self, i: usize, now_ms: u64) -> bool {
        let h = &self.targets[i].health;
        !h.probe_down.load(Relaxed) && h.ejected_until_ms.load(Relaxed) <= now_ms
    }

    /// Next target, round-robin over healthy ones not yet `tried`. When every candidate is
    /// unhealthy, fails open to the one whose ejection ends first: a guess beats a certain 502.
    pub fn pick(&self, now_ms: u64, tried: &[usize]) -> Option<usize> {
        let n = self.targets.len();
        if n == 1 {
            return (!tried.contains(&0)).then_some(0);
        }
        let start = self.rr.fetch_add(1, Relaxed);
        let mut fallback: Option<(u64, usize)> = None;
        for k in 0..n {
            let i = (start + k) % n;
            if tried.contains(&i) {
                continue;
            }
            if self.healthy(i, now_ms) {
                return Some(i);
            }
            let until = self.targets[i].health.ejected_until_ms.load(Relaxed);
            if fallback.is_none_or(|(u, _)| until < u) {
                fallback = Some((until, i));
            }
        }
        fallback.map(|(_, i)| i)
    }

    fn eject(&self, i: usize, now_ms: u64, p: EjectPolicy) {
        let h = &self.targets[i].health;
        h.consecutive_5xx.store(0, Relaxed);
        if p.eject_ms == 0 || self.targets.len() == 1 {
            return;
        }
        h.ejected_until_ms.store(now_ms + p.eject_ms, Relaxed);
        h.ejections.fetch_add(1, Relaxed);
        tracing::warn!(upstream = %self.targets[i].label, secs = p.eject_ms / 1000, "upstream ejected");
    }

    pub fn report_connect_error(&self, i: usize, now_ms: u64, p: EjectPolicy) {
        crate::metrics::error(crate::metrics::ErrorKind::UpstreamConnect);
        self.eject(i, now_ms, p);
    }

    pub fn report_status(&self, i: usize, status: u16, now_ms: u64, p: EjectPolicy) {
        let h = &self.targets[i].health;
        if (500..600).contains(&status) {
            let n = h.consecutive_5xx.fetch_add(1, Relaxed) + 1;
            if p.after_5xx > 0 && n >= p.after_5xx {
                self.eject(i, now_ms, p);
            }
        } else {
            h.consecutive_5xx.store(0, Relaxed);
        }
    }

    pub fn report_probe(&self, i: usize, ok: bool) {
        let h = &self.targets[i].health;
        let was_down = h.probe_down.swap(!ok, Relaxed);
        if ok {
            h.ejected_until_ms.store(0, Relaxed);
            h.consecutive_5xx.store(0, Relaxed);
            if was_down {
                tracing::info!(upstream = %self.targets[i].label, "upstream healthy again");
            }
        } else if !was_down {
            h.ejections.fetch_add(1, Relaxed);
            tracing::warn!(upstream = %self.targets[i].label, "upstream failed its health check");
        }
    }

    pub fn stats(&self, now_ms: u64) -> Vec<TargetStats> {
        (0..self.targets.len())
            .map(|i| {
                let t = &self.targets[i];
                TargetStats {
                    url: t.label.clone(),
                    healthy: self.healthy(i, now_ms),
                    ejected_for_ms: t
                        .health
                        .ejected_until_ms
                        .load(Relaxed)
                        .saturating_sub(now_ms),
                    probe_down: t.health.probe_down.load(Relaxed),
                    ejections: t.health.ejections.load(Relaxed),
                }
            })
            .collect()
    }
}

fn health_key(label: &str, h2: bool) -> String {
    format!("{label}#{h2}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: EjectPolicy = EjectPolicy {
        eject_ms: 10_000,
        after_5xx: 3,
    };

    fn pool(n: usize) -> Pool {
        let urls: Vec<String> = (0..n).map(|i| format!("http://10.0.0.{i}:80")).collect();
        Pool::build(&urls, false, &HashMap::new()).unwrap()
    }

    #[test]
    fn round_robin_and_ejection() {
        let p = pool(3);
        let seq: Vec<usize> = (0..6).map(|_| p.pick(0, &[]).unwrap()).collect();
        assert_eq!(seq, vec![0, 1, 2, 0, 1, 2]);
        p.report_connect_error(1, 0, P);
        let seq: Vec<usize> = (0..4).map(|_| p.pick(5, &[]).unwrap()).collect();
        assert!(!seq.contains(&1), "{seq:?}");
        // Cool-down over: back in rotation.
        let seq: Vec<usize> = (0..3).map(|_| p.pick(20_000, &[]).unwrap()).collect();
        assert!(seq.contains(&1));
    }

    #[test]
    fn burst_of_5xx_ejects() {
        let p = pool(2);
        p.report_status(0, 502, 0, P);
        p.report_status(0, 200, 0, P);
        p.report_status(0, 500, 0, P);
        p.report_status(0, 500, 0, P);
        assert!(p.healthy(0, 1));
        p.report_status(0, 503, 0, P);
        assert!(!p.healthy(0, 1));
    }

    #[test]
    fn fail_open_and_tried() {
        let p = pool(2);
        p.report_connect_error(0, 0, P);
        p.report_connect_error(1, 0, P);
        assert!(p.pick(1, &[]).is_some(), "all ejected: still try one");
        assert_eq!(p.pick(1, &[0]), Some(1));
        assert_eq!(p.pick(1, &[0, 1]), None);
    }

    #[test]
    fn probes_and_reload_carry_state() {
        let p = pool(2);
        p.report_probe(1, false);
        assert!(!p.healthy(1, 0));
        let old: HashMap<_, _> = p.health_entries().collect();
        let urls: Vec<String> = p.targets.iter().map(|t| t.label.clone()).collect();
        let q = Pool::build(&urls, false, &old).unwrap();
        assert!(!q.healthy(1, 0), "state survives a reload");
        q.report_probe(1, true);
        assert!(p.healthy(1, 0));
    }

    #[test]
    fn urls() {
        assert_eq!(
            parse_target("h2c://127.0.0.1:50051/", false).unwrap(),
            ("http://127.0.0.1:50051".to_string(), true)
        );
        assert_eq!(
            parse_target("https://a.example", false).unwrap(),
            ("https://a.example".to_string(), false)
        );
        assert!(parse_target("ftp://x", false).is_err());
        assert!(parse_target("not a url", false).is_err());
    }
}
