//! Operational error counters (`denali_errors_total{kind}`), process gauges for /metrics, and a
//! once-a-minute log summary of the errors, so failures that happen per request (timeouts,
//! TLS scans, inspection overload) are visible in the log without one line each.
//!
//! Counters already kept elsewhere (connection refusals, inspection-pool overload, upstream
//! ejections) are read from the proxy stats, not counted twice.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Error classes. The label set is fixed so dashboards and alerts can rely on every series
/// existing from the first scrape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// TCP/TLS connect to an upstream target failed.
    UpstreamConnect,
    /// Upstream response headers (or the whole exchange) took too long.
    UpstreamTimeout,
    /// The upstream connection broke after connecting (reset, protocol error).
    UpstreamRequest,
    /// A target was taken out of rotation (connect error, 5xx streak, failed health check).
    UpstreamEjected,
    /// The client's body missed the total deadline (`body_timeout_secs`).
    BodyTimeout,
    /// The client's body fell under `min_body_rate_bytes`.
    BodyTooSlow,
    /// The blocking inspection pool and its queue were full.
    InspectOverload,
    /// TLS handshake failed or timed out (scanners, old clients, unknown SNI with no default).
    TlsHandshake,
    /// A connection was refused by `max_connections` / `max_connections_per_ip`.
    ConnLimit,
    /// A config (or certificate) reload failed; the old one stays in force.
    ConfigReload,
}

impl ErrorKind {
    pub const ALL: [ErrorKind; 10] = [
        ErrorKind::UpstreamConnect,
        ErrorKind::UpstreamTimeout,
        ErrorKind::UpstreamRequest,
        ErrorKind::UpstreamEjected,
        ErrorKind::BodyTimeout,
        ErrorKind::BodyTooSlow,
        ErrorKind::InspectOverload,
        ErrorKind::TlsHandshake,
        ErrorKind::ConnLimit,
        ErrorKind::ConfigReload,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ErrorKind::UpstreamConnect => "upstream_connect",
            ErrorKind::UpstreamTimeout => "upstream_timeout",
            ErrorKind::UpstreamRequest => "upstream_request",
            ErrorKind::UpstreamEjected => "upstream_ejected",
            ErrorKind::BodyTimeout => "body_timeout",
            ErrorKind::BodyTooSlow => "body_too_slow",
            ErrorKind::InspectOverload => "inspect_overload",
            ErrorKind::TlsHandshake => "tls_handshake",
            ErrorKind::ConnLimit => "conn_limit",
            ErrorKind::ConfigReload => "config_reload",
        }
    }

    /// Caused by clients (or by Internet background noise) rather than by Denali or its
    /// upstreams; summarised at info instead of warn.
    fn client_side(self) -> bool {
        matches!(
            self,
            ErrorKind::BodyTimeout
                | ErrorKind::BodyTooSlow
                | ErrorKind::TlsHandshake
                | ErrorKind::ConnLimit
        )
    }
}

static ERRORS: [AtomicU64; ErrorKind::ALL.len()] = [const { AtomicU64::new(0) }; 10];

/// Count one error of `kind`.
#[inline]
pub fn error(kind: ErrorKind) {
    ERRORS[kind as usize].fetch_add(1, Relaxed);
}

fn n(v: &serde_json::Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

/// Snapshot of the proxy-held counters and gauges (zeros before the proxy starts).
struct ProxyView {
    conn_refused: u64,
    inspect_overloaded: u64,
    ejections: u64,
    conn_open: u64,
    conn_max: u64,
    upstreams_total: u64,
    upstreams_healthy: u64,
}

fn proxy_view() -> ProxyView {
    let s = crate::net::stats_json();
    let c = &s["connections"];
    let (mut total, mut healthy, mut ejections) = (0, 0, 0);
    if let Some(pools) = s["upstreams"].as_object() {
        for t in pools.values().filter_map(|p| p.as_array()).flatten() {
            total += 1;
            healthy += t["healthy"].as_bool().unwrap_or(false) as u64;
            ejections += n(&t["ejections"]);
        }
    }
    ProxyView {
        conn_refused: n(&c["refused_global"]) + n(&c["refused_per_ip"]),
        inspect_overloaded: n(&s["inspect_pool"]["overloaded"]),
        ejections,
        conn_open: n(&c["open"]),
        conn_max: n(&c["max"]),
        upstreams_total: total,
        upstreams_healthy: healthy,
    }
}

fn counts_with(p: &ProxyView) -> [(ErrorKind, u64); ErrorKind::ALL.len()] {
    ErrorKind::ALL.map(|k| {
        let v = match k {
            ErrorKind::ConnLimit => p.conn_refused,
            ErrorKind::InspectOverload => p.inspect_overloaded,
            ErrorKind::UpstreamEjected => p.ejections,
            _ => 0,
        };
        (k, v + ERRORS[k as usize].load(Relaxed))
    })
}

/// Current value of every error counter.
pub fn error_counts() -> [(ErrorKind, u64); ErrorKind::ALL.len()] {
    counts_with(&proxy_view())
}

/// Append the error counter and the connection / upstream gauges in Prometheus text format.
pub fn prometheus(out: &mut String) {
    let p = proxy_view();
    out.push_str("# HELP denali_errors_total Operational errors by class (see the observability docs for each kind).\n# TYPE denali_errors_total counter\n");
    for (k, v) in counts_with(&p) {
        let _ = writeln!(out, "denali_errors_total{{kind=\"{}\"}} {v}", k.as_str());
    }
    let _ = write!(
        out,
        "# HELP denali_connections_open Client connections currently open (all listeners).\n# TYPE denali_connections_open gauge\ndenali_connections_open {}\n\
         # HELP denali_connections_max Configured cap on open client connections.\n# TYPE denali_connections_max gauge\ndenali_connections_max {}\n\
         # HELP denali_upstream_targets Upstream targets, by health state.\n# TYPE denali_upstream_targets gauge\n\
         denali_upstream_targets{{state=\"healthy\"}} {}\ndenali_upstream_targets{{state=\"unhealthy\"}} {}\n",
        p.conn_open,
        p.conn_max,
        p.upstreams_healthy,
        p.upstreams_total - p.upstreams_healthy,
    );
}

/// One log line describing what changed between two snapshots, or None when nothing did.
/// Returns (warn?, "kind=n kind=n").
fn summarize(
    prev: &[(ErrorKind, u64)],
    cur: &[(ErrorKind, u64)],
    audit_dropped: u64,
) -> Option<(bool, String)> {
    let mut warn = audit_dropped > 0;
    let mut parts = Vec::new();
    for ((k, a), (_, b)) in prev.iter().zip(cur) {
        let d = b.saturating_sub(*a);
        if d > 0 {
            warn |= !k.client_side();
            parts.push(format!("{}={d}", k.as_str()));
        }
    }
    if audit_dropped > 0 {
        parts.push(format!("audit_dropped={audit_dropped}"));
    }
    (!parts.is_empty()).then(|| (warn, parts.join(" ")))
}

/// Every `every`, log the errors counted since the previous tick: warn when a server-side class
/// moved or audit records were dropped, info when only client-caused ones did, nothing when quiet.
pub async fn summary_loop(
    state: std::sync::Arc<crate::state::AppState>,
    every: std::time::Duration,
) {
    let mut prev = error_counts();
    let mut prev_dropped = state.audit.dropped_total();
    loop {
        tokio::time::sleep(every).await;
        let cur = error_counts();
        let dropped = state.audit.dropped_total();
        if let Some((warn, errors)) = summarize(&prev, &cur, dropped.saturating_sub(prev_dropped)) {
            let secs = every.as_secs();
            if warn {
                tracing::warn!(target: "denali::errors", %errors, window_secs = secs, "errors in the last interval");
            } else {
                tracing::info!(target: "denali::errors", %errors, window_secs = secs, "errors in the last interval");
            }
        }
        prev = cur;
        prev_dropped = dropped;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(kind: ErrorKind) -> u64 {
        error_counts().iter().find(|(k, _)| *k == kind).unwrap().1
    }

    #[test]
    fn counter_increments_and_renders_every_kind() {
        let before = get(ErrorKind::ConfigReload);
        error(ErrorKind::ConfigReload);
        error(ErrorKind::ConfigReload);
        assert!(get(ErrorKind::ConfigReload) >= before + 2);

        let mut out = String::new();
        prometheus(&mut out);
        crate::audit::tests::check_prometheus(&out);
        for k in ErrorKind::ALL {
            assert!(
                out.contains(&format!("denali_errors_total{{kind=\"{}\"}} ", k.as_str())),
                "missing {}\n{out}",
                k.as_str()
            );
        }
        assert!(out.contains("denali_connections_open "));
        assert!(out.contains("denali_upstream_targets{state=\"healthy\"} "));
        // Indexes match ALL (the static array is indexed by discriminant).
        for (i, k) in ErrorKind::ALL.iter().enumerate() {
            assert_eq!(*k as usize, i);
        }
    }

    #[test]
    fn summary_levels() {
        let z = ErrorKind::ALL.map(|k| (k, 0u64));
        assert_eq!(summarize(&z, &z, 0), None);
        let mut c = z;
        c[ErrorKind::TlsHandshake as usize].1 = 40;
        assert_eq!(
            summarize(&z, &c, 0),
            Some((false, "tls_handshake=40".into()))
        );
        c[ErrorKind::UpstreamConnect as usize].1 = 2;
        assert_eq!(
            summarize(&z, &c, 0),
            Some((true, "upstream_connect=2 tls_handshake=40".into()))
        );
        assert_eq!(summarize(&z, &z, 5), Some((true, "audit_dropped=5".into())));
    }
}
