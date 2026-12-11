//! `GET /api/report`: the security report for a period as XLSX, PDF or JSON.
//!
//! Query: `format=xlsx|pdf|json`, `period=1h|24h|7d|30d`, `source=memory|audit` (where the event
//! table comes from), `events=<n>` (rows in the event table, 1-1000, default 100) and `host=<name>`
//! (only that host: figures from its per-host statistics, events filtered by Host).

use super::http_util::*;
use crate::audit::export::{Window, rfc3339, scan_audit_file};
use crate::audit::report::{self, DEFAULT_EVENTS, MAX_EVENTS, Period, Report, TopEvents, fmt_int};
use crate::core::now_ms;
use crate::state::AppState;
use bytes::Bytes;
use http::{HeaderValue, Response, StatusCode, header};
use serde_json::Value;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fmt {
    Xlsx,
    Pdf,
    Json,
}

/// Sum a stats series over slots starting at or after `from_ms`.
fn series_sum(ser: &Value, key: &str, from_ms: u64) -> u64 {
    let start = ser["start_ms"].as_u64().unwrap_or(0);
    let step = ser["step_ms"].as_u64().unwrap_or(1).max(1);
    ser[key]
        .as_array()
        .map(|a| {
            a.iter()
                .enumerate()
                .filter(|(i, _)| start + *i as u64 * step + step > from_ms)
                .map(|(_, v)| v.as_u64().unwrap_or(0))
                .sum()
        })
        .unwrap_or(0)
}

fn fmt_us(us: f64) -> String {
    if us >= 1000.0 {
        format!("{:.2} ms", us / 1000.0)
    } else {
        format!("{us:.0} µs")
    }
}

fn top_pairs(v: &Value, n: usize) -> Vec<(String, u64)> {
    v.as_array()
        .map(|a| {
            a.iter()
                .take(n)
                .map(|x| {
                    (
                        x["key"].as_str().unwrap_or("").to_string(),
                        x["count"].as_u64().unwrap_or(0),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Everything except the event table (cheap, from the in-memory counters).
fn build(
    st: &AppState,
    period: Period,
    now: u64,
    host: Option<&str>,
) -> Result<Report, &'static str> {
    let s = match host {
        Some(h) => st.audit.stats_for_host(h)?,
        None => st.audit.stats(),
    };
    let from = now.saturating_sub(period.span_ms());
    let ser = &s["series"][period.series()];
    let req = series_sum(ser, "requests", from);
    let blk = series_sum(ser, "blocked", from);
    let chl = series_sum(ser, "challenged", from);
    let lg = series_sum(ser, "logged", from);
    // Would have been blocked or challenged; monitor mode let them through.
    let mon = series_sum(ser, "monitored", from);
    let monitor = st.mode() == crate::core::Mode::Monitor;
    let since = s["since_ms"].as_u64().unwrap_or(now);
    let waf = &s["latency"]["waf_us"];
    let p95 = if waf["recent"]["count"].as_u64().unwrap_or(0) > 0 {
        waf["recent"]["p95"].as_f64()
    } else if waf["count"].as_u64().unwrap_or(0) > 0 {
        waf["p95"].as_f64()
    } else {
        None
    };
    let cfg = st.cfg.load();
    let instance = cfg
        .admin
        .edge_name
        .clone()
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "denali".into());
    let mut attacks: Vec<(String, u64)> = s["categories"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_u64().unwrap_or(0)))
                .filter(|x| x.1 > 0)
                .collect()
        })
        .unwrap_or_default();
    attacks.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    attacks.truncate(20);
    // AI-agent, low-signal and service counters are kept for all hosts together: a host report
    // leaves them out rather than show another host's traffic as this one's.
    let all_hosts = host.is_none();
    let mut bots: Vec<(String, u64)> = st.bot.stats()["ai_crawlers"]
        .as_object()
        .filter(|_| all_hosts)
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_u64().unwrap_or(0)))
                .collect()
        })
        .unwrap_or_default();
    bots.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    bots.truncate(20);
    let since_txt = rfc3339(since)[..16].replace('T', " ");
    let mut notes = vec![format!(
        "Key figures are for the period ({} series). Attack types, countries, AI agents and IPs count since {since_txt} UTC, when the statistics start.",
        period.series()
    )];
    if since > from {
        notes.push(format!(
            "The statistics start {since_txt} UTC, after the period start: the key figures cover only part of the period."
        ));
    }
    let red = st.audit.audit_info()["redaction"].clone();
    if red["enabled"] == true {
        notes.push("Credentials in query strings and finding evidence (tokens, keys, passwords, sessions, signatures, JWTs, long hex/base64 values) are replaced with [REDACTED] before events are stored.".into());
    }
    if !st.geo.load().enabled() {
        notes.push("GeoIP is off, so source countries are unknown.".into());
    }
    if monitor {
        notes.push("Monitor mode: nothing was blocked or challenged. \"Would have blocked\" counts the requests that block mode would have blocked or challenged.".into());
    }
    let hints = s["totals"]["hints"].as_u64().unwrap_or(0);
    notes.push(format!(
        "Attack types exclude {} low-signal bot hints (a missing or HTTP-library user agent that did not decide the outcome): they are not attacks.",
        fmt_int(hints)
    ));
    let services = top_pairs(&s["service_clients"]["top"], 20);
    let service_total = s["totals"]["service_requests"].as_u64().unwrap_or(0);
    if let Some(h) = s["host"].as_str() {
        notes.insert(
            0,
            format!(
                "Only requests to host {h}. AI agents and the low bot signal count cover all hosts."
            ),
        );
    }
    Ok(Report {
        title: match s["host"].as_str() {
            Some(h) => format!("Denali security report: {h}"),
            None => "Denali security report".into(),
        },
        instance,
        period: period.key().into(),
        period_label: period.label().into(),
        from_ms: from,
        to_ms: now,
        generated_ms: now,
        version: env!("CARGO_PKG_VERSION").into(),
        kpis: vec![
            (
                "Requests inspected".into(),
                fmt_int(req),
                period.label().into(),
            ),
            if monitor {
                (
                    "Would have blocked".into(),
                    fmt_int(mon),
                    if req > 0 {
                        format!(
                            "{:.2}% of requests · monitor mode let them through",
                            mon as f64 * 100.0 / req as f64
                        )
                    } else {
                        "no traffic".into()
                    },
                )
            } else {
                (
                    "Threats blocked".into(),
                    fmt_int(blk),
                    if req > 0 {
                        format!("{:.2}% of requests", blk as f64 * 100.0 / req as f64)
                    } else {
                        "no traffic".into()
                    },
                )
            },
            (
                "Challenged".into(),
                fmt_int(chl),
                "proof-of-work pages served".into(),
            ),
            (
                "Logged".into(),
                fmt_int(lg),
                "allowed, with findings".into(),
            ),
            (
                "Added latency p95".into(),
                p95.map(fmt_us).unwrap_or_else(|| "-".into()),
                "time inside the WAF".into(),
            ),
        ]
        .into_iter()
        .chain(all_hosts.then(|| {
            (
                "Allowed, low bot signal".into(),
                fmt_int(st.audit.low_signal()),
                format!("since {since_txt} · bot hints, not counted as attacks"),
            )
        }))
        .chain(
            (all_hosts && (service_total > 0 || !cfg.bot.service_clients.is_empty())).then(|| {
                (
                    "Internal service requests".into(),
                    fmt_int(service_total),
                    format!("[[bot.service_clients]] · since {since_txt}"),
                )
            }),
        )
        .collect(),
        attacks,
        countries: top_pairs(&s["top"]["countries"], 20),
        bots,
        services,
        ips: top_pairs(&s["top"]["ips"], 20),
        events: vec![],
        events_source: String::new(),
        events_scanned: 0,
        notes,
    })
}

pub async fn report(st: &Arc<AppState>, query: &str) -> Resp {
    let params = parse_query(query);
    let get = |k: &str| {
        params
            .iter()
            .find(|(x, _)| x == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    let fmt = match get("format") {
        "" | "xlsx" => Fmt::Xlsx,
        "pdf" => Fmt::Pdf,
        "json" => Fmt::Json,
        _ => return err(StatusCode::BAD_REQUEST, "format must be xlsx, pdf or json"),
    };
    let Some(period) = Period::parse(get("period")) else {
        return err(StatusCode::BAD_REQUEST, "period must be 1h, 24h, 7d or 30d");
    };
    let from_audit = match get("source") {
        "" | "memory" => false,
        "audit" => true,
        _ => return err(StatusCode::BAD_REQUEST, "source must be memory or audit"),
    };
    let n = get("events")
        .parse::<usize>()
        .unwrap_or(DEFAULT_EVENTS)
        .clamp(1, MAX_EVENTS);
    let host = Some(get("host").trim()).filter(|h| !h.is_empty());
    let r = match render(st, fmt, period, host, from_audit, n).await {
        Ok(r) => r,
        Err((code, e)) => return err(code, &e),
    };
    let mut resp = Response::new(full(Bytes::from(r.body)));
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(r.content_type),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", r.filename)) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

/// A finished report file.
pub(crate) struct Rendered {
    pub body: Vec<u8>,
    pub content_type: &'static str,
    pub filename: String,
    /// Title, period and key figures, for a message that goes with the file.
    pub summary: String,
}

/// Build a report (shared by `GET /api/report` and scheduled reports).
pub(crate) async fn render(
    st: &Arc<AppState>,
    fmt: Fmt,
    period: Period,
    host: Option<&str>,
    from_audit: bool,
    n: usize,
) -> Result<Rendered, (StatusCode, String)> {
    let audit_path = st.audit.path().map(std::path::PathBuf::from);
    if from_audit && audit_path.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "the audit log is disabled ([audit] path)".into(),
        ));
    }
    let now = now_ms();
    let mut rep = match build(st, period, now, host) {
        Ok(r) => r,
        Err(e) => return Err((StatusCode::NOT_FOUND, e.into())),
    };
    let summary = summary_text(&rep, host);
    let events = (!from_audit).then(|| st.audit.ring_events());
    let redactor = st.audit.redactor().clone();
    let from = rep.from_ms;
    let filter = crate::audit::EventFilter {
        host: host.map(str::to_string),
        ..Default::default()
    };
    let r = tokio::task::spawn_blocking(move || {
        let mut top = TopEvents::new(n);
        let source = if let Some(evs) = events {
            for e in evs.iter().filter(|e| e.ts_ms >= from && filter.matches(e)) {
                top.offer(e);
            }
            "events in memory".to_string()
        } else {
            let w = Window {
                from_ms: from,
                filter,
                redactor: Some(redactor),
                ..Default::default()
            };
            if let Some(p) = &audit_path
                && let Err(e) = scan_audit_file(p, &w, usize::MAX, |e| {
                    top.offer(e);
                    true
                })
            {
                tracing::warn!(error = %e, "report: reading the audit log failed");
            }
            "audit log".to_string()
        };
        rep.events_scanned = top.scanned;
        rep.events = top.into_rows();
        rep.events_source = source;
        let body = match fmt {
            Fmt::Xlsx => report::xlsx::render(&rep).map_err(|e| e.to_string())?,
            Fmt::Pdf => crate::audit::pdf::render(&rep),
            Fmt::Json => serde_json::to_vec_pretty(&rep).map_err(|e| e.to_string())?,
        };
        Ok::<_, String>(body)
    })
    .await;
    let body = match r {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("report: {e}"))),
        Err(e) => return Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    };
    let (content_type, ext) = match fmt {
        Fmt::Xlsx => (
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "xlsx",
        ),
        Fmt::Pdf => ("application/pdf", "pdf"),
        Fmt::Json => ("application/json", "json"),
    };
    let stamp = rfc3339(now)[..16].replace([':', 'T'], "-");
    let host_part = host
        .map(|h| {
            let h = crate::audit::host_stats::host_key(h);
            let safe: String = h
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            format!("{safe}-")
        })
        .unwrap_or_default();
    Ok(Rendered {
        body,
        content_type,
        filename: format!("denali-report-{host_part}{}-{stamp}.{ext}", period.key()),
        summary,
    })
}

/// Plain-text summary: title, period, host and the key figures.
fn summary_text(rep: &Report, host: Option<&str>) -> String {
    let mut s = format!("{} · {}", rep.title, rep.period_label);
    if let Some(h) = host {
        s.push_str(&format!(" · {h}"));
    }
    s.push('\n');
    s.push_str(&format!(
        "{} – {} UTC\n",
        rfc3339(rep.from_ms)[..16].replace('T', " "),
        rfc3339(rep.to_ms)[..16].replace('T', " ")
    ));
    for (label, value, note) in &rep.kpis {
        s.push_str(&format!("• {label}: {value}"));
        if !note.is_empty() {
            s.push_str(&format!(" ({note})"));
        }
        s.push('\n');
    }
    if let Some((cat, n)) = rep.attacks.first() {
        s.push_str(&format!("Top attack type: {cat} ({})\n", fmt_int(*n)));
    }
    s
}
