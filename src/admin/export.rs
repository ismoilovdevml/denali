//! `GET /api/export`: filtered events as CSV or JSON, streamed from the in-memory ring or the
//! on-disk audit log (rotated files included).

use super::filter_from_query;
use super::http_util::*;
use crate::audit::export::{CSV_HEADER, Format, Window, csv_row, rfc3339, scan_audit_file};
use crate::state::AppState;
use bytes::Bytes;
use http::{HeaderValue, Response, StatusCode, header};
use http_body_util::BodyExt;
use std::sync::Arc;

const CHUNK: usize = 64 * 1024;
const MAX_LIMIT: usize = 1_000_000;

struct Sink {
    tx: tokio::sync::mpsc::Sender<Bytes>,
    buf: String,
    format: Format,
    first: bool,
}

impl Sink {
    fn push(&mut self, ev: &crate::core::Event) -> bool {
        match self.format {
            Format::Csv => self.buf.push_str(&csv_row(ev)),
            Format::Json => {
                if !self.first {
                    self.buf.push_str(",\n");
                }
                self.buf
                    .push_str(&serde_json::to_string(ev).unwrap_or_else(|_| "null".into()));
            }
        }
        self.first = false;
        if self.buf.len() >= CHUNK {
            return self.flush();
        }
        true
    }
    fn flush(&mut self) -> bool {
        if self.buf.is_empty() {
            return true;
        }
        let b = Bytes::from(std::mem::take(&mut self.buf));
        self.tx.blocking_send(b).is_ok()
    }
}

pub fn export(st: &Arc<AppState>, query: &str) -> Resp {
    let params = parse_query(query);
    let get = |k: &str| {
        params
            .iter()
            .find(|(x, _)| x == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    let format = match get("format") {
        "" | "csv" => Format::Csv,
        "json" => Format::Json,
        _ => return err(StatusCode::BAD_REQUEST, "format must be csv or json"),
    };
    let from_audit = match get("source") {
        "" | "memory" => false,
        "audit" => true,
        _ => return err(StatusCode::BAD_REQUEST, "source must be memory or audit"),
    };
    let audit_path = st.audit.path().map(std::path::PathBuf::from);
    if from_audit && audit_path.is_none() {
        return err(
            StatusCode::BAD_REQUEST,
            "the audit log is disabled ([audit] path)",
        );
    }
    let mut filter = filter_from_query(query);
    filter.limit = None;
    let w = Window {
        filter,
        from_ms: get("from_ms").parse().unwrap_or(0),
        to_ms: get("to_ms").parse().unwrap_or(0),
        redactor: Some(st.audit.redactor().clone()),
    };
    let limit = get("limit")
        .parse::<usize>()
        .unwrap_or(MAX_LIMIT)
        .clamp(1, MAX_LIMIT);
    let (from_ms, to_ms) = (w.from_ms, w.to_ms);
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(16);
    let events = (!from_audit).then(|| st.audit.ring_events());
    tokio::task::spawn_blocking(move || {
        let mut sink = Sink {
            tx,
            buf: String::with_capacity(CHUNK + 4096),
            format,
            first: true,
        };
        sink.buf.push_str(match format {
            Format::Csv => CSV_HEADER,
            Format::Json => "[\n",
        });
        if let Some(evs) = events {
            let mut n = 0;
            for ev in evs.iter().rev() {
                if w.matches(ev) {
                    n += 1;
                    if !sink.push(ev) || n >= limit {
                        break;
                    }
                }
            }
        } else if let Some(p) = audit_path
            && let Err(e) = scan_audit_file(&p, &w, limit, |ev| sink.push(ev))
        {
            tracing::warn!(error = %e, "export from audit log failed");
        }
        if format == Format::Json {
            sink.buf.push_str("\n]\n");
        }
        sink.flush();
    });
    let ext = if format == Format::Csv { "csv" } else { "json" };
    let stamp = |ms: u64| rfc3339(ms).replace([':', '.'], "-");
    let name = format!(
        "denali-events-{}-{}.{ext}",
        if from_ms > 0 {
            stamp(from_ms)
        } else {
            "start".into()
        },
        if to_ms > 0 {
            stamp(to_ms)
        } else {
            stamp(crate::core::now_ms())
        },
    );
    let mut r = Response::new(SseBody { rx }.boxed());
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(if format == Format::Csv {
            "text/csv; charset=utf-8"
        } else {
            "application/json"
        }),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    r
}
