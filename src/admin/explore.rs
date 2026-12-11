//! `GET /api/events` (paged, from memory or the audit log on disk) and `GET /api/events/facets`
//! (top values per field, outcome counts and an activity histogram) for the console's Events
//! explorer and entity dossiers (IP, network, JA4, rule, host, path).

use super::filter_from_query;
use super::http_util::*;
use crate::audit::explore::{self, Facets, Pager};
use crate::audit::export::{Window, scan_audit_file};
use crate::state::AppState;
use http::StatusCode;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Audit-log scans running at once (each reads the whole log, rotated files included).
static DISK_SCANS: AtomicUsize = AtomicUsize::new(0);
const MAX_DISK_SCANS: usize = 2;

struct ScanSlot;
impl ScanSlot {
    fn take() -> Option<Self> {
        let n = DISK_SCANS.fetch_add(1, Ordering::AcqRel);
        if n >= MAX_DISK_SCANS {
            DISK_SCANS.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self)
    }
}
impl Drop for ScanSlot {
    fn drop(&mut self) {
        DISK_SCANS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn param<'a>(params: &'a [(String, String)], k: &str) -> &'a str {
    params
        .iter()
        .find(|(x, _)| x == k)
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

enum Source {
    Memory,
    Audit(std::path::PathBuf, ScanSlot),
    Index(Arc<crate::audit::index::Index>),
}

fn source(st: &Arc<AppState>, params: &[(String, String)]) -> Result<Source, Resp> {
    match param(params, "source") {
        "" | "memory" => Ok(Source::Memory),
        "audit" => {
            let Some(p) = st.audit.path() else {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "the audit log is disabled ([audit] path)",
                ));
            };
            let Some(slot) = ScanSlot::take() else {
                return Err(err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "other audit log searches are running; try again in a moment",
                ));
            };
            Ok(Source::Audit(p.into(), slot))
        }
        "index" => match st.audit.index() {
            Some(i) => Ok(Source::Index(i.clone())),
            None => Err(err(
                StatusCode::BAD_REQUEST,
                "the event index is off ([audit.index] enabled = true, then restart)",
            )),
        },
        _ => Err(err(
            StatusCode::BAD_REQUEST,
            "source must be memory, index or audit",
        )),
    }
}

/// Run `f` over every matching event of the audit log, off the async runtime.
async fn scan_disk(
    st: &Arc<AppState>,
    path: std::path::PathBuf,
    filter: crate::audit::EventFilter,
    f: impl FnMut(&crate::core::Event) + Send + 'static,
) -> Result<u64, String> {
    let w = Window {
        from_ms: filter.since_ms.unwrap_or(0),
        to_ms: filter.until_ms.unwrap_or(0),
        filter,
        redactor: Some(st.audit.redactor().clone()),
    };
    let mut f = f;
    tokio::task::spawn_blocking(move || {
        scan_audit_file(&path, &w, usize::MAX, |ev| {
            f(ev);
            true
        })
        .map(|(read, _)| read)
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// `GET /api/events`: `{events, count, total, offset, limit, source}`, newest first.
pub async fn events(st: &Arc<AppState>, query: &str) -> Resp {
    let params = parse_query(query);
    let mut f = filter_from_query(query);
    let offset = f.offset.unwrap_or(0).min(explore::MAX_OFFSET);
    let src = match source(st, &params) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match src {
        Source::Memory => {
            f.limit = Some(f.limit.unwrap_or(100).clamp(1, st.audit.ring_capacity()));
            let page = st.audit.query(&f);
            let refs: Vec<&crate::core::Event> = page.events.iter().map(|e| &**e).collect();
            json_ok(&json!({
                "events": refs,
                "count": refs.len(),
                "total": page.total,
                "offset": offset,
                "limit": f.limit,
                "source": "memory",
                "ring_capacity": st.audit.ring_capacity(),
            }))
        }
        Source::Index(ix) => {
            let limit = f.limit.unwrap_or(100).clamp(1, explore::MAX_LIMIT);
            let (page, run) = match tokio::task::spawn_blocking(move || {
                ix.page(&f, offset, limit, crate::audit::index::Budget::default())
            })
            .await
            {
                Ok(Ok(x)) => x,
                Ok(Err(e)) => {
                    return err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("reading the event index: {e}"),
                    );
                }
                Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            };
            let refs: Vec<&crate::core::Event> = page.events.iter().map(|e| &**e).collect();
            json_ok(&json!({
                "events": refs,
                "count": refs.len(),
                "total": page.total,
                "offset": offset,
                "limit": limit,
                "source": "index",
                "plan": run.plan,
                "scanned": run.scanned,
                "partial": run.partial,
                "ms": run.ms,
            }))
        }
        Source::Audit(path, _slot) => {
            let limit = f.limit.unwrap_or(100).clamp(1, explore::MAX_LIMIT);
            let pager = Arc::new(parking_lot::Mutex::new(Pager::new(offset, limit, false)));
            let p2 = pager.clone();
            let read = match scan_disk(st, path, f, move |ev| {
                p2.lock().offer(&Arc::new(ev.clone()));
            })
            .await
            {
                Ok(n) => n,
                Err(e) => {
                    return err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("reading the audit log: {e}"),
                    );
                }
            };
            let page = match Arc::try_unwrap(pager) {
                Ok(m) => m.into_inner().finish(),
                Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "scan still running"),
            };
            let refs: Vec<&crate::core::Event> = page.events.iter().map(|e| &**e).collect();
            json_ok(&json!({
                "events": refs,
                "count": refs.len(),
                "total": page.total,
                "offset": offset,
                "limit": limit,
                "source": "audit",
                "lines_read": read,
            }))
        }
    }
}

/// `GET /api/events/facets?<filter>&fields=ip,rule&top=10&buckets=60&source=memory|audit`.
pub async fn facets(st: &Arc<AppState>, query: &str) -> Resp {
    let params = parse_query(query);
    let f = filter_from_query(query);
    let fields: Vec<String> = match param(&params, "fields") {
        "" => explore::FIELDS.iter().map(|s| s.to_string()).collect(),
        x => x.split(',').map(|s| s.trim().to_string()).collect(),
    };
    if let Some(bad) = fields
        .iter()
        .find(|x| !x.is_empty() && !explore::FIELDS.contains(&x.as_str()))
    {
        return err(
            StatusCode::BAD_REQUEST,
            &format!(
                "unknown facet field {bad:?} (one of {})",
                explore::FIELDS.join(", ")
            ),
        );
    }
    let top = param(&params, "top").parse().unwrap_or(10);
    let buckets = param(&params, "buckets").parse().unwrap_or(60);
    let acc = Facets::new(&fields, f.since_ms, f.until_ms, buckets);
    let src = match source(st, &params) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match src {
        Source::Memory => {
            let mut v = st.audit.facets(&f, acc).finish(top);
            v["source"] = json!("memory");
            v["ring_capacity"] = json!(st.audit.ring_capacity());
            json_ok(&v)
        }
        Source::Index(ix) => {
            let (acc, run) = match tokio::task::spawn_blocking(move || {
                ix.facets(&f, acc, crate::audit::index::Budget::default())
            })
            .await
            {
                Ok(Ok(x)) => x,
                Ok(Err(e)) => {
                    return err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("reading the event index: {e}"),
                    );
                }
                Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            };
            let mut v = acc.finish(top);
            v["source"] = json!("index");
            v["plan"] = json!(run.plan);
            v["scanned"] = json!(run.scanned);
            v["partial"] = json!(run.partial);
            v["ms"] = json!(run.ms);
            json_ok(&v)
        }
        Source::Audit(path, _slot) => {
            let acc = Arc::new(parking_lot::Mutex::new(Some(acc)));
            let a2 = acc.clone();
            let read = match scan_disk(st, path, f, move |ev| {
                if let Some(a) = a2.lock().as_mut() {
                    a.offer(ev);
                }
            })
            .await
            {
                Ok(n) => n,
                Err(e) => {
                    return err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("reading the audit log: {e}"),
                    );
                }
            };
            let Some(acc) = acc.lock().take() else {
                return err(StatusCode::INTERNAL_SERVER_ERROR, "scan failed");
            };
            let mut v = acc.finish(top);
            v["source"] = json!("audit");
            v["lines_read"] = json!(read);
            json_ok(&v)
        }
    }
}

/// Events a campaign search reads at most (they are held in memory while grouped).
const CAMPAIGN_EVENTS: usize = 100_000;

/// `GET /api/campaigns?since_ms=&until_ms=&gap_secs=300&min_events=10&limit=30&source=memory|index`
/// plus any event filter: hostile events grouped by category, host and route template, split
/// where the attack pauses longer than `gap_secs`.
pub async fn campaigns(st: &Arc<AppState>, query: &str) -> Resp {
    let params = parse_query(query);
    let mut f = filter_from_query(query);
    if f.action.is_none() {
        f.action = Some("!allow,monitored".into());
    }
    let gap = param(&params, "gap_secs")
        .parse::<u64>()
        .unwrap_or(300)
        .clamp(10, 86_400)
        * 1000;
    let min = param(&params, "min_events")
        .parse::<u64>()
        .unwrap_or(10)
        .max(1);
    let limit = param(&params, "limit")
        .parse::<usize>()
        .unwrap_or(30)
        .clamp(1, 200);
    let src = match source(st, &params) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (evs, partial, name) = match src {
        Source::Memory => (st.audit.recent(&EventFilterExt::all(f)), false, "memory"),
        Source::Index(ix) => {
            let r = tokio::task::spawn_blocking(move || {
                let mut v: Vec<Arc<crate::core::Event>> = Vec::new();
                let run = ix.scan(&f, crate::audit::index::Budget::default(), |e| {
                    v.push(e.clone());
                    v.len() < CAMPAIGN_EVENTS
                });
                run.map(|r| (v, r.partial))
            })
            .await;
            match r {
                Ok(Ok((v, p))) => {
                    let cut = v.len() >= CAMPAIGN_EVENTS;
                    (v, p || cut, "index")
                }
                Ok(Err(e)) => {
                    return err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("reading the event index: {e}"),
                    );
                }
                Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        Source::Audit(..) => {
            return err(
                StatusCode::BAD_REQUEST,
                "campaigns read memory or the event index (source=memory|index)",
            );
        }
    };
    let n = evs.len();
    let groups = crate::audit::campaigns::group(evs.iter().map(|e| &**e), gap, min, limit);
    json_ok(
        &json!({ "campaigns": groups, "events": n, "partial": partial, "source": name, "gap_secs": gap / 1000 }),
    )
}

/// Every matching event in memory (no page size).
struct EventFilterExt;
impl EventFilterExt {
    fn all(mut f: crate::audit::EventFilter) -> crate::audit::EventFilter {
        f.limit = Some(usize::MAX);
        f
    }
}
