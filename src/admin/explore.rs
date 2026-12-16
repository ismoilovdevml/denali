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

/// One event by id from the event index, for a reference no longer in the memory ring (a block
/// page read out to support an hour later). The id starts with its time (12 hex digits of Unix
/// ms), so only a two-minute window of the index is read.
pub async fn event_from_index(st: &Arc<AppState>, id: &str) -> Option<Arc<crate::core::Event>> {
    let ix = st.audit.index()?.clone();
    let ts = id.get(..12).and_then(|h| u64::from_str_radix(h, 16).ok())?;
    let f = crate::audit::EventFilter {
        id: Some(id.to_string()),
        since_ms: Some(ts.saturating_sub(60_000)),
        until_ms: Some(ts + 60_000),
        ..Default::default()
    };
    let (page, _) = tokio::task::spawn_blocking(move || {
        ix.page(&f, 0, 1, crate::audit::index::Budget::default())
    })
    .await
    .ok()?
    .ok()?;
    page.events.into_iter().next()
}

/// `GET /api/events`: `{events, count, total, offset, limit, source}`, newest first.
pub async fn events(st: &Arc<AppState>, query: &str) -> Resp {
    let params = parse_query(query);
    if param(&params, "scope") == "cluster" {
        return Box::pin(cluster_events(st, &params)).await;
    }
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
                "ring_oldest_ms": st.audit.ring_coverage().0,
                "ring_held": st.audit.ring_coverage().1,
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
    if param(&params, "scope") == "cluster" {
        return Box::pin(cluster_facets(st, &params)).await;
    }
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
/// Events matching `f` from memory or the event index (up to [`CAMPAIGN_EVENTS`]): (events,
/// partial, source name). `what` names the caller in the error for `source=audit`.
async fn collect(
    st: &Arc<AppState>,
    params: &[(String, String)],
    f: crate::audit::EventFilter,
    what: &str,
) -> Result<(Vec<Arc<crate::core::Event>>, bool, &'static str), Resp> {
    let src = source(st, params)?;
    match src {
        Source::Memory => Ok((st.audit.recent(&EventFilterExt::all(f)), false, "memory")),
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
                    Ok((v, p || cut, "index"))
                }
                Ok(Err(e)) => Err(err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("reading the event index: {e}"),
                )),
                Err(e) => Err(err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())),
            }
        }
        Source::Audit(..) => Err(err(
            StatusCode::BAD_REQUEST,
            &format!("{what} read memory or the event index (source=memory|index)"),
        )),
    }
}

/// `GET /api/readiness`: what block mode would stop (would-block events of monitor mode), per host
/// and rule, with the rows that look like false positives. Default window: the last 24 hours.
pub async fn readiness(st: &Arc<AppState>, query: &str) -> Resp {
    let params = parse_query(query);
    let mut f = filter_from_query(query);
    f.action = Some("monitored".into());
    if f.since_ms.is_none() {
        f.since_ms = Some(crate::core::now_ms().saturating_sub(86_400_000));
    }
    let limit = param(&params, "limit")
        .parse::<usize>()
        .unwrap_or(100)
        .clamp(1, 1000);
    // Folded event by event: nothing is collected, whatever the window holds.
    let src = match source(st, &params) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (acc, partial, name) = match src {
        Source::Memory => {
            let mut acc = crate::audit::readiness::Readiness::default();
            for e in st.audit.recent(&EventFilterExt::all(f)) {
                acc.offer(&e);
            }
            (acc, false, "memory")
        }
        Source::Index(ix) => {
            let r = tokio::task::spawn_blocking(move || {
                let mut acc = crate::audit::readiness::Readiness::default();
                let run = ix.scan(&f, crate::audit::index::Budget::default(), |e| {
                    acc.offer(e);
                    true
                });
                run.map(|r| (acc, r.partial))
            })
            .await;
            match r {
                Ok(Ok((acc, p))) => (acc, p, "index"),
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
                "readiness reads memory or the event index (source=memory|index)",
            );
        }
    };
    let mut v = acc.finish(limit);
    v["partial"] = json!(partial);
    v["source"] = json!(name);
    json_ok(&v)
}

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
    let (evs, partial, name) = match collect(st, &params, f, "campaigns").await {
        Ok(x) => x,
        Err(r) => return r,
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

// ------------------------------------------------------------------ cluster scope

fn enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~*!".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn query_of(params: &[(String, String)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

async fn body_json(r: Resp) -> Result<serde_json::Value, String> {
    use http_body_util::BodyExt as _;
    let status = r.status();
    let b = r
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let v: serde_json::Value = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
    if status.is_success() {
        Ok(v)
    } else {
        Err(v["error"].as_str().unwrap_or("error").to_string())
    }
}

/// This node's answer and every peer's, with the node names.
async fn gather(
    st: &Arc<AppState>,
    what: &str,
    params: Vec<(String, String)>,
) -> Result<Vec<(String, Result<serde_json::Value, String>)>, Resp> {
    let Some(c) = st.cluster.get().cloned() else {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "scope=cluster needs [cluster] peers",
        ));
    };
    let q = query_of(&params);
    let local = match what {
        "events" => body_json(events(st, &q).await).await,
        _ => body_json(facets(st, &q).await).await,
    };
    let mut out = vec![(c.node().to_string(), local)];
    out.extend(
        c.query_peers(&format!("/cluster/v1/query?what={what}&{q}"))
            .await,
    );
    Ok(out)
}

fn nodes_json(all: &[(String, Result<serde_json::Value, String>)]) -> serde_json::Value {
    json!(
        all.iter()
            .map(|(n, r)| match r {
                Ok(v) =>
                    json!({ "node": n, "ok": true, "total": v["total"], "partial": v["partial"] }),
                Err(e) => json!({ "node": n, "ok": false, "error": e }),
            })
            .collect::<Vec<_>>()
    )
}

/// `GET /api/events?scope=cluster`: the newest matching events of every node, merged.
async fn cluster_events(st: &Arc<AppState>, params: &[(String, String)]) -> Resp {
    let offset: usize = param(params, "offset")
        .parse()
        .unwrap_or(0)
        .min(explore::MAX_OFFSET);
    let limit: usize = param(params, "limit")
        .parse()
        .unwrap_or(100)
        .clamp(1, explore::MAX_LIMIT);
    let mut p: Vec<(String, String)> = params
        .iter()
        .filter(|(k, _)| !["scope", "offset", "limit"].contains(&k.as_str()))
        .cloned()
        .collect();
    p.push(("offset".into(), "0".into()));
    p.push(("limit".into(), (offset + limit).min(2000).to_string()));
    let all = match gather(st, "events", p).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut evs: Vec<serde_json::Value> = Vec::new();
    let mut total = 0u64;
    for (_, r) in &all {
        if let Ok(v) = r {
            total += v["total"].as_u64().unwrap_or(0);
            if let Some(a) = v["events"].as_array() {
                evs.extend(a.iter().cloned());
            }
        }
    }
    evs.sort_by(|a, b| b["ts_ms"].as_u64().cmp(&a["ts_ms"].as_u64()));
    let page: Vec<serde_json::Value> = evs.into_iter().skip(offset).take(limit).collect();
    json_ok(&json!({
        "events": page,
        "count": page.len(),
        "total": total,
        "offset": offset,
        "limit": limit,
        "source": if param(params, "source").is_empty() { "memory" } else { param(params, "source") },
        "scope": "cluster",
        "nodes": nodes_json(&all),
    }))
}

/// `GET /api/events/facets?scope=cluster`: every node's facets over the same window, summed.
async fn cluster_facets(st: &Arc<AppState>, params: &[(String, String)]) -> Resp {
    let now = crate::core::now_ms();
    let mut p: Vec<(String, String)> = params
        .iter()
        .filter(|(k, _)| k != "scope")
        .cloned()
        .collect();
    // One fixed window so every node's histogram has the same bars.
    if param(params, "since_ms").is_empty() {
        p.push(("since_ms".into(), (now - 86_400_000).to_string()));
    }
    if param(params, "until_ms").is_empty() {
        p.push(("until_ms".into(), now.to_string()));
    }
    let top: usize = param(params, "top").parse().unwrap_or(10).clamp(1, 100);
    let all = match gather(st, "facets", p).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let ok: Vec<&serde_json::Value> = all.iter().filter_map(|(_, r)| r.as_ref().ok()).collect();
    let Some(first) = ok.first() else {
        return err(StatusCode::BAD_GATEWAY, "no node answered");
    };
    let sum = |k: &str| ok.iter().map(|v| v[k].as_u64().unwrap_or(0)).sum::<u64>();
    let total = sum("total");
    let mut by_action = serde_json::Map::new();
    for k in ["block", "challenge", "log", "allow", "monitored"] {
        by_action.insert(
            k.into(),
            json!(
                ok.iter()
                    .map(|v| v["by_action"][k].as_u64().unwrap_or(0))
                    .sum::<u64>()
            ),
        );
    }
    let mut facets = serde_json::Map::new();
    if let Some(fields) = first["facets"].as_object() {
        for field in fields.keys() {
            let mut merged: std::collections::HashMap<String, (u64, u64, serde_json::Value)> =
                Default::default();
            let mut distinct = 0u64;
            let mut other = 0u64;
            for v in &ok {
                let f = &v["facets"][field];
                distinct = distinct.max(f["distinct"].as_u64().unwrap_or(0));
                other += f["other"].as_u64().unwrap_or(0);
                for x in f["values"].as_array().into_iter().flatten() {
                    let e = merged
                        .entry(x["value"].as_str().unwrap_or("").to_string())
                        .or_insert((0, 0, x["label"].clone()));
                    e.0 += x["count"].as_u64().unwrap_or(0);
                    e.1 = e.1.max(x["last_ms"].as_u64().unwrap_or(0));
                }
            }
            let mut vals: Vec<(String, (u64, u64, serde_json::Value))> =
                merged.into_iter().collect();
            vals.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.0.cmp(&b.0)));
            distinct = distinct.max(vals.len() as u64);
            vals.truncate(top);
            facets.insert(
                field.clone(),
                json!({
                    "values": vals.into_iter().map(|(v, (c, l, label))| {
                        let mut o = json!({ "value": v, "count": c, "last_ms": l });
                        if !label.is_null() { o["label"] = label; }
                        o
                    }).collect::<Vec<_>>(),
                    "distinct": distinct,
                    "other": other,
                }),
            );
        }
    }
    let mut hist = first["histogram"].clone();
    if let Some(n) = first["histogram"]["buckets"].as_array().map(|a| a.len()) {
        let mut b = vec![[0u64; 5]; n];
        for v in &ok {
            if let Some(a) = v["histogram"]["buckets"]
                .as_array()
                .filter(|a| a.len() == n)
            {
                for (i, row) in a.iter().enumerate() {
                    for (j, x) in row.as_array().into_iter().flatten().enumerate().take(5) {
                        b[i][j] += x.as_u64().unwrap_or(0);
                    }
                }
            }
        }
        hist["buckets"] = json!(b);
    }
    let waf: u64 = ok
        .iter()
        .map(|v| v["avg_waf_us"].as_u64().unwrap_or(0) * v["total"].as_u64().unwrap_or(0))
        .sum();
    json_ok(&json!({
        "total": total,
        "first_ms": ok.iter().filter_map(|v| v["first_ms"].as_u64()).min(),
        "last_ms": ok.iter().filter_map(|v| v["last_ms"].as_u64()).max(),
        "by_action": by_action,
        "max_score": ok.iter().filter_map(|v| v["max_score"].as_u64()).max(),
        "max_waf_us": ok.iter().filter_map(|v| v["max_waf_us"].as_u64()).max(),
        "avg_waf_us": waf.checked_div(total).unwrap_or(0),
        "facets": facets,
        "histogram": hist,
        "partial": ok.iter().any(|v| v["partial"] == true),
        "ring_capacity": first["ring_capacity"],
        "scope": "cluster",
        "nodes": nodes_json(&all),
    }))
}
