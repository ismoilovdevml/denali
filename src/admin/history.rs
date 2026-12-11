//! `GET /api/overrides/history` (every version of the console changes, with what changed) and
//! `POST /api/overrides/rollback` (go back to one of them).

use super::http_util::*;
use crate::admin::overrides::Overrides;
use crate::state::AppState;
use http::StatusCode;
use hyper::Request;
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Leaf values by path: `bot.challenge_all`, `rules[block-admin].action`, `bans[203.0.113.7]`.
/// Lists of objects with an `id` or `ip` are keyed by it, so reordering is not a change of every
/// element; other lists are compared whole.
fn flatten(v: &Value, path: &str, out: &mut BTreeMap<String, Value>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if path.is_empty() && (k == "version" || k == "updated_ms") {
                    continue;
                }
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                flatten(x, &p, out);
            }
        }
        Value::Array(a)
            if a.iter()
                .all(|x| x.get("id").or_else(|| x.get("ip")).is_some())
                && !a.is_empty() =>
        {
            for x in a {
                let key = x
                    .get("id")
                    .or_else(|| x.get("ip"))
                    .and_then(|k| k.as_str())
                    .unwrap_or("?");
                let p = format!("{path}[{key}]");
                if path == "bans" {
                    // A ban is one change, not one per field.
                    out.insert(p, json!(x.get("reason").cloned().unwrap_or(Value::Null)));
                } else {
                    flatten(x, &p, out);
                }
            }
        }
        Value::Array(a) if a.is_empty() => {}
        Value::Null => {}
        x => {
            out.insert(path.to_string(), x.clone());
        }
    }
}

/// `rules[id]` of `rules[id].action`: the keyed list element a path belongs to.
fn element(path: &str) -> Option<&str> {
    let end = path.find(']')?;
    Some(&path[..=end])
}

/// What changed from `a` to `b`: `[{path, before, after}]` (null = absent). A list element
/// (a rule, an exception) that appears or disappears whole is one change, `added` / `removed`.
pub fn diff(a: &Overrides, b: &Overrides) -> Vec<Value> {
    let (mut fa, mut fb) = (BTreeMap::new(), BTreeMap::new());
    flatten(&serde_json::to_value(a).unwrap_or_default(), "", &mut fa);
    flatten(&serde_json::to_value(b).unwrap_or_default(), "", &mut fb);
    let present = |m: &BTreeMap<String, Value>, el: &str| m.keys().any(|k| element(k) == Some(el));
    let mut out = Vec::new();
    let mut whole = std::collections::BTreeSet::new();
    for k in fa.keys().chain(fb.keys()) {
        if let Some(el) = element(k)
            && !k.starts_with("bans[")
            && present(&fa, el) != present(&fb, el)
            && whole.insert(el.to_string())
        {
            let added = present(&fb, el);
            out.push(json!({ "path": el, "before": if added { Value::Null } else { json!("present") }, "after": if added { json!("added") } else { json!("removed") } }));
        }
    }
    let skip = |k: &str| element(k).is_some_and(|el| whole.contains(el));
    for (k, va) in &fa {
        if skip(k) {
            continue;
        }
        match fb.get(k) {
            Some(vb) if vb == va => {}
            vb => out.push(json!({ "path": k, "before": va, "after": vb })),
        }
    }
    for (k, vb) in &fb {
        if !fa.contains_key(k) && !skip(k) {
            out.push(json!({ "path": k, "before": null, "after": vb }));
        }
    }
    out
}

pub fn history(st: &Arc<AppState>) -> Resp {
    let h = st.history.lock();
    let empty = Overrides::default();
    let current = st.overrides.lock().version;
    let mut entries: Vec<Value> = Vec::with_capacity(h.len());
    for (i, v) in h.iter().enumerate() {
        let prev = if i == 0 { &empty } else { &h[i - 1].overrides };
        entries.push(json!({
            "version": v.version,
            "ts_ms": v.ts_ms,
            "actor": v.actor,
            "action": v.action,
            "changes": diff(prev, &v.overrides),
            "current": v.version == current,
        }));
    }
    entries.reverse();
    json_ok(&json!({ "current": current, "kept": crate::state::HISTORY_KEEP, "entries": entries }))
}

/// Roll back to the overrides of `version`. Bans stay as they are now: they are live state
/// (lifting or re-adding them is done in the ban list).
pub async fn rollback(st: &Arc<AppState>, req: Request<Incoming>, actor: &str) -> Resp {
    #[derive(Deserialize)]
    struct B {
        version: u32,
    }
    let b: B = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Some(target) = st
        .history
        .lock()
        .iter()
        .rev()
        .find(|v| v.version == b.version)
        .cloned()
    else {
        return err(StatusCode::NOT_FOUND, "no such version in the history");
    };
    let before = st.overrides.lock().clone();
    let mut want = target.overrides.clone();
    want.bans = before.bans.clone();
    let changes = diff(&before, &want);
    if changes.is_empty() {
        return json_ok(&json!({ "ok": true, "changes": [], "version": before.version }));
    }
    let r = st.update_overrides_by(actor, &format!("rollback to v{}", b.version), |o| {
        let (version, updated) = (o.version, o.updated_ms);
        *o = want.clone();
        o.version = version;
        o.updated_ms = updated;
    });
    match r {
        Ok(()) => {
            st.audit
                .record_admin(
                    actor,
                    "overrides_rollback",
                    json!({ "to_version": b.version, "changes": changes.len() }),
                )
                .await;
            json_ok(
                &json!({ "ok": true, "changes": changes, "version": st.overrides.lock().version }),
            )
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}
