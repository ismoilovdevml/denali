//! Console editing of the lists operators change most after go-live, without a file edit and a
//! reload: service clients, trusted networks, per-path rate limits, body inspection overrides and
//! branded pages. Each entry is kept in the console overrides (replicated in a cluster) and
//! layered over `denali.toml`: a console entry with the same name (or path, or network) replaces
//! the file's. `GET /api/branding/preview` renders the block, challenge or withheld page for a
//! host, or for a draft entry, so a change can be seen before it is saved.

use super::http_util::*;
use crate::state::AppState;
use http::StatusCode;
use hyper::Request;
use hyper::body::Incoming;
use serde_json::{Value, json};
use std::sync::Arc;

/// The editable kinds (URL segment, overrides field).
pub const KINDS: &[&str] = &[
    "service_clients",
    "path_limits",
    "trusted_networks",
    "body_overrides",
    "branding",
];

/// File entries and console entries of every kind.
pub fn list(st: &Arc<AppState>) -> Resp {
    let file = st.base_cfg.load();
    let o = st.overrides.lock().clone();
    json_ok(&json!({
        "service_clients": { "file": file.bot.service_clients, "console": o.service_clients },
        "path_limits": { "file": file.bot.path_limits, "console": o.path_limits },
        "trusted_networks": { "file": file.bot.trusted_networks, "console": o.trusted_networks },
        "body_overrides": { "file": file.server.body_override, "console": o.body_overrides },
        "branding": { "file": file.branding, "console": o.branding },
    }))
}

fn valid_key(kind: &str, k: &str) -> Result<String, Resp> {
    let k = k.trim().to_string();
    let ok = !k.is_empty()
        && k.len() <= 200
        && !k.chars().any(|c| c.is_control())
        && match kind {
            "trusted_networks" => crate::rules::parse_nets(std::slice::from_ref(&k)).is_ok(),
            "path_limits" => k.starts_with('/'),
            _ => k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b' ')),
        };
    if ok {
        Ok(k)
    } else {
        Err(err(
            StatusCode::BAD_REQUEST,
            match kind {
                "trusted_networks" => "an IP address or CIDR",
                "path_limits" => "a path glob starting with /",
                _ => "a name: letters, digits, space, - _ . (at most 200)",
            },
        ))
    }
}

/// `PUT /api/console/{kind}/{key}`: create or replace one entry (`trusted_networks`: body
/// `{"trusted": true|false}`, false hides a file entry).
pub async fn put(
    st: &Arc<AppState>,
    kind: &str,
    key: &str,
    req: Request<Incoming>,
    actor: &str,
) -> Resp {
    let key = match valid_key(kind, key) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let shown = key.clone();
    let body: Value = match read_json(req).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let bad = |e: serde_json::Error| err(StatusCode::BAD_REQUEST, &format!("{kind}: {e}"));
    let change: Box<dyn FnOnce(&mut super::overrides::Overrides) + Send> = match kind {
        "service_clients" => match serde_json::from_value(body.clone()) {
            Ok(v) => Box::new(move |o| {
                o.service_clients.insert(key.clone(), v);
            }),
            Err(e) => return bad(e),
        },
        "path_limits" => match serde_json::from_value(body.clone()) {
            Ok(v) => Box::new(move |o| {
                o.path_limits.insert(key.clone(), v);
            }),
            Err(e) => return bad(e),
        },
        "trusted_networks" => {
            let on = body.get("trusted").and_then(Value::as_bool).unwrap_or(true);
            Box::new(move |o| {
                o.trusted_networks.insert(key.clone(), on);
            })
        }
        "body_overrides" => match serde_json::from_value(body.clone()) {
            Ok(v) => Box::new(move |o| {
                o.body_overrides.insert(key.clone(), v);
            }),
            Err(e) => return bad(e),
        },
        "branding" => match serde_json::from_value(body.clone()) {
            Ok(v) => Box::new(move |o| {
                o.branding.insert(key.clone(), v);
            }),
            Err(e) => return bad(e),
        },
        _ => return err(StatusCode::NOT_FOUND, "unknown list"),
    };
    match st.update_overrides_by(actor, &format!("console_{kind}"), change) {
        Ok(()) => {
            st.audit
                .record_admin(
                    actor,
                    &format!("{kind}_put"),
                    json!({ "kind": kind, "key": shown, "value": body }),
                )
                .await;
            list(st)
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

/// `DELETE /api/console/{kind}/{key}`: drop the console entry (the file's, if any, applies again).
pub async fn delete(st: &Arc<AppState>, kind: &str, key: &str, actor: &str) -> Resp {
    let key = key.trim().to_string();
    let mut found = false;
    let r = st.update_overrides_by(actor, &format!("console_{kind}_delete"), |o| {
        found = match kind {
            "service_clients" => o.service_clients.remove(&key).is_some(),
            "path_limits" => o.path_limits.remove(&key).is_some(),
            "trusted_networks" => o.trusted_networks.remove(&key).is_some(),
            "body_overrides" => o.body_overrides.remove(&key).is_some(),
            "branding" => o.branding.remove(&key).is_some(),
            _ => false,
        };
    });
    match r {
        Ok(()) if found => {
            st.audit
                .record_admin(
                    actor,
                    &format!("{kind}_delete"),
                    json!({ "kind": kind, "key": key }),
                )
                .await;
            list(st)
        }
        Ok(()) => err(StatusCode::NOT_FOUND, "no console entry with that name"),
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

/// The preview's own policy: styles and images only, no script, framed by the console only.
pub const PREVIEW_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' https: data:; frame-ancestors 'self'; sandbox";

/// `GET /api/branding/preview?host=&page=block|challenge|withheld&lang=en|uz|ru` renders the page
/// a visitor of `host` would get; a `[[branding]]` entry as `draft=` (JSON) or as the `POST` body
/// renders that draft instead.
pub async fn preview(st: &Arc<AppState>, req: Request<Incoming>) -> Resp {
    let q = req.uri().query().unwrap_or("").to_string();
    let param = |k: &str| crate::bot::glob::query_param(&q, k).unwrap_or_default();
    let (host, page, lang) = (param("host"), param("page"), param("lang"));
    // A draft entry: the POST body, or `draft=` (JSON) so a frame can show it.
    let draft: Option<crate::branding::BrandingConfig> = if req.method() == http::Method::POST {
        match read_json(req).await {
            Ok(b) => Some(b),
            Err(r) => return r,
        }
    } else if !param("draft").is_empty() {
        match serde_json::from_str(&param("draft")) {
            Ok(b) => Some(b),
            Err(e) => return err(StatusCode::BAD_REQUEST, &format!("draft: {e}")),
        }
    } else {
        None
    };
    if let Some(d) = &draft
        && let Err(e) = crate::branding::BrandingConfig::validate(std::slice::from_ref(d))
    {
        return err(StatusCode::BAD_REQUEST, &e.to_string());
    }
    let cfg = st.cfg.load();
    let brand = draft
        .as_ref()
        .or_else(|| crate::branding::pick(&cfg.branding, &host));
    let accept = match lang.as_str() {
        "uz" | "ru" | "en" => lang.clone(),
        _ => String::new(),
    };
    let l = crate::branding::lang(brand, &accept);
    // A real-looking reference (its time is now) and a documentation address.
    let id = crate::core::new_event_id();
    let id = id.as_str();
    let visit = crate::branding::Visit {
        host: if host.is_empty() {
            "app.example.com"
        } else {
            &host
        },
        client_ip: "192.0.2.10",
    };
    let html = match page.as_str() {
        "challenge" => crate::bot::challenge::render_page_with(
            "0.0.preview.0",
            16,
            "/",
            &crate::branding::challenge_texts(brand, l),
        ),
        "withheld" => crate::branding::withheld_html(id, brand, l, visit),
        _ => crate::branding::block_html(id, brand, l, visit),
    };
    let mut r = http::Response::new(full(html));
    r.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/html; charset=utf-8"),
    );
    r
}
