//! Per-host console access (`role_map.hosts`, token `hosts`).
//!
//! A host-scoped caller sees only the traffic of its hosts and may change only what is limited to
//! them: console rules and exceptions whose `hosts` are inside the scope, and the per-host mode of
//! those hosts. Everything global (bans, bot policy, the global mode, reload, alerts, threat feeds,
//! detection switches, identity, other people's changes) is refused with 403. The dispatcher
//! enforces this in one place ([`gate`]); handlers that read a body check it with [`of`].

use crate::audit::host_in_scope;
use http::Method;
use hyper::Request;
use std::sync::Arc;

/// Query parameter that carries the scope into the event filter. Added by the dispatcher; any
/// value the caller sent is removed first.
pub const PARAM: &str = "_scope";

/// Actions a host-scoped caller keeps (limited to its hosts); every other one is global.
pub const SCOPED_ACTIONS: &[crate::auth::Action] = &[
    crate::auth::Action::Read,
    crate::auth::Action::Export,
    crate::auth::Action::Analyze,
    crate::auth::Action::ManageRules,
    crate::auth::Action::SetMode,
    crate::auth::Action::ManageOwnTokens,
];

/// The caller's host scope, as a request extension for handlers that parse a body.
#[derive(Clone, Debug)]
pub struct HostScope(pub Arc<[String]>);

/// The scope of this request, if the caller is host-scoped.
pub fn of<B>(req: &Request<B>) -> Option<Arc<[String]>> {
    req.extensions().get::<HostScope>().map(|s| s.0.clone())
}

/// `_scope=a,b` -> patterns. Empty -> an empty scope (matches nothing).
pub fn parse_param(v: Option<&str>) -> Vec<String> {
    v.unwrap_or("")
        .split(',')
        .map(|s| crate::net::host::normalized_host(s.trim()))
        .filter(|s| !s.is_empty())
        .collect()
}

/// What a host-scoped caller may do with an endpoint.
#[derive(Debug, PartialEq, Eq)]
pub enum Gate {
    /// Allowed as is (the handler checks hosts where it matters).
    Pass,
    /// Allowed; the event filter is limited to the scope.
    Filter,
    /// Allowed for one host of the scope (`host=` is required or filled in).
    OneHost,
    /// Global: refused.
    Deny,
}

pub fn gate(method: &Method, path: &str) -> Gate {
    let get = method == Method::GET || method == Method::HEAD;
    match path {
        "/api/events" | "/api/events/facets" | "/api/campaigns" | "/api/events/stream"
        | "/api/export" | "/api/readiness"
            if get =>
        {
            Gate::Filter
        }
        "/api/stats" | "/api/report" | "/api/discovery" if get => Gate::OneHost,
        "/api/hosts" | "/api/rules" | "/api/mode" | "/api/system" | "/api/anomalies" if get => {
            Gate::Pass
        }
        p if get && p.starts_with("/api/events/") => Gate::Pass,
        // Changes limited to the caller's hosts (checked by the handlers).
        "/api/rules" | "/api/exclusions" if method == Method::POST => Gate::Pass,
        "/api/mode" if method == Method::PUT => Gate::Pass,
        "/api/rules/dry-run" | "/api/rules/toml" | "/api/exclusions/dry-run" | "/api/inspect"
            if method == Method::POST =>
        {
            Gate::Pass
        }
        p if p.starts_with("/api/rules/")
            && matches!(*method, Method::PUT | Method::POST | Method::DELETE) =>
        {
            Gate::Pass
        }
        p if p.starts_with("/api/exclusions/") && method == Method::DELETE => Gate::Pass,
        // Own session and own API tokens.
        p if p.starts_with("/api/session")
            || p == "/api/tokens"
            || p.starts_with("/api/tokens/") =>
        {
            Gate::Pass
        }
        _ => Gate::Deny,
    }
}

/// The query string with any caller-supplied scope removed and the server's appended.
pub fn with_scope(query: &str, scope: &[String]) -> String {
    let mut q: Vec<&str> = query
        .split('&')
        .filter(|kv| !kv.is_empty() && kv.split('=').next() != Some(PARAM))
        .collect();
    let s = format!("{PARAM}={}", scope.join(","));
    q.push(&s);
    q.join("&")
}

/// For [`Gate::OneHost`]: the query with `host=` set to a host inside the scope. A missing host
/// becomes the first exact (non-wildcard) host of the scope.
pub fn one_host(query: &str, scope: &[String]) -> Result<String, String> {
    let params = super::parse_query(query);
    let want = params
        .iter()
        .find(|(k, v)| k == "host" && !v.trim().is_empty())
        .map(|(_, v)| crate::net::host::normalized_host(v.trim()));
    let host = match want {
        Some(h) if host_in_scope(scope, &h) => h,
        Some(h) => {
            return Err(format!(
                "host {h} is outside your access ({})",
                scope.join(", ")
            ));
        }
        None => match scope.iter().find(|h| !h.starts_with("*.")) {
            Some(h) => h.clone(),
            None => {
                return Err(format!(
                    "choose a host (host=...): your access covers {}",
                    scope.join(", ")
                ));
            }
        },
    };
    let mut q: Vec<String> = query
        .split('&')
        .filter(|kv| !kv.is_empty() && kv.split('=').next() != Some("host"))
        .map(str::to_string)
        .collect();
    q.push(format!("host={host}"));
    Ok(q.join("&"))
}

/// Whether every host matched by `pattern` (exact, `*.x`, or `*` anywhere such as
/// `stage-*.x`) is inside the scope.
pub fn covers(scope: &[String], pattern: &str) -> bool {
    let p = crate::net::host::normalized_host(pattern.trim());
    scope.iter().any(|s| {
        if *s == p {
            return true;
        }
        // `*` elsewhere than a leading `*.`: every host the pattern matches ends with the text after
        // its last `*`, so it is covered when that tail lies under a `*.suffix` scope entry
        // (`stage-*.trk.uz` under `*.trk.uz`). Never under an exact host.
        if p.contains('*') && !(p.starts_with("*.") && p.matches('*').count() == 1) {
            let tail = &p[p.rfind('*').map_or(0, |i| i + 1)..];
            return s
                .strip_prefix("*")
                .is_some_and(|suffix| suffix.starts_with('.') && tail.ends_with(suffix));
        }
        match p.strip_prefix("*.") {
            Some(rest) => s.starts_with("*.") && host_in_scope(std::slice::from_ref(s), rest),
            None => host_in_scope(std::slice::from_ref(s), &p),
        }
    })
}

/// A scoped change must name hosts, all inside the scope.
pub fn check_hosts(scope: &[String], what: &str, hosts: &[String]) -> Result<(), String> {
    if hosts.is_empty() {
        return Err(format!(
            "your access is limited to {}: this {what} must list hosts inside it",
            scope.join(", ")
        ));
    }
    match hosts.iter().find(|h| !covers(scope, h)) {
        Some(h) => Err(format!(
            "{what} host {h} is outside your access ({})",
            scope.join(", ")
        )),
        None => Ok(()),
    }
}

/// `/api/hosts`-shaped JSON (`{"hosts": [{"host": ..}], "other": ..}`): keep the scope's rows.
pub fn retain_hosts(v: &mut serde_json::Value, scope: &[String]) {
    if let Some(rows) = v.get_mut("hosts").and_then(|h| h.as_array_mut()) {
        rows.retain(|r| r["host"].as_str().is_some_and(|h| host_in_scope(scope, h)));
        let n = rows.len();
        v["tracked"] = serde_json::json!(n);
    }
    if v.get("other").is_some() {
        v["other"] = serde_json::Value::Null;
    }
}

/// One host's `/api/stats` for a scoped caller: drop the figures kept for all hosts together.
pub fn trim_stats(v: &mut serde_json::Value, scope: &[String]) {
    if let Some(h) = v.get_mut("host_summary") {
        retain_hosts(h, scope);
    }
    v["bans_active"] = serde_json::Value::Null;
    v["bot"]["ai_crawlers"] = serde_json::json!({});
    if let Some(t) = v.get_mut("totals").and_then(|t| t.as_object_mut()) {
        t.insert("low_signal_allowed".into(), serde_json::Value::Null);
    }
}

/// Events a scoped caller may see (all of them when unscoped).
pub fn visible(
    mut events: Vec<Arc<crate::core::Event>>,
    scope: Option<&[String]>,
) -> Vec<Arc<crate::core::Event>> {
    if let Some(sc) = scope {
        events.retain(|e| host_in_scope(sc, &e.host));
    }
    events
}

/// For changes to an existing rule or exception (`/api/rules/{id}...`, `DELETE
/// /api/exclusions/{id}`): it must be limited to the caller's hosts. Unknown ids pass (the
/// handler answers 404).
pub fn check_target(
    st: &crate::state::AppState,
    method: &Method,
    path: &str,
    scope: &[String],
) -> Result<(), String> {
    if let Some(rest) = path.strip_prefix("/api/rules/") {
        if rest == "dry-run" || rest == "toml" {
            return Ok(());
        }
        let id = rest
            .strip_suffix("/toggle")
            .or_else(|| rest.strip_suffix("/move"))
            .or_else(|| rest.strip_suffix("/promote"))
            .unwrap_or(rest);
        let id = super::percent_decode(id);
        let cfg = st.cfg.load();
        return match cfg.rules.iter().find(|r| r.id == id) {
            Some(r) => check_hosts(scope, "rule", &r.hosts),
            None => Ok(()),
        };
    }
    if *method == Method::DELETE
        && let Some(id) = path.strip_prefix("/api/exclusions/")
    {
        let id = super::percent_decode(id);
        let hosts = st
            .overrides
            .lock()
            .exclusions
            .get(&id)
            .map(|x| x.hosts.clone());
        return hosts.map_or(Ok(()), |h| check_hosts(scope, "exception", &h));
    }
    Ok(())
}

/// Whether every host of a rule, exception or route (`hosts` list) is inside the scope. Entries
/// without hosts apply everywhere and belong to whoever manages every host.
fn owned(scope: &[String], hosts: &serde_json::Value) -> bool {
    hosts.as_array().is_some_and(|a| {
        !a.is_empty()
            && a.iter()
                .all(|h| h.as_str().is_some_and(|h| covers(scope, h)))
    })
}

/// Answers of the rules and mode endpoints for a scoped caller: only what is limited to its
/// hosts (console and file rules, exceptions, host modes, hosts seen). Global entries and other
/// teams' hosts, paths and patterns are left out.
pub fn trim_config(v: &mut serde_json::Value, scope: &[String]) {
    use serde_json::Value;
    // GET /api/rules (and the answer of every rule or exception change).
    if let Some(rows) = v.get_mut("custom").and_then(Value::as_array_mut) {
        rows.retain(|r| owned(scope, &r["rule"]["hosts"]));
    }
    if let Some(rows) = v.get_mut("exclusions").and_then(Value::as_array_mut) {
        rows.retain(|r| owned(scope, &r["exclusion"]["hosts"]));
    }
    if let Some(rows) = v
        .get_mut("detect_config")
        .and_then(|d| d.get_mut("exclusion"))
        .and_then(Value::as_array_mut)
    {
        rows.retain(|x| owned(scope, &x["hosts"]));
    }
    if let Some(m) = v
        .get_mut("waf")
        .and_then(|w| w.get_mut("host_mode"))
        .and_then(Value::as_object_mut)
    {
        m.retain(|h, _| covers(scope, h));
    }
    // GET /api/mode (and the answer of a mode change).
    if let Some(rows) = v.get_mut("explicit").and_then(Value::as_array_mut) {
        rows.retain(|r| match r["kind"].as_str() {
            Some("host") => r["pattern"].as_str().is_some_and(|p| covers(scope, p)),
            _ => owned(scope, &r["hosts"]),
        });
    }
    if v.get("explicit").is_some()
        && let Some(rows) = v.get_mut("hosts").and_then(Value::as_array_mut)
    {
        rows.retain(|r| r["host"].as_str().is_some_and(|h| host_in_scope(scope, h)));
        if let Some(o) = v.as_object_mut() {
            o.remove("events_scanned");
        }
    }
}

/// [`trim_config`] on a JSON response.
pub async fn trim_response(resp: super::Resp, scope: &[String]) -> super::Resp {
    use http_body_util::BodyExt as _;
    let is_json = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|c| c.starts_with("application/json"));
    if !is_json || !resp.status().is_success() {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let bytes = match body.collect().await {
        Ok(b) => b.to_bytes(),
        Err(never) => match never {},
    };
    let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return super::err(http::StatusCode::INTERNAL_SERVER_ERROR, "response");
    };
    trim_config(&mut v, scope);
    let out = serde_json::to_vec(&v).unwrap_or_default();
    parts.headers.remove(http::header::CONTENT_LENGTH);
    hyper::Response::from_parts(parts, super::full(bytes::Bytes::from(out)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn covers_exact_and_wildcards() {
        let sc = s(&["pay.example.com", "*.shop.example.com"]);
        assert!(covers(&sc, "pay.example.com"));
        assert!(covers(&sc, "PAY.example.com"));
        assert!(!covers(&sc, "example.com"));
        assert!(!covers(&sc, "*.pay.example.com"));
        assert!(covers(&sc, "eu.shop.example.com"));
        assert!(covers(&sc, "*.shop.example.com"));
        assert!(covers(&sc, "*.eu.shop.example.com"));
        assert!(!covers(&sc, "shop.example.com"));
        assert!(!covers(&sc, "*.example.com"));
        // `*` anywhere: covered when the text after the last `*` lies under a `*.x` entry.
        assert!(covers(&sc, "stage-*.shop.example.com"));
        assert!(covers(&sc, "*-test.shop.example.com"));
        assert!(!covers(&sc, "stage-*"));
        assert!(!covers(&sc, "stage-*.example.com"));
        assert!(
            !covers(&sc, "pay*.example.com"),
            "an exact host never covers a pattern"
        );
        assert!(
            !covers(&sc, "*shop.example.com"),
            "'*shop' also matches evilshop.example.com"
        );
        assert!(check_hosts(&sc, "rule", &[]).is_err());
        assert!(check_hosts(&sc, "rule", &s(&["pay.example.com", "x.com"])).is_err());
        assert!(check_hosts(&sc, "rule", &s(&["pay.example.com"])).is_ok());
    }

    #[test]
    fn query_rewrites() {
        let sc = s(&["pay.example.com"]);
        assert_eq!(
            with_scope("ip=1.2.3.4&_scope=evil.com&limit=5", &sc),
            "ip=1.2.3.4&limit=5&_scope=pay.example.com"
        );
        assert_eq!(with_scope("", &sc), "_scope=pay.example.com");
        assert_eq!(
            one_host("range=1h", &sc).unwrap(),
            "range=1h&host=pay.example.com"
        );
        assert_eq!(
            one_host("host=Pay.Example.com", &sc).unwrap(),
            "host=pay.example.com"
        );
        assert!(one_host("host=other.com", &sc).is_err());
        assert!(one_host("", &s(&["*.x.com"])).is_err());
        assert_eq!(gate(&Method::GET, "/api/bans"), Gate::Deny);
        assert_eq!(gate(&Method::POST, "/api/bans"), Gate::Deny);
        assert_eq!(gate(&Method::PUT, "/api/bot/policy"), Gate::Deny);
        assert_eq!(gate(&Method::PUT, "/api/detect/rules/sqli-1"), Gate::Deny);
        assert_eq!(gate(&Method::GET, "/api/events"), Gate::Filter);
        assert_eq!(gate(&Method::GET, "/api/stats"), Gate::OneHost);
        assert_eq!(gate(&Method::POST, "/api/rules/r1/toggle"), Gate::Pass);
    }
}
