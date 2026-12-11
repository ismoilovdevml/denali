use super::*;
use crate::config::Config;
use crate::core::{Action, Category, Event, Finding, Location};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;

pub(super) const TOKEN: &str = "test-admin-token-0123456789";

pub(super) type C = Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>;

pub(super) async fn start(
    token: Option<&str>,
    tweak: impl FnOnce(&mut Config),
) -> (Arc<AppState>, String, C) {
    let mut cfg = Config::default();
    cfg.server.upstream = "http://127.0.0.1:1".into();
    cfg.audit.path = None;
    cfg.admin.token = token.map(String::from);
    tweak(&mut cfg);
    let state = AppState::new(cfg, None).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(serve_on(l, state.clone()));
    (
        state,
        base,
        Client::builder(TokioExecutor::new()).build_http(),
    )
}

pub(super) struct R {
    pub(super) status: u16,
    pub(super) headers: http::HeaderMap,
    pub(super) body: String,
}

impl R {
    pub(super) fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

pub(super) async fn call(
    c: &C,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> R {
    let mut b = Request::builder().method(method).uri(url);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let req = b
        .body(Full::new(Bytes::from(body.unwrap_or("").to_string())))
        .unwrap();
    let resp = c.request(req).await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).into_owned();
    R {
        status,
        headers,
        body,
    }
}

pub(super) fn bearer() -> (&'static str, String) {
    ("authorization", format!("Bearer {TOKEN}"))
}

fn sample_event(action: Action) -> Event {
    Event {
        id: crate::core::new_event_id(),
        ts_ms: now_ms(),
        client_ip: "203.0.113.7".parse().unwrap(),
        method: "GET".into(),
        host: "shop.test".into(),
        path: "/search".into(),
        query: "q=<script>alert(1)</script>".into(),
        user_agent: "sqlmap/1.8".into(),
        ja4: None,
        action,
        monitored: false,
        status: 403,
        score: 7,
        findings: vec![Finding {
            rule_id: "xss-1".into(),
            category: Category::Xss,
            score: 7,
            location: Location::Query("q".into()),
            evidence: "<script>".into(),
            message: "script tag".into(),
        }],
        waf_us: 42,
        upstream_ms: None,
        bytes_in: 0,
        country: None,
        asn: None,
        as_org: None,
        loc: None,
        service: None,
        forensics: None,
    }
}

#[tokio::test]
async fn auth_required_and_bearer_works() {
    let (_s, base, c) = start(Some(TOKEN), |_| {}).await;
    assert_eq!(
        call(&c, "GET", &format!("{base}/healthz"), &[], None)
            .await
            .status,
        200
    );
    let r = call(&c, "GET", &format!("{base}/api/stats"), &[], None).await;
    assert_eq!(r.status, 401);
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/stats"),
        &[("authorization", "Bearer wrong")],
        None,
    )
    .await;
    assert_eq!(r.status, 401);
    let (k, v) = bearer();
    let r = call(&c, "GET", &format!("{base}/api/stats"), &[(k, &v)], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["mode"], "block");
    assert!(r.json()["totals"]["requests"].is_u64());
    assert_eq!(
        call(&c, "GET", &format!("{base}/metrics"), &[], None)
            .await
            .status,
        401
    );
    // Dashboard shell is public (it holds no data).
    let r = call(&c, "GET", &format!("{base}/"), &[], None).await;
    assert_eq!(r.status, 200);
    assert!(
        r.body
            .contains("<script type=\"module\" src=\"/assets/js/app.js\">")
    );
}

#[tokio::test]
async fn security_headers_everywhere() {
    let (_s, base, c) = start(Some(TOKEN), |_| {}).await;
    for path in ["/", "/assets/js/app.js", "/api/stats", "/healthz", "/nope"] {
        let r = call(&c, "GET", &format!("{base}{path}"), &[], None).await;
        let h = &r.headers;
        let csp = h.get("content-security-policy").unwrap().to_str().unwrap();
        assert!(
            csp.contains("default-src 'self'") && !csp.contains("unsafe-inline"),
            "{path}"
        );
        assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer");
    }
    let r = call(&c, "GET", &format!("{base}/api/stats"), &[], None).await;
    assert_eq!(r.headers.get("cache-control").unwrap(), "no-store");
}

#[tokio::test]
async fn cookie_login_and_csrf() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let r = call(
        &c,
        "POST",
        &format!("{base}/login"),
        &form,
        Some("token=nope"),
    )
    .await;
    assert_eq!(r.status, 401);
    let r = call(
        &c,
        "POST",
        &format!("{base}/login"),
        &form,
        Some(&format!("token={TOKEN}")),
    )
    .await;
    assert_eq!(r.status, 200);
    let set = r
        .headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        set.contains("HttpOnly") && set.contains("SameSite=Strict"),
        "{set}"
    );
    let csrf = r.json()["csrf"].as_str().unwrap().to_string();
    let cookie = set.split(';').next().unwrap().to_string();
    // Cookie works for reads.
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/stats"),
        &[("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/session"),
        &[("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(r.json()["csrf"], csrf.as_str());
    // State change with cookie but no CSRF header: rejected.
    let jh = ("content-type", "application/json");
    let body = r#"{"mode":"monitor"}"#;
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &[("cookie", &cookie), jh],
        Some(body),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &[("cookie", &cookie), jh, ("x-denali-csrf", "bad")],
        Some(body),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(state.mode(), Mode::Block);
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &[("cookie", &cookie), jh, ("x-denali-csrf", &csrf)],
        Some(body),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(state.mode(), Mode::Monitor);
    // Bearer clients do not need CSRF.
    let (k, v) = bearer();
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &[(k, &v), jh],
        Some(r#"{"mode":"block"}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(state.mode(), Mode::Block);
    // Logout kills the session.
    call(
        &c,
        "POST",
        &format!("{base}/logout"),
        &[("cookie", &cookie), ("x-denali-csrf", &csrf)],
        None,
    )
    .await;
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/stats"),
        &[("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(r.status, 401);
    // Admin actions are recorded.
    let acts = state.audit.admin_actions();
    assert!(acts.iter().any(|a| a["action"] == "mode"));
    assert!(acts.iter().any(|a| a["action"] == "auth.login"));
    assert!(acts.iter().any(|a| a["action"] == "auth.login_failed"));
}

#[tokio::test]
async fn login_is_rate_limited() {
    let (_s, base, c) = start(Some(TOKEN), |cfg| cfg.auth.max_failures_per_ip = 3).await;
    let form = [("content-type", "application/x-www-form-urlencoded")];
    for _ in 0..3 {
        assert_eq!(
            call(&c, "POST", &format!("{base}/login"), &form, Some("token=x"))
                .await
                .status,
            401
        );
    }
    let r = call(
        &c,
        "POST",
        &format!("{base}/login"),
        &form,
        Some(&format!("token={TOKEN}")),
    )
    .await;
    assert_eq!(r.status, 429);
}

#[tokio::test]
async fn non_loopback_without_token_refuses() {
    let a: SocketAddr = "0.0.0.0:9090".parse().unwrap();
    assert!(check_exposure(&a, false).is_err());
    assert!(check_exposure(&a, true).is_ok());
    assert!(check_exposure(&"127.0.0.1:9090".parse().unwrap(), false).is_ok());
    assert!(check_exposure(&"[::1]:9090".parse().unwrap(), false).is_ok());
    let mut cfg = Config::default();
    cfg.audit.path = None;
    cfg.admin.listen = "0.0.0.0:0".into();
    let state = AppState::new(cfg, None).unwrap();
    let e = serve(state).await.unwrap_err().to_string();
    assert!(e.contains("refusing"), "{e}");
}

#[tokio::test]
async fn open_mode_guards_host_and_csrf() {
    let (state, base, c) = start(None, |_| {}).await;
    let r = call(&c, "GET", &format!("{base}/api/stats"), &[], None).await;
    assert_eq!(r.status, 200);
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/stats"),
        &[("host", "evil.example:9090")],
        None,
    )
    .await;
    assert_eq!(r.status, 403, "DNS rebinding guard");
    let jh = ("content-type", "application/json");
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &[jh],
        Some(r#"{"mode":"monitor"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "tokenless state change needs CSRF");
    let csrf = call(&c, "GET", &format!("{base}/api/session"), &[], None)
        .await
        .json()["csrf"]
        .as_str()
        .unwrap()
        .to_string();
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &[jh, ("x-denali-csrf", &csrf)],
        Some(r#"{"mode":"monitor"}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(state.mode(), Mode::Monitor);
}

#[tokio::test]
async fn sanitized_config_has_no_secrets() {
    let (_s, base, c) = start(Some(TOKEN), |cfg| {
        cfg.audit.hmac_key = Some("hmac-secret-value-0123456789".into());
    })
    .await;
    let (k, v) = bearer();
    let r = call(&c, "GET", &format!("{base}/api/config"), &[(k, &v)], None).await;
    assert_eq!(r.status, 200);
    assert!(!r.body.contains(TOKEN));
    assert!(!r.body.contains("hmac-secret-value"));
    let j = r.json();
    assert_eq!(j["admin"]["token"], "***redacted***");
    assert_eq!(j["audit"]["hmac_key"], "***redacted***");
    assert_eq!(j["admin"]["listen"], "127.0.0.1:0".replace(":0", ":9090"));
}

#[tokio::test]
async fn metrics_parse_and_public_flag() {
    let (state, base, c) = start(Some(TOKEN), |cfg| cfg.admin.metrics_public = true).await;
    state.audit.record(sample_event(Action::Block));
    state.bans.ban("198.51.100.1".parse().unwrap(), 60, "t");
    let r = call(&c, "GET", &format!("{base}/metrics"), &[], None).await;
    assert_eq!(r.status, 200);
    assert!(
        r.headers
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/plain; version=0.0.4")
    );
    crate::audit::tests::check_prometheus(&r.body);
    for want in [
        "denali_requests_total{action=\"block\"} 1",
        "denali_findings_total{category=\"xss\"} 1",
        "denali_bans_active 1",
        "denali_mode{mode=\"block\"} 1",
        "denali_uptime_seconds ",
        "denali_audit_dropped_total 0",
        "denali_audit_chain_seq",
        "denali_waf_latency_microseconds_bucket{le=\"50\"} 1",
    ] {
        assert!(r.body.contains(want), "missing {want}\n{}", r.body);
    }
}

#[tokio::test]
async fn events_filter_by_host_id_path_and_rule() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    let (k, v) = bearer();
    let auth = [(k, v.as_str())];
    let mut a = sample_event(Action::Block);
    a.host = "app.example.com:8443".into();
    a.path = "/api/v1/items/796".into();
    let a_id = a.id.clone();
    let mut b = sample_event(Action::Log);
    b.host = "api.example.com".into();
    b.findings[0].rule_id = "sqli-12".into();
    let b_id = b.id.clone();
    state.audit.record(a);
    state.audit.record(b);
    state.audit.record(sample_event(Action::Block));
    let ids = |r: R| -> Vec<String> {
        r.json()["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["id"].as_str().unwrap().to_string())
            .collect()
    };
    let url = |q: &str| format!("{base}/api/events?{q}");
    assert_eq!(
        ids(call(&c, "GET", &url("host=APP.example.com"), &auth, None).await),
        [a_id.as_str()]
    );
    assert_eq!(
        ids(call(&c, "GET", &url("host=*.example.com"), &auth, None).await),
        [b_id.as_str(), a_id.as_str()]
    );
    assert_eq!(
        ids(call(&c, "GET", &url("path=%2Fitems%2F"), &auth, None).await),
        [a_id.as_str()]
    );
    assert_eq!(
        ids(call(&c, "GET", &url("rule=sqli-*"), &auth, None).await),
        [b_id.as_str()]
    );
    assert_eq!(
        ids(call(&c, "GET", &url("rule=sqli-12&action=log"), &auth, None).await),
        [b_id.as_str()]
    );
    assert!(ids(call(&c, "GET", &url("rule=sqli-12&action=block"), &auth, None).await).is_empty());
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/events?id={b_id}"),
        &auth,
        None,
    )
    .await;
    assert_eq!(ids(r), [b_id.as_str()]);
    // The export honours the same filters.
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/export?format=json&host=app.example.com"),
        &auth,
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(
        r.body.contains(&a_id) && !r.body.contains(&b_id),
        "{}",
        r.body
    );
}

#[tokio::test]
async fn events_bans_and_rules_endpoints() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    let (k, v) = bearer();
    let auth = [(k, v.as_str())];
    let ev = sample_event(Action::Block);
    let id = ev.id.clone();
    state.audit.record(ev);
    state.audit.record(sample_event(Action::Allow));
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/events?action=block&q=%3Cscript%3E"),
        &auth,
        None,
    )
    .await;
    assert_eq!(r.json()["count"], 1);
    assert_eq!(r.json()["events"][0]["id"], id.as_str());
    let r = call(&c, "GET", &format!("{base}/api/events/{id}"), &auth, None).await;
    assert_eq!(r.json()["findings"][0]["rule_id"], "xss-1");
    assert_eq!(
        call(&c, "GET", &format!("{base}/api/events/nope"), &auth, None)
            .await
            .status,
        404
    );

    let jh = ("content-type", "application/json");
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/bans"),
        &[auth[0], jh],
        Some(r#"{"ip":"2001:db8::7","secs":120,"reason":"test"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/bans"),
        &[auth[0], jh],
        Some(r#"{"ip":"not-an-ip"}"#),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/bans"),
        &[auth[0]],
        Some(r#"{"ip":"1.2.3.4"}"#),
    )
    .await;
    assert_eq!(r.status, 415, "JSON content type is required");
    let r = call(&c, "GET", &format!("{base}/api/bans"), &auth, None).await;
    assert_eq!(r.json()["bans"][0]["ip"], "2001:db8::7");
    assert!(r.json()["bans"][0]["remaining_secs"].as_u64().unwrap() <= 120);
    let r = call(
        &c,
        "DELETE",
        &format!("{base}/api/bans/2001:db8::7"),
        &auth,
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(state.bans.len(), 0);
    assert_eq!(
        call(
            &c,
            "DELETE",
            &format!("{base}/api/bans/2001:db8::7"),
            &auth,
            None
        )
        .await
        .status,
        404
    );

    let r = call(&c, "GET", &format!("{base}/api/rules"), &auth, None).await;
    assert!(r.json()["detect"].is_array() && r.json()["custom"].is_array());
    assert_eq!(
        call(&c, "GET", &format!("{base}/api/bot"), &auth, None)
            .await
            .status,
        200
    );
    let r = call(&c, "POST", &format!("{base}/api/reload"), &auth, None).await;
    assert_eq!(r.status, 400, "no config file to reload in tests");
    let r = call(&c, "GET", &format!("{base}/api/audit"), &auth, None).await;
    let acts = r.json()["admin_actions"].as_array().unwrap().len();
    assert!(acts >= 3, "ban, unban, reload recorded: {acts}");
}

#[tokio::test]
async fn sse_streams_filtered_events() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    let (k, v) = bearer();
    let req = Request::builder()
        .uri(format!("{base}/api/events/stream?action=block"))
        .header(k, v)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = c.request(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/event-stream"
    );
    let mut body = resp.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(String::from_utf8_lossy(&first).contains("connected"));
    state.audit.record(sample_event(Action::Allow)); // filtered out
    let ev = sample_event(Action::Block);
    let id = ev.id.clone();
    state.audit.record(ev);
    let got = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let s = String::from_utf8_lossy(got.data_ref().unwrap()).into_owned();
    assert!(
        s.starts_with(&format!("id: {id}\nevent: event\ndata: {{")),
        "{s}"
    );
    assert!(s.ends_with("\n\n"));
}

#[test]
fn redaction_is_recursive() {
    let mut v = json!({"a": {"api_key": "x", "list": [{"client_secret": "y"}], "path": "/p"}, "token": null});
    redact(&mut v);
    assert_eq!(v["a"]["api_key"], "***redacted***");
    assert_eq!(v["a"]["list"][0]["client_secret"], "***redacted***");
    assert_eq!(v["a"]["path"], "/p");
    assert!(v["token"].is_null());
}

#[test]
fn host_check() {
    let mut h = http::HeaderMap::new();
    for (host, ok) in [
        ("127.0.0.1:9090", true),
        ("localhost:9090", true),
        ("[::1]:9090", true),
        ("LOCALHOST", true),
        ("evil.example", false),
        ("127.0.0.1.evil.example:9090", false),
        ("10.0.0.1:9090", false),
    ] {
        h.insert(header::HOST, host.parse().unwrap());
        assert_eq!(host_is_loopback(&h), ok, "{host}");
    }
}

// ------------------------------------------------------------------ console endpoints

fn geo_event(action: Action, cc: &str, asn: u32, path: &str) -> Event {
    let mut e = sample_event(action);
    e.country = Some(cc.into());
    e.asn = Some(asn);
    e.as_org = Some(format!("Org {asn}"));
    e.path = path.into();
    e.query = String::new();
    e
}

#[tokio::test]
async fn embedded_assets_are_served_with_types() {
    let (_s, base, c) = start(Some(TOKEN), |_| {}).await;
    for (path, ct) in [
        ("/assets/css/app.css", "text/css"),
        ("/assets/js/views/overview.js", "text/javascript"),
        ("/assets/js/world.js", "text/javascript"),
        ("/assets/fonts/PlusJakartaSans-Variable.woff2", "font/woff2"),
        ("/favicon.svg", "image/svg+xml"),
    ] {
        let r = call(&c, "GET", &format!("{base}{path}"), &[], None).await;
        assert_eq!(r.status, 200, "{path}");
        assert!(
            r.headers
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with(ct),
            "{path}"
        );
    }
    assert_eq!(
        call(
            &c,
            "GET",
            &format!("{base}/assets/../Cargo.toml"),
            &[],
            None
        )
        .await
        .status,
        404
    );
    assert_eq!(
        call(&c, "GET", &format!("{base}/assets/js/nope.js"), &[], None)
            .await
            .status,
        404
    );
    assert!(
        assets::total_bytes() < 1_000_000,
        "embedded console is {} bytes",
        assets::total_bytes()
    );
}

#[tokio::test]
async fn new_endpoints_require_auth_and_csrf() {
    let (_s, base, c) = start(Some(TOKEN), |_| {}).await;
    for p in [
        "/api/geo",
        "/api/system",
        "/api/bot",
        "/api/rules",
        "/api/overrides",
        "/api/export",
    ] {
        assert_eq!(
            call(&c, "GET", &format!("{base}{p}"), &[], None)
                .await
                .status,
            401,
            "{p}"
        );
    }
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let r = call(
        &c,
        "POST",
        &format!("{base}/login"),
        &form,
        Some(&format!("token={TOKEN}")),
    )
    .await;
    let cookie = r
        .headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf = r.json()["csrf"].as_str().unwrap().to_string();
    let jh = ("content-type", "application/json");
    let rule = r#"{"rule":{"id":"t1","action":"block","paths":["/x*"]}}"#;
    for (m, p, b) in [
        ("PUT", "/api/bot/policy", r#"{"challenge_all":true}"#),
        ("POST", "/api/rules", rule),
        ("POST", "/api/rules/dry-run", rule),
        ("POST", "/api/inspect", r#"{"url":"/"}"#),
        ("DELETE", "/api/overrides", ""),
    ] {
        let r = call(
            &c,
            m,
            &format!("{base}{p}"),
            &[("cookie", &cookie), jh],
            Some(b),
        )
        .await;
        assert_eq!(r.status, 403, "{m} {p} without CSRF");
    }
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/bot/policy"),
        &[("cookie", &cookie), jh, ("x-denali-csrf", &csrf)],
        Some(r#"{"challenge_all":true}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["challenge_all"], true);
}

#[tokio::test]
async fn console_changes_persist_and_survive_reload() {
    let dir = std::env::temp_dir().join(format!(
        "denali-console-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let state_file = dir.join("console.json");
    let cfg_path = dir.join("denali.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[server]\nupstream = \"http://127.0.0.1:1\"\n[audit]\n[admin]\ntoken = \"{TOKEN}\"\nstate_file = \"{}\"\n[[rule]]\nid = \"from-file\"\naction = \"log\"\npaths = [\"/f\"]\n",
            state_file.display()
        ),
    )
    .unwrap();
    let mut cfg = Config::load(&cfg_path).unwrap();
    cfg.audit.path = None;
    let state = AppState::new(cfg.clone(), Some(cfg_path.clone())).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(serve_on(l, state.clone()));
    let c: C = Client::builder(TokioExecutor::new()).build_http();
    let (k, v) = bearer();
    let a = [(k, v.as_str()), ("content-type", "application/json")];
    let ok = |r: R| {
        assert_eq!(r.status, 200, "{}", r.body);
        r
    };
    ok(call(
        &c,
        "POST",
        &format!("{base}/api/rules"),
        &a,
        Some(r#"{"rule":{"id":"block-xx","action":"block","countries":["xx"]}}"#),
    )
    .await);
    ok(call(&c, "PUT", &format!("{base}/api/bot/policy"), &a, Some(r#"{"ai_default_action":"block","agent":{"name":"gptbot","action":"allow"},"layer":{"key":"trap_enabled","on":false}}"#)).await);
    ok(call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &a,
        Some(r#"{"mode":"monitor"}"#),
    )
    .await);
    ok(call(
        &c,
        "POST",
        &format!("{base}/api/bans"),
        &a,
        Some(r#"{"ip":"198.51.100.9","secs":0,"reason":"persist me"}"#),
    )
    .await);
    // Duplicate id and an unconditional rule are refused.
    assert_eq!(
        call(
            &c,
            "POST",
            &format!("{base}/api/rules"),
            &a,
            Some(r#"{"rule":{"id":"from-file","action":"block","paths":["/y"]}}"#)
        )
        .await
        .status,
        409
    );
    assert_eq!(
        call(
            &c,
            "POST",
            &format!("{base}/api/rules"),
            &a,
            Some(r#"{"rule":{"id":"all","action":"block"}}"#)
        )
        .await
        .status,
        400
    );
    assert_eq!(
        call(
            &c,
            "PUT",
            &format!("{base}/api/bot/policy"),
            &a,
            Some(r#"{"agent":{"name":"NotARealBot","action":"block"}}"#)
        )
        .await
        .status,
        400
    );

    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
    assert_eq!(saved["rules"][0]["id"], "block-xx");
    assert_eq!(saved["rules"][0]["countries"][0], "XX");
    assert_eq!(
        saved["bot"]["ai_crawlers"]["GPTBot"], "allow",
        "agent names are canonicalised"
    );
    assert_eq!(saved["mode"], "monitor");

    // Reload from the file keeps the console layer on top.
    state.reload().unwrap();
    let eff = state.cfg.load();
    assert_eq!(state.mode(), Mode::Monitor);
    assert!(
        eff.rules.iter().any(|r| r.id == "block-xx")
            && eff.rules.iter().any(|r| r.id == "from-file")
    );
    assert!(!eff.bot.trap_enabled);
    assert_eq!(eff.bot.ai_default_action, Action::Block);

    // A fresh process (new AppState from the same files) restores everything, bans included.
    let again = AppState::new(cfg, Some(cfg_path)).unwrap();
    assert_eq!(again.mode(), Mode::Monitor);
    assert!(again.cfg.load().rules.iter().any(|r| r.id == "block-xx"));
    assert!(
        again
            .bans
            .check(&"198.51.100.9".parse().unwrap(), now_ms())
            .is_some()
    );

    // Unban removes it from the file; discarding the rest restores the file config.
    ok(call(
        &c,
        "DELETE",
        &format!("{base}/api/bans/198.51.100.9"),
        &a,
        None,
    )
    .await);
    ok(call(
        &c,
        "DELETE",
        &format!("{base}/api/rules/block-xx"),
        &a,
        None,
    )
    .await);
    assert_eq!(
        call(
            &c,
            "DELETE",
            &format!("{base}/api/rules/from-file"),
            &a,
            None
        )
        .await
        .status,
        404
    );
    let r = ok(call(
        &c,
        "DELETE",
        &format!("{base}/api/overrides?section=all"),
        &a,
        None,
    )
    .await);
    assert_eq!(r.json()["empty"], true);
    assert_eq!(state.mode(), Mode::Block);
    assert!(state.cfg.load().bot.trap_enabled);
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
    assert!(saved["bans"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn host_modes_drift_and_reset_over_the_api() {
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.waf.mode = Mode::Monitor;
        cfg.waf
            .host_mode
            .insert("pay.example.com".into(), Mode::Block);
    })
    .await;
    let mut ev = sample_event(Action::Log);
    ev.monitored = true;
    ev.host = "app.example.com:443".into();
    state.audit.record(ev);
    let (k, v) = bearer();
    let a = [(k, v.as_str()), ("content-type", "application/json")];
    let ok = |r: R| {
        assert_eq!(r.status, 200, "{}", r.body);
        r.json()
    };
    let m = ok(call(&c, "GET", &format!("{base}/api/mode"), &a, None).await);
    assert_eq!(m["mode"], "monitor");
    assert_eq!(m["file_mode"], "monitor");
    assert_eq!(m["explicit"][0]["pattern"], "pay.example.com");
    assert_eq!(m["explicit"][0]["source"], "file");
    let app = |m: &Value| {
        m["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["host"] == "app.example.com")
            .cloned()
            .unwrap()
    };
    assert_eq!(app(&m)["source"], "global");
    assert_eq!(app(&m)["would_block"], 1);

    // Per host from the console: wins over the file entry, reported as drift.
    let m = ok(call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &a,
        Some(r#"{"mode":"block","host":"App.Example.com"}"#),
    )
    .await);
    assert_eq!(app(&m)["mode"], "block");
    assert_eq!(app(&m)["source"], "host");
    ok(call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &a,
        Some(r#"{"mode":"monitor","host":"pay.example.com"}"#),
    )
    .await);
    let cfg = state.cfg.load();
    assert_eq!(state.mode_for(&cfg, "app.example.com"), Mode::Block);
    assert_eq!(state.mode_for(&cfg, "pay.example.com"), Mode::Monitor);
    assert_eq!(
        call(
            &c,
            "PUT",
            &format!("{base}/api/mode"),
            &a,
            Some(r#"{"mode":"block","host":"https://x/"}"#)
        )
        .await
        .status,
        400
    );
    let o = ok(call(&c, "GET", &format!("{base}/api/overrides"), &a, None).await);
    let drift = o["drift"].as_array().unwrap();
    let pay = drift
        .iter()
        .find(|d| d["key"] == "host_mode/pay.example.com")
        .unwrap();
    assert_eq!(
        (&pay["file"], &pay["console"]),
        (&json!("block"), &json!("monitor"))
    );
    assert_eq!(pay["differs"], true);

    // Reset one key: the file's value applies again, the other console value stays.
    let o = ok(call(
        &c,
        "DELETE",
        &format!("{base}/api/overrides?key=host_mode/pay.example.com"),
        &a,
        None,
    )
    .await);
    assert_eq!(o["drift"].as_array().unwrap().len(), 1);
    let cfg = state.cfg.load();
    assert_eq!(state.mode_for(&cfg, "pay.example.com"), Mode::Block);
    assert_eq!(state.mode_for(&cfg, "app.example.com"), Mode::Block);
    assert_eq!(
        call(
            &c,
            "DELETE",
            &format!("{base}/api/overrides?key=host_mode/pay.example.com"),
            &a,
            None
        )
        .await
        .status,
        404
    );
    // Global: the file's value is not pinned; another value is.
    ok(call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &a,
        Some(r#"{"mode":"block"}"#),
    )
    .await);
    assert_eq!(state.overrides.lock().mode, Some(Mode::Block));
    ok(call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &a,
        Some(r#"{"mode":"monitor"}"#),
    )
    .await);
    assert_eq!(state.overrides.lock().mode, None);
    // mode null with a host = back to inherited.
    ok(call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &a,
        Some(r#"{"mode":null,"host":"app.example.com"}"#),
    )
    .await);
    assert!(state.overrides.lock().host_modes.is_empty());
}

#[tokio::test]
async fn exceptions_from_events_dry_run_and_apply() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    let probe_ids = |host: &str| -> Vec<String> {
        let uri: http::Uri = "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
            .parse()
            .unwrap();
        let mut hm = http::HeaderMap::new();
        hm.insert(http::header::HOST, host.parse().unwrap());
        let view = crate::core::ReqView {
            client_ip: "192.0.2.1".parse().unwrap(),
            method: &http::Method::GET,
            uri: &uri,
            path: "/search",
            query: "q=%3Cscript%3Ealert(1)%3C/script%3E",
            headers: &hm,
            body: b"",
            body_truncated: false,
            tls: None,
        };
        state
            .detect
            .load()
            .inspect(&view)
            .into_iter()
            .map(|f| f.rule_id)
            .collect()
    };
    // The XSS rule the real engine reports for this request; the stored event carries it.
    let catalog_xss = probe_ids("shop.test")
        .into_iter()
        .find(|r| r.starts_with("xss-"))
        .expect("an xss finding");
    let probe = |host: &str| probe_ids(host).contains(&catalog_xss);
    // sample_event: host shop.test, path /search, finding on query q.
    let mut ev = sample_event(Action::Block);
    ev.findings[0].rule_id = catalog_xss.clone();
    ev.findings[0].score = 7;
    state.audit.record(ev);
    let (k, v) = bearer();
    let a = [(k, v.as_str()), ("content-type", "application/json")];
    let body = |hosts: &str, loc: &str| {
        format!(
            r#"{{"exclusion":{{"paths":["/search"],"rules":["{catalog_xss}"],"hosts":[{hosts}],"locations":[{loc}],"description":"false positive"}}}}"#
        )
    };
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/exclusions/dry-run"),
        &a,
        Some(&body(r#""shop.test""#, r#""query:q""#)),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(j["matched"], 1);
    assert_eq!(j["would_pass"], 1);
    assert!(
        j["toml"]
            .as_str()
            .unwrap()
            .starts_with("[[detect.exclusion]]\npaths = [\"/search\"]")
    );
    // Another host or location: nothing dropped.
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/exclusions/dry-run"),
        &a,
        Some(&body(r#""other.test""#, r#""query:q""#)),
    )
    .await;
    assert_eq!(r.json()["matched"], 0);
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/exclusions/dry-run"),
        &a,
        Some(&body(r#""shop.test""#, r#""body:q""#)),
    )
    .await;
    assert_eq!(r.json()["matched"], 0);
    // Refused: no known rule, bare *, unknown location kind.
    for bad in [
        r#"{"exclusion":{"paths":["/a"],"rules":["no-such-rule"]}}"#,
        r#"{"exclusion":{"paths":["/a"],"rules":["*"]}}"#,
        r#"{"exclusion":{"paths":["*"],"rules":["xss-*"]}}"#,
        r#"{"exclusion":{"paths":["/a"],"rules":["xss-*"],"locations":["nope:x"]}}"#,
        r#"{"exclusion":{"paths":["/a"],"rules":["xss-*"],"hosts":["a b"]}}"#,
    ] {
        let r = call(&c, "POST", &format!("{base}/api/exclusions"), &a, Some(bad)).await;
        assert_eq!(r.status, 400, "{bad}: {}", r.body);
    }
    // Create: the detection engine is rebuilt and drops the finding on that host only.
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/exclusions"),
        &a,
        Some(&format!(
            r#"{{"id":"fp-search",{}"#,
            &body(r#""shop.test""#, "")[1..]
        )),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let ex = r.json()["exclusions"].as_array().unwrap().clone();
    assert_eq!(ex.len(), 1);
    assert_eq!(ex[0]["source"], "console");
    assert_eq!(ex[0]["id"], "fp-search");
    assert!(!probe("shop.test"), "excluded on shop.test");
    assert!(probe("other.test"), "still detected elsewhere");
    assert_eq!(
        call(
            &c,
            "POST",
            &format!("{base}/api/exclusions"),
            &a,
            Some(r#"{"id":"fp-search","exclusion":{"paths":["/a"],"rules":["xss-*"]}}"#)
        )
        .await
        .status,
        409
    );
    // Delete (or reset through the overrides key) restores detection.
    let r = call(
        &c,
        "DELETE",
        &format!("{base}/api/exclusions/fp-search"),
        &a,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(probe("shop.test"));
    assert!(state.overrides.lock().exclusions.is_empty());
}

#[tokio::test]
async fn dry_run_counts_matches_and_previously_allowed() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    state
        .audit
        .record(geo_event(Action::Allow, "DE", 64496, "/admin/a"));
    state
        .audit
        .record(geo_event(Action::Block, "DE", 64496, "/admin/b"));
    state
        .audit
        .record(geo_event(Action::Allow, "NL", 64497, "/admin/c"));
    state
        .audit
        .record(geo_event(Action::Allow, "DE", 64496, "/shop"));
    let (k, v) = bearer();
    let a = [(k, v.as_str()), ("content-type", "application/json")];
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/rules/dry-run"),
        &a,
        Some(r#"{"rule":{"action":"block","paths":["/admin*"],"countries":["de"]}}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(j["scanned"], 4);
    assert_eq!(j["matched"], 2);
    assert_eq!(j["previously_allowed"], 1);
    assert_eq!(
        j["outcome_changes"], 1,
        "the allowed one would now be blocked"
    );
    assert_eq!(j["samples"].as_array().unwrap().len(), 2);
    // Log changes no outcome; allow lets the blocked one through.
    for (action, changes, through) in [("log", 0, 0), ("allow", 0, 1), ("challenge", 1, 0)] {
        let r = call(
            &c,
            "POST",
            &format!("{base}/api/rules/dry-run"),
            &a,
            Some(&format!(
                r#"{{"rule":{{"action":"{action}","paths":["/admin*"],"countries":["de"]}}}}"#
            )),
        )
        .await;
        let j = r.json();
        assert_eq!(j["outcome_changes"], changes, "{action}");
        assert_eq!(j["would_let_through"], through, "{action}");
    }
    // A score rule changes an outcome only where the score reaches block_threshold (5).
    let mut low = geo_event(Action::Allow, "DE", 64496, "/admin/low");
    low.score = 1;
    state.audit.record(low);
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/rules/dry-run"),
        &a,
        Some(r#"{"rule":{"score":2,"paths":["/admin*"],"countries":["de"]}}"#),
    )
    .await;
    // /admin/a (score 7 + 2) would block; /admin/low (1 + 2) would not.
    assert_eq!(r.json()["outcome_changes"], 1, "{}", r.body);
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/rules/dry-run"),
        &a,
        Some(r#"{"rule":{"action":"block","asns":[64497]}}"#),
    )
    .await;
    assert_eq!(r.json()["matched"], 1);
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/rules/dry-run"),
        &a,
        Some(r#"{"rule":{"action":"block","query_regex":"("}}"#),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/rules/toml"),
        &a,
        Some(r#"{"rule":{"id":"x","action":"block","paths":["/a"]}}"#),
    )
    .await;
    assert_eq!(
        r.json()["toml"],
        "[[rule]]\nid = \"x\"\naction = \"block\"\npaths = [\"/a\"]\n"
    );
}

#[tokio::test]
async fn inspect_runs_the_real_engine() {
    let (_s, base, c) = start(Some(TOKEN), |cfg| {
        cfg.rules.push(crate::rules::RuleConfig {
            id: "no-admin".into(),
            action: Some(Action::Block),
            paths: vec!["/admin*".into()],
            ..Default::default()
        });
    })
    .await;
    let (k, v) = bearer();
    let a = [(k, v.as_str()), ("content-type", "application/json")];
    let r = call(&c, "POST", &format!("{base}/api/inspect"), &a, Some(r#"{"method":"GET","url":"/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--"}"#)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(j["action"], "block", "{j}");
    assert!(
        j["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["category"] == "sqli")
    );
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/inspect"),
        &a,
        Some(r#"{"url":"/index.html","headers":"User-Agent: Mozilla/5.0"}"#),
    )
    .await;
    assert_eq!(r.json()["action"], "allow");
    assert_eq!(r.json()["score"], 0);
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/inspect"),
        &a,
        Some(r#"{"url":"/admin/users"}"#),
    )
    .await;
    assert_eq!(r.json()["action"], "block");
    assert_eq!(r.json()["findings"][0]["rule_id"], "no-admin");
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/inspect"),
        &a,
        Some(r#"{"url":"/x","headers":"no colon here"}"#),
    )
    .await;
    assert_eq!(r.status, 400);
}

#[tokio::test]
async fn export_streams_csv_and_json_with_filters() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    let mut e = geo_event(Action::Block, "DE", 64496, "/a");
    e.user_agent = "=cmd|' /C calc'!A0".into();
    state.audit.record(e);
    state
        .audit
        .record(geo_event(Action::Allow, "NL", 64497, "/b"));
    let (k, v) = bearer();
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/export?format=csv&action=block"),
        &[(k, &v)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(
        r.headers
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap()
            .contains(".csv")
    );
    let lines: Vec<&str> = r.body.lines().collect();
    assert_eq!(lines.len(), 2, "{}", r.body);
    assert!(lines[0].starts_with("time_utc,ts_ms,event_id"));
    assert!(lines[1].contains(",DE,64496,"));
    assert!(
        lines[1].contains("\"'=cmd|"),
        "formula neutralised: {}",
        lines[1]
    );
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/export?format=json&country=nl"),
        &[(k, &v)],
        None,
    )
    .await;
    let j: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(j.as_array().unwrap().len(), 1);
    assert_eq!(j[0]["country"], "NL");
    assert_eq!(
        call(
            &c,
            "GET",
            &format!("{base}/api/export?source=audit"),
            &[(k, &v)],
            None
        )
        .await
        .status,
        400,
        "audit disabled in tests"
    );
    assert_eq!(
        call(
            &c,
            "GET",
            &format!("{base}/api/export?format=xml"),
            &[(k, &v)],
            None
        )
        .await
        .status,
        400
    );
}

#[tokio::test]
async fn geo_and_system_report_real_state() {
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.admin.edge_lat = Some(50.1);
        cfg.admin.edge_lon = Some(8.7);
        cfg.admin.edge_name = Some("fra".into());
    })
    .await;
    state
        .audit
        .record(geo_event(Action::Block, "DE", 64496, "/a"));
    state
        .audit
        .record(geo_event(Action::Block, "DE", 64497, "/b"));
    state
        .audit
        .record(geo_event(Action::Allow, "US", 64498, "/c"));
    let (k, v) = bearer();
    let g = call(&c, "GET", &format!("{base}/api/geo"), &[(k, &v)], None)
        .await
        .json();
    assert_eq!(
        g["country_count"], 1,
        "allowed traffic is not counted as hostile"
    );
    assert_eq!(g["countries"][0]["cc"], "DE");
    assert_eq!(g["countries"][0]["hits"], 2);
    assert_eq!(g["countries"][0]["asn_count"], 2);
    assert_eq!(g["timeline"]["buckets"].as_array().unwrap().len(), 48);
    let sys = call(&c, "GET", &format!("{base}/api/system"), &[(k, &v)], None)
        .await
        .json();
    assert_eq!(sys["edge"]["name"], "fra");
    assert_eq!(sys["geoip"], false);
    let items = sys["posture"]["items"].as_array().unwrap();
    assert!(
        items
            .iter()
            .any(|i| i["key"] == "geoip" && i["ok"] == false)
    );
    let score = sys["posture"]["score"].as_u64().unwrap();
    assert!(score > 0 && score < 100, "{score}");
    let st = call(&c, "GET", &format!("{base}/api/stats"), &[(k, &v)], None)
        .await
        .json();
    assert_eq!(st["top"]["countries"][0]["key"], "DE");
    assert_eq!(
        st["series"]["1h"]["requests"].as_array().unwrap().len(),
        168
    );
}

async fn session(c: &C, base: &str) -> (String, String) {
    let r = call(
        c,
        "POST",
        &format!("{base}/login"),
        &[("content-type", "application/x-www-form-urlencoded")],
        Some(&format!("token={TOKEN}")),
    )
    .await;
    let cookie = r.headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    (cookie, r.json()["csrf"].as_str().unwrap().to_string())
}

/// Editing a console rule keeps its id and its position; CSRF is required; file rules and unknown
/// ids are refused; an invalid edit changes nothing.
#[tokio::test]
async fn put_rule_edits_in_place() {
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.rules.push(crate::rules::RuleConfig {
            id: "from-file".into(),
            action: Some(Action::Log),
            paths: vec!["/f".into()],
            ..Default::default()
        });
    })
    .await;
    let (cookie, csrf) = session(&c, &base).await;
    let jh = ("content-type", "application/json");
    let h = [
        ("cookie", cookie.as_str()),
        jh,
        ("x-denali-csrf", csrf.as_str()),
    ];
    for id in ["r1", "r2", "r3"] {
        let body = format!(r#"{{"rule":{{"id":"{id}","action":"block","paths":["/{id}*"]}}}}"#);
        let r = call(&c, "POST", &format!("{base}/api/rules"), &h, Some(&body)).await;
        assert_eq!(r.status, 200, "{}", r.body);
    }
    let edit = r#"{"rule":{"id":"r2","description":"edited","action":"challenge","path_regex":"^/admin","countries":["de"]}}"#;
    // CSRF is enforced for the cookie session.
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/rules/r2"),
        &[("cookie", cookie.as_str()), jh],
        Some(edit),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = call(&c, "PUT", &format!("{base}/api/rules/r2"), &h, Some(edit)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let custom = r.json()["custom"].as_array().unwrap().clone();
    let ids: Vec<&str> = custom.iter().map(|x| x["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["from-file", "r1", "r2", "r3"], "position kept");
    let r2 = &custom[2];
    assert_eq!(r2["priority"], 3);
    assert_eq!(r2["source"], "console");
    assert_eq!(r2["rule"]["action"], "challenge");
    assert_eq!(r2["rule"]["description"], "edited");
    assert_eq!(r2["rule"]["countries"], serde_json::json!(["DE"]));
    assert!(
        r2["rule"]["paths"].as_array().is_none_or(|a| a.is_empty()),
        "old conditions replaced"
    );
    {
        let ov = state.overrides.lock();
        let ids: Vec<&str> = ov.rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["r1", "r2", "r3"]);
        assert_eq!(ov.rules[1].action, Some(Action::Challenge));
    }
    // The running rule set uses the new version.
    let geo = crate::geo::GeoInfo {
        country: Some("DE".into()),
        ..Default::default()
    };
    let hdrs = http::HeaderMap::new();
    let uri: http::Uri = "/admin/x".parse().unwrap();
    let view = crate::core::ReqView {
        client_ip: "192.0.2.1".parse().unwrap(),
        method: &http::Method::GET,
        uri: &uri,
        path: "/admin/x",
        query: "",
        headers: &hdrs,
        body: &[],
        body_truncated: false,
        tls: None,
    };
    let o = state.rules.load().evaluate(&view, "/admin/x", &geo);
    assert_eq!(o.action, Some(Action::Challenge));
    // The body id may be left out; a different one is refused.
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/rules/r3"),
        &h,
        Some(r#"{"rule":{"action":"log","paths":["/z"]}}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/rules/r3"),
        &h,
        Some(r#"{"rule":{"id":"other","action":"log","paths":["/z"]}}"#),
    )
    .await;
    assert_eq!(r.status, 400);
    // Invalid edit: nothing changes.
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/rules/r1"),
        &h,
        Some(r#"{"rule":{"action":"block","path_regex":"("}}"#),
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(state.overrides.lock().rules[0].paths, ["/r1*"]);
    // Unknown id and file rules.
    for id in ["nope", "from-file"] {
        let r = call(
            &c,
            "PUT",
            &format!("{base}/api/rules/{id}"),
            &h,
            Some(r#"{"rule":{"action":"log","paths":["/z"]}}"#),
        )
        .await;
        assert_eq!(r.status, 404, "{id}: {}", r.body);
    }
    // The edit is in the admin log.
    let a = state.audit.admin_actions();
    assert!(
        a.iter()
            .any(|x| x["action"] == "rule_update" && x["detail"]["id"] == "r2")
    );
}

#[tokio::test]
async fn report_downloads_in_every_format() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    for i in 0..30 {
        let mut e = sample_event(if i % 2 == 0 {
            Action::Block
        } else {
            Action::Log
        });
        e.score = i;
        state.audit.record(e);
    }
    state.audit.count_low_signal();
    let (k, v) = bearer();
    let h = [(k, v.as_str())];
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/report?format=json&period=24h&events=10"),
        &h,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(j["events"].as_array().unwrap().len(), 10);
    assert_eq!(j["events"][0]["action"], "block");
    assert_eq!(j["events"][0]["score"], 28);
    assert_eq!(j["events_scanned"], 30);
    assert_eq!(j["kpis"][0][1], "30");
    assert_eq!(j["kpis"][1][1], "15");
    assert_eq!(j["kpis"][5][1], "1");
    assert_eq!(j["attacks"][0][0], "xss");
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/report?format=xlsx&period=7d"),
        &h,
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.headers["content-type"],
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    );
    assert!(
        r.headers["content-disposition"]
            .to_str()
            .unwrap()
            .contains("denali-report-7d-")
    );
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/report?format=pdf&period=30d"),
        &h,
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.headers["content-type"], "application/pdf");
    assert!(r.body.starts_with("%PDF-1.4"));
    for bad in ["format=doc", "period=2d", "source=audit"] {
        let r = call(&c, "GET", &format!("{base}/api/report?{bad}"), &h, None).await;
        assert_eq!(r.status, 400, "{bad}");
    }
    assert_eq!(
        call(&c, "GET", &format!("{base}/api/report"), &[], None)
            .await
            .status,
        401
    );
}

#[tokio::test]
async fn audit_info_shows_redaction_sinks_and_persistence() {
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.audit.redact_params = vec!["tenant".into()];
        cfg.audit.sinks = vec![crate::audit::sink::SinkConfig {
            kind: crate::audit::sink::SinkKind::Webhook,
            name: Some("siem".into()),
            url: Some("http://127.0.0.1:9/x?secret=1".into()),
            hmac_secret: Some("s3cret-hmac".into()),
            ..Default::default()
        }];
    })
    .await;
    let mut e = sample_event(Action::Block);
    e.query = "tenant=acme&q=1".into();
    state.audit.record(e);
    let (k, v) = bearer();
    let r = call(&c, "GET", &format!("{base}/api/audit"), &[(k, &v)], None).await;
    let a = &r.json()["audit"];
    assert_eq!(a["redaction"]["enabled"], true);
    assert_eq!(a["redaction"]["events_redacted"], 1);
    assert!(
        a["redaction"]["params"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "tenant")
    );
    assert_eq!(a["sinks"][0]["name"], "siem");
    assert_eq!(a["sinks"][0]["target"], "http://127.0.0.1:9/x");
    assert_eq!(a["stats_persistence"]["enabled"], false);
    let r = call(&c, "GET", &format!("{base}/api/sinks"), &[(k, &v)], None).await;
    assert_eq!(r.json()[0]["type"], "webhook");
    let r = call(&c, "GET", &format!("{base}/metrics"), &[(k, &v)], None).await;
    crate::audit::tests::check_prometheus(&r.body);
    assert!(r.body.contains(
        "denali_audit_sink_records_total{sink=\"siem\",type=\"webhook\",result=\"sent\"}"
    ));
    assert!(r.body.contains("denali_audit_redacted_total 1"));
    assert!(r.body.contains("denali_low_signal_allowed_total 0"));
    // The sink secret never shows in the running config.
    let r = call(&c, "GET", &format!("{base}/api/config"), &[(k, &v)], None).await;
    assert!(!r.body.contains("s3cret-hmac"), "{}", r.body);
    let ev = state.audit.recent(&Default::default());
    assert_eq!(ev[0].query, "tenant=[REDACTED]&q=1");
}
