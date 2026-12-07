use super::*;
use crate::config::Config;
use crate::core::{Action, Category, Event, Finding, Location};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;

const TOKEN: &str = "test-admin-token-0123456789";

type C = Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>;

async fn start(token: Option<&str>, tweak: impl FnOnce(&mut Config)) -> (Arc<AppState>, String, C) {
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

struct R {
    status: u16,
    headers: http::HeaderMap,
    body: String,
}

impl R {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

async fn call(c: &C, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&str>) -> R {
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

fn bearer() -> (&'static str, String) {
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
    assert!(r.body.contains("<script src=\"/app.js\""));
}

#[tokio::test]
async fn security_headers_everywhere() {
    let (_s, base, c) = start(Some(TOKEN), |_| {}).await;
    for path in ["/", "/app.js", "/api/stats", "/healthz", "/nope"] {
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
    assert!(acts.iter().any(|a| a["action"] == "login"));
}

#[tokio::test]
async fn login_is_rate_limited() {
    let (_s, base, c) = start(Some(TOKEN), |_| {}).await;
    let form = [("content-type", "application/x-www-form-urlencoded")];
    for _ in 0..LOGIN_MAX_FAILS {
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
