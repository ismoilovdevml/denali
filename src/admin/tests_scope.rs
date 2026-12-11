//! Per-host console access through the real admin listener: a host-scoped session sees only its
//! hosts' events, statistics and host rows, may change only rules, exceptions and modes limited to
//! its hosts, cannot touch global settings, and passes its scope on to the tokens it creates.

use super::tests::{TOKEN, bearer, call, start};
use super::*;
use crate::audit::host_stats::test_event;
use crate::auth::{Identity, ProviderKind, Role};
use crate::core::Action;

const JH: (&str, &str) = ("content-type", "application/json");

fn scoped_session(st: &AppState, hosts: &[&str]) -> (String, String) {
    let n = st
        .auth
        .sessions
        .create(
            Identity {
                subject: "test:pay-ops".into(),
                username: "pay-ops".into(),
                display_name: None,
                email: None,
                provider: auth::BREAK_GLASS_ID.into(),
                kind: ProviderKind::BreakGlass,
                groups: vec![],
                hosts: Some(hosts.iter().map(|s| s.to_string()).collect()),
            },
            Role::Operator,
            "127.0.0.1".parse().unwrap(),
            None,
            now_ms(),
        )
        .unwrap();
    (format!("denali_session={}", n.sid), n.session.csrf)
}

fn ev(i: u64, host: &str) -> crate::core::Event {
    let mut e = test_event("203.0.113.9", host, &format!("/p/{i}"), Action::Block);
    e.id = format!("{:028x}", i + 1);
    e
}

#[tokio::test]
async fn scoped_session_sees_and_changes_only_its_hosts() {
    let (st, base, c) = start(Some(TOKEN), |_| {}).await;
    for i in 0..10 {
        let host = if i % 2 == 0 {
            "pay.example.com"
        } else {
            "shop.example.com"
        };
        st.audit.record(ev(i, host));
    }
    let (cookie, csrf) = scoped_session(&st, &["pay.example.com"]);
    let h = [
        ("cookie", cookie.as_str()),
        ("x-denali-csrf", csrf.as_str()),
    ];
    let hj = [h[0], h[1], JH];
    let get = |p: &str| {
        let url = format!("{base}{p}");
        let c = c.clone();
        async move { call(&c, "GET", &url, &h, None).await }
    };
    let hosts_of = |j: &serde_json::Value| -> Vec<String> {
        j["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["host"].as_str().unwrap().to_string())
            .collect()
    };

    // Session info carries the scope.
    let s = get("/api/session").await.json();
    assert_eq!(s["hosts"], serde_json::json!(["pay.example.com"]));

    // Events: only pay, also when the caller tries to widen the scope or asks for another host.
    let r = get("/api/events?limit=100").await;
    assert_eq!(r.status, 200, "{}", r.body);
    let hs = hosts_of(&r.json());
    assert_eq!(hs.len(), 5);
    assert!(hs.iter().all(|h| h == "pay.example.com"));
    let hs = hosts_of(
        &get("/api/events?_scope=shop.example.com&limit=100")
            .await
            .json(),
    );
    assert_eq!(hs.len(), 5);
    assert!(hs.iter().all(|h| h == "pay.example.com"));
    assert!(hosts_of(&get("/api/events?host=shop.example.com").await.json()).is_empty());
    // One event by id: another host's is not found.
    assert_eq!(get(&format!("/api/events/{:028x}", 1)).await.status, 200);
    assert_eq!(get(&format!("/api/events/{:028x}", 2)).await.status, 404);
    // Facets count only pay.
    let f = get("/api/events/facets").await.json();
    assert_eq!(f["total"], 5, "{f}");
    // Statistics: the scope's host; another host is refused; the host table is trimmed.
    let s = get("/api/stats").await;
    assert_eq!(s.status, 200, "{}", s.body);
    let sj = s.json();
    assert_eq!(sj["host"], "pay.example.com");
    let rows = sj["host_summary"]["hosts"].as_array().unwrap();
    assert!(
        rows.iter().all(|r| r["host"] == "pay.example.com"),
        "{rows:?}"
    );
    assert_eq!(get("/api/stats?host=shop.example.com").await.status, 403);
    let hs = get("/api/hosts").await.json();
    assert_eq!(hs["hosts"].as_array().unwrap().len(), 1);

    // Global endpoints are refused.
    for (m, p, b) in [
        ("GET", "/api/bans", ""),
        ("GET", "/api/overrides", ""),
        ("GET", "/api/cluster", ""),
        ("GET", "/api/geo", ""),
        ("GET", "/api/bot", ""),
        ("GET", "/api/overrides/history", ""),
        ("POST", "/api/bans", r#"{"ip":"198.51.100.1","secs":60}"#),
        ("PUT", "/api/bot/policy", r#"{}"#),
        ("PUT", "/api/detect/rules/sqli-1", r#"{"enabled":false}"#),
    ] {
        let r = call(&c, m, &format!("{base}{p}"), &hj, Some(b)).await;
        assert_eq!(r.status, 403, "{m} {p}: {}", r.body);
    }

    // Rules: must name hosts inside the scope.
    let post = |p: &str, body: &str| {
        let url = format!("{base}{p}");
        let c = c.clone();
        let body = body.to_string();
        async move { call(&c, "POST", &url, &hj, Some(&body)).await }
    };
    let rule = |id: &str, hosts: &str| {
        format!(r#"{{"rule":{{"id":"{id}","action":"log","paths":["/a"],"hosts":{hosts}}}}}"#)
    };
    assert_eq!(post("/api/rules", &rule("r0", "[]")).await.status, 403);
    assert_eq!(
        post("/api/rules", &rule("r1", r#"["shop.example.com"]"#))
            .await
            .status,
        403
    );
    let r = post("/api/rules", &rule("r2", r#"["pay.example.com"]"#)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    // An admin's rule for another host cannot be toggled, edited or deleted by the scoped user.
    let (k, v) = bearer();
    let ah = [(k, v.as_str()), JH];
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/rules"),
        &ah,
        Some(&rule("shop-r", r#"["shop.example.com"]"#)),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        post("/api/rules/shop-r/toggle", r#"{"enabled":false}"#)
            .await
            .status,
        403
    );
    let r = call(&c, "DELETE", &format!("{base}/api/rules/shop-r"), &hj, None).await;
    assert_eq!(r.status, 403);
    // Other teams' rules, exceptions and modes are not shown (nor their hosts and paths).
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/exclusions"),
        &ah,
        Some(r#"{"id":"shop-x","exclusion":{"rules":["sqli-*"],"paths":["/shop-secret/*"],"hosts":["shop.example.com"]}}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &ah,
        Some(r#"{"host":"shop.example.com","mode":"monitor"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let rules = get("/api/rules").await;
    assert_eq!(rules.status, 200);
    assert!(
        !rules.body.contains("shop"),
        "rules leak another team: {}",
        rules.body
    );
    assert!(rules.body.contains("\"r2\""), "own rule listed");
    let mode = get("/api/mode").await;
    assert!(
        !mode.body.contains("shop"),
        "mode leaks another team: {}",
        mode.body
    );
    // A change answers with the same trimmed view.
    let r = post("/api/rules/r2/toggle", r#"{"enabled":true}"#).await;
    assert!(!r.body.contains("shop"), "{}", r.body);
    // The admin still sees everything.
    let all = call(&c, "GET", &format!("{base}/api/rules"), &ah[..1], None).await;
    assert!(all.body.contains("shop-r") && all.body.contains("shop-x"));
    let r = call(&c, "DELETE", &format!("{base}/api/rules/r2"), &hj, None).await;
    assert_eq!(r.status, 200, "{}", r.body);

    // Mode: per host inside the scope only.
    let put_mode = |body: &str| {
        let url = format!("{base}/api/mode");
        let c = c.clone();
        let body = body.to_string();
        async move { call(&c, "PUT", &url, &hj, Some(&body)).await }
    };
    assert_eq!(put_mode(r#"{"mode":"monitor"}"#).await.status, 403);
    assert_eq!(
        put_mode(r#"{"host":"shop.example.com","mode":"monitor"}"#)
            .await
            .status,
        403
    );
    let r = put_mode(r#"{"host":"pay.example.com","mode":"monitor"}"#).await;
    assert_eq!(r.status, 200, "{}", r.body);

    // Tokens inherit the scope and cannot widen it.
    let r = post("/api/tokens", r#"{"name":"ci","role":"viewer"}"#).await;
    assert_eq!(r.status, 201, "{}", r.body);
    let j = r.json();
    assert_eq!(j["hosts"], serde_json::json!(["pay.example.com"]));
    let tok = j["token"].as_str().unwrap().to_string();
    let r = post(
        "/api/tokens",
        r#"{"name":"wide","role":"viewer","hosts":["shop.example.com"]}"#,
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.body);
    let th = format!("Bearer {tok}");
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/events?limit=100"),
        &[("authorization", th.as_str())],
        None,
    )
    .await;
    let hs = hosts_of(&r.json());
    assert_eq!(hs.len(), 5);
    assert!(hs.iter().all(|h| h == "pay.example.com"));
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/bans"),
        &[("authorization", th.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 403);

    // The unscoped admin still sees everything.
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/events?limit=100"),
        &ah[..1],
        None,
    )
    .await;
    assert_eq!(hosts_of(&r.json()).len(), 10);
}
