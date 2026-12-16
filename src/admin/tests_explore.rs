//! Events explorer API: paging with totals, the extended filter (asn, ja4, status class, method,
//! user agent, score, WAF time, time window, `not_*` exclusions), facets, and the audit log source.

use super::tests::{TOKEN, bearer, call, start};
use crate::audit::host_stats::test_event;
use crate::core::Action;

fn ev(i: u64, action: Action) -> crate::core::Event {
    let mut e = test_event(
        &format!("203.0.113.{}", i % 4),
        "shop.example.com",
        &format!("/item/{i}"),
        action,
    );
    e.id = format!("{:028x}", i + 1);
    e.ts_ms = 1_800_000_000_000 + i * 1_000;
    e.asn = Some(if i.is_multiple_of(2) { 14061 } else { 16509 });
    e.as_org = Some(
        if i.is_multiple_of(2) {
            "DigitalOcean"
        } else {
            "Amazon"
        }
        .into(),
    );
    e.ja4 = Some(format!("t13d_{}", i % 3));
    e.status = [200, 403, 404, 502][(i % 4) as usize];
    e.method = if i.is_multiple_of(5) { "POST" } else { "GET" }.into();
    e.user_agent = if i.is_multiple_of(2) {
        "sqlmap/1.7"
    } else {
        "Mozilla/5.0"
    }
    .into();
    e.score = i as u32;
    e.waf_us = 100 * i;
    e
}

#[tokio::test]
async fn events_page_filter_and_exclude() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    for i in 0..40 {
        state.audit.record(ev(
            i,
            if i.is_multiple_of(2) {
                Action::Block
            } else {
                Action::Log
            },
        ));
    }
    let (k, v) = bearer();
    let h = [(k, v.as_str())];
    let get = |q: &str| {
        let url = format!("{base}/api/events?{q}");
        let c = c.clone();
        async move { call(&c, "GET", &url, &h, None).await.json() }
    };
    let ids = |j: &serde_json::Value| -> Vec<u64> {
        j["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| u64::from_str_radix(e["id"].as_str().unwrap(), 16).unwrap() - 1)
            .collect()
    };

    // Paging: newest first, a total over all matches.
    let p1 = get("limit=10").await;
    assert_eq!(p1["total"], 40);
    assert_eq!(p1["count"], 10);
    assert_eq!(ids(&p1), (30..40).rev().collect::<Vec<_>>());
    let p4 = get("limit=10&offset=30").await;
    assert_eq!(ids(&p4), (0..10).rev().collect::<Vec<_>>());
    assert_eq!(get("limit=10&offset=40").await["count"], 0);

    // New conditions.
    let j = get("asn=AS14061&limit=100").await;
    assert_eq!(j["total"], 20);
    assert_eq!(get("asn=14061,16509&limit=100").await["total"], 40);
    assert_eq!(get("ja4=T13D_1&limit=100").await["total"], 13);
    assert_eq!(get("ja4=t13d_*&limit=100").await["total"], 40);
    assert_eq!(get("status=5xx&limit=100").await["total"], 10);
    assert_eq!(get("status=403,404&limit=100").await["total"], 20);
    assert_eq!(get("method=post&limit=100").await["total"], 8);
    assert_eq!(get("ua=SQLMAP&limit=100").await["total"], 20);
    assert_eq!(get("min_score=35&limit=100").await["total"], 5);
    assert_eq!(
        get("min_waf_us=1000&max_waf_us=1900&limit=100").await["total"],
        10
    );
    let t0 = 1_800_000_000_000u64;
    let j = get(&format!(
        "since_ms={}&until_ms={}&limit=100",
        t0 + 5_000,
        t0 + 9_000
    ))
    .await;
    assert_eq!(ids(&j), vec![9, 8, 7, 6, 5]);

    // Exclusions: any one excluded condition drops the event.
    assert_eq!(get("not_asn=14061&limit=100").await["total"], 20);
    assert_eq!(
        get("not_status=4xx&not_method=POST&limit=100").await["total"],
        16
    );
    let j = get("action=block&not_ip=203.0.113.0&limit=100").await;
    assert_eq!(j["total"], 10);
    assert!(
        j["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["client_ip"] == "203.0.113.2")
    );

    // The live stream and export share the filter: an excluded value never appears there either.
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/export?format=json&not_asn=16509&status=403"),
        &h,
        None,
    )
    .await;
    let arr: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(arr.as_array().unwrap().len(), 0, "403s are all AS16509");
}

#[tokio::test]
async fn facets_summarise_the_matching_events() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    for i in 0..40 {
        state.audit.record(ev(
            i,
            if i.is_multiple_of(2) {
                Action::Block
            } else {
                Action::Log
            },
        ));
    }
    let (k, v) = bearer();
    let h = [(k, v.as_str())];
    let t0 = 1_800_000_000_000u64;
    let url = format!(
        "{base}/api/events/facets?asn=14061&fields=ip,asn,status,ja4,rule&top=3&buckets=4&since_ms={t0}&until_ms={}",
        t0 + 40_000
    );
    let r = call(&c, "GET", &url, &h, None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(j["total"], 20);
    assert_eq!(j["by_action"]["block"], 20);
    assert_eq!(j["by_action"]["log"], 0);
    assert_eq!(j["facets"]["asn"]["values"][0]["value"], "14061");
    assert_eq!(j["facets"]["asn"]["values"][0]["label"], "DigitalOcean");
    assert_eq!(j["facets"]["ip"]["distinct"], 2);
    assert_eq!(j["facets"]["ja4"]["values"].as_array().unwrap().len(), 3);
    assert_eq!(j["facets"]["rule"]["values"][0]["value"], "sqli-1");
    let buckets = j["histogram"]["buckets"].as_array().unwrap();
    assert_eq!(buckets.len(), 4);
    assert_eq!(buckets[0][0], 5, "block slot of the first 10 s");
    assert!(j["facets"].get("host").is_none(), "only the asked fields");

    let bad = call(
        &c,
        "GET",
        &format!("{base}/api/events/facets?fields=password"),
        &h,
        None,
    )
    .await;
    assert_eq!(bad.status, 400);
    // Not mistaken for an event id.
    let all = call(&c, "GET", &format!("{base}/api/events/facets"), &h, None).await;
    assert_eq!(all.json()["total"], 40);
}

#[tokio::test]
async fn events_and_facets_read_the_audit_log() {
    let dir = std::env::temp_dir().join(format!(
        "denali-explore-{}-{}",
        std::process::id(),
        crate::core::new_event_id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("audit.jsonl");
    let log_s = log.to_string_lossy().to_string();
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.audit.path = Some(log_s);
        cfg.audit.ring_size = 10;
    })
    .await;
    for i in 0..30 {
        state.audit.record(ev(i, Action::Block));
    }
    state.audit.flush().await;
    let (k, v) = bearer();
    let h = [(k, v.as_str())];
    let get = |q: &str| {
        let url = format!("{base}/api/events?{q}");
        let c = c.clone();
        async move { call(&c, "GET", &url, &h, None).await }
    };
    // Memory holds the newest 10 only; the log holds all 30.
    assert_eq!(get("limit=100").await.json()["total"], 10);
    let r = get("source=audit&limit=5&offset=20").await;
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(j["source"], "audit");
    assert_eq!(j["total"], 30);
    let first = j["events"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(u64::from_str_radix(&first, 16).unwrap() - 1, 9);
    assert_eq!(j["count"], 5);
    let j = get("source=audit&status=5xx&limit=100").await.json();
    assert_eq!(j["total"], 7);
    let f = call(
        &c,
        "GET",
        &format!("{base}/api/events/facets?source=audit&fields=status"),
        &h,
        None,
    )
    .await
    .json();
    assert_eq!(f["total"], 30);
    assert_eq!(f["source"], "audit");
    assert_eq!(f["facets"]["status"]["distinct"], 4);
    assert_eq!(get("source=disk").await.status, 400);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn events_and_facets_read_the_index() {
    let dir = std::env::temp_dir().join(format!(
        "denali-explore-ix-{}-{}",
        std::process::id(),
        crate::core::new_event_id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("audit.jsonl").to_string_lossy().to_string();
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.audit.path = Some(log);
        cfg.audit.ring_size = 10;
        cfg.audit.index.enabled = true;
    })
    .await;
    for i in 0..30 {
        state.audit.record(ev(i, Action::Block));
    }
    state.audit.flush().await;
    let (k, v) = bearer();
    let h = [(k, v.as_str())];
    let get = |q: &str| {
        let url = format!("{base}/api/events?{q}");
        let c = c.clone();
        async move { call(&c, "GET", &url, &h, None).await }
    };
    let r = get("source=index&limit=5&offset=20").await;
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(j["source"], "index");
    assert_eq!(j["total"], 30, "memory holds 10, the index all 30");
    assert_eq!(j["count"], 5);
    assert_eq!(j["partial"], false);
    // The same answer as the audit log for the same filter.
    let ids = |j: &serde_json::Value| -> Vec<serde_json::Value> {
        j["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["id"].clone())
            .collect()
    };
    for q in [
        "status=5xx",
        "asn=AS14061&not_method=POST",
        "ja4=t13d_1&ua=sqlmap",
        "min_score=20",
    ] {
        let a = get(&format!("source=index&limit=100&{q}")).await.json();
        let b = get(&format!("source=audit&limit=100&{q}")).await.json();
        assert_eq!(a["total"], b["total"], "{q}");
        assert_eq!(ids(&a), ids(&b), "{q}");
    }
    let f = call(
        &c,
        "GET",
        &format!("{base}/api/events/facets?source=index&fields=status,asn"),
        &h,
        None,
    )
    .await
    .json();
    assert_eq!(f["total"], 30);
    assert_eq!(f["source"], "index");
    assert_eq!(f["facets"]["status"]["distinct"], 4);
    let a = call(&c, "GET", &format!("{base}/api/audit"), &h, None)
        .await
        .json();
    assert_eq!(a["audit"]["index"]["events"], 30, "{}", a["audit"]["index"]);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn index_source_says_when_it_is_off() {
    let (_state, base, c) = start(Some(TOKEN), |_| {}).await;
    let (k, v) = bearer();
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/events?source=index"),
        &[(k, v.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 400);
    assert!(r.body.contains("[audit.index]"), "{}", r.body);
}

#[tokio::test]
async fn campaigns_group_hostile_events() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    for i in 0..40 {
        let mut e = ev(i, Action::Block);
        e.path = format!("/api/v1/items/{}", 1000 + i);
        state.audit.record(e);
    }
    let (k, v) = bearer();
    let h = [(k, v.as_str())];
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/campaigns?min_events=5"),
        &h,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(j["campaigns"][0]["route"], "/api/v1/items/{id}");
    assert_eq!(j["campaigns"][0]["events"], 40);
    assert_eq!(j["campaigns"][0]["ips"], 4);
    assert_eq!(j["source"], "memory");
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/campaigns?source=audit"),
        &h,
        None,
    )
    .await;
    assert_eq!(r.status, 400);
}

#[test]
fn query_syntax_in_q_becomes_conditions() {
    let f = super::filter_for_tests(
        "q=host%3Aapp.example.com%20-ip%3A10.0.0.0%2F8%20score%3E%3D5%20%22union%20select%22%20sqlmap",
    );
    assert_eq!(f.host.as_deref(), Some("app.example.com"));
    assert_eq!(
        f.exclude.as_ref().unwrap().ip.as_deref(),
        Some("10.0.0.0/8")
    );
    assert_eq!(f.min_score, Some(5));
    assert_eq!(f.q.as_deref(), Some("union select sqlmap"));
    // Unknown fields and plain words stay text (a URL with a colon, a time).
    let f = super::filter_for_tests("q=https%3A%2F%2Fx%20at%2012%3A30");
    assert_eq!(f.q.as_deref(), Some("https://x at 12:30"));
    assert!(f.host.is_none());
    // Only conditions: no text left.
    let f = super::filter_for_tests("q=status%3A5xx%20rule%3Asqli-*");
    assert_eq!(f.status.as_deref(), Some("5xx"));
    assert_eq!(f.rule.as_deref(), Some("sqli-*"));
    assert!(f.q.is_none());
}

/// Edge report 2026-12-16: a block page's reference could not be found a few minutes later
/// (`GET /api/events/{id}` read the memory ring only). Now the event index answers too.
#[tokio::test]
async fn event_by_id_falls_back_to_the_index() {
    let dir = std::env::temp_dir().join(format!(
        "denali-explore-id-{}-{}",
        std::process::id(),
        crate::core::new_event_id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("audit.jsonl").to_string_lossy().to_string();
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.audit.path = Some(log);
        cfg.audit.ring_size = 10;
        cfg.audit.index.enabled = true;
    })
    .await;
    let mut ids = Vec::new();
    for i in 0..30 {
        let mut e = ev(i, Action::Block);
        // Real ids start with their time (`core::new_event_id`).
        e.id = format!("{:012x}{:016x}", e.ts_ms, i + 7);
        ids.push(e.id.clone());
        state.audit.record(e);
    }
    state.audit.flush().await;
    let (k, v) = bearer();
    let h = [(k, v.as_str())];
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/events/{}", ids[0]),
        &h,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "the oldest event left the ring: {}", r.body);
    assert_eq!(r.json()["id"], ids[0]);
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/events/{}", ids[29]),
        &h,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = call(
        &c,
        "GET",
        &format!(
            "{base}/api/events/{:012x}{:016x}",
            1_800_000_000_000u64, 999
        ),
        &h,
        None,
    )
    .await;
    assert_eq!(r.status, 404);
    let _ = std::fs::remove_dir_all(&dir);
}
