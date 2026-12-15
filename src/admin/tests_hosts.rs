//! Per-host statistics and filters through the admin API (`host=`), route templates and internal
//! networks.

use super::tests::{TOKEN, bearer, call, start};
use crate::audit::host_stats::test_event;
use crate::core::Action;

fn ev(ip: &str, host: &str, path: &str, action: Action) -> crate::core::Event {
    let mut e = test_event(ip, host, path, action);
    e.id = crate::core::new_event_id();
    e
}

#[tokio::test]
async fn stats_events_export_and_report_filter_by_host() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    for i in 0..12 {
        // a.example.com: 12 requests, every third one blocked, ids in the path.
        let act = if i % 3 == 0 {
            Action::Block
        } else {
            Action::Allow
        };
        state.audit.record(ev(
            "10.0.3.7",
            "A.example.com:443",
            &format!("/api/v1/items/{}", 700 + i),
            act,
        ));
    }
    for _ in 0..5 {
        state
            .audit
            .record(ev("192.168.1.9", "b.example.com", "/login", Action::Log));
    }
    let (k, v) = bearer();
    let h = [(k, v.as_str())];
    let get = |path: String| {
        let c = c.clone();
        async move { call(&c, "GET", &path, &h, None).await }
    };

    // Global stats carry the host table, routes and internal networks.
    let all = get(format!("{base}/api/stats")).await.json();
    assert_eq!(all["totals"]["requests"], 17);
    assert_eq!(all["host_summary"]["tracked"], 2);
    assert_eq!(all["host_summary"]["hosts"][0]["host"], "a.example.com");
    assert_eq!(all["host_summary"]["hosts"][0]["requests"], 12);
    assert_eq!(all["host_summary"]["hosts"][0]["block"], 4);
    assert_eq!(all["host_summary"]["hosts"][1]["log"], 5);
    assert_eq!(all["routes"][0]["host"], "b.example.com");
    assert_eq!(all["routes"][0]["template"], "/login");
    assert_eq!(all["routes"][0]["count"], 5);
    assert_eq!(all["routes"][1]["template"], "/api/v1/items/{id}");
    assert_eq!(all["routes"][1]["count"], 4);
    assert_eq!(all["routes"][1]["distinct_paths"], 4);
    let nets = all["networks"]["networks"].as_array().unwrap();
    assert_eq!(nets[0]["key"], "192.168.1.0/24");
    assert_eq!(nets[0]["flagged"], 5);
    assert_eq!(nets[1]["key"], "10.0.3.0/24");
    assert_eq!(nets[1]["requests"], 12);

    // Scoped to one host: totals, series, categories and routes are that host's.
    let a = get(format!("{base}/api/stats?host=a.example.com")).await;
    assert_eq!(a.status, 200, "{}", a.body);
    let a = a.json();
    assert_eq!(a["host"], "a.example.com");
    assert_eq!(a["host_known"], true);
    assert_eq!(a["totals"]["requests"], 12);
    assert_eq!(a["totals"]["block"], 4);
    assert_eq!(a["totals"]["log"], 0);
    let sum: u64 = a["series"]["1m"]["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap())
        .sum();
    assert_eq!(sum, 12);
    assert_eq!(a["categories"]["sqli"], 4);
    assert_eq!(a["routes"].as_array().unwrap().len(), 1);
    assert_eq!(a["top"]["ips"][0]["key"], "10.0.3.7");
    assert_eq!(a["networks"]["networks"][0]["key"], "10.0.3.0/24");
    assert!(a["totals"]["low_signal_allowed"].is_null());
    assert_eq!(
        a["host_summary"]["tracked"], 2,
        "the host table stays global"
    );
    // Port and case do not matter; an unknown host is empty, not an error.
    let b = get(format!("{base}/api/stats?host=B.EXAMPLE.COM:8080"))
        .await
        .json();
    assert_eq!(b["totals"]["requests"], 5);
    let none = get(format!("{base}/api/stats?host=nobody.example.com"))
        .await
        .json();
    assert_eq!(none["totals"]["requests"], 0);
    assert_eq!(none["host_known"], false);

    // Events, export and report take host= too.
    let e = get(format!("{base}/api/events?host=b.example.com&limit=100"))
        .await
        .json();
    assert_eq!(e["count"], 5);
    let e = get(format!("{base}/api/events?host=*.example.com&limit=100"))
        .await
        .json();
    assert_eq!(e["count"], 17);
    let e = get(format!(
        "{base}/api/events?ip=10.0.3.0/24,192.168.1.9&limit=100"
    ))
    .await
    .json();
    assert_eq!(e["count"], 17, "CIDR and comma lists in ip=");
    let x = get(format!("{base}/api/export?format=json&host=a.example.com")).await;
    assert_eq!(x.status, 200);
    let rows: serde_json::Value = serde_json::from_str(&x.body).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 12);
    assert!(
        rows.as_array()
            .unwrap()
            .iter()
            .all(|r| r["host"] == "A.example.com:443")
    );
    let r = get(format!(
        "{base}/api/report?format=json&period=24h&host=b.example.com"
    ))
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let rep = r.json();
    assert_eq!(rep["title"], "Denali security report: b.example.com");
    assert_eq!(rep["kpis"][0][1], "5");
    assert!(
        rep["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["host"] == "b.example.com"),
        "{rep}"
    );
    assert!(
        r.headers
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("denali-report-b.example.com-24h")
    );

    // /api/hosts lists every tracked host for the picker (viewer role is enough).
    let hs = get(format!("{base}/api/hosts")).await.json();
    assert_eq!(hs["hosts"].as_array().unwrap().len(), 2);
    assert_eq!(
        hs["capacity"],
        crate::audit::host_stats::DEFAULT_HOST_CAPACITY
    );
    assert_eq!(
        crate::auth::required_action("GET", "/api/hosts"),
        crate::auth::Action::Read
    );
}

#[tokio::test]
async fn host_cap_and_off_switch() {
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.audit.host_capacity = 2;
        cfg.routes = vec![crate::config::RouteConfig {
            hosts: vec!["api.example.com".into()],
            upstream: "http://127.0.0.1:1".into(),
            upstream_http2: None,
            upstream_timeout_secs: None,
            upstream_total_timeout_secs: None,
            mode: None,
            packs: None,
        }];
    })
    .await;
    for host in [
        "one.example.com",
        "two.example.com",
        "three.example.com",
        "api.example.com",
    ] {
        state
            .audit
            .record(ev("203.0.113.9", host, "/", Action::Allow));
    }
    let (k, v) = bearer();
    let h = [(k, v.as_str())];
    let hs = call(&c, "GET", &format!("{base}/api/hosts"), &h, None)
        .await
        .json();
    assert_eq!(hs["tracked"], 3, "two + the [[route]] host");
    assert_eq!(hs["capped"], true);
    assert_eq!(hs["other"]["requests"], 1);
    let o = call(
        &c,
        "GET",
        &format!("{base}/api/stats?host=(other)"),
        &h,
        None,
    )
    .await
    .json();
    assert_eq!(o["totals"]["requests"], 1);

    let (_s, base, c) = start(Some(TOKEN), |cfg| cfg.audit.host_capacity = 0).await;
    assert_eq!(
        call(&c, "GET", &format!("{base}/api/hosts"), &h, None)
            .await
            .status,
        404
    );
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/stats?host=x.example.com"),
        &h,
        None,
    )
    .await;
    assert_eq!(r.status, 404);
    assert!(r.body.contains("host_capacity"));
    let r = call(&c, "GET", &format!("{base}/api/stats"), &h, None).await;
    assert_eq!(r.status, 200);
    assert!(r.json()["host_summary"].is_null());
}

#[tokio::test]
async fn named_networks_from_config_and_reload() {
    let dir = std::env::temp_dir().join(format!(
        "denali-nets-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("denali.toml");
    let write = |name: &str| {
        std::fs::write(
            &path,
            format!(
                "[server]\nupstream = \"http://127.0.0.1:1\"\n[audit]\npath = \"\"\n\
                 [[geoip.network]]\nname = \"{name}\"\ncidrs = [\"10.20.0.0/16\"]\n"
            ),
        )
        .unwrap();
    };
    write("servers");
    let mut cfg = crate::config::Config::load(&path).unwrap();
    cfg.audit.path = None;
    let state = crate::state::AppState::new(cfg, Some(path.clone())).unwrap();
    state
        .audit
        .record(ev("10.20.5.5", "a.example.com", "/", Action::Block));
    let g = state.audit.geo(10);
    assert_eq!(g["internal"]["networks"][0]["key"], "servers");
    assert_eq!(g["internal"]["networks"][0]["cidrs"][0], "10.20.0.0/16");
    assert_eq!(g["internal"]["networks"][0]["flagged"], 1);
    write("backend");
    state.reload().unwrap();
    state
        .audit
        .record(ev("10.20.5.6", "a.example.com", "/", Action::Block));
    let g = state.audit.geo(10);
    let keys: Vec<&str> = g["internal"]["networks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["key"].as_str().unwrap())
        .collect();
    assert!(
        keys.contains(&"backend") && keys.contains(&"servers"),
        "{keys:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
