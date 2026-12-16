//! `[[bot.service_clients]]`: known machine callers skip the automation heuristics (and, when
//! matched by network, the challenge, scanner behaviour and the rate limits), but not attack
//! detection or traps.

use super::*;

fn svc_guard(extra: impl FnOnce(&mut BotConfig), list: serde_json::Value) -> BotGuard {
    guard(|c| {
        c.service_clients = serde_json::from_value(list).unwrap();
        extra(c);
    })
}

/// A plain HTML GET from an HTTP library (can run the challenge as far as the guard knows).
fn lib_page(ip: &str, path: &str, ua: &str) -> Req {
    Req::get(ip, path, &[("user-agent", ua), ("accept", "text/html")])
}

/// A JSON client (cannot run the challenge).
fn lib_api(ip: &str, path: &str, ua: &str) -> Req {
    Req::get(
        ip,
        path,
        &[("user-agent", ua), ("accept", "application/json")],
    )
}

#[test]
fn config_defaults_and_serde() {
    assert!(BotConfig::default().service_clients.is_empty());
    let c: BotConfig = serde_json::from_value(serde_json::json!({
        "service_clients": [{"networks": ["10.0.0.0/8"]}, {"name": "jobs", "user_agents": ["cron/"]}]
    }))
    .unwrap();
    assert_eq!(c.service_clients.len(), 2);
    assert_eq!(c.service_clients[0].name, "");
    assert_eq!(c.service_clients[1].user_agents, vec!["cron/".to_string()]);
}

#[test]
fn network_match_skips_heuristics_and_challenges() {
    let g = svc_guard(
        |c| c.challenge_all = true,
        serde_json::json!([{"name": "backend", "networks": ["10.20.0.0/16", "2001:db8:5::/48"]}]),
    );
    for ip in ["10.20.3.4", "2001:db8:5::9"] {
        // Under attack, a library client asking for HTML would be challenged and a JSON client
        // refused; a service client is neither, and carries no automation finding.
        for r in [
            lib_page(ip, "/orders", "okhttp/4.12.0"),
            lib_api(ip, "/orders", "okhttp/4.12.0"),
            Req::get(ip, "/orders", &[]),
        ] {
            let v = g.check(&r.view(), T0);
            assert_eq!(v.action, None, "{ip}");
            assert!(v.findings.is_empty(), "{ip}: {:?}", v.findings);
            let m = v.service.expect("service match");
            assert_eq!(&*m.name, "backend");
            assert!(m.by_network);
        }
    }
    // Outside the network: business as usual.
    let v = g.check(&lib_api("10.21.0.1", "/orders", "okhttp/4.12.0").view(), T0);
    assert_eq!(v.action, Some(Action::Block));
    assert!(v.service.is_none());
    assert!(cats(&v).contains(&Category::Bot));
    assert_eq!(g.stats()["service_clients_exempted"], 6);
}

#[test]
fn attack_signals_still_apply_to_service_clients() {
    let g = svc_guard(
        |c| {
            c.rate_rps = 1.0;
            c.rate_burst = 2.0;
        },
        serde_json::json!([{"networks": ["192.0.2.0/24"]}]),
    );
    // Attack-tool user agent: critical finding.
    let v = g.check(&lib_api("192.0.2.10", "/", "sqlmap/1.8").view(), T0);
    assert!(cats(&v).contains(&Category::Scanner));
    assert_eq!(&*v.service.unwrap().name, crate::bot::service::DEFAULT_NAME);
    // Trap path: blocked and banned.
    let v = g.check(&lib_api("192.0.2.11", "/.env", "okhttp/4").view(), T0);
    assert_eq!(v.action, Some(Action::Block));
    assert!(v.ban_secs.is_some());
    // Rate limits: a network-matched service client is exempt by default...
    let r = lib_api("192.0.2.12", "/orders", "okhttp/4");
    let codes: Vec<Option<u16>> = (0..4).map(|_| g.check(&r.view(), T0).status).collect();
    assert_eq!(codes, vec![None, None, None, None]);
    // ...and limited like anyone with `rate_limits = true`.
    let g = svc_guard(
        |c| {
            c.rate_rps = 1.0;
            c.rate_burst = 2.0;
        },
        serde_json::json!([{"networks": ["192.0.2.0/24"], "rate_limits": true}]),
    );
    let codes: Vec<Option<u16>> = (0..4).map(|_| g.check(&r.view(), T0).status).collect();
    assert_eq!(codes, vec![None, None, Some(429), Some(429)]);
}

#[test]
fn a_service_polling_missing_ids_is_not_a_scanner() {
    // Seen in production: k8s nodes polling /api/v1/signing-processes/<id>, many of them gone.
    let poll = |g: &BotGuard, ip: &str| {
        for i in 0..40u64 {
            g.observe(
                ip.parse().unwrap(),
                "",
                None,
                &format!("/api/v1/signing-processes/{i}"),
                404,
                T0 + i * 10,
            );
        }
        g.check(
            &lib_api(ip, "/api/v1/signing-processes/1", "").view(),
            T0 + 1_000,
        )
    };
    let g = svc_guard(
        |_| {},
        serde_json::json!([{"name": "k8s", "networks": ["172.17.4.0/24"]}]),
    );
    let v = poll(&g, "172.17.4.123");
    assert!(
        v.ban_secs.is_none() && !cats(&v).contains(&Category::Scanner),
        "{:?}",
        v.findings
    );
    // The same pattern from anywhere else is scanner behaviour.
    let v = poll(&g, "203.0.113.9");
    assert!(cats(&v).contains(&Category::Scanner), "{:?}", v.findings);
    // `scanner = true` keeps it on for the service.
    let g = svc_guard(
        |_| {},
        serde_json::json!([{"name": "k8s", "networks": ["172.17.4.0/24"], "scanner": true}]),
    );
    let v = poll(&g, "172.17.4.123");
    assert!(cats(&v).contains(&Category::Scanner), "{:?}", v.findings);
}

#[test]
fn static_files_do_not_count_against_the_rate_limit() {
    // A single-page app loads dozens of hashed chunks for one page view.
    let g = guard(|c| {
        c.rate_rps = 1.0;
        c.rate_burst = 10.0;
    });
    let mut limited = 0;
    for i in 0..40 {
        let r = Req::get(
            "198.51.100.20",
            &format!("/assets/index-{i}.js"),
            &[
                (
                    "user-agent",
                    "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0 Safari/537.36",
                ),
                ("accept", "*/*"),
            ],
        );
        if g.check(&r.view(), T0).status == Some(429) {
            limited += 1;
        }
    }
    assert_eq!(limited, 0, "asset GETs counted");
    // Pages and API calls still count.
    let r = Req::get(
        "198.51.100.20",
        "/api/orders",
        &[
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0 Safari/537.36",
            ),
            ("accept", "application/json"),
        ],
    );
    let codes: Vec<Option<u16>> = (0..15).map(|_| g.check(&r.view(), T0).status).collect();
    assert!(codes.contains(&Some(429)), "{codes:?}");
    // rate_limit_assets = true counts them again.
    let g = guard(|c| {
        c.rate_rps = 1.0;
        c.rate_burst = 3.0;
        c.rate_limit_assets = true;
    });
    let n = (0..10)
        .filter(|i| {
            let r = Req::get(
                "198.51.100.21",
                &format!("/assets/c-{i}.js"),
                &[(
                    "user-agent",
                    "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0 Safari/537.36",
                )],
            );
            g.check(&r.view(), T0).status == Some(429)
        })
        .count();
    assert!(n > 0);
}

#[test]
fn a_flood_of_static_file_requests_is_still_limited() {
    // Assets get their own bucket (5x the per-client limit), not a free pass: one address asking
    // for /x-1.js, /x-2.js, ... thousands of times is limited, and .json is not an asset.
    let g = guard(|c| {
        c.rate_rps = 1.0;
        c.rate_burst = 10.0;
    });
    let ua = (
        "user-agent",
        "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0 Safari/537.36",
    );
    let limited = (0..200)
        .filter(|i| {
            let r = Req::get("198.51.100.30", &format!("/x-{i}.js"), &[ua]);
            g.check(&r.view(), T0).status == Some(429)
        })
        .count();
    assert_eq!(limited, 150, "burst 50 = 5 x 10");
    let codes: Vec<Option<u16>> = (0..15)
        .map(|i| {
            let r = Req::get("198.51.100.31", &format!("/api/export-{i}.json"), &[ua]);
            g.check(&r.view(), T0).status
        })
        .collect();
    assert!(
        codes.contains(&Some(429)),
        ".json counts as a normal request: {codes:?}"
    );
    // asset_rate_multiplier = 0: no limit for static files (the old behaviour).
    let g = guard(|c| {
        c.rate_rps = 1.0;
        c.rate_burst = 10.0;
        c.asset_rate_multiplier = 0.0;
    });
    let limited = (0..200)
        .filter(|i| {
            let r = Req::get("198.51.100.32", &format!("/x-{i}.js"), &[ua]);
            g.check(&r.view(), T0).status == Some(429)
        })
        .count();
    assert_eq!(limited, 0);
}

#[test]
fn user_agent_only_match_is_a_label_not_a_pass() {
    let g = svc_guard(
        |c| c.challenge_all = true,
        serde_json::json!([{"name": "jobs", "user_agents": ["Billing-Sync/"]}]),
    );
    // Heuristics are skipped (no automation finding) and the request is labelled...
    let v = g.check(
        &lib_page("203.0.113.5", "/report", "Billing-Sync/2.1 (+ops)").view(),
        T0,
    );
    let m = v.service.clone().expect("labelled");
    assert!(!m.by_network);
    assert!(!cats(&v).contains(&Category::Bot), "{:?}", v.findings);
    // ...but a User-Agent is the client's claim: under-attack mode still challenges it.
    assert_eq!(v.action, Some(Action::Challenge));
    let v = g.check(
        &lib_api("203.0.113.5", "/report", "billing-sync/2.1").view(),
        T0,
    );
    assert_eq!(
        v.action,
        Some(Action::Block),
        "case-insensitive match, no pass"
    );
    assert!(v.service.is_some());
}

#[test]
fn networks_and_user_agents_together_need_both() {
    let g = svc_guard(
        |_| {},
        serde_json::json!([{"name": "api", "networks": ["198.51.100.0/24"], "user_agents": ["okhttp/"]}]),
    );
    let both = g.check(&lib_api("198.51.100.4", "/", "okhttp/4").view(), T0);
    assert!(both.service.is_some_and(|m| m.by_network));
    // Right UA from the wrong network, and the right network with another UA: no match.
    let ua_only = g.check(&lib_api("203.0.113.4", "/", "okhttp/4").view(), T0);
    assert!(ua_only.service.is_none());
    assert!(cats(&ua_only).contains(&Category::Bot));
    let net_only = g.check(
        &lib_api("198.51.100.4", "/", "python-requests/2").view(),
        T0,
    );
    assert!(net_only.service.is_none());
    assert!(cats(&net_only).contains(&Category::Bot));
}

#[test]
fn invalid_entries_never_widen_the_match() {
    let g = svc_guard(
        |_| {},
        serde_json::json!([
            // Every network is invalid: the entry is dropped, not turned into "any IP with this UA".
            {"name": "typo", "networks": ["10.0.0.0/33"], "user_agents": ["okhttp/"]},
            // Nothing to match on.
            {"name": "empty"},
            {"name": "later", "networks": ["10.9.0.0/16"]}
        ]),
    );
    let v = g.check(&lib_api("203.0.113.8", "/", "okhttp/4").view(), T0);
    assert!(v.service.is_none());
    let v = g.check(&lib_api("10.9.1.1", "/", "okhttp/4").view(), T0);
    assert_eq!(&*v.service.unwrap().name, "later");
}

#[test]
fn classification_works_with_bot_defence_off_and_on_reload() {
    let mut c = BotConfig {
        enabled: false,
        ..Default::default()
    };
    let g = BotGuard::new(&c);
    let r = lib_api("10.1.1.1", "/", "okhttp/4");
    assert!(g.service_client(&r.view()).is_none());
    c.service_clients = vec![ServiceClient {
        name: "svc".into(),
        networks: vec!["10.1.0.0/16".into()],
        ..Default::default()
    }];
    g.reconfigure(&c);
    // Reporting still knows the class although the bot guard does nothing else.
    assert_eq!(&*g.service_client(&r.view()).unwrap().name, "svc");
    let v = g.check(&r.view(), T0);
    assert!(v.findings.is_empty());
    assert_eq!(&*v.service.unwrap().name, "svc");
}
