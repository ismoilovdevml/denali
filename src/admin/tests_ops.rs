//! Operations features through the admin API: timed under-attack mode, alerts endpoints.

use super::tests::{TOKEN, bearer, call, start};
use crate::core::now_ms;

#[tokio::test]
async fn under_attack_mode_with_a_time_limit() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    let (k, v) = bearer();
    let h = [(k, v.as_str()), ("content-type", "application/json")];
    let put = |body: &'static str| {
        let c = c.clone();
        let url = format!("{base}/api/bot/policy");
        async move { call(&c, "PUT", &url, &h, Some(body)).await }
    };
    let r = put(r#"{"challenge_all": true, "minutes": 30}"#).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let sys = call(&c, "GET", &format!("{base}/api/system"), &h, None)
        .await
        .json();
    assert_eq!(sys["under_attack"], true);
    let until = sys["under_attack_until_ms"].as_u64().unwrap();
    assert!(
        until > now_ms() + 29 * 60_000 && until <= now_ms() + 30 * 60_000,
        "{until}"
    );
    assert_eq!(
        put(r#"{"challenge_all": true, "minutes": 20000}"#)
            .await
            .status,
        400
    );
    // Switched on without a limit: no end time.
    assert_eq!(put(r#"{"challenge_all": true}"#).await.status, 200);
    let sys = call(&c, "GET", &format!("{base}/api/system"), &h, None)
        .await
        .json();
    assert!(sys["under_attack_until_ms"].is_null());

    // An end time that passes: off at once for the proxy, then switched off and recorded.
    let end = now_ms() + 300;
    state
        .update_overrides(|o| {
            o.bot.challenge_all = Some(true);
            o.bot.challenge_all_until_ms = Some(end);
        })
        .unwrap();
    state.schedule_under_attack_end();
    assert!(state.cfg.load().bot.under_attack());
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert!(
        !state.cfg.load().bot.under_attack(),
        "expired: off for the proxy"
    );
    for _ in 0..40 {
        if state.overrides.lock().bot.challenge_all == Some(false) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(state.overrides.lock().bot.challenge_all, Some(false));
    assert!(state.overrides.lock().bot.challenge_all_until_ms.is_none());
    assert!(
        state
            .audit
            .admin_actions()
            .iter()
            .any(|a| a["action"] == "under_attack_ended")
    );
}

#[tokio::test]
async fn alerts_endpoints_without_and_with_rules() {
    let (_s, base, c) = start(Some(TOKEN), |_| {}).await;
    let (k, v) = bearer();
    let h = [(k, v.as_str()), ("content-type", "application/json")];
    let a = call(&c, "GET", &format!("{base}/api/alerts"), &h, None)
        .await
        .json();
    assert_eq!(a["enabled"], false);
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/alerts/test"),
        &h,
        Some(r#"{"channel":"x"}"#),
    )
    .await;
    assert_eq!(r.status, 400);

    let (_s, base, c) = start(Some(TOKEN), |cfg| {
        cfg.alert.rules.push(crate::alert::AlertRule {
            name: "blocks".into(),
            filter: "action=block".into(),
            threshold: 5.0,
            ..Default::default()
        });
    })
    .await;
    let a = call(&c, "GET", &format!("{base}/api/alerts"), &h, None)
        .await
        .json();
    assert_eq!(a["enabled"], true);
    assert_eq!(a["rules"][0]["name"], "blocks");
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/alerts/mute"),
        &h,
        Some(r#"{"rule":"blocks","minutes":60}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let a = call(&c, "GET", &format!("{base}/api/alerts"), &h, None)
        .await
        .json();
    assert!(a["rules"][0]["muted_until_ms"].as_u64().unwrap() > now_ms());
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/alerts/mute"),
        &h,
        Some(r#"{"rule":"nope","minutes":60}"#),
    )
    .await;
    assert_eq!(r.status, 404);
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/alerts/test"),
        &h,
        Some(r#"{"channel":"nope"}"#),
    )
    .await;
    assert_eq!(r.status, 502);
    assert!(r.body.contains("no alert channel"), "{}", r.body);
}

#[tokio::test]
async fn rules_toggle_move_and_detection_switches() {
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.rules.push(crate::rules::RuleConfig {
            id: "file-rule".into(),
            action: Some(crate::core::Action::Log),
            paths: vec!["/f".into()],
            ..Default::default()
        });
    })
    .await;
    let (k, v) = bearer();
    let h = [(k, v.as_str()), ("content-type", "application/json")];
    let post = |path: &str, body: &'static str| {
        let c = c.clone();
        let url = format!("{base}{path}");
        async move { call(&c, "POST", &url, &h, Some(body)).await }
    };
    for id in ["c1", "c2", "c3"] {
        let body: &'static str = Box::leak(
            format!(r#"{{"rule":{{"id":"{id}","action":"log","paths":["/{id}"]}}}}"#)
                .into_boxed_str(),
        );
        assert_eq!(post("/api/rules", body).await.status, 200);
    }
    let ids = |j: &serde_json::Value| -> Vec<String> {
        j["custom"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_string())
            .collect()
    };
    // Move c3 up twice: c3 before c1; file rules stay first.
    post("/api/rules/c3/move", r#"{"dir":"up"}"#).await;
    let r = post("/api/rules/c3/move", r#"{"dir":"up"}"#).await.json();
    assert_eq!(ids(&r), ["file-rule", "c3", "c1", "c2"]);
    assert_eq!(
        post("/api/rules/file-rule/move", r#"{"dir":"down"}"#)
            .await
            .status,
        404
    );
    // Toggle a console rule and a file rule.
    let r = post("/api/rules/c1/toggle", r#"{"enabled":false}"#)
        .await
        .json();
    assert_eq!(r["custom"][2]["enabled"], false);
    let r = post("/api/rules/file-rule/toggle", r#"{"enabled":false}"#)
        .await
        .json();
    assert_eq!(r["custom"][0]["enabled"], false);
    assert_eq!(
        state.overrides.lock().rule_enabled.get("file-rule"),
        Some(&false)
    );
    assert_eq!(
        post("/api/rules/nope/toggle", r#"{"enabled":false}"#)
            .await
            .status,
        404
    );

    // A detection rule off everywhere, then back on (no override left).
    let id = state.detect.load().catalog()[0].id.clone();
    let url = format!("{base}/api/detect/rules/{id}");
    let r = call(&c, "PUT", &url, &h, Some(r#"{"enabled":false}"#)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(
        !state
            .detect
            .load()
            .catalog()
            .iter()
            .find(|r| r.id == id)
            .unwrap()
            .enabled
    );
    assert!(state.cfg.load().detect.disabled_rules.contains(&id));
    let r = call(&c, "PUT", &url, &h, Some(r#"{"enabled":true}"#)).await;
    assert_eq!(r.status, 200);
    assert!(
        state
            .detect
            .load()
            .catalog()
            .iter()
            .find(|r| r.id == id)
            .unwrap()
            .enabled
    );
    assert!(state.overrides.lock().detect_disabled.is_empty());
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/detect/rules/nope-1"),
        &h,
        Some(r#"{"enabled":false}"#),
    )
    .await;
    assert_eq!(r.status, 404);
    // The roles table: a viewer may not switch rules.
    assert_eq!(
        crate::auth::required_action("POST", "/api/rules/c1/toggle"),
        crate::auth::Action::ManageRules
    );
    assert_eq!(
        crate::auth::required_action("PUT", "/api/detect/rules/x"),
        crate::auth::Action::ManageRules
    );
    assert_eq!(
        crate::auth::required_action("POST", "/api/rules/dry-run"),
        crate::auth::Action::Analyze
    );
}

#[tokio::test]
async fn console_changes_have_a_history_and_roll_back() {
    let dir = std::env::temp_dir().join(format!(
        "denali-hist-{}-{}",
        std::process::id(),
        crate::core::new_event_id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let state_file = dir
        .join("denali-console.json")
        .to_string_lossy()
        .to_string();
    let (state, base, c) = start(Some(TOKEN), |cfg| cfg.admin.state_file = Some(state_file)).await;
    let (k, v) = bearer();
    let h = [(k, v.as_str()), ("content-type", "application/json")];
    let send = |m: &'static str, path: &str, body: &'static str| {
        let c = c.clone();
        let url = format!("{base}{path}");
        async move { call(&c, m, &url, &h, Some(body)).await }
    };
    assert_eq!(
        send(
            "POST",
            "/api/rules",
            r#"{"rule":{"id":"r1","action":"log","paths":["/a"]}}"#
        )
        .await
        .status,
        200
    );
    assert_eq!(
        send("PUT", "/api/mode", r#"{"mode":"monitor"}"#)
            .await
            .status,
        200
    );
    assert_eq!(
        send("POST", "/api/rules/r1/toggle", r#"{"enabled":false}"#)
            .await
            .status,
        200
    );
    let hist = call(
        &c,
        "GET",
        &format!("{base}/api/overrides/history"),
        &h,
        None,
    )
    .await
    .json();
    let e = hist["entries"].as_array().unwrap();
    assert_eq!(e.len(), 3, "{hist}");
    assert_eq!(e[0]["action"], "rule switched");
    assert_eq!(e[0]["actor"], "127.0.0.1 (bearer)");
    assert_eq!(e[0]["current"], true);
    assert_eq!(e[0]["changes"][0]["path"], "rules[r1].enabled");
    assert_eq!(e[0]["changes"][0]["after"], false);
    assert_eq!(e[1]["changes"][0]["path"], "mode");
    assert_eq!(
        e[2]["changes"].as_array().unwrap().len(),
        1,
        "a new rule is one change"
    );
    assert_eq!(e[2]["changes"][0]["path"], "rules[r1]");
    assert_eq!(e[2]["changes"][0]["after"], "added");
    let v_rule = e[2]["version"].as_u64().unwrap();
    // The history is on disk next to the state file.
    let lines = std::fs::read_to_string(dir.join("denali-console-history.jsonl")).unwrap();
    assert_eq!(lines.lines().count(), 3);

    // Roll back to the first version: mode back to the file's, the rule enabled again.
    let body: &'static str = Box::leak(format!(r#"{{"version":{v_rule}}}"#).into_boxed_str());
    let r = send("POST", "/api/overrides/rollback", body).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["changes"].as_array().unwrap().len(), 2);
    assert!(state.overrides.lock().mode.is_none());
    assert_eq!(state.overrides.lock().rules[0].enabled, None);
    assert_eq!(state.mode(), crate::core::Mode::Block);
    let hist = call(
        &c,
        "GET",
        &format!("{base}/api/overrides/history"),
        &h,
        None,
    )
    .await
    .json();
    assert_eq!(
        hist["entries"][0]["action"],
        format!("rollback to v{v_rule}")
    );
    assert_eq!(
        send("POST", "/api/overrides/rollback", r#"{"version":99999}"#)
            .await
            .status,
        404
    );
    assert!(
        state
            .audit
            .admin_actions()
            .iter()
            .any(|a| a["action"] == "overrides_rollback")
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn rule_packs_and_staged_rules_from_the_console() {
    let (st, base, c) = super::tests::start(Some(super::tests::TOKEN), |_| {}).await;
    let (k, v) = super::tests::bearer();
    let h = [(k, v.as_str()), ("content-type", "application/json")];
    let call = |m: &'static str, p: &str, b: Option<&str>| {
        let url = format!("{base}{p}");
        let c = c.clone();
        let b = b.map(str::to_string);
        async move { super::tests::call(&c, m, &url, &h, b.as_deref()).await }
    };
    // Packs: off by default, switched on in the console, listed with their signatures.
    let r = call("GET", "/api/rules", None).await.json();
    let edge = r["packs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "edge")
        .unwrap()
        .clone();
    assert_eq!(edge["enabled"], false);
    assert!(edge["signatures"].as_u64().unwrap() >= 5);
    assert!(
        r["detect"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == "vp-edge-004" && d["cve"] == "CVE-2022-1388")
    );
    let r = call("PUT", "/api/detect/packs/edge", Some(r#"{"enabled":true}"#)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(st.cfg.load().detect.packs.iter().any(|p| p == "edge"));
    let cat = st.detect.load().catalog();
    assert!(cat.iter().find(|d| d.id == "vp-edge-004").unwrap().enabled);
    assert_eq!(
        call("PUT", "/api/detect/packs/nope", Some(r#"{"enabled":true}"#))
            .await
            .status,
        404
    );
    // Back to the file value: no override left.
    call(
        "PUT",
        "/api/detect/packs/edge",
        Some(r#"{"enabled":false}"#),
    )
    .await;
    assert!(st.overrides.lock().packs.is_empty());

    // A staged rule: 24 h at 0 %, then promoted.
    let r = call(
        "POST",
        "/api/rules",
        Some(r#"{"rule":{"id":"stg","action":"block","score":5,"paths":["/stg"],"staged_percent":0},"stage_hours":24}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let row = |j: &serde_json::Value| {
        j["custom"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == "stg")
            .unwrap()
            .clone()
    };
    let until = row(&r.json())["staged_until_ms"].as_u64().unwrap();
    assert!(until > crate::core::now_ms() + 23 * 3_600_000);
    assert_eq!(
        call(
            "POST",
            "/api/rules",
            Some(r#"{"rule":{"id":"bad","action":"block","paths":["/b"]},"stage_hours":9999}"#)
        )
        .await
        .status,
        400
    );
    let r = call("POST", "/api/rules/stg/promote", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(row(&r.json())["staged_until_ms"].is_null());
    assert_eq!(
        call("POST", "/api/rules/stg/promote", None).await.status,
        409
    );
}

#[tokio::test]
async fn trusted_proxies_and_service_networks_need_force_to_ban() {
    let (st, base, c) = super::tests::start(Some(super::tests::TOKEN), |cfg| {
        cfg.server.trusted_proxies = vec!["10.0.0.1".into()];
        cfg.bot.service_clients = vec![crate::bot::ServiceClient {
            name: "k8s".into(),
            networks: vec!["172.17.4.0/24".into()],
            ..Default::default()
        }];
    })
    .await;
    let (k, v) = super::tests::bearer();
    let h = [(k, v.as_str()), ("content-type", "application/json")];
    let ban = |body: &'static str| {
        let (c, u) = (c.clone(), format!("{base}/api/bans"));
        async move { super::tests::call(&c, "POST", &u, &h, Some(body)).await }
    };
    let r = ban(r#"{"ip":"10.0.0.1","secs":60}"#).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body.contains("trusted proxy"), "{}", r.body);
    let r = ban(r#"{"ip":"172.17.4.123","secs":60}"#).await;
    assert_eq!(r.status, 409);
    assert!(r.body.contains("k8s"), "{}", r.body);
    assert!(st.bans.list().is_empty());
    // force = true bans anyway; an ordinary address needs nothing.
    assert_eq!(
        ban(r#"{"ip":"172.17.4.123","secs":60,"force":true}"#)
            .await
            .status,
        200
    );
    assert_eq!(ban(r#"{"ip":"203.0.113.9","secs":60}"#).await.status, 200);
    assert_eq!(st.bans.list().len(), 2);
}

#[tokio::test]
async fn alert_channels_and_rules_from_the_console() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    let (k, v) = bearer();
    let h = [(k, v.as_str()), ("content-type", "application/json")];
    let put = |what: &str, name: &str, body: &str| {
        let c = c.clone();
        let url = format!("{base}/api/alerts/{what}/{name}");
        let body = body.to_string();
        async move { call(&c, "PUT", &url, &h, Some(&body)).await }
    };
    // Off until something is configured.
    let a = call(&c, "GET", &format!("{base}/api/alerts"), &h, None)
        .await
        .json();
    assert_eq!(a["enabled"], false);
    let r = put(
        "channels",
        "ops",
        r#"{"type":"webhook","url":"http://127.0.0.1:9/hook","hmac_secret":"s3cret-key-123456"}"#,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    // A rule naming a channel that does not exist is refused, nothing changes.
    let r = put(
        "rules",
        "bad",
        r#"{"filter":"action=block","threshold":5,"channels":["nope"]}"#,
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.body);
    let r = put("rules", "own-infra", r#"{"kind":"event","filter":"action=block&client=internal","channels":["ops"],"severity":"critical"}"#).await;
    assert_eq!(r.status, 200, "{}", r.body);
    // The engine started with both, without a reload.
    let a = call(&c, "GET", &format!("{base}/api/alerts"), &h, None)
        .await
        .json();
    assert_eq!(a["enabled"], true, "{a}");
    assert!(
        a["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "own-infra"),
        "{a}"
    );
    // Secrets are never shown back, and "(set)" keeps them.
    let cfg = call(&c, "GET", &format!("{base}/api/alerts/config"), &h, None).await;
    assert!(!cfg.body.contains("s3cret"), "{}", cfg.body);
    let j = cfg.json();
    assert_eq!(j["channels"][0]["hmac_secret"], "(set)");
    assert_eq!(j["channels"][0]["source"], "console");
    let r = put(
        "channels",
        "ops",
        r#"{"type":"webhook","url":"http://127.0.0.1:9/hook2","hmac_secret":"(set)"}"#,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let kept = state.cfg.load().alert.channels[0].hmac_secret.clone();
    assert_eq!(kept.as_deref(), Some("s3cret-key-123456"));
    // Bad names are refused; a console entry can be deleted.
    assert_eq!(
        put("rules", "a%20b", r#"{"filter":"action=block"}"#)
            .await
            .status,
        400
    );
    let d = call(
        &c,
        "DELETE",
        &format!("{base}/api/alerts/rules/own-infra"),
        &h,
        None,
    )
    .await;
    assert_eq!(d.status, 200, "{}", d.body);
    assert!(
        state
            .cfg
            .load()
            .alert
            .rules
            .iter()
            .all(|r| r.name != "own-infra")
    );
    let d = call(
        &c,
        "DELETE",
        &format!("{base}/api/alerts/rules/own-infra"),
        &h,
        None,
    )
    .await;
    assert_eq!(d.status, 404);
}

#[tokio::test]
async fn rule_bundles_import_and_remove() {
    let (sk, pk) = crate::detect::bundle::keygen().unwrap();
    let dir = std::env::temp_dir().join(format!(
        "denali-bundles-api-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.display().to_string();
    let (state, base, c) = start(Some(TOKEN), move |cfg| {
        cfg.bundles.dir = d.clone();
        cfg.bundles.trusted_keys = vec![pk.clone()];
        cfg.detect.packs = vec!["web".into()];
    })
    .await;
    let (k, v) = bearer();
    let h = [(k, v.as_str()), ("content-type", "application/json")];
    let url = format!("{base}/api/bundles");
    let env = crate::detect::bundle::sign(
        &sk,
        &crate::detect::bundle::tests::payload("acme", "vb-acme-001"),
    )
    .unwrap();
    let r = call(&c, "POST", &url, &h, Some(&env)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["signatures"], 1);
    assert!(dir.join("acme.bundle").exists());
    // Live in the engine without a reload.
    assert!(
        state
            .detect
            .load()
            .catalog()
            .iter()
            .any(|x| x.id == "vb-acme-001" && x.enabled)
    );
    // A changed byte is refused.
    let mut bad: serde_json::Value = serde_json::from_str(&env).unwrap();
    bad["signature"] = "AAAA".into();
    let r = call(&c, "POST", &url, &h, Some(&bad.to_string())).await;
    assert_eq!(r.status, 400, "{}", r.body);
    let list = call(&c, "GET", &url, &h, None).await.json();
    assert_eq!(list["bundles"][0]["name"], "acme");
    let r = call(&c, "DELETE", &format!("{url}/acme"), &h, None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(!dir.join("acme.bundle").exists());
    assert!(
        !state
            .detect
            .load()
            .catalog()
            .iter()
            .any(|x| x.id == "vb-acme-001")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn traffic_lists_and_branding_preview_from_the_console() {
    let (state, base, c) = start(Some(TOKEN), |_| {}).await;
    let (k, v) = bearer();
    let h = [(k, v.as_str()), ("content-type", "application/json")];
    let put = |kind: &str, key: &str, body: &str| {
        let c = c.clone();
        let url = format!(
            "{base}/api/console/{kind}/{}",
            key.replace('/', "%2F").replace(' ', "%20")
        );
        let body = body.to_string();
        async move { call(&c, "PUT", &url, &h, Some(&body)).await }
    };
    let r = put(
        "service_clients",
        "core banking",
        r#"{"networks":["10.20.0.0/16"],"user_agents":["CBS-Poller"]}"#,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(
        state
            .cfg
            .load()
            .bot
            .service_clients
            .iter()
            .any(|s| s.name == "core banking")
    );
    // Bad entries are refused and change nothing.
    let r = put("service_clients", "empty", r#"{"networks":["not-an-ip"]}"#).await;
    assert_eq!(r.status, 400, "{}", r.body);
    let r = put("path_limits", "/api/otp/*", r#"{"rps":0.2,"burst":0}"#).await;
    assert_eq!(r.status, 400, "{}", r.body);
    let r = put("path_limits", "/api/otp/*", r#"{"rps":0.2,"burst":3}"#).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(
        state
            .cfg
            .load()
            .bot
            .path_limits
            .iter()
            .any(|l| l.path == "/api/otp/*" && l.burst == 3.0)
    );
    let r = put("trusted_networks", "192.0.2.0/24", r#"{"trusted":true}"#).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(put("trusted_networks", "nope", "{}").await.status == 400);
    let r = put(
        "body_overrides",
        "eimzo",
        r#"{"paths":["/eimzo/*"],"inspect_body_bytes":4194304}"#,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(state.cfg.load().server.body_override[0].paths, ["/eimzo/*"]);
    let r = put(
        "branding",
        "bank",
        r##"{"name":"Bank","accent":"#00aa55","language":"uz"}"##,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = put("branding", "bad", r#"{"accent":"green"}"#).await;
    assert_eq!(r.status, 400, "{}", r.body);
    let list = call(&c, "GET", &format!("{base}/api/console/traffic"), &h, None)
        .await
        .json();
    assert!(
        list["path_limits"]["console"]["/api/otp/*"].is_object(),
        "{list}"
    );
    // The preview: the page a visitor gets, in a frame of the console, scripts off.
    let p = call(
        &c,
        "GET",
        &format!("{base}/api/branding/preview?host=app.test&page=block"),
        &h,
        None,
    )
    .await;
    assert_eq!(p.status, 200);
    assert!(p.body.contains("Bank"), "{}", p.body);
    assert!(
        p.headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("sandbox")
    );
    assert_eq!(p.headers["x-frame-options"], "SAMEORIGIN");
    let r = call(
        &c,
        "DELETE",
        &format!("{base}/api/console/path_limits/%2Fapi%2Fotp%2F*"),
        &h,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(
        !state
            .cfg
            .load()
            .bot
            .path_limits
            .iter()
            .any(|l| l.path == "/api/otp/*")
    );
}
