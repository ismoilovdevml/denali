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
