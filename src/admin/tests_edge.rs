//! The admin listener behind a reverse proxy (client address and HTTPS from trusted proxies only)
//! and the TLS item of the protection posture.

use super::console;
use super::tests::{TOKEN, bearer, call, start};
use super::*;
use crate::config::Config;

const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");

async fn login(c: &super::tests::C, base: &str, token: &str, extra: &[(&str, &str)]) -> u16 {
    let mut h = vec![FORM];
    h.extend_from_slice(extra);
    call(
        c,
        "POST",
        &format!("{base}/login"),
        &h,
        Some(&format!("token={token}")),
    )
    .await
    .status
}

/// Behind a trusted proxy the lockout, the audit trail and the session all see the address from
/// X-Forwarded-For, so one client's failures do not lock everyone else out.
#[tokio::test]
async fn trusted_proxy_client_ip_drives_lockout_audit_and_sessions() {
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.server.trusted_proxies = vec!["127.0.0.1/32".into()];
        cfg.auth.max_failures_per_ip = 3;
    })
    .await;
    let a = [("x-forwarded-for", "198.51.100.7")];
    let b = [
        ("x-forwarded-for", "198.51.100.8"),
        ("x-forwarded-proto", "https"),
        ("user-agent", "edge-test"),
    ];
    for _ in 0..3 {
        assert_eq!(login(&c, &base, "wrong", &a).await, 401);
    }
    // 198.51.100.7 is locked out, even with the right token ...
    assert_eq!(login(&c, &base, TOKEN, &a).await, 429);
    // ... but another client behind the same proxy is not.
    let r = call(
        &c,
        "POST",
        &format!("{base}/login"),
        &[FORM, b[0], b[1], b[2]],
        Some(&format!("token={TOKEN}")),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let set = r.headers["set-cookie"].to_str().unwrap().to_string();
    assert!(
        set.contains("; Secure"),
        "trusted X-Forwarded-Proto: https makes the cookie Secure: {set}"
    );
    let acts = state.audit.admin_actions();
    let failed: Vec<&Value> = acts
        .iter()
        .filter(|a| a["action"] == "auth.login_failed")
        .collect();
    // Three wrong tokens plus the refused (locked out) attempt.
    assert_eq!(failed.len(), 4, "{acts:?}");
    assert_eq!(
        failed
            .iter()
            .filter(|a| a["detail"]["reason"] == "locked_out")
            .count(),
        1
    );
    assert!(
        failed
            .iter()
            .all(|a| a["actor"].as_str().unwrap().starts_with("198.51.100.7 ")),
        "{failed:?}"
    );
    assert!(acts.iter().any(|a| a["action"] == "auth.login"
        && a["actor"].as_str().unwrap().starts_with("198.51.100.8 ")));
    // The session records the client, not the proxy.
    let (k, v) = bearer();
    let s = call(
        &c,
        "GET",
        &format!("{base}/api/identity/sessions"),
        &[(k, &v)],
        None,
    )
    .await
    .json();
    let sessions = s["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1, "{s}");
    assert_eq!(sessions[0]["ip"], "198.51.100.8");
    assert_eq!(sessions[0]["user_agent"], "edge-test");
    // Admin actions name the client too.
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &[
            (k, &v),
            ("content-type", "application/json"),
            ("x-forwarded-for", "203.0.113.9, 198.51.100.9"),
        ],
        Some(r#"{"mode":"monitor"}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let acts = state.audit.admin_actions();
    let mode = acts.iter().find(|a| a["action"] == "mode").unwrap();
    assert!(
        mode["actor"]
            .as_str()
            .unwrap()
            .starts_with("198.51.100.9 (bearer)"),
        "right-most untrusted hop: {mode}"
    );
}

/// A peer outside the trusted list cannot choose its address or claim HTTPS.
#[tokio::test]
async fn untrusted_peer_cannot_spoof_ip_or_https() {
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.server.trusted_proxies = vec!["192.0.2.0/24".into()];
        cfg.auth.max_failures_per_ip = 2;
    })
    .await;
    for xff in ["198.51.100.1", "198.51.100.2"] {
        assert_eq!(
            login(&c, &base, "wrong", &[("x-forwarded-for", xff)]).await,
            401
        );
    }
    // Both failures counted against the real peer: a third address does not escape the lockout.
    assert_eq!(
        login(&c, &base, TOKEN, &[("x-forwarded-for", "198.51.100.3")]).await,
        429
    );
    let acts = state.audit.admin_actions();
    assert!(
        acts.iter()
            .filter(|a| a["action"] == "auth.login_failed")
            .all(|a| a["actor"].as_str().unwrap().starts_with("127.0.0.1 ")),
        "{acts:?}"
    );

    let (_s, base, c) = start(Some(TOKEN), |cfg| {
        cfg.server.trusted_proxies = vec!["192.0.2.0/24".into()];
    })
    .await;
    let r = call(
        &c,
        "POST",
        &format!("{base}/login"),
        &[FORM, ("x-forwarded-proto", "https")],
        Some(&format!("token={TOKEN}")),
    )
    .await;
    assert_eq!(r.status, 200);
    let set = r.headers["set-cookie"].to_str().unwrap();
    assert!(
        !set.contains("Secure"),
        "untrusted X-Forwarded-Proto ignored: {set}"
    );
}

/// `admin.trusted_proxies` overrides the inherited `server.trusted_proxies`; `[]` trusts nobody.
#[tokio::test]
async fn admin_trusted_proxies_overrides_server_list() {
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.server.trusted_proxies = vec!["127.0.0.1/32".into()];
        cfg.admin.trusted_proxies = Some(vec![]);
    })
    .await;
    assert_eq!(
        login(
            &c,
            &base,
            "wrong",
            &[
                ("x-forwarded-for", "198.51.100.7"),
                ("x-forwarded-proto", "https")
            ]
        )
        .await,
        401
    );
    let acts = state.audit.admin_actions();
    let a = acts
        .iter()
        .find(|a| a["action"] == "auth.login_failed")
        .unwrap();
    assert!(
        a["actor"].as_str().unwrap().starts_with("127.0.0.1 "),
        "{a}"
    );

    // And the other way round: only the admin list trusts the peer.
    let (state, base, c) = start(Some(TOKEN), |cfg| {
        cfg.admin.trusted_proxies = Some(vec!["127.0.0.0/8".into()]);
    })
    .await;
    assert_eq!(
        login(&c, &base, "wrong", &[("x-real-ip", "198.51.100.44")]).await,
        401
    );
    let acts = state.audit.admin_actions();
    let a = acts
        .iter()
        .find(|a| a["action"] == "auth.login_failed")
        .unwrap();
    assert!(
        a["actor"].as_str().unwrap().starts_with("198.51.100.44 "),
        "{a}"
    );
}

#[test]
fn admin_trusted_proxies_are_validated() {
    let e = Config::parse(
        "[server]\nupstream = \"http://127.0.0.1:1\"\n[admin]\ntrusted_proxies = [\"nope\"]\n",
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("admin.trusted_proxies"), "{e:#}");
    let e = Config::parse(
        "[server]\nupstream = \"http://127.0.0.1:1\"\napi_path_prefixes = [\"api/\"]\n",
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("api_path_prefixes"), "{e:#}");
}

fn tls_item(p: &Value) -> Value {
    p["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["key"] == "tls")
        .unwrap()
        .clone()
}

/// TLS ending at a trusted proxy is reported as such and does not cost score points.
#[test]
fn posture_tls_terminated_upstream_is_not_scored() {
    let mut cfg = Config::default();
    cfg.server.upstream = "http://127.0.0.1:1".into();
    cfg.audit.path = None;
    cfg.server.trusted_proxies = vec!["127.0.0.1/32".into()];
    let st = AppState::new(cfg, None).unwrap();
    let before = console::posture(&st);
    let t = tls_item(&before);
    assert_eq!(t["ok"], false);
    assert_eq!(t["weight"], 5);
    assert!(t["hint"].as_str().unwrap().contains("X-Forwarded-Proto"));

    st.note_upstream_tls();
    let after = console::posture(&st);
    let t = tls_item(&after);
    assert_eq!(t["ok"], true);
    assert_eq!(t["weight"], 0);
    assert_eq!(t["excluded"], true);
    assert_eq!(t["label"], "TLS terminated upstream (trusted proxy)");
    assert!(t["note"].as_str().unwrap().contains("JA4"));
    // Same switches, TLS left out: the score is computed over the remaining weights.
    let others: Vec<&Value> = after["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["key"] != "tls")
        .collect();
    let total: u64 = others.iter().map(|i| i["weight"].as_u64().unwrap()).sum();
    let got: u64 = others
        .iter()
        .filter(|i| i["ok"] == true)
        .map(|i| i["weight"].as_u64().unwrap())
        .sum();
    assert_eq!(
        after["score"].as_u64().unwrap(),
        (got * 100 + total / 2) / total
    );
    assert!(after["score"].as_u64() > before["score"].as_u64());
    assert_eq!(console::system(&st)["tls_upstream"], true);

    // Without trusted proxies the HTTPS claim is not believed: TLS stays a gap.
    let mut cfg = Config::default();
    cfg.server.upstream = "http://127.0.0.1:1".into();
    cfg.audit.path = None;
    let st = AppState::new(cfg, None).unwrap();
    st.note_upstream_tls();
    assert_eq!(tls_item(&console::posture(&st))["ok"], false);
}
