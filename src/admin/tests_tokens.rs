//! Personal API tokens through the real admin listener: creation, role ceiling, expiry, revocation,
//! audit identity, CSRF exemption, the bearer limit, persistence and cluster replication.

use super::tests::{C, bearer, call, start};
use super::*;
use crate::auth::{Identity, ProviderKind, Role};
use crate::config::Config;
use hyper_util::client::legacy::Client;
use std::time::Instant;

const TOKEN: &str = super::tests::TOKEN;
const JH: (&str, &str) = ("content-type", "application/json");

/// A live console session with `role` for a user of the (configured) break-glass provider.
fn session_for(st: &AppState, user: &str, role: Role) -> (String, String) {
    let n = st
        .auth
        .sessions
        .create(
            Identity {
                subject: format!("test:{user}"),
                username: user.into(),
                display_name: None,
                email: None,
                provider: auth::BREAK_GLASS_ID.into(),
                kind: ProviderKind::BreakGlass,
                groups: vec![],
                hosts: None,
            },
            role,
            "127.0.0.1".parse().unwrap(),
            None,
            now_ms(),
        )
        .unwrap();
    (format!("denali_session={}", n.sid), n.session.csrf)
}

async fn create_with(c: &C, base: &str, headers: &[(&str, &str)], body: &str) -> super::tests::R {
    let mut h = headers.to_vec();
    h.push(JH);
    call(c, "POST", &format!("{base}/api/tokens"), &h, Some(body)).await
}

fn auth_h(token: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {token}"))
}

#[tokio::test]
async fn token_lifecycle_roles_and_audit_identity() {
    let (st, base, c) = start(Some(TOKEN), |_| {}).await;
    let (k, v) = bearer();
    // Break-glass admin creates an operator token; the secret is in this answer only.
    let r = create_with(
        &c,
        &base,
        &[(k, v.as_str())],
        r#"{"name":"ci deploy","role":"operator","expires_in_days":7}"#,
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let j = r.json();
    let tok = j["token"].as_str().unwrap().to_string();
    let id = j["id"].as_str().unwrap().to_string();
    assert!(tok.starts_with(&format!("dnl_{id}_")));
    assert_eq!(j["role"], "operator");
    let exp = j["expires_ms"].as_u64().unwrap();
    assert!(exp > now_ms() + 6 * 86_400_000 && exp <= now_ms() + 7 * 86_400_000);
    assert_eq!(r.headers["cache-control"], "no-store");
    // The listing never shows the token or its hash.
    let l = call(
        &c,
        "GET",
        &format!("{base}/api/tokens"),
        &[(k, v.as_str())],
        None,
    )
    .await;
    assert_eq!(l.status, 200);
    assert!(!l.body.contains(&tok));
    assert!(!l.body.contains(&st.auth.tokens.get(&id).unwrap().hash));
    assert_eq!(l.json()["tokens"][0]["status"], "active");

    // The token works as its owner with its own role; no CSRF needed.
    let (tk, tv) = auth_h(&tok);
    let s = call(
        &c,
        "GET",
        &format!("{base}/api/session"),
        &[(tk, tv.as_str())],
        None,
    )
    .await;
    assert_eq!(s.json()["role"], "operator");
    assert_eq!(s.json()["token"]["id"], id.as_str());
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/bans"),
        &[(tk, tv.as_str()), JH],
        Some(r#"{"ip":"203.0.113.9","secs":60,"reason":"from ci"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    // Operator, not admin.
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/reload"),
        &[(tk, tv.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.body);
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/config"),
        &[(tk, tv.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    // A token cannot mint tokens.
    let r = create_with(
        &c,
        &base,
        &[(tk, tv.as_str())],
        r#"{"name":"x","role":"viewer"}"#,
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.body);

    // The audit trail names the owner and the token id, never the token.
    let acts = st.audit.admin_actions();
    let ban = acts.iter().find(|a| a["action"] == "ban").unwrap();
    let actor = ban["actor"].as_str().unwrap();
    assert!(actor.contains(&format!("token {id}")), "{actor}");
    assert!(
        actor.contains("break-glass") && actor.contains("operator"),
        "{actor}"
    );
    let created = acts
        .iter()
        .find(|a| a["action"] == "auth.token_created")
        .unwrap();
    assert_eq!(created["detail"]["token_id"], id.as_str());
    let all = serde_json::to_string(&acts).unwrap();
    assert!(!all.contains(&tok), "token leaked into the audit trail");

    // Revoke: the token stops at once; revoking again is a no-op.
    let r = call(
        &c,
        "DELETE",
        &format!("{base}/api/tokens/{id}"),
        &[(k, v.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["already_revoked"], false);
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/stats"),
        &[(tk, tv.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 401);
    let r = call(
        &c,
        "DELETE",
        &format!("{base}/api/tokens/{id}"),
        &[(k, v.as_str())],
        None,
    )
    .await;
    assert_eq!(r.json()["already_revoked"], true);
    let acts = st.audit.admin_actions();
    assert!(acts.iter().any(|a| a["action"] == "auth.token_revoked"));
    // Using the revoked token is in the trail too.
    assert!(
        acts.iter()
            .any(|a| a["action"] == "auth.token_rejected" && a["detail"]["reason"] == "revoked")
    );
}

#[tokio::test]
async fn role_ceiling_ownership_and_limits() {
    let (st, base, c) = start(Some(TOKEN), |cfg| {
        cfg.auth.api_tokens.max_per_user = 2;
    })
    .await;
    let (vc, vcsrf) = session_for(&st, "vera", Role::Viewer);
    let vh = [("cookie", vc.as_str()), ("x-denali-csrf", vcsrf.as_str())];
    // A viewer cannot create an operator token...
    let r = create_with(&c, &base, &vh, r#"{"name":"x","role":"operator"}"#).await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(r.json()["error"].as_str().unwrap().contains("higher role"));
    // ...but can create a viewer token (the default role).
    let r = create_with(&c, &base, &vh, r#"{"name":"mine"}"#).await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(r.json()["role"], "viewer");
    assert_eq!(r.json()["owner"]["username"], "vera");
    let vid = r.json()["id"].as_str().unwrap().to_string();
    // Default lifetime is 90 days.
    let exp = r.json()["expires_ms"].as_u64().unwrap();
    assert!(exp.abs_diff(now_ms() + 90 * 86_400_000) < 60_000);
    // Cookie requests still need CSRF.
    let r = create_with(
        &c,
        &base,
        &[("cookie", vc.as_str())],
        r#"{"name":"nocsrf"}"#,
    )
    .await;
    assert_eq!(r.status, 403);
    // Expiry limits.
    for (body, want) in [
        (r#"{"name":"x","expires_in_days":366}"#, 400),
        (r#"{"name":"x","expires_in_days":0}"#, 400),
        (r#"{"name":"","expires_in_days":1}"#, 400),
        (r#"{"name":"x","bogus":1}"#, 400),
    ] {
        let r = create_with(&c, &base, &vh, body).await;
        assert_eq!(r.status, want, "{body}: {}", r.body);
    }
    // Per-user cap.
    assert_eq!(
        create_with(&c, &base, &vh, r#"{"name":"two"}"#)
            .await
            .status,
        201
    );
    assert_eq!(
        create_with(&c, &base, &vh, r#"{"name":"three"}"#)
            .await
            .status,
        409
    );

    // Another viewer neither sees nor revokes vera's tokens.
    let (oc, ocsrf) = session_for(&st, "otto", Role::Viewer);
    let oh = [("cookie", oc.as_str()), ("x-denali-csrf", ocsrf.as_str())];
    let l = call(&c, "GET", &format!("{base}/api/tokens"), &oh, None).await;
    assert_eq!(
        l.json()["tokens"].as_array().unwrap().len(),
        0,
        "{}",
        l.body
    );
    let r = call(&c, "DELETE", &format!("{base}/api/tokens/{vid}"), &oh, None).await;
    assert_eq!(r.status, 404);
    // An admin sees every token.
    let (k, v) = bearer();
    let l = call(
        &c,
        "GET",
        &format!("{base}/api/tokens"),
        &[(k, v.as_str())],
        None,
    )
    .await;
    assert_eq!(l.json()["tokens"].as_array().unwrap().len(), 2);
    assert_eq!(l.json()["all"], true);
    // The owner revokes their own.
    let r = call(&c, "DELETE", &format!("{base}/api/tokens/{vid}"), &vh, None).await;
    assert_eq!(r.status, 200, "{}", r.body);
}

#[tokio::test]
async fn expired_and_unknown_tokens_are_refused_and_failures_rate_limited() {
    let (st, base, c) = start(Some(TOKEN), |cfg| {
        cfg.auth.max_failures_per_ip = 4;
    })
    .await;
    let n = st
        .auth
        .tokens
        .create(
            auth::tokens::TokenOwner {
                subject: auth::BREAK_GLASS_ID.into(),
                provider: auth::BREAK_GLASS_ID.into(),
                kind: ProviderKind::BreakGlass,
                username: "break-glass".into(),
                display_name: None,
            },
            "old".into(),
            Role::Admin,
            Some(now_ms() - 1),
            now_ms() - 10,
        )
        .unwrap();
    let (tk, tv) = auth_h(&n.token);
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/stats"),
        &[(tk, tv.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 401);
    assert!(
        st.audit
            .admin_actions()
            .iter()
            .any(|a| a["detail"]["reason"] == "expired")
    );
    let bad = "Bearer dnl_0123456789ab_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    for _ in 0..3 {
        let r = call(
            &c,
            "GET",
            &format!("{base}/api/stats"),
            &[("authorization", bad)],
            None,
        )
        .await;
        assert_eq!(r.status, 401);
    }
    // Four failures from this IP: even the right break-glass token is now refused with 429.
    let (k, v) = bearer();
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/stats"),
        &[(k, v.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 429, "{}", r.body);
    assert!(r.headers.contains_key("retry-after"));
    // Cookie sessions are not affected by the bearer limit.
    let (sc, _) = session_for(&st, "sam", Role::Viewer);
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/stats"),
        &[("cookie", sc.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
}

#[tokio::test]
async fn logout_everywhere_can_revoke_tokens() {
    let (st, base, c) = start(Some(TOKEN), |_| {}).await;
    let (sc, csrf) = session_for(&st, "lea", Role::Operator);
    let h = [("cookie", sc.as_str()), ("x-denali-csrf", csrf.as_str())];
    let r = create_with(&c, &base, &h, r#"{"name":"a","role":"operator"}"#).await;
    let tok = r.json()["token"].as_str().unwrap().to_string();
    let (tk, tv) = auth_h(&tok);
    assert_eq!(
        call(
            &c,
            "GET",
            &format!("{base}/api/stats"),
            &[(tk, tv.as_str())],
            None
        )
        .await
        .status,
        200
    );
    // Without the flag tokens survive.
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/session/logout-everywhere"),
        &h,
        None,
    )
    .await;
    assert_eq!(r.json()["tokens_revoked"], 0);
    assert_eq!(
        call(
            &c,
            "GET",
            &format!("{base}/api/stats"),
            &[(tk, tv.as_str())],
            None
        )
        .await
        .status,
        200
    );
    let (sc, csrf) = session_for(&st, "lea", Role::Operator);
    let h = [("cookie", sc.as_str()), ("x-denali-csrf", csrf.as_str())];
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/session/logout-everywhere?revoke_tokens=1"),
        &h,
        None,
    )
    .await;
    assert_eq!(r.json()["tokens_revoked"], 1, "{}", r.body);
    assert_eq!(
        call(
            &c,
            "GET",
            &format!("{base}/api/stats"),
            &[(tk, tv.as_str())],
            None
        )
        .await
        .status,
        401
    );
    assert!(
        st.audit
            .admin_actions()
            .iter()
            .any(|a| a["action"] == "auth.tokens_revoked")
    );
}

#[tokio::test]
async fn tokens_persist_0600_and_survive_restart() {
    let dir = std::env::temp_dir().join(format!(
        "denali-admin-tok-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let state_file = dir.join("denali-console.json");
    let sf = state_file.display().to_string();
    let (_st, base, c) = start(Some(TOKEN), |cfg| cfg.admin.state_file = Some(sf.clone())).await;
    let (k, v) = bearer();
    let r = create_with(
        &c,
        &base,
        &[(k, v.as_str())],
        r#"{"name":"p","role":"viewer"}"#,
    )
    .await;
    assert_eq!(r.status, 201);
    let tok = r.json()["token"].as_str().unwrap().to_string();
    let path = dir.join(auth::tokens::FILE_NAME);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains(&tok));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // A new process with the same files accepts the token.
    let (_st2, base2, c2) = start(Some(TOKEN), |cfg| cfg.admin.state_file = Some(sf.clone())).await;
    let (tk, tv) = auth_h(&tok);
    let r = call(
        &c2,
        "GET",
        &format!("{base2}/api/stats"),
        &[(tk, tv.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let _ = std::fs::remove_dir_all(dir);
}

async fn eventually(what: &str, f: impl Fn() -> bool) {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(10) {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

fn node_cfg(name: &str, peer: &str) -> Config {
    let mut cfg = Config::default();
    cfg.server.upstream = "http://127.0.0.1:1".into();
    cfg.audit.path = None;
    cfg.admin.token = Some(TOKEN.into());
    cfg.bot.challenge_secret = "tok-shared-challenge-secret-0123456789".into();
    cfg.cluster = crate::cluster::ClusterConfig {
        node_name: name.into(),
        peers: vec![peer.into()],
        token: Some("tok-cluster-token-0123456789".into()),
        sync_interval_secs: 0.2,
        peer_timeout_secs: 1.0,
        request_timeout_secs: 1.0,
        ..Default::default()
    };
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_and_revocations_replicate_across_the_cluster() {
    let la = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (ua, ub) = (
        format!("http://{}", la.local_addr().unwrap()),
        format!("http://{}", lb.local_addr().unwrap()),
    );
    let a = AppState::new(node_cfg("tok-a", &ub), None).unwrap();
    let b = AppState::new(node_cfg("tok-b", &ua), None).unwrap();
    crate::cluster::start(&a).await.unwrap();
    crate::cluster::start(&b).await.unwrap();
    tokio::spawn(serve_on(la, a.clone()));
    tokio::spawn(serve_on(lb, b.clone()));
    let c: C = Client::builder(TokioExecutor::new()).build_http();
    let (k, v) = bearer();
    let r = create_with(
        &c,
        &ua,
        &[(k, v.as_str())],
        r#"{"name":"rep","role":"operator"}"#,
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let tok = r.json()["token"].as_str().unwrap().to_string();
    let id = r.json()["id"].as_str().unwrap().to_string();
    eventually("token reaches node B", || b.auth.tokens.get(&id).is_some()).await;
    let (tk, tv) = auth_h(&tok);
    let r = call(
        &c,
        "GET",
        &format!("{ub}/api/stats"),
        &[(tk, tv.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "created on A, accepted on B");
    // Revoked on B: refused on A.
    let r = call(
        &c,
        "DELETE",
        &format!("{ub}/api/tokens/{id}"),
        &[(k, v.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    eventually("revocation reaches node A", || {
        a.auth
            .tokens
            .get(&id)
            .is_some_and(|t| t.revoked_ms.is_some())
    })
    .await;
    let r = call(
        &c,
        "GET",
        &format!("{ua}/api/stats"),
        &[(tk, tv.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 401);
    // Usage stays per node: B saw the token, A never did.
    assert!(a.auth.tokens.get(&id).unwrap().last_used_ms.is_none());
    assert!(b.auth.tokens.get(&id).unwrap().last_used_ms.is_some());
}

#[tokio::test]
async fn open_mode_cannot_create_tokens() {
    let (_st, base, c) = start(None, |_| {}).await;
    let s = call(&c, "GET", &format!("{base}/api/session"), &[], None).await;
    let csrf = s.json()["csrf"].as_str().unwrap().to_string();
    let r = create_with(
        &c,
        &base,
        &[("x-denali-csrf", csrf.as_str())],
        r#"{"name":"x"}"#,
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.body);
}
