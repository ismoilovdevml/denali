//! Wave-2 wiring through the real admin listener: roles per endpoint class, OIDC sign-in against
//! the mock IdP, LDAP sign-in against the in-process directory, and two cluster nodes replicating a
//! console ban over their admin listeners.

use super::tests::{C, R, bearer, call, start};
use super::*;
use crate::auth::{Identity, ProviderKind, Role, tests_ldap, tests_oidc};
use crate::config::Config;
use hyper_util::client::legacy::Client;
use std::time::Instant;

const TOKEN: &str = super::tests::TOKEN;

/// A live session with `role`, as if its user had signed in. Returns (cookie header, csrf, public id).
fn session_for(st: &AppState, user: &str, role: Role) -> (String, String, String) {
    let n = st
        .auth
        .sessions
        .create(
            Identity {
                subject: format!("test:{user}"),
                username: user.into(),
                display_name: None,
                email: None,
                provider: "test".into(),
                kind: ProviderKind::Ldap,
                groups: vec![],
                hosts: None,
            },
            role,
            "127.0.0.1".parse().unwrap(),
            None,
            now_ms(),
        )
        .unwrap();
    (
        format!("denali_session={}", n.sid),
        n.session.csrf,
        n.session.id,
    )
}

fn cookie_of(r: &R, name: &str) -> Option<String> {
    r.headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap().to_string())
        .find(|v| v.starts_with(&format!("{name}=")) && v.len() > name.len() + 1)
}

#[tokio::test]
async fn roles_are_enforced_per_endpoint_class() {
    let (st, base, c) = start(Some(TOKEN), |_| {}).await;
    let jh = ("content-type", "application/json");
    // (method, path, body, minimum role). Bodies are valid so the allowed role gets a non-403.
    let cases: &[(&str, &str, &str, Role)] = &[
        ("GET", "/api/stats", "", Role::Viewer),
        ("GET", "/api/events", "", Role::Viewer),
        ("GET", "/api/bans", "", Role::Viewer),
        ("GET", "/api/rules", "", Role::Viewer),
        ("GET", "/api/cluster", "", Role::Viewer),
        ("GET", "/api/audit", "", Role::Viewer),
        ("GET", "/metrics", "", Role::Viewer),
        ("GET", "/api/export", "", Role::Operator),
        ("GET", "/api/report?format=json", "", Role::Operator),
        (
            "POST",
            "/api/bans",
            r#"{"ip":"198.51.100.77","secs":60}"#,
            Role::Operator,
        ),
        ("PUT", "/api/mode", r#"{"mode":"block"}"#, Role::Operator),
        (
            "PUT",
            "/api/bot/policy",
            r#"{"challenge_all":false}"#,
            Role::Operator,
        ),
        (
            "POST",
            "/api/rules/dry-run",
            r#"{"rule":{"action":"log","paths":["/x"]}}"#,
            Role::Operator,
        ),
        (
            "PUT",
            "/api/rules/none",
            r#"{"rule":{"action":"log","paths":["/x"]}}"#,
            Role::Operator,
        ),
        (
            "POST",
            "/api/exclusions/dry-run",
            r#"{"exclusion":{"paths":["/x"],"rules":["xss-*"]}}"#,
            Role::Operator,
        ),
        ("DELETE", "/api/exclusions/none", "", Role::Operator),
        ("DELETE", "/api/overrides?key=mode", "", Role::Operator),
        ("GET", "/api/config", "", Role::Admin),
        ("POST", "/api/reload", "", Role::Admin),
        ("GET", "/api/identity/sessions", "", Role::Admin),
        ("GET", "/api/identity/providers", "", Role::Admin),
        // Not in the table: fails closed (admin only).
        ("GET", "/api/not-listed", "", Role::Admin),
    ];
    for role in [Role::Viewer, Role::Operator, Role::Admin] {
        let (cookie, csrf, _) = session_for(&st, &format!("u-{role}"), role);
        let h = [
            ("cookie", cookie.as_str()),
            jh,
            ("x-denali-csrf", csrf.as_str()),
        ];
        for (m, p, b, need) in cases {
            let r = call(&c, m, &format!("{base}{p}"), &h, Some(b)).await;
            if role >= *need {
                assert_ne!(r.status, 403, "{role} {m} {p}: {}", r.body);
                assert_ne!(r.status, 401, "{role} {m} {p}");
            } else {
                assert_eq!(r.status, 403, "{role} {m} {p} must be refused: {}", r.body);
                assert_eq!(r.json()["required_role"], need.as_str(), "{m} {p}");
            }
        }
        let s = call(&c, "GET", &format!("{base}/api/session"), &h, None).await;
        assert_eq!(s.json()["role"], role.as_str());
        assert_eq!(
            s.json()["permissions"]["manage_bans"],
            role >= Role::Operator
        );
        assert_eq!(s.json()["permissions"]["manage_auth"], role == Role::Admin);
    }
    // CSRF is still required (checked before the role).
    let (cookie, _, _) = session_for(&st, "op2", Role::Operator);
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &[("cookie", cookie.as_str()), jh],
        Some(r#"{"mode":"block"}"#),
    )
    .await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains("CSRF"), "{}", r.body);
    // Bearer = break-glass admin.
    let (k, v) = bearer();
    let r = call(&c, "GET", &format!("{base}/api/config"), &[(k, &v)], None).await;
    assert_eq!(r.status, 200);
    // An admin revokes a viewer's session; the viewer is signed out at once.
    let (vc, _, vid) = session_for(&st, "victim", Role::Viewer);
    let (ac, acsrf, _) = session_for(&st, "boss", Role::Admin);
    let list = call(
        &c,
        "GET",
        &format!("{base}/api/identity/sessions"),
        &[("cookie", &ac)],
        None,
    )
    .await;
    assert!(
        list.json()["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == vid)
    );
    let r = call(
        &c,
        "DELETE",
        &format!("{base}/api/identity/sessions/{vid}"),
        &[("cookie", ac.as_str()), ("x-denali-csrf", acsrf.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/stats"),
        &[("cookie", &vc)],
        None,
    )
    .await;
    assert_eq!(r.status, 401);
    assert!(
        st.audit
            .admin_actions()
            .iter()
            .any(|a| a["action"] == "auth.session_revoked")
    );
    // Sign out everywhere ends every session of that user.
    let (c1, csrf1, _) = session_for(&st, "multi", Role::Viewer);
    let (c2, _, _) = session_for(&st, "multi", Role::Viewer);
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/session/logout-everywhere"),
        &[("cookie", c1.as_str()), ("x-denali-csrf", csrf1.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["ended"], 2);
    for ck in [&c1, &c2] {
        let r = call(
            &c,
            "GET",
            &format!("{base}/api/stats"),
            &[("cookie", ck)],
            None,
        )
        .await;
        assert_eq!(r.status, 401);
    }
}

fn auth_cfg(text: &str) -> crate::auth::AuthConfig {
    #[derive(serde::Deserialize)]
    struct W {
        auth: crate::auth::AuthConfig,
    }
    toml::from_str::<W>(text).unwrap().auth
}

#[tokio::test]
async fn oidc_sign_in_through_the_admin_listener() {
    let idp = tests_oidc::Idp::start(crate::auth::jwt::testkeys::TestKey::es256("k1")).await;
    let auth = auth_cfg(&format!(
        r#"
[auth]
public_url = "{}"
[[auth.oidc]]
id = "mock"
name = "Mock SSO"
issuer = "{}"
client_id = "{}"
client_secret = "{}"
[[auth.oidc.role_map]]
group = "waf-admins"
role = "operator"
"#,
        tests_oidc::PUBLIC_URL,
        idp.base,
        tests_oidc::CLIENT_ID,
        tests_oidc::CLIENT_SECRET
    ));
    let (st, base, c) = start(Some(TOKEN), move |cfg| cfg.auth = auth).await;
    // The login screen lists the provider.
    let r = call(&c, "GET", &format!("{base}/auth/providers"), &[], None).await;
    let p = r.json()["providers"].clone();
    let mock = p
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "mock")
        .unwrap()
        .clone();
    assert_eq!(mock["name"], "Mock SSO");
    assert_eq!(mock["login_url"], "/auth/oidc/mock/login");
    assert!(
        p.as_array()
            .unwrap()
            .iter()
            .any(|x| x["id"] == "break-glass")
    );
    // Redirect to the IdP with the flow cookie.
    let r = call(
        &c,
        "GET",
        &format!("{base}/auth/oidc/mock/login?return_to=/%23reports"),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, 302, "{}", r.body);
    let loc = r.headers["location"].to_str().unwrap().to_string();
    let flow = cookie_of(&r, "denali_oidc").expect("flow cookie");
    let (code, state) = idp.authorize(&loc);
    // Callback: session cookie + a page that continues to the console.
    let cb = format!("{base}/auth/oidc/mock/callback?code={code}&state={state}");
    let r = call(&c, "GET", &cb, &[("cookie", flow.as_str())], None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("url=/#reports"), "{}", r.body);
    let sess = cookie_of(&r, "denali_session").expect("session cookie");
    let s = call(
        &c,
        "GET",
        &format!("{base}/api/session"),
        &[("cookie", sess.as_str())],
        None,
    )
    .await;
    let j = s.json();
    assert_eq!(j["authenticated"], true);
    assert_eq!(j["role"], "operator");
    assert_eq!(j["user"]["username"], "alice");
    assert_eq!(j["user"]["kind"], "oidc");
    // The operator can ban but not read the config.
    let csrf = j["csrf"].as_str().unwrap().to_string();
    let h = [
        ("cookie", sess.as_str()),
        ("x-denali-csrf", csrf.as_str()),
        ("content-type", "application/json"),
    ];
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/bans"),
        &h,
        Some(r#"{"ip":"192.0.2.99"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = call(&c, "GET", &format!("{base}/api/config"), &h, None).await;
    assert_eq!(r.status, 403);
    // Replaying the callback fails (single-use code, cleared flow) and lands on the login error.
    let r = call(&c, "GET", &cb, &[("cookie", flow.as_str())], None).await;
    assert!(r.body.contains("login_error="), "{}", r.body);
    assert!(cookie_of(&r, "denali_session").is_none());
    let acts = st.audit.admin_actions();
    let ok = acts.iter().find(|a| a["action"] == "auth.login").unwrap();
    assert_eq!(ok["detail"]["provider"], "mock");
    assert_eq!(ok["detail"]["role"], "operator");
    assert!(acts.iter().any(|a| a["action"] == "auth.login_failed"));
    // Admin actions name the signed-in user.
    assert!(
        acts.iter().any(
            |a| a["action"] == "ban" && a["actor"].as_str().unwrap().contains("alice via mock")
        )
    );
    // Unknown provider -> back to the login screen with a reason.
    let r = call(
        &c,
        "GET",
        &format!("{base}/auth/oidc/nope/login"),
        &[],
        None,
    )
    .await;
    assert_eq!(r.headers["location"], "/?login_error=unknown_provider");
}

#[tokio::test]
async fn ldap_sign_in_through_the_admin_listener() {
    let fake = tests_ldap::start(tests_ldap::Mode::Plain, None).await;
    let auth = auth_cfg(&format!(
        r#"
[auth]
max_failures_per_user = 5
[[auth.ldap]]
id = "dir"
name = "Corporate directory"
preset = "openldap"
urls = ["{}"]
base_dn = "{}"
bind_dn = "{}"
bind_password = "{}"
connect_timeout_secs = 1
timeout_secs = 1
starttls = false
[[auth.ldap.role_map]]
group = "waf-admins"
role = "admin"
[[auth.ldap.role_map]]
group = "cn=waf-viewers,ou=groups,{}"
role = "viewer"
"#,
        fake.url,
        tests_ldap::BASE,
        tests_ldap::SVC_DN,
        tests_ldap::SVC_PW,
        tests_ldap::BASE
    ));
    let (st, base, c) = start(Some(TOKEN), move |cfg| cfg.auth = auth).await;
    let jh = ("content-type", "application/json");
    let login = |u: &'static str, p: &'static str| {
        let c = c.clone();
        let base = base.clone();
        async move {
            call(
                &c,
                "POST",
                &format!("{base}/login"),
                &[jh],
                Some(&format!(
                    r#"{{"provider":"dir","username":"{u}","password":"{p}"}}"#
                )),
            )
            .await
        }
    };
    let r = login("bob", "bob-pw").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["role"], "viewer");
    let bob = cookie_of(&r, "denali_session").unwrap();
    let bcsrf = r.json()["csrf"].as_str().unwrap().to_string();
    let r = call(
        &c,
        "PUT",
        &format!("{base}/api/mode"),
        &[
            ("cookie", bob.as_str()),
            jh,
            ("x-denali-csrf", bcsrf.as_str()),
        ],
        Some(r#"{"mode":"monitor"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "viewer cannot switch the mode");
    let r = login("bob", "wrong").await;
    assert_eq!(r.status, 401);
    assert_eq!(r.json()["code"], "invalid_credentials");
    assert!(cookie_of(&r, "denali_session").is_none());
    // An admin from the directory can test the connection.
    let r = login("alice", "alice-pw").await;
    assert_eq!(r.json()["role"], "admin");
    let alice = cookie_of(&r, "denali_session").unwrap();
    let acsrf = r.json()["csrf"].as_str().unwrap().to_string();
    let t = call(
        &c,
        "POST",
        &format!("{base}/api/identity/ldap/dir/test"),
        &[
            ("cookie", alice.as_str()),
            ("x-denali-csrf", acsrf.as_str()),
        ],
        None,
    )
    .await;
    assert_eq!(t.status, 200, "{}", t.body);
    assert_eq!(t.json()["servers"][0]["ok"], true);
    let p = call(
        &c,
        "GET",
        &format!("{base}/api/identity/providers"),
        &[("cookie", alice.as_str())],
        None,
    )
    .await;
    let pj = p.json();
    let dir = pj["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "dir")
        .unwrap()
        .clone();
    assert_eq!(dir["ldap"]["bind_password_set"], true);
    assert!(
        !p.body.contains(tests_ldap::SVC_PW),
        "no secrets in the identity view"
    );
    assert_eq!(pj["role_maps"][0]["role_map"][0]["role"], "admin");
    // Every sign-in and failure is in the audit chain with the username.
    let acts = st.audit.admin_actions();
    assert!(
        acts.iter()
            .any(|a| a["action"] == "auth.login" && a["detail"]["username"] == "bob")
    );
    assert!(acts.iter().any(|a| a["action"] == "auth.login_failed"
        && a["detail"]["username"] == "bob"
        && a["detail"]["reason"] == "invalid_credentials"));
    // Logout records too and ends the session.
    let r = call(
        &c,
        "POST",
        &format!("{base}/logout"),
        &[("cookie", bob.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(
        st.audit
            .admin_actions()
            .iter()
            .any(|a| a["action"] == "auth.logout")
    );
    let r = call(
        &c,
        "GET",
        &format!("{base}/api/stats"),
        &[("cookie", bob.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 401);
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

const CLUSTER_TOKEN: &str = "wire-cluster-token-0123456789";

fn node_cfg(name: &str, peer: &str) -> Config {
    let mut cfg = Config::default();
    cfg.server.upstream = "http://127.0.0.1:1".into();
    cfg.audit.path = None;
    cfg.admin.token = Some(TOKEN.into());
    cfg.bot.challenge_secret = "wire-shared-challenge-secret-0123456789".into();
    cfg.cluster = crate::cluster::ClusterConfig {
        node_name: name.into(),
        peers: vec![peer.into()],
        token: Some(CLUSTER_TOKEN.into()),
        sync_interval_secs: 0.2,
        peer_timeout_secs: 1.0,
        request_timeout_secs: 1.0,
        ..Default::default()
    };
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_replicate_a_console_ban_over_their_admin_listeners() {
    let la = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (ua, ub) = (
        format!("http://{}", la.local_addr().unwrap()),
        format!("http://{}", lb.local_addr().unwrap()),
    );
    let a = AppState::new(node_cfg("node-a", &ub), None).unwrap();
    let b = AppState::new(node_cfg("node-b", &ua), None).unwrap();
    crate::cluster::start(&a).await.unwrap();
    crate::cluster::start(&b).await.unwrap();
    assert!(a.cluster().is_some() && b.cluster().is_some());
    tokio::spawn(serve_on(la, a.clone()));
    tokio::spawn(serve_on(lb, b.clone()));
    let c: C = Client::builder(TokioExecutor::new()).build_http();
    let (k, v) = bearer();
    let jh = ("content-type", "application/json");
    let ip: IpAddr = "203.0.113.200".parse().unwrap();
    // Console ban on A.
    let r = call(
        &c,
        "POST",
        &format!("{ua}/api/bans"),
        &[(k, v.as_str()), jh],
        Some(r#"{"ip":"203.0.113.200","secs":0,"reason":"replicate me"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    eventually("ban reaches node B", || {
        b.bans.check(&ip, now_ms()).is_some()
    })
    .await;
    assert_eq!(b.bans.check(&ip, now_ms()).unwrap().reason, "replicate me");
    // Lifted on B, gone on A.
    let r = call(
        &c,
        "DELETE",
        &format!("{ub}/api/bans/203.0.113.200"),
        &[(k, v.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    eventually("unban reaches node A", || {
        a.bans.check(&ip, now_ms()).is_none()
    })
    .await;
    // The Nodes view sees both nodes.
    let s = call(
        &c,
        "GET",
        &format!("{ua}/api/cluster"),
        &[(k, v.as_str())],
        None,
    )
    .await;
    let j = s.json();
    assert_eq!(j["enabled"], true);
    assert_eq!(j["node"], "node-a");
    assert_eq!(j["nodes"].as_array().unwrap().len(), 2, "{j}");
    assert!(
        j["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["state"] == "up"),
        "{j}"
    );
    // Cluster calls need the cluster token, not the console token.
    let r = call(
        &c,
        "GET",
        &format!("{ua}/cluster/v1/digest"),
        &[(k, v.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 401);
    let auth_h = format!("Bearer {CLUSTER_TOKEN}");
    let r = call(
        &c,
        "GET",
        &format!("{ua}/cluster/v1/digest"),
        &[("authorization", auth_h.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
}

/// Prints the default of every configuration key as JSON (input for the configuration reference in
/// docs/book/src/configuration.md). Run: `cargo test --lib config_reference_defaults -- --ignored --nocapture`.
#[test]
#[ignore]
fn config_reference_defaults() {
    let base: Config = Config::parse(
        r#"
[server]
upstream = "http://127.0.0.1:3000"
[[route]]
hosts = ["example.com"]
upstream = "http://127.0.0.1:3001"
[[rule]]
id = "x"
[[audit.sink]]
type = "webhook"
url = "https://siem.example/hook"
[[bot.path_limits]]
path = "/login"
[auth]
public_url = "https://waf.example"
[[auth.oidc]]
id = "sso"
issuer = "https://sso.example"
client_id = "denali"
[[auth.oidc.role_map]]
group = "g"
role = "viewer"
[[auth.ldap]]
id = "dir"
urls = ["ldaps://ldap.example"]
base_dn = "dc=example,dc=com"
"#,
    )
    .unwrap();
    let mut v = serde_json::to_value(&base).unwrap();
    let tls: crate::config::TlsConfig =
        toml::from_str("listen = \"0.0.0.0:8443\"\ncert = \"c.pem\"\nkey = \"k.pem\"").unwrap();
    v["tls"] = serde_json::to_value(&tls).unwrap();
    println!(
        "CONFIG-DEFAULTS-JSON {}",
        serde_json::to_string(&v).unwrap()
    );
}

/// Lab helper, not a test: serves the mock OIDC IdP and the fake LDAP directory on fixed loopback
/// ports so a real `denali run` can be pointed at them (screenshots, manual checks).
/// `DENALI_DEMO_IDP=127.0.0.1:36480 DENALI_DEMO_LDAP=127.0.0.1:36389 DENALI_DEMO_SECS=1800
///  cargo test --lib demo_identity_backends -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn demo_identity_backends() {
    let idp_addr = std::env::var("DENALI_DEMO_IDP").unwrap_or_else(|_| "127.0.0.1:36480".into());
    let ldap_addr = std::env::var("DENALI_DEMO_LDAP").unwrap_or_else(|_| "127.0.0.1:36389".into());
    let secs: u64 = std::env::var("DENALI_DEMO_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(600);
    let idp = tests_oidc::Idp::start_on(
        tokio::net::TcpListener::bind(&idp_addr).await.unwrap(),
        crate::auth::jwt::testkeys::TestKey::es256("demo"),
    )
    .await;
    let ldap = tests_ldap::start_on(
        tokio::net::TcpListener::bind(&ldap_addr).await.unwrap(),
        tests_ldap::Mode::Plain,
        None,
    )
    .await;
    println!("DEMO idp={} ldap={} for {secs} s", idp.base, ldap.url);
    tokio::time::sleep(Duration::from_secs(secs)).await;
}
