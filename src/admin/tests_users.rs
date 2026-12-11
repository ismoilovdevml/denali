//! Local console users through the real admin listener: created by an admin, signing in with a
//! username and password next to the break-glass token, their own password change, and what
//! disabling or deleting them does to sessions and tokens.

use super::tests::{TOKEN, bearer, call, start};

const JH: (&str, &str) = ("content-type", "application/json");
const PW: &str = "a long enough secret";

fn cookie_of(r: &super::tests::R) -> String {
    r.headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn local_users_sign_in_change_passwords_and_lose_access() {
    let (st, base, c) = start(Some(TOKEN), |_| {}).await;
    let (k, v) = bearer();
    let ah = [(k, v.as_str()), JH];
    let url = |p: &str| format!("{base}{p}");
    // Only the break-glass token until a local user exists.
    let p = call(&c, "GET", &url("/auth/providers"), &[], None)
        .await
        .json();
    assert!(!p["providers"].to_string().contains("\"local\""), "{p}");
    // Weak passwords are refused.
    let r = call(
        &c,
        "POST",
        &url("/api/identity/users"),
        &ah,
        Some(r#"{"username":"ali","password":"short","role":"operator"}"#),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.body);
    let r = call(
        &c,
        "POST",
        &url("/api/identity/users"),
        &ah,
        Some(&format!(
            r#"{{"username":"Ali","password":"{PW}","role":"operator","hosts":["pay.example.com"],"display_name":"Ali V"}}"#
        )),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert!(!r.body.contains("pbkdf2"), "no hash in answers");
    assert_eq!(
        call(
            &c,
            "POST",
            &url("/api/identity/users"),
            &ah,
            Some(&format!(r#"{{"username":"ali","password":"{PW}"}}"#))
        )
        .await
        .status,
        409
    );
    // The login screen now offers a username and password form.
    let p = call(&c, "GET", &url("/auth/providers"), &[], None)
        .await
        .json();
    assert!(p["providers"].to_string().contains("\"local\""), "{p}");
    // Sign in.
    let login = |user: &str, pw: &str| {
        let body = format!(r#"{{"provider":"local","username":"{user}","password":"{pw}"}}"#);
        let (c, u) = (c.clone(), url("/login"));
        async move { call(&c, "POST", &u, &[JH], Some(&body)).await }
    };
    assert_eq!(login("ali", "wrong password!!").await.status, 401);
    assert_eq!(login("nobody", PW).await.status, 401);
    let r = login("ALI", PW).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let cookie = cookie_of(&r);
    let s = call(
        &c,
        "GET",
        &url("/api/session"),
        &[("cookie", cookie.as_str())],
        None,
    )
    .await
    .json();
    assert_eq!(s["role"], "operator");
    assert_eq!(s["hosts"], serde_json::json!(["pay.example.com"]));
    assert_eq!(s["user"]["provider"], "local");
    let csrf = s["csrf"].as_str().unwrap().to_string();
    let sh = [
        ("cookie", cookie.as_str()),
        ("x-denali-csrf", csrf.as_str()),
        JH,
    ];
    // Own password change: the current one is required; the old one stops working.
    let r = call(
        &c,
        "POST",
        &url("/api/session/password"),
        &sh,
        Some(r#"{"current":"not it at all","new":"another long secret"}"#),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = call(
        &c,
        "POST",
        &url("/api/session/password"),
        &sh,
        Some(&format!(
            r#"{{"current":"{PW}","new":"another long secret"}}"#
        )),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(login("ali", PW).await.status, 401);
    assert_eq!(login("ali", "another long secret").await.status, 200);
    // The session that changed it stays.
    let s = call(
        &c,
        "GET",
        &url("/api/session"),
        &[("cookie", cookie.as_str())],
        None,
    )
    .await
    .json();
    assert_eq!(s["authenticated"], true);
    // A token of the user, then the admin disables the user: session and token stop.
    let r = call(
        &c,
        "POST",
        &url("/api/tokens"),
        &sh,
        Some(r#"{"name":"ci","role":"viewer"}"#),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let tok = format!("Bearer {}", r.json()["token"].as_str().unwrap());
    let r = call(
        &c,
        "GET",
        &url("/api/events"),
        &[("authorization", tok.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let r = call(
        &c,
        "PUT",
        &url("/api/identity/users/ali"),
        &ah,
        Some(r#"{"disabled":true}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let s = call(
        &c,
        "GET",
        &url("/api/session"),
        &[("cookie", cookie.as_str())],
        None,
    )
    .await
    .json();
    assert_eq!(s["authenticated"], false, "the session ended");
    let r = call(
        &c,
        "GET",
        &url("/api/events"),
        &[("authorization", tok.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 401, "the token stopped");
    assert_eq!(login("ali", "another long secret").await.status, 401);
    // Delete: gone from the list; with no enabled user the form disappears again.
    let r = call(&c, "DELETE", &url("/api/identity/users/ali"), &ah, None).await;
    assert_eq!(r.status, 200);
    assert!(st.auth.users.list().is_empty());
    let p = call(&c, "GET", &url("/auth/providers"), &[], None)
        .await
        .json();
    assert!(!p["providers"].to_string().contains("\"local\""));
    // Only admins manage users.
    let r = call(&c, "GET", &url("/api/identity/users"), &sh, None).await;
    assert_eq!(r.status, 401, "{}", r.body);
}

#[tokio::test]
async fn a_first_local_user_ends_open_mode() {
    // No token, no SSO: the console is open on loopback until someone creates a user.
    let (st, base, c) = start(None, |_| {}).await;
    assert!(!st.auth.has_providers());
    let s = call(
        &c,
        "GET",
        &format!("{base}/api/session"),
        &[("host", "127.0.0.1")],
        None,
    )
    .await
    .json();
    let csrf = s["csrf"].as_str().unwrap().to_string();
    let r = call(
        &c,
        "POST",
        &format!("{base}/api/identity/users"),
        &[("host", "127.0.0.1"), ("x-denali-csrf", csrf.as_str()), JH],
        Some(&format!(
            r#"{{"username":"admin","password":"{PW}","role":"admin"}}"#
        )),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert!(st.auth.has_providers(), "sign-in is required now");
    let s = call(
        &c,
        "GET",
        &format!("{base}/api/session"),
        &[("host", "127.0.0.1")],
        None,
    )
    .await
    .json();
    assert_eq!(s["authenticated"], false);
}
