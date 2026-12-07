//! End-to-end OIDC tests against an in-process mock IdP (discovery, JWKS, token endpoint).
//! Keys are generated per run. The mock enforces client authentication, single-use codes,
//! the redirect URI and PKCE S256, so these tests also prove the relying party sends them right.

use super::jwt::testkeys::TestKey;
use super::*;
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) const CLIENT_ID: &str = "denali";
pub(crate) const CLIENT_SECRET: &str = "mock-client-secret";
pub(crate) const PUBLIC_URL: &str = "https://waf.example.com";

type Hook = Box<dyn Fn(&mut Value) + Send + Sync>;

pub(crate) struct Idp {
    pub(crate) base: String,
    published: Mutex<Vec<Arc<TestKey>>>,
    signer: Mutex<Arc<TestKey>>,
    /// Header override for the next tokens (alg confusion tests).
    raw_token: Mutex<Option<String>>,
    hook: Mutex<Hook>,
    groups: Mutex<Vec<String>>,
    codes: Mutex<HashMap<String, (String, String, String)>>, // code -> (challenge, nonce, redirect_uri)
    jwks_hits: AtomicUsize,
    discovery_issuer: Mutex<Option<String>>,
}

impl Idp {
    pub(crate) async fn start(key: TestKey) -> Arc<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self::start_on(listener, key).await
    }

    /// Serve on a given listener (fixed-port demos).
    pub(crate) async fn start_on(listener: tokio::net::TcpListener, key: TestKey) -> Arc<Self> {
        let base = format!("http://{}", listener.local_addr().unwrap());
        let key = Arc::new(key);
        let idp = Arc::new(Idp {
            base,
            published: Mutex::new(vec![key.clone()]),
            signer: Mutex::new(key),
            raw_token: Mutex::new(None),
            hook: Mutex::new(Box::new(|_| {})),
            groups: Mutex::new(vec!["waf-admins".into(), "staff".into()]),
            codes: Mutex::new(HashMap::new()),
            jwks_hits: AtomicUsize::new(0),
            discovery_issuer: Mutex::new(None),
        });
        let srv = idp.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let idp = srv.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req| {
                        let idp = idp.clone();
                        async move { Ok::<_, std::convert::Infallible>(idp.handle(req).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        idp
    }

    pub(crate) fn set_hook(&self, f: impl Fn(&mut Value) + Send + Sync + 'static) {
        *self.hook.lock() = Box::new(f);
    }

    async fn handle(&self, req: ::http::Request<Incoming>) -> ::http::Response<Full<Bytes>> {
        let path = req.uri().path().to_string();
        let json_resp = |status: u16, v: Value| {
            ::http::Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(v.to_string())))
                .unwrap()
        };
        match path.as_str() {
            "/.well-known/openid-configuration" => {
                let iss = self
                    .discovery_issuer
                    .lock()
                    .clone()
                    .unwrap_or(self.base.clone());
                json_resp(
                    200,
                    json!({
                        "issuer": iss,
                        "authorization_endpoint": format!("{}/authorize", self.base),
                        "token_endpoint": format!("{}/token", self.base),
                        "jwks_uri": format!("{}/jwks", self.base),
                        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                        "code_challenge_methods_supported": ["S256"],
                    }),
                )
            }
            "/jwks" => {
                self.jwks_hits.fetch_add(1, Ordering::SeqCst);
                let keys: Vec<Value> = self
                    .published
                    .lock()
                    .iter()
                    .map(|k| k.jwk.clone())
                    .collect();
                json_resp(200, json!({ "keys": keys }))
            }
            "/token" => {
                let auth = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let form = super::http::parse_query(&String::from_utf8_lossy(&body));
                let f = |k: &str| form.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
                let expected = format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD
                        .encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
                );
                if auth.as_deref() != Some(expected.as_str()) {
                    return json_resp(401, json!({"error": "invalid_client"}));
                }
                if f("grant_type").as_deref() != Some("authorization_code") {
                    return json_resp(400, json!({"error": "unsupported_grant_type"}));
                }
                // Single use.
                let Some((challenge, nonce, redirect)) =
                    f("code").and_then(|c| self.codes.lock().remove(&c))
                else {
                    return json_resp(400, json!({"error": "invalid_grant"}));
                };
                let verifier = f("code_verifier").unwrap_or_default();
                let s256 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(Sha256::digest(verifier.as_bytes()));
                if s256 != challenge || f("redirect_uri").as_deref() != Some(redirect.as_str()) {
                    return json_resp(400, json!({"error": "invalid_grant"}));
                }
                if let Some(raw) = self.raw_token.lock().clone() {
                    return json_resp(200, json!({"id_token": raw, "token_type": "Bearer"}));
                }
                let now = now_ms() / 1000;
                let mut claims = json!({
                    "iss": self.base, "aud": CLIENT_ID, "sub": "user-123",
                    "exp": now + 300, "iat": now, "nonce": nonce,
                    "email": "alice@example.com", "email_verified": true,
                    "preferred_username": "alice", "name": "Alice Example",
                    "groups": *self.groups.lock(),
                });
                (self.hook.lock())(&mut claims);
                let token = self.signer.lock().sign(&claims);
                json_resp(
                    200,
                    json!({"access_token": "at", "token_type": "Bearer", "id_token": token}),
                )
            }
            _ => json_resp(404, json!({"error": "not found"})),
        }
    }

    /// Play the browser + the IdP's login page: check the authorization request, issue a code.
    pub(crate) fn authorize(&self, location: &str) -> (String, String) {
        let (endpoint, q) = location.split_once('?').unwrap();
        assert_eq!(endpoint, format!("{}/authorize", self.base));
        let q = super::http::parse_query(q);
        let p = |k: &str| {
            q.iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        assert_eq!(p("response_type"), "code");
        assert_eq!(p("client_id"), CLIENT_ID);
        assert_eq!(p("code_challenge_method"), "S256");
        assert_eq!(
            p("redirect_uri"),
            format!("{PUBLIC_URL}/auth/oidc/mock/callback")
        );
        assert!(p("scope").split(' ').any(|s| s == "openid"));
        assert!(p("state").len() >= 32 && p("nonce").len() >= 32);
        let code = random_token(16);
        self.codes.lock().insert(
            code.clone(),
            (p("code_challenge"), p("nonce"), p("redirect_uri")),
        );
        (code, p("state"))
    }
}

fn config(idp: &Idp, extra: &str) -> AuthConfig {
    let toml_text = format!(
        r#"
[auth]
public_url = "{PUBLIC_URL}"
[[auth.oidc]]
id = "mock"
issuer = "{}"
client_id = "{CLIENT_ID}"
client_secret = "{CLIENT_SECRET}"
{extra}
[[auth.oidc.role_map]]
group = "waf-admins"
role = "admin"
[[auth.oidc.role_map]]
group = "waf-ops"
role = "operator"
"#,
        idp.base
    );
    #[derive(serde::Deserialize)]
    struct W {
        auth: AuthConfig,
    }
    toml::from_str::<W>(&toml_text).unwrap().auth
}

fn meta() -> RequestMeta {
    RequestMeta {
        ip: "203.0.113.5".parse().unwrap(),
        user_agent: Some("Mozilla/5.0 test".into()),
        secure: true,
    }
}

fn cookie_value(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap().to_string()
}

async fn setup(key: TestKey, extra: &str) -> (Arc<Idp>, Arc<AuthService>) {
    let idp = Idp::start(key).await;
    let svc = AuthService::new(&config(&idp, extra), None).unwrap();
    (idp, svc)
}

async fn sign_in(svc: &AuthService, idp: &Idp) -> LoginOutcome {
    let r = login_redirect(svc, "mock", Some("/events?q=1"), &meta())
        .await
        .unwrap();
    assert!(r.set_cookie.starts_with("denali_oidc=") && r.set_cookie.contains("SameSite=Lax"));
    let (code, state) = idp.authorize(&r.location);
    callback(
        svc,
        "mock",
        &format!("code={code}&state={state}"),
        Some(&cookie_value(&r.set_cookie)),
        &meta(),
    )
    .await
}

fn err_of(o: &LoginOutcome) -> &AuthError {
    o.result.as_ref().unwrap_err()
}

#[tokio::test]
async fn full_flow_each_algorithm() {
    for key in [
        TestKey::ed25519("k1"),
        TestKey::es256("k1"),
        TestKey::rs256("k1"),
    ] {
        let alg = key.alg;
        let (idp, svc) = setup(key, "").await;
        let out = sign_in(&svc, &idp).await;
        let s = out.result.as_ref().unwrap_or_else(|e| panic!("{alg}: {e}"));
        assert_eq!(s.role, Role::Admin, "{alg}");
        assert_eq!(s.identity.subject, "oidc:mock:user-123");
        assert_eq!(s.identity.username, "alice");
        assert_eq!(s.identity.email.as_deref(), Some("alice@example.com"));
        assert_eq!(out.redirect_to, "/events?q=1");
        // Flow cookie cleared, session cookie set; the session is usable.
        assert!(out.set_cookies[0].starts_with("denali_oidc=;"));
        let session_cookie = cookie_value(&out.set_cookies[1]);
        assert!(session_cookie.starts_with("denali_session="));
        let got = session_from_cookie(&svc, Some(&session_cookie)).unwrap();
        assert_eq!(got.id, s.id);
        // Audit event.
        assert_eq!(out.audit.kind, AuthEventKind::LoginSuccess);
        assert_eq!(out.audit.provider, "mock");
        assert_eq!(out.audit.role, Some(Role::Admin));
        assert_eq!(out.audit.username.as_deref(), Some("alice"));
        assert_eq!(out.audit.ip, meta().ip);
        let (_, action, details) = out.audit.audit_parts();
        assert_eq!(action, "auth.login");
        let text = details.to_string();
        assert!(!text.contains(CLIENT_SECRET) && !text.contains(&session_cookie[15..]));
    }
}

#[tokio::test]
async fn role_mapping_and_default_role() {
    let (idp, svc) = setup(TestKey::ed25519("k"), "").await;
    *idp.groups.lock() = vec!["staff".into(), "waf-ops".into()];
    assert_eq!(
        sign_in(&svc, &idp).await.result.unwrap().role,
        Role::Operator
    );
    *idp.groups.lock() = vec!["waf-ops".into(), "waf-admins".into()];
    assert_eq!(sign_in(&svc, &idp).await.result.unwrap().role, Role::Admin);
    *idp.groups.lock() = vec!["staff".into()];
    let out = sign_in(&svc, &idp).await;
    assert_eq!(err_of(&out), &AuthError::NoRole);
    assert_eq!(out.audit.kind, AuthEventKind::LoginFailure);
    assert_eq!(out.audit.reason, Some("no_role"));
    assert_eq!(out.audit.username.as_deref(), Some("alice"));
    assert_eq!(out.set_cookies.len(), 1, "only the flow cookie is cleared");
    // With a default role, unmapped users get it.
    let (idp, svc) = setup(TestKey::ed25519("k"), r#"default_role = "viewer""#).await;
    *idp.groups.lock() = vec![];
    assert_eq!(sign_in(&svc, &idp).await.result.unwrap().role, Role::Viewer);
}

#[tokio::test]
async fn nested_groups_claim() {
    let (idp, svc) = setup(
        TestKey::es256("k"),
        r#"groups_claim = "realm_access.roles""#,
    )
    .await;
    idp.set_hook(|c| {
        c["groups"] = json!([]);
        c["realm_access"] = json!({"roles": ["waf-ops"]});
    });
    assert_eq!(
        sign_in(&svc, &idp).await.result.unwrap().role,
        Role::Operator
    );
}

#[tokio::test]
async fn rejects_bad_claims() {
    let (idp, svc) = setup(TestKey::ed25519("k"), "").await;
    let now = (now_ms() / 1000) as i64;
    let iss = idp.base.clone();
    let cases: Vec<(&str, Hook)> = vec![
        ("nonce", Box::new(|c| c["nonce"] = json!("attacker-nonce"))),
        (
            "no nonce",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("nonce");
            }),
        ),
        ("aud", Box::new(|c| c["aud"] = json!("other-client"))),
        (
            "multi aud no azp",
            Box::new(|c| c["aud"] = json!([CLIENT_ID, "other"])),
        ),
        ("azp other", Box::new(|c| c["azp"] = json!("other"))),
        (
            "iss",
            Box::new(|c| c["iss"] = json!("https://evil.example")),
        ),
        (
            "iss slash",
            Box::new(move |c| c["iss"] = json!(format!("{iss}/"))),
        ),
        ("expired", Box::new(move |c| c["exp"] = json!(now - 120))),
        (
            "no exp",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("exp");
            }),
        ),
        ("nbf future", Box::new(move |c| c["nbf"] = json!(now + 600))),
        ("iat future", Box::new(move |c| c["iat"] = json!(now + 600))),
        (
            "no sub",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("sub");
            }),
        ),
    ];
    for (name, hook) in cases {
        idp.set_hook(hook);
        let out = sign_in(&svc, &idp).await;
        assert!(
            matches!(err_of(&out), AuthError::TokenInvalid(_)),
            "{name}: {:?}",
            out.result
        );
        assert_eq!(out.audit.reason, Some("token_invalid"), "{name}");
    }
    // Inside the 60 s leeway is fine; several audiences with the right azp are fine.
    idp.set_hook(move |c| {
        c["exp"] = json!(now - 30);
        c["aud"] = json!([CLIENT_ID, "other"]);
        c["azp"] = json!(CLIENT_ID);
    });
    assert!(sign_in(&svc, &idp).await.result.is_ok());
}

#[tokio::test]
async fn rejects_forged_and_confused_tokens() {
    let (idp, svc) = setup(TestKey::es256("good"), "").await;
    let b = |v: &Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
    let now = now_ms() / 1000;
    let claims = json!({"iss": idp.base, "aud": CLIENT_ID, "sub": "x", "exp": now + 300, "iat": now, "nonce": "n"});
    for raw in [
        format!("{}.{}.", b(&json!({"alg": "none"})), b(&claims)),
        format!(
            "{}.{}.c2ln",
            b(&json!({"alg": "HS256", "kid": "good"})),
            b(&claims)
        ),
    ] {
        *idp.raw_token.lock() = Some(raw);
        let out = sign_in(&svc, &idp).await;
        assert!(
            matches!(err_of(&out), AuthError::TokenInvalid(_)),
            "{:?}",
            out.result
        );
    }
    *idp.raw_token.lock() = None;
    // Signed by a key the IdP never published (same kid): bad signature.
    *idp.signer.lock() = Arc::new(TestKey::es256("good"));
    let out = sign_in(&svc, &idp).await;
    assert!(matches!(err_of(&out), AuthError::TokenInvalid(m) if m.contains("signature")));
    // An unpublished kid: one refetch, then refused.
    *idp.signer.lock() = Arc::new(TestKey::es256("rogue"));
    let out = sign_in(&svc, &idp).await;
    assert!(matches!(err_of(&out), AuthError::TokenInvalid(m) if m.contains("no matching")));
}

#[tokio::test]
async fn jwks_rotation_and_refetch_rate_limit() {
    let (idp, svc) = setup(TestKey::ed25519("old"), "").await;
    assert!(sign_in(&svc, &idp).await.result.is_ok());
    assert_eq!(idp.jwks_hits.load(Ordering::SeqCst), 1);
    // Cached: no new fetch.
    assert!(sign_in(&svc, &idp).await.result.is_ok());
    assert_eq!(idp.jwks_hits.load(Ordering::SeqCst), 1);
    // Rotate: publish a new key and sign with it.
    let new = Arc::new(TestKey::ed25519("new"));
    idp.published.lock().push(new.clone());
    *idp.signer.lock() = new;
    // Within the 30 s refetch guard the new kid is not fetched yet...
    let out = sign_in(&svc, &idp).await;
    assert!(matches!(err_of(&out), AuthError::TokenInvalid(_)));
    assert_eq!(idp.jwks_hits.load(Ordering::SeqCst), 1);
    // ...after it, one refetch picks the new key up.
    svc.oidc_provider("mock")
        .jwks_min_refresh
        .store(0, Ordering::Relaxed);
    assert!(sign_in(&svc, &idp).await.result.is_ok());
    assert_eq!(idp.jwks_hits.load(Ordering::SeqCst), 2);
    assert!(sign_in(&svc, &idp).await.result.is_ok());
    assert_eq!(idp.jwks_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn state_cookie_and_pkce_binding() {
    let (idp, svc) = setup(TestKey::ed25519("k"), "").await;
    let r1 = login_redirect(&svc, "mock", None, &meta()).await.unwrap();
    let r2 = login_redirect(&svc, "mock", None, &meta()).await.unwrap();
    let (code1, state1) = idp.authorize(&r1.location);
    let (_code2, state2) = idp.authorize(&r2.location);
    let c1 = cookie_value(&r1.set_cookie);
    let c2 = cookie_value(&r2.set_cookie);
    let cb = |q: String, c: Option<String>| {
        let svc = svc.clone();
        async move { callback(&svc, "mock", &q, c.as_deref(), &meta()).await }
    };
    // No cookie (login CSRF / started in another browser).
    let out = cb(format!("code={code1}&state={state1}"), None).await;
    assert_eq!(err_of(&out), &AuthError::StateMismatch);
    // Cookie of another flow.
    let out = cb(format!("code={code1}&state={state1}"), Some(c2.clone())).await;
    assert_eq!(err_of(&out), &AuthError::StateMismatch);
    // Tampered cookie.
    let out = cb(
        format!("code={code1}&state={state1}"),
        Some(format!("{c1}x")),
    )
    .await;
    assert_eq!(err_of(&out), &AuthError::StateMismatch);
    // Code injection: flow 1's code with flow 2's state and cookie. State matches, but the
    // PKCE verifier is flow 2's, so the IdP refuses the code.
    let out = cb(format!("code={code1}&state={state2}"), Some(c2.clone())).await;
    assert!(
        matches!(err_of(&out), AuthError::IdpError(e) if e == "invalid_grant"),
        "{:?}",
        out.result
    );
    // The genuine pairing works (code1 was consumed by the injection attempt; get a fresh one).
    let r3 = login_redirect(&svc, "mock", None, &meta()).await.unwrap();
    let (code3, state3) = idp.authorize(&r3.location);
    let c3 = cookie_value(&r3.set_cookie);
    assert!(
        cb(format!("code={code3}&state={state3}"), Some(c3.clone()))
            .await
            .result
            .is_ok()
    );
    // Replaying the same callback: the IdP refuses the used code.
    let out = cb(format!("code={code3}&state={state3}"), Some(c3)).await;
    assert!(matches!(err_of(&out), AuthError::IdpError(_)));
    // IdP-reported errors.
    let out = cb("error=access_denied&state=x".into(), Some(c1)).await;
    assert_eq!(err_of(&out), &AuthError::IdpError("access_denied".into()));
    // Unknown provider.
    let out = callback(&svc, "nope", "code=a&state=b", None, &meta()).await;
    assert_eq!(err_of(&out), &AuthError::UnknownProvider);
    assert!(matches!(
        login_redirect(&svc, "nope", None, &meta()).await,
        Err(AuthError::UnknownProvider)
    ));
}

#[tokio::test]
async fn open_redirect_is_neutralised() {
    let (idp, svc) = setup(TestKey::ed25519("k"), "").await;
    let r = login_redirect(&svc, "mock", Some("https://evil.example/"), &meta())
        .await
        .unwrap();
    let (code, state) = idp.authorize(&r.location);
    let out = callback(
        &svc,
        "mock",
        &format!("code={code}&state={state}"),
        Some(&cookie_value(&r.set_cookie)),
        &meta(),
    )
    .await;
    assert_eq!(out.redirect_to, "/");
}

#[tokio::test]
async fn email_domain_restriction() {
    let (idp, svc) = setup(
        TestKey::ed25519("k"),
        r#"allowed_email_domains = ["example.com"]"#,
    )
    .await;
    assert!(sign_in(&svc, &idp).await.result.is_ok());
    idp.set_hook(|c| c["email"] = json!("alice@evil.example"));
    let out = sign_in(&svc, &idp).await;
    assert_eq!(err_of(&out), &AuthError::EmailNotAllowed);
    assert_eq!(out.audit.reason, Some("email_not_allowed"));
    // Unverified email is not trusted, even in the right domain.
    idp.set_hook(|c| c["email_verified"] = json!(false));
    assert_eq!(
        err_of(&sign_in(&svc, &idp).await),
        &AuthError::EmailNotAllowed
    );
    // Lookalike domain.
    idp.set_hook(|c| c["email"] = json!("alice@example.com.evil.example"));
    assert_eq!(
        err_of(&sign_in(&svc, &idp).await),
        &AuthError::EmailNotAllowed
    );
    idp.set_hook(|c| {
        c.as_object_mut().unwrap().remove("email");
    });
    assert_eq!(
        err_of(&sign_in(&svc, &idp).await),
        &AuthError::EmailNotAllowed
    );
}

#[tokio::test]
async fn discovery_issuer_mismatch_is_refused() {
    let (idp, svc) = setup(TestKey::ed25519("k"), "").await;
    *idp.discovery_issuer.lock() = Some("https://evil.example".into());
    let r = login_redirect(&svc, "mock", None, &meta()).await;
    assert!(matches!(r, Err(AuthError::ProviderUnavailable(m)) if m.contains("issuer mismatch")));
}

#[tokio::test]
async fn unreachable_idp() {
    // A port nothing listens on.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    let toml_text = format!(
        r#"[auth]
public_url = "{PUBLIC_URL}"
[[auth.oidc]]
id = "down"
issuer = "http://{addr}"
client_id = "c"
timeout_secs = 2
default_role = "viewer""#
    );
    #[derive(serde::Deserialize)]
    struct W {
        auth: AuthConfig,
    }
    let cfg = toml::from_str::<W>(&toml_text).unwrap().auth;
    let svc = AuthService::new(&cfg, None).unwrap();
    let r = login_redirect(&svc, "down", None, &meta()).await;
    assert!(matches!(r, Err(AuthError::ProviderUnavailable(_))), "{r:?}");
}
