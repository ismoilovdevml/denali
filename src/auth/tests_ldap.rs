//! LDAP sign-in against an in-process fake directory server (`ldap3_proto` codec), over plain
//! LDAP on loopback, LDAPS and StartTLS with an in-test CA. Covers service-account search,
//! user bind, memberOf / AD in-chain / group-search lookups, failover and timeouts, filter
//! injection, the empty-password trap and role mapping.

use super::*;
use futures_util::{SinkExt, StreamExt};
use ldap3_proto::LdapCodec;
use ldap3_proto::proto::{LdapExtendedResponse, LdapOp, LdapResult as ProtoResult};
use ldap3_proto::simple::*;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_util::codec::Framed;

pub(crate) const BASE: &str = "dc=example,dc=com";
pub(crate) const SVC_DN: &str = "cn=svc,ou=svc,dc=example,dc=com";
pub(crate) const SVC_PW: &str = "svc-pw";
const STARTTLS_OID: &str = "1.3.6.1.4.1.1466.20037";

#[derive(Clone)]
struct Entry {
    dn: String,
    attrs: Vec<(&'static str, Vec<String>)>,
    password: Option<&'static str>,
}

impl Entry {
    fn get(&self, a: &str) -> Vec<String> {
        if a.eq_ignore_ascii_case("dn") || a.eq_ignore_ascii_case("distinguishedName") {
            return vec![self.dn.clone()];
        }
        self.attrs
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(a))
            .flat_map(|(_, v)| v.clone())
            .collect()
    }
}

fn person(uid: &str, groups: &[&str], pw: &'static str) -> Entry {
    Entry {
        dn: format!("uid={uid},ou=people,{BASE}"),
        attrs: vec![
            ("objectClass", vec!["inetOrgPerson".into(), "person".into()]),
            ("uid", vec![uid.into()]),
            ("cn", vec![format!("{uid} Example")]),
            ("mail", vec![format!("{uid}@example.com")]),
            (
                "memberOf",
                groups
                    .iter()
                    .map(|g| format!("cn={g},ou=groups,{BASE}"))
                    .collect(),
            ),
        ],
        password: Some(pw),
    }
}

fn group(cn: &str, members: &[String]) -> Entry {
    Entry {
        dn: format!("cn={cn},ou=groups,{BASE}"),
        attrs: vec![
            ("objectClass", vec!["groupOfNames".into()]),
            ("cn", vec![cn.into()]),
            ("member", members.to_vec()),
        ],
        password: None,
    }
}

fn directory() -> Vec<Entry> {
    let dn = |u: &str| format!("uid={u},ou=people,{BASE}");
    vec![
        Entry {
            dn: SVC_DN.into(),
            attrs: vec![("cn", vec!["svc".into()])],
            password: Some(SVC_PW),
        },
        person("alice", &["waf-admins"], "alice-pw"),
        person("bob", &["waf-viewers"], "bob-pw"),
        person("carol", &[], "carol-pw"),
        person("dup", &[], "dup-pw"),
        Entry {
            dn: format!("uid=dup,ou=other,{BASE}"),
            ..person("dup", &[], "dup-pw")
        },
        group("waf-admins", &[dn("alice")]),
        group("waf-viewers", &[dn("bob")]),
        // bob is in waf-ops only through a nested group.
        group("nested-team", &[dn("bob")]),
        group("waf-ops", &[format!("cn=nested-team,ou=groups,{BASE}")]),
    ]
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mode {
    Plain,
    Ldaps,
    StartTls,
    /// Accept TCP, never answer.
    Silent,
}

pub(crate) struct Fake {
    pub(crate) url: String,
    binds: Mutex<Vec<(String, bool)>>, // (dn, had password)
    searches: AtomicUsize,
    filters: Mutex<Vec<String>>,
}

pub(crate) struct Pki {
    ca_pem: String,
    acceptor: tokio_rustls::TlsAcceptor,
}

fn pki() -> Pki {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &ca)
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], key)
        .unwrap();
    Pki {
        ca_pem: ca.pem(),
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
    }
}

pub(crate) async fn start(mode: Mode, pki: Option<&Pki>) -> Arc<Fake> {
    start_on(TcpListener::bind("127.0.0.1:0").await.unwrap(), mode, pki).await
}

/// Serve the fake directory on a given listener (fixed-port demos).
pub(crate) async fn start_on(l: TcpListener, mode: Mode, pki: Option<&Pki>) -> Arc<Fake> {
    let addr = l.local_addr().unwrap();
    let scheme = if mode == Mode::Ldaps { "ldaps" } else { "ldap" };
    let fake = Arc::new(Fake {
        url: format!("{scheme}://{addr}"),
        binds: Mutex::new(vec![]),
        searches: AtomicUsize::new(0),
        filters: Mutex::new(vec![]),
    });
    let f = fake.clone();
    let acceptor = pki.map(|p| p.acceptor.clone());
    tokio::spawn(async move {
        let mut parked = vec![];
        loop {
            let Ok((tcp, _)) = l.accept().await else {
                return;
            };
            let f = f.clone();
            match mode {
                Mode::Silent => parked.push(tcp),
                Mode::Plain => {
                    tokio::spawn(async move {
                        serve(Framed::new(tcp, LdapCodec::default()), &f, false).await;
                    });
                }
                Mode::Ldaps => {
                    let acc = acceptor.clone().unwrap();
                    tokio::spawn(async move {
                        if let Ok(tls) = acc.accept(tcp).await {
                            serve(Framed::new(tls, LdapCodec::default()), &f, false).await;
                        }
                    });
                }
                Mode::StartTls => {
                    let acc = acceptor.clone().unwrap();
                    tokio::spawn(async move {
                        let framed = Framed::new(tcp, LdapCodec::default());
                        if let Some(framed) = serve(framed, &f, true).await {
                            let tcp = framed.into_inner();
                            if let Ok(tls) = acc.accept(tcp).await {
                                serve(Framed::new(tls, LdapCodec::default()), &f, false).await;
                            }
                        }
                    });
                }
            }
        }
    });
    fake
}

/// Serve one connection. With `want_starttls`, the first request must be StartTLS; the framed
/// stream is handed back for the TLS upgrade. Plain requests before StartTLS are refused.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut framed: Framed<S, LdapCodec>,
    fake: &Fake,
    want_starttls: bool,
) -> Option<Framed<S, LdapCodec>> {
    let dir = directory();
    let mut bound: Option<String> = None;
    while let Some(Ok(msg)) = framed.next().await {
        if let LdapOp::ExtendedRequest(ref ext) = msg.op
            && ext.name == STARTTLS_OID
        {
            let resp = LdapMsg {
                msgid: msg.msgid,
                op: LdapOp::ExtendedResponse(LdapExtendedResponse {
                    res: ProtoResult {
                        code: LdapResultCode::Success,
                        matcheddn: String::new(),
                        message: String::new(),
                        referral: vec![],
                    },
                    name: Some(STARTTLS_OID.into()),
                    value: None,
                }),
                ctrl: vec![],
            };
            framed.send(resp).await.ok()?;
            return want_starttls.then_some(framed);
        }
        if want_starttls {
            // Confidentiality required before anything else.
            return None;
        }
        let Ok(op) = ServerOps::try_from(msg) else {
            return None;
        };
        let replies = match op {
            ServerOps::SimpleBind(b) => {
                fake.binds.lock().push((b.dn.clone(), !b.pw.is_empty()));
                if b.pw.is_empty() {
                    // Like real servers: DN + empty password = unauthenticated bind, "success".
                    bound = None;
                    vec![b.gen_success()]
                } else if dir
                    .iter()
                    .any(|e| e.dn.eq_ignore_ascii_case(&b.dn) && e.password == Some(b.pw.as_str()))
                {
                    bound = Some(b.dn.clone());
                    vec![b.gen_success()]
                } else {
                    vec![b.gen_invalid_cred()]
                }
            }
            ServerOps::Search(s) => {
                fake.searches.fetch_add(1, Ordering::SeqCst);
                fake.filters.lock().push(format!("{:?}", s.filter));
                if bound
                    .as_deref()
                    .is_none_or(|d| !d.eq_ignore_ascii_case(SVC_DN))
                {
                    vec![s.gen_error(LdapResultCode::InsufficentAccessRights, "bind first".into())]
                } else {
                    let base = s.base.to_ascii_lowercase();
                    let mut out: Vec<LdapMsg> = dir
                        .iter()
                        .filter(|e| e.dn.to_ascii_lowercase().ends_with(&base))
                        .filter(|e| eval(&s.filter, e, &dir))
                        .map(|e| {
                            s.gen_result_entry(LdapSearchResultEntry {
                                dn: e.dn.clone(),
                                attributes: s
                                    .attrs
                                    .iter()
                                    .map(|a| LdapPartialAttribute {
                                        atype: a.clone(),
                                        vals: e
                                            .get(a)
                                            .into_iter()
                                            .map(|v| v.into_bytes())
                                            .collect(),
                                    })
                                    .filter(|a| !a.vals.is_empty())
                                    .collect(),
                            })
                        })
                        .collect();
                    out.push(s.gen_success());
                    out
                }
            }
            ServerOps::Unbind(_) => return None,
            ServerOps::Whoami(w) => vec![w.gen_success("")],
            ServerOps::Compare(c) => vec![c.gen_compare_false()],
            ServerOps::Abandon { .. } => continue,
        };
        for r in replies {
            framed.send(r).await.ok()?;
        }
    }
    None
}

/// Is `dn` (transitively) a member of `group`?
fn member_in_chain(group: &Entry, dn: &str, dir: &[Entry], depth: u8) -> bool {
    if depth > 8 {
        return false;
    }
    group.get("member").iter().any(|m| {
        m.eq_ignore_ascii_case(dn)
            || dir
                .iter()
                .find(|g| g.dn.eq_ignore_ascii_case(m))
                .is_some_and(|g| member_in_chain(g, dn, dir, depth + 1))
    })
}

fn eval(f: &LdapFilter, e: &Entry, dir: &[Entry]) -> bool {
    match f {
        LdapFilter::And(v) => v.iter().all(|x| eval(x, e, dir)),
        LdapFilter::Or(v) => v.iter().any(|x| eval(x, e, dir)),
        LdapFilter::Not(x) => !eval(x, e, dir),
        LdapFilter::Equality(a, v) => e.get(a).iter().any(|x| x.eq_ignore_ascii_case(v)),
        LdapFilter::Present(a) => a.eq_ignore_ascii_case("objectClass") || !e.get(a).is_empty(),
        LdapFilter::Extensible(m) => {
            m.matching_rule.as_deref() == Some(super::ldap::AD_IN_CHAIN)
                && m.type_
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("member"))
                && member_in_chain(e, &m.match_value, dir, 0)
        }
        _ => false,
    }
}

fn svc_with(urls: &[&str], extra: &str, ca_file: Option<&str>) -> Arc<AuthService> {
    let urls = urls
        .iter()
        .map(|u| format!("{u:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let ca = ca_file
        .map(|p| format!("ca_file = {p:?}"))
        .unwrap_or_default();
    // Plain LDAP is only accepted to loopback; the TLS tests pass a CA file.
    let starttls = ca_file.is_some();
    let text = format!(
        r#"
[auth]
max_failures_per_user = 3
[[auth.ldap]]
id = "dir"
preset = "openldap"
urls = [{urls}]
base_dn = "{BASE}"
bind_dn = "{SVC_DN}"
bind_password = "{SVC_PW}"
connect_timeout_secs = 1
timeout_secs = 1
starttls = {starttls}
{ca}
{extra}
[[auth.ldap.role_map]]
group = "waf-admins"
role = "admin"
[[auth.ldap.role_map]]
group = "waf-ops"
role = "operator"
[[auth.ldap.role_map]]
group = "cn=waf-viewers,ou=groups,{BASE}"
role = "viewer"
"#
    );
    #[derive(serde::Deserialize)]
    struct W {
        auth: AuthConfig,
    }
    let cfg = toml::from_str::<W>(&text).unwrap().auth;
    let mut s = AuthService::new(&cfg, None).unwrap();
    s.set_failure_floor(std::time::Duration::from_millis(1));
    s
}

fn meta() -> RequestMeta {
    RequestMeta {
        ip: "198.51.100.20".parse().unwrap(),
        user_agent: None,
        secure: false,
    }
}

async fn login(svc: &AuthService, user: &str, pw: &str) -> LoginOutcome {
    password_login(svc, "dir", user, pw, &meta()).await
}

#[tokio::test]
async fn member_of_login_roles_and_events() {
    let fake = start(Mode::Plain, None).await;
    let svc = svc_with(&[&fake.url], "", None);
    let out = login(&svc, "alice", "alice-pw").await;
    let s = out.result.as_ref().unwrap();
    assert_eq!(s.role, Role::Admin);
    assert_eq!(
        s.identity.subject,
        format!("ldap:dir:uid=alice,ou=people,{BASE}")
    );
    assert_eq!(s.identity.username, "alice");
    assert_eq!(s.identity.email.as_deref(), Some("alice@example.com"));
    assert_eq!(s.identity.display_name.as_deref(), Some("alice Example"));
    assert_eq!(out.audit.kind, AuthEventKind::LoginSuccess);
    assert_eq!(out.audit.provider_kind, Some(ProviderKind::Ldap));
    assert_eq!(out.audit.role, Some(Role::Admin));
    // Service bind, user bind, service re-bind for groups.
    let binds = fake.binds.lock().clone();
    assert_eq!(binds[0].0, SVC_DN);
    assert!(
        binds
            .iter()
            .any(|(d, _)| d == &format!("uid=alice,ou=people,{BASE}"))
    );
    // Full-DN role map entry.
    assert_eq!(
        login(&svc, "bob", "bob-pw").await.result.unwrap().role,
        Role::Viewer
    );
    // No group -> no role.
    let out = login(&svc, "carol", "carol-pw").await;
    assert_eq!(out.result.unwrap_err(), AuthError::NoRole);
    assert_eq!(out.audit.reason, Some("no_role"));
}

#[tokio::test]
async fn wrong_password_unknown_user_and_ambiguity_look_the_same() {
    let fake = start(Mode::Plain, None).await;
    let svc = svc_with(&[&fake.url], "", None);
    for (u, p) in [("alice", "nope"), ("mallory", "x"), ("dup", "dup-pw")] {
        let out = login(&svc, u, p).await;
        assert_eq!(
            out.result.unwrap_err(),
            AuthError::InvalidCredentials,
            "{u}"
        );
        assert_eq!(out.audit.reason, Some("invalid_credentials"));
        assert_eq!(out.audit.username.as_deref(), Some(u));
    }
}

#[tokio::test]
async fn empty_password_never_reaches_the_server() {
    let fake = start(Mode::Plain, None).await;
    let svc = svc_with(&[&fake.url], "", None);
    let out = login(&svc, "alice", "").await;
    assert_eq!(out.result.unwrap_err(), AuthError::InvalidCredentials);
    assert!(fake.binds.lock().is_empty(), "no LDAP traffic at all");
}

#[tokio::test]
async fn filter_injection_is_escaped() {
    let fake = start(Mode::Plain, None).await;
    let svc = svc_with(&[&fake.url], "", None);
    // Without escaping, "*" would match every user and ")(uid=alice" would alter the filter.
    for u in ["*", "al*", "alice)(uid=*", "*)(|(uid=*"] {
        let out = login(&svc, u, "alice-pw").await;
        assert_eq!(
            out.result.unwrap_err(),
            AuthError::InvalidCredentials,
            "{u}"
        );
    }
    let filters = fake.filters.lock().clone();
    assert!(
        filters.iter().all(|f| !f.contains("Substring")),
        "{filters:?}"
    );
    assert!(
        filters.iter().any(|f| f.contains("\"*\"")),
        "literal asterisk: {filters:?}"
    );
}

#[tokio::test]
async fn per_user_lockout_hides_existence() {
    let fake = start(Mode::Plain, None).await;
    let svc = svc_with(&[&fake.url], "", None);
    for _ in 0..3 {
        login(&svc, "alice", "bad").await;
        login(&svc, "ghost", "bad").await;
    }
    // Locked for an existing and a non-existing user alike, even with the right password.
    assert_eq!(
        login(&svc, "alice", "alice-pw").await.result.unwrap_err(),
        AuthError::LockedOut
    );
    assert_eq!(
        login(&svc, "ghost", "x").await.result.unwrap_err(),
        AuthError::LockedOut
    );
    // Username matching is case-insensitive for the counter.
    assert_eq!(
        login(&svc, "ALICE", "alice-pw").await.result.unwrap_err(),
        AuthError::LockedOut
    );
}

#[tokio::test]
async fn ad_recursive_groups() {
    let fake = start(Mode::Plain, None).await;
    let svc = svc_with(&[&fake.url], r#"group_mode = "ad_recursive""#, None);
    // bob: waf-viewers (viewer) and, through nested-team, waf-ops (operator): highest wins.
    let s = login(&svc, "bob", "bob-pw").await.result.unwrap();
    assert_eq!(s.role, Role::Operator);
    assert!(
        s.identity
            .groups
            .iter()
            .any(|g| g.starts_with("cn=waf-ops"))
    );
    assert!(
        fake.filters
            .lock()
            .iter()
            .any(|f| f.contains(super::ldap::AD_IN_CHAIN)),
    );
}

#[tokio::test]
async fn group_search_mode() {
    let fake = start(Mode::Plain, None).await;
    let svc = svc_with(
        &[&fake.url],
        r#"group_mode = "group_search"
group_base_dn = "ou=groups,{base_dn}""#,
        None,
    );
    assert_eq!(
        login(&svc, "alice", "alice-pw").await.result.unwrap().role,
        Role::Admin
    );
}

#[tokio::test]
async fn failover_on_dead_and_silent_servers() {
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("ldap://{}", l.local_addr().unwrap())
    };
    let silent = start(Mode::Silent, None).await;
    let good = start(Mode::Plain, None).await;
    let svc = svc_with(&[&dead, &silent.url, &good.url], "", None);
    let t0 = std::time::Instant::now();
    let out = login(&svc, "alice", "alice-pw").await;
    assert_eq!(out.result.unwrap().role, Role::Admin);
    // The silent server cost about one operation timeout (1 s), not forever.
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        t0.elapsed()
    );
    // All down: provider unavailable (not "invalid credentials"), and no lockout counted.
    let svc = svc_with(&[&dead], "", None);
    let out = login(&svc, "alice", "alice-pw").await;
    assert!(matches!(out.result, Err(AuthError::ProviderUnavailable(_))));
    assert_eq!(out.audit.reason, Some("provider_unavailable"));
}

#[tokio::test]
async fn wrong_password_does_not_fail_over() {
    let a = start(Mode::Plain, None).await;
    let b = start(Mode::Plain, None).await;
    let svc = svc_with(&[&a.url, &b.url], "", None);
    login(&svc, "alice", "wrong").await;
    assert!(
        b.binds.lock().is_empty(),
        "second server must not see the password"
    );
}

#[tokio::test]
async fn service_account_misconfigured() {
    let fake = start(Mode::Plain, None).await;
    let svc = svc_with(&[&fake.url], "", None);
    // Swap in a wrong service password through a reload (sessions are kept across reloads).
    let text = format!(
        r#"[[ldap]]
id = "dir"
urls = ["{}"]
base_dn = "{BASE}"
bind_dn = "{SVC_DN}"
bind_password = "wrong"
starttls = false
default_role = "viewer""#,
        fake.url
    );
    let cfg: AuthConfig = toml::from_str(&text).unwrap();
    svc.reload(&cfg, None).unwrap();
    let out = login(&svc, "alice", "alice-pw").await;
    assert!(
        matches!(out.result, Err(AuthError::ProviderUnavailable(m)) if m.contains("service account"))
    );
}

fn write_ca(pem: &str, tag: &str) -> String {
    let dir = std::env::temp_dir().join(format!("denali-auth-ldap-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("ca.pem");
    std::fs::write(&p, pem).unwrap();
    p.display().to_string()
}

#[tokio::test]
async fn ldaps_with_private_ca() {
    let pki = pki();
    let fake = start(Mode::Ldaps, Some(&pki)).await;
    let ca = write_ca(&pki.ca_pem, "ldaps");
    let svc = svc_with(&[&fake.url], "", Some(&ca));
    assert_eq!(
        login(&svc, "alice", "alice-pw").await.result.unwrap().role,
        Role::Admin
    );
    // Same server, but trusting another CA: the TLS handshake fails, nothing is sent.
    let other = write_ca(&pki_other_ca(), "other");
    let svc = svc_with(&[&fake.url], "", Some(&other));
    let before = fake.binds.lock().len();
    let out = login(&svc, "alice", "alice-pw").await;
    assert!(matches!(out.result, Err(AuthError::ProviderUnavailable(_))));
    assert_eq!(fake.binds.lock().len(), before);
    // Public roots only (no ca_file): also refused.
    let svc = svc_with(&[&fake.url], "", None);
    assert!(matches!(
        login(&svc, "alice", "alice-pw").await.result,
        Err(AuthError::ProviderUnavailable(_))
    ));
}

fn pki_other_ca() -> String {
    pki().ca_pem
}

#[tokio::test]
async fn starttls_with_private_ca() {
    let pki = pki();
    let fake = start(Mode::StartTls, Some(&pki)).await;
    let ca = write_ca(&pki.ca_pem, "starttls");
    // ldap:// + starttls = true (default).
    let svc = svc_with(&[&fake.url], "", Some(&ca));
    assert_eq!(
        login(&svc, "alice", "alice-pw").await.result.unwrap().role,
        Role::Admin
    );
    let checks = svc.test_ldap("dir").await.unwrap();
    assert!(checks[0].ok, "{checks:?}");
    assert_eq!(checks[0].detail, "bound as the service account");
}

#[tokio::test]
async fn test_connection_reports_each_server() {
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("ldap://{}", l.local_addr().unwrap())
    };
    let good = start(Mode::Plain, None).await;
    let svc = svc_with(&[&dead, &good.url], "", None);
    let checks = svc.test_ldap("dir").await.unwrap();
    assert!(!checks[0].ok && checks[1].ok, "{checks:?}");
    assert!(svc.test_ldap("missing").await.is_none());
}
