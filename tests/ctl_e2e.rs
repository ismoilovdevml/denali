//! End-to-end: a real Denali admin API on loopback, driven by the `denali ctl` command code
//! (argument parsing, connection resolution, HTTP client, output).

use denali::core::{Action, Category, Event, Finding, Location, new_event_id, now_ms};
use denali::{config::Config, ctl, state::AppState};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

const ADMIN_TOKEN: &str = "ctl-e2e-break-glass-token-0123456789";

async fn spawn_admin(token: Option<&str>) -> (String, Arc<AppState>) {
    let mut cfg = Config::default();
    cfg.server.upstream = "http://127.0.0.1:1".into();
    cfg.audit.path = None;
    cfg.admin.token = token.map(String::from);
    let state = AppState::new(cfg, None).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(denali::admin::serve_on(l, state.clone()));
    (base, state)
}

fn tmpdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "denali-ctl-e2e-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Run {
    ok: bool,
    out: String,
    err: String,
    error: Option<anyhow::Error>,
}

async fn ctl(args: &[&str]) -> Run {
    let parsed = ctl::parse_from(args.iter().copied()).expect("arguments parse");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let r = ctl::execute(&parsed, &mut out, &mut err).await;
    Run {
        ok: r.is_ok(),
        out: String::from_utf8_lossy(&out).into_owned(),
        err: String::from_utf8_lossy(&err).into_owned(),
        error: r.err(),
    }
}

fn event(ip: &str, path: &str) -> Event {
    Event {
        id: new_event_id(),
        ts_ms: now_ms(),
        client_ip: ip.parse().unwrap(),
        method: "GET".into(),
        host: "shop.test".into(),
        path: path.into(),
        query: "q=1' or 1=1--".into(),
        user_agent: "sqlmap/1.8".into(),
        ja4: None,
        action: Action::Block,
        monitored: false,
        status: 403,
        score: 9,
        findings: vec![Finding {
            rule_id: "sqli-1".into(),
            category: Category::Sqli,
            score: 9,
            location: Location::Query("q".into()),
            evidence: "' or 1=1".into(),
            message: "tautology".into(),
        }],
        waf_us: 12,
        upstream_ms: None,
        bytes_in: 0,
        country: None,
        asn: None,
        as_org: None,
        loc: None,
        service: None,
        forensics: None,
    }
}

#[tokio::test]
async fn ctl_drives_a_real_admin_api() {
    let (base, state) = spawn_admin(Some(ADMIN_TOKEN)).await;
    let dir = tmpdir();
    let cfg_file = dir.join("ctl.toml");
    let cfg = cfg_file.to_str().unwrap();
    let tok_file = dir.join("admin.token");
    std::fs::write(&tok_file, format!("{ADMIN_TOKEN}\n")).unwrap();

    // Nothing saved yet: a clear error, no request made.
    let r = ctl(&["--config", cfg, "status"]).await;
    assert!(!r.ok);
    assert!(r.error.unwrap().to_string().contains("no server"));

    // A wrong token is refused at login and nothing is saved.
    let r = ctl(&[
        "--config",
        cfg,
        "--server",
        &base,
        "--token",
        "wrong-token",
        "login",
    ])
    .await;
    assert!(!r.ok);
    assert!(!cfg_file.exists());

    // Login with the break-glass token from a file; ctl.toml is written 0600.
    let r = ctl(&[
        "--config",
        cfg,
        "--server",
        &base,
        "--token-file",
        tok_file.to_str().unwrap(),
        "login",
    ])
    .await;
    assert!(r.ok, "{:?} {}", r.error, r.err);
    assert!(r.out.contains("Logged in"), "{}", r.out);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&cfg_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // status uses the saved server and token.
    let r = ctl(&["--config", cfg, "status"]).await;
    assert!(r.ok, "{:?}", r.error);
    assert!(r.out.contains("mode:      block"), "{}", r.out);
    assert!(r.out.contains(env!("CARGO_PKG_VERSION")), "{}", r.out);
    assert!(r.out.contains("admin"), "{}", r.out);

    // bans add / list / rm.
    let r = ctl(&[
        "--config",
        cfg,
        "bans",
        "add",
        "203.0.113.50",
        "--ttl",
        "2h",
        "--reason",
        "ctl e2e",
    ])
    .await;
    assert!(r.ok, "{:?}", r.error);
    assert!(r.out.contains("banned 203.0.113.50 (2h 0m)"), "{}", r.out);
    let r = ctl(&["--config", cfg, "bans", "list"]).await;
    assert!(r.out.starts_with("IP"), "{}", r.out);
    assert!(
        r.out.contains("203.0.113.50") && r.out.contains("ctl e2e"),
        "{}",
        r.out
    );
    let r = ctl(&["--config", cfg, "--json", "bans", "list"]).await;
    let v: serde_json::Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(v["bans"][0]["ip"], "203.0.113.50");
    let r = ctl(&["--config", cfg, "bans", "rm", "203.0.113.50"]).await;
    assert!(r.ok && r.out.contains("unbanned 203.0.113.50"), "{}", r.out);
    assert!(state.bans.list().is_empty());
    // Server errors come back with the server's message.
    let r = ctl(&["--config", cfg, "bans", "rm", "203.0.113.50"]).await;
    assert!(!r.ok);
    let e = r.error.unwrap();
    assert_eq!(
        e.downcast_ref::<ctl::client::ApiError>().unwrap().status,
        404
    );
    assert!(e.to_string().contains("IP is not banned"), "{e}");

    // mode set / get.
    let r = ctl(&["--config", cfg, "mode", "set", "monitor"]).await;
    assert!(r.ok && r.out.contains("mode: monitor"), "{}", r.out);
    assert_eq!(state.mode(), denali::core::Mode::Monitor);
    let r = ctl(&["--config", cfg, "mode", "get"]).await;
    assert_eq!(
        r.out.trim(),
        "mode: monitor (set in the console; denali.toml says block)"
    );
    // Per host: set, shown with its source, reset.
    let r = ctl(&[
        "--config",
        cfg,
        "mode",
        "set",
        "block",
        "--host",
        "Pay.Example.com",
    ])
    .await;
    assert!(
        r.ok && r.out.contains("  pay.example.com: block (console)"),
        "{}",
        r.out
    );
    assert_eq!(
        state.mode_for(&state.cfg.load(), "pay.example.com:443"),
        denali::core::Mode::Block
    );
    assert_eq!(
        state.mode_for(&state.cfg.load(), "other.example.com"),
        denali::core::Mode::Monitor
    );
    let r = ctl(&[
        "--config",
        cfg,
        "mode",
        "reset",
        "--host",
        "pay.example.com",
    ])
    .await;
    assert!(r.ok && !r.out.contains("pay.example.com"), "{}", r.out);
    // Setting the file's value drops the console value instead of pinning it.
    let r = ctl(&["--config", cfg, "mode", "set", "block"]).await;
    assert_eq!(r.out.trim(), "mode: block");
    assert!(state.overrides.lock().mode.is_none());
    let r = ctl(&["--config", cfg, "mode", "reset"]).await;
    assert!(r.ok, "{:?}", r.error);

    // tokens create: the token alone on stdout.
    let r = ctl(&[
        "--config",
        cfg,
        "tokens",
        "create",
        "--name",
        "e2e",
        "--role",
        "operator",
        "--expires-days",
        "3",
    ])
    .await;
    assert!(r.ok, "{:?}", r.error);
    let token = r.out.trim().to_string();
    assert!(token.starts_with("dnl_"), "{}", r.out);
    assert!(r.err.contains("shown only once"), "{}", r.err);
    let id = token[4..16].to_string();

    // The new token works with --token, as an operator.
    let r = ctl(&[
        "--config", cfg, "--server", &base, "--token", &token, "status",
    ])
    .await;
    assert!(r.ok, "{:?}", r.error);
    assert!(r.out.contains(&format!("token {id}")), "{}", r.out);
    let r = ctl(&[
        "--config",
        cfg,
        "--server",
        &base,
        "--token",
        &token,
        "bans",
        "add",
        "198.51.100.4",
    ])
    .await;
    assert!(r.ok, "{:?}", r.error);
    // Operator cannot reload.
    let r = ctl(&[
        "--config", cfg, "--server", &base, "--token", &token, "reload",
    ])
    .await;
    let e = r.error.unwrap();
    assert_eq!(
        e.downcast_ref::<ctl::client::ApiError>().unwrap().status,
        403
    );
    // A token cannot mint tokens.
    let r = ctl(&[
        "--config", cfg, "--server", &base, "--token", &token, "tokens", "create", "--name", "x",
    ])
    .await;
    assert!(!r.ok);

    let r = ctl(&["--config", cfg, "tokens", "list"]).await;
    assert!(r.out.contains(&id) && r.out.contains("active"), "{}", r.out);
    assert!(!r.out.contains(&token));

    // events list and events tail (live) with the token.
    state.audit.record(event("192.0.2.77", "/old"));
    let r = ctl(&[
        "--config", cfg, "events", "list", "--since", "5m", "--limit", "5",
    ])
    .await;
    assert!(
        r.out.contains("192.0.2.77") && r.out.contains("sqli"),
        "{}",
        r.out
    );
    let tail_args = [
        "--config", cfg, "--server", &base, "--token", &token, "events", "tail", "--count", "1",
    ];
    let tail = ctl(&tail_args);
    let st2 = state.clone();
    let feed = async move {
        // Keep producing until the stream is subscribed and picks one up.
        for _ in 0..100 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            st2.audit.record(event("192.0.2.88", "/live"));
        }
    };
    let r = tokio::select! {
        r = tail => r,
        _ = feed => panic!("events tail never received an event"),
    };
    assert!(r.ok, "{:?}", r.error);
    assert!(
        r.out.contains("192.0.2.88") && r.out.contains("/live"),
        "{}",
        r.out
    );

    // Revoke: the token stops working (exit code class "auth").
    let r = ctl(&["--config", cfg, "tokens", "revoke", &id]).await;
    assert!(r.ok && r.out.contains("revoked token"), "{}", r.out);
    let r = ctl(&[
        "--config", cfg, "--server", &base, "--token", &token, "status",
    ])
    .await;
    let e = r.error.unwrap();
    assert_eq!(
        e.downcast_ref::<ctl::client::ApiError>().unwrap().status,
        401
    );

    // The audit trail names the token for the ban it made.
    let acts = state.audit.admin_actions();
    assert!(acts.iter().any(|a| {
        a["action"] == "ban"
            && a["actor"]
                .as_str()
                .unwrap()
                .contains(&format!("token {id}"))
    }));

    // A saved token is never sent to a different server.
    let r = ctl(&["--config", cfg, "--server", "http://127.0.0.1:1", "status"]).await;
    assert!(!r.ok);

    // Plain http to a non-loopback address is refused before connecting.
    let r = ctl(&[
        "--config",
        cfg,
        "--server",
        "http://192.0.2.1:9090",
        "status",
    ])
    .await;
    assert!(r.error.unwrap().to_string().contains("loopback"));

    // logout removes the file.
    let r = ctl(&["--config", cfg, "logout"]).await;
    assert!(r.ok && !cfg_file.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn ctl_works_against_an_open_loopback_api() {
    // No sign-in method: loopback only, state changes need the per-process CSRF value, which the
    // client fetches from /api/session.
    let (base, state) = spawn_admin(None).await;
    let dir = tmpdir();
    let cfg = dir.join("ctl.toml");
    let cfg = cfg.to_str().unwrap();
    let r = ctl(&[
        "--config",
        cfg,
        "--server",
        &base,
        "bans",
        "add",
        "192.0.2.5",
        "--ttl",
        "0",
    ])
    .await;
    assert!(r.ok, "{:?}", r.error);
    assert!(r.out.contains("permanent"));
    assert_eq!(state.bans.list().len(), 1);
    let r = ctl(&["--config", cfg, "--server", &base, "status"]).await;
    assert!(r.out.contains("local admin"), "{}", r.out);
    let _ = std::fs::remove_dir_all(dir);
}
