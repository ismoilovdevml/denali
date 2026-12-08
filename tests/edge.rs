//! End-to-end: what API clients get when Denali refuses them (JSON instead of HTML pages),
//! credential-path limits (POST only, exempt service networks, monitor-mode counts) and the
//! "TLS terminated upstream" signal from a trusted proxy.

use bytes::Bytes;
use denali::{config::Config, core::Mode, proxy::Proxy, server, state::AppState};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|_req: hyper::Request<hyper::body::Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                        Bytes::from_static(b"upstream"),
                    )))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

/// `server_extra` goes inside `[server]`, `extra` after the other sections.
async fn spawn_denali(server_extra: &str, extra: &str) -> (SocketAddr, Arc<AppState>) {
    let up = spawn_upstream().await;
    let text = format!(
        "[server]\nupstream = \"http://{up}\"\n{server_extra}\n[audit]\npath = \"\"\n[admin]\nenabled = false\n{extra}\n"
    );
    let mut cfg = Config::parse(&text).unwrap();
    cfg.audit.path = None;
    let state = AppState::new(cfg, None).unwrap();
    let px = Proxy::new(state.clone()).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(server::serve_http(px, l));
    (addr, state)
}

struct Resp {
    status: u16,
    /// Header block, names lower-cased.
    head: String,
    body: String,
}

impl Resp {
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim() == name).then(|| v.trim().to_string())
        })
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }
}

async fn send(addr: SocketAddr, method: &str, path: &str, headers: &str, body: &str) -> Resp {
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept-Language: en\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let head = head
        .lines()
        .skip(1)
        .map(|l| match l.split_once(':') {
            Some((k, v)) => format!("{}:{v}", k.to_ascii_lowercase()),
            None => l.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    Resp {
        status,
        head,
        body: body.to_string(),
    }
}

const HTML: &str = "Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n";
const JSON: &str = "Accept: application/json, text/plain, */*\r\n";

const RULES: &str = r#"
[[rule]]
id = "no-admin"
action = "block"
paths = ["/admin*", "/api/private*", "/rest/*"]
[[rule]]
id = "chk"
action = "challenge"
paths = ["/chk*"]
"#;

fn last_event_id(state: &AppState) -> String {
    state.audit.recent(&Default::default())[0].id.clone()
}

#[tokio::test]
async fn block_is_json_for_api_callers_and_html_for_browsers() {
    let (addr, state) = spawn_denali("", RULES).await;

    let r = send(addr, "GET", "/admin", HTML, "").await;
    assert_eq!(r.status, 403);
    assert!(r.header("content-type").unwrap().starts_with("text/html"));
    assert!(r.body.contains("Request blocked"), "{}", r.body);

    // Accept prefers JSON.
    let r = send(addr, "GET", "/admin", JSON, "").await;
    assert_eq!(r.status, 403);
    assert_eq!(r.header("content-type").unwrap(), "application/json");
    let id = last_event_id(&state);
    assert_eq!(r.header("x-denali-event").unwrap(), id);
    assert_eq!(
        r.json(),
        serde_json::json!({ "error": "blocked_by_waf", "reference": id })
    );
    assert_eq!(r.header("cache-control").unwrap(), "no-store");

    // A JSON body, whatever Accept says.
    let r = send(
        addr,
        "POST",
        "/admin/users",
        "Accept: */*\r\nContent-Type: application/json\r\n",
        "{\"a\":1}",
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.json()["error"], "blocked_by_waf");
    assert_eq!(r.json()["reference"], last_event_id(&state));

    // Default API prefix /api/: JSON even for a browser-style Accept.
    let r = send(addr, "GET", "/api/private/x", HTML, "").await;
    assert_eq!(r.status, 403);
    assert_eq!(r.json()["error"], "blocked_by_waf");

    // A plain client with no preference keeps the HTML page.
    let r = send(addr, "GET", "/admin", "Accept: */*\r\n", "").await;
    assert!(r.body.contains("Request blocked"));

    // Monitor mode: nothing changes for the client.
    state.set_mode(Mode::Monitor);
    let r = send(addr, "GET", "/admin", JSON, "").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, "upstream");
}

#[tokio::test]
async fn api_path_prefixes_are_configurable() {
    let (addr, _) = spawn_denali("api_path_prefixes = [\"/rest/\"]", RULES).await;
    let r = send(addr, "GET", "/rest/orders", HTML, "").await;
    assert_eq!(r.status, 403);
    assert_eq!(r.json()["error"], "blocked_by_waf");
    // /api/ is no longer a JSON prefix once the list is replaced.
    let r = send(addr, "GET", "/api/private", HTML, "").await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains("Request blocked"), "{}", r.body);
}

#[tokio::test]
async fn challenge_is_json_for_api_callers() {
    let (addr, state) = spawn_denali("", RULES).await;
    let r = send(addr, "GET", "/chk", HTML, "").await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains("Checking your browser"), "{}", r.body);
    let r = send(addr, "GET", "/chk", JSON, "").await;
    assert_eq!(r.status, 403);
    let v = r.json();
    assert_eq!(v["error"], "challenge_required");
    assert_eq!(v["reference"], last_event_id(&state));
    assert_eq!(
        r.header("x-denali-event").unwrap(),
        v["reference"].as_str().unwrap()
    );
    assert!(!r.body.contains("<html"));
}

#[tokio::test]
async fn rate_limit_is_json_for_api_callers() {
    let (addr, state) = spawn_denali(
        "",
        "[bot]\nrate_rps = 0.5\nrate_burst = 2.0\nheuristics_enabled = false\n",
    )
    .await;
    let mut last = None;
    for _ in 0..4 {
        last = Some(send(addr, "GET", "/data", JSON, "").await);
    }
    let r = last.unwrap();
    assert_eq!(r.status, 429);
    assert_eq!(r.header("content-type").unwrap(), "application/json");
    let v = r.json();
    assert_eq!(v["error"], "rate_limited");
    assert_eq!(v["reference"], last_event_id(&state));
    let retry: u64 = r.header("retry-after").unwrap().parse().unwrap();
    assert!(retry >= 1);
    assert_eq!(v["retry_after"], retry);
    // A browser gets the plain text answer as before.
    let r = send(addr, "GET", "/data", HTML, "").await;
    assert_eq!(r.status, 429);
    assert_eq!(r.body, "too many requests");
}

#[tokio::test]
async fn under_attack_explanation_is_json_for_api_callers() {
    let (addr, state) = spawn_denali(
        "",
        "[bot]\nchallenge_all = true\nchallenge_enabled = true\nheuristics_enabled = false\nexempt_paths = []\n",
    )
    .await;
    let r = send(addr, "GET", "/data", "Accept: application/json\r\n", "").await;
    assert_eq!(r.status, 403);
    let v = r.json();
    assert_eq!(v["error"], "blocked_by_waf");
    assert_eq!(v["reason"], "browser_check_required");
    assert_eq!(v["message"], denali::bot::NO_JS_MESSAGE);
    assert_eq!(v["reference"], last_event_id(&state));
}

fn login_post() -> (&'static str, &'static str) {
    (
        "Content-Type: application/x-www-form-urlencoded\r\n",
        "user=a&pass=b",
    )
}

/// The built-in credential-path limits count POST only.
#[tokio::test]
async fn default_login_limits_count_post_only() {
    let (addr, state) = spawn_denali("", "[bot]\nheuristics_enabled = false\n").await;
    for i in 0..25 {
        let r = send(addr, "GET", "/login", HTML, "").await;
        assert_eq!(r.status, 200, "GET #{i}");
        let r = send(addr, "GET", "/api/auth/token", JSON, "").await;
        assert_eq!(r.status, 200, "GET #{i}");
    }
    let (h, b) = login_post();
    let mut codes = Vec::new();
    for _ in 0..13 {
        codes.push(send(addr, "POST", "/login", h, b).await.status);
    }
    // Burst 10, then 0.2/s: at most one token can come back while the test runs.
    assert_eq!(&codes[..10], &[200; 10], "{codes:?}");
    assert!(codes[11..].iter().all(|c| *c == 429), "{codes:?}");
    let limited = codes.iter().filter(|c| **c == 429).count() as u64;
    assert_eq!(state.bot.path_limited("/login*"), limited);
    assert_eq!(state.bot.path_limited("/api/auth*"), 0);
}

/// `bot.path_limit_exempt_networks` lifts the per-path limits for service networks; the
/// per-client limit still applies.
#[tokio::test]
async fn path_limit_exempt_networks_skip_path_limits_only() {
    let (addr, state) = spawn_denali(
        "",
        "[bot]\nheuristics_enabled = false\npath_limit_exempt_networks = [\"127.0.0.0/8\"]\nrate_rps = 0.1\nrate_burst = 20.0\n",
    )
    .await;
    let (h, b) = login_post();
    let mut codes = Vec::new();
    for _ in 0..22 {
        codes.push(send(addr, "POST", "/login", h, b).await.status);
    }
    assert_eq!(&codes[..20], &[200; 20], "{codes:?}");
    assert!(
        codes[20..].iter().all(|c| *c == 429),
        "global limit still on: {codes:?}"
    );
    assert_eq!(state.bot.path_limited("/login*"), 0);

    // Another network is still limited on the path.
    let (addr, state) = spawn_denali(
        "",
        "[bot]\nheuristics_enabled = false\npath_limit_exempt_networks = [\"192.0.2.0/24\"]\n",
    )
    .await;
    let mut codes = Vec::new();
    for _ in 0..12 {
        codes.push(send(addr, "POST", "/login", h, b).await.status);
    }
    assert!(codes.contains(&429), "{codes:?}");
    assert!(state.bot.path_limited("/login*") >= 1);
}

/// In monitor mode nothing is refused, but the per-path counter shows what block mode would have
/// limited.
#[tokio::test]
async fn monitor_mode_counts_would_have_been_limited() {
    let (addr, state) = spawn_denali(
        "",
        "[waf]\nmode = \"monitor\"\n[bot]\nheuristics_enabled = false\n",
    )
    .await;
    let (h, b) = login_post();
    for _ in 0..14 {
        assert_eq!(send(addr, "POST", "/login", h, b).await.status, 200);
    }
    let n = state.bot.path_limited("/login*");
    assert!((3..=4).contains(&n), "{n}");
    let ev = &state.audit.recent(&Default::default())[0];
    assert!(ev.monitored, "{ev:?}");
    assert!(ev.findings.iter().any(|f| f.rule_id == "bot-rate-limit"));
}

/// A trusted proxy's `X-Forwarded-Proto: https` marks TLS as terminated upstream; the same header
/// from anyone else does not.
#[tokio::test]
async fn trusted_forwarded_https_is_noted_for_the_posture() {
    let (addr, state) = spawn_denali("", "").await;
    send(addr, "GET", "/", "X-Forwarded-Proto: https\r\n", "").await;
    assert_eq!(state.upstream_tls_seen_ms(), None);

    let (addr, state) = spawn_denali("trusted_proxies = [\"127.0.0.0/8\"]", "").await;
    send(addr, "GET", "/", "X-Forwarded-Proto: http\r\n", "").await;
    assert_eq!(state.upstream_tls_seen_ms(), None);
    send(addr, "GET", "/", "X-Forwarded-Proto: https\r\n", "").await;
    assert!(state.upstream_tls_seen_ms().is_some());
}
