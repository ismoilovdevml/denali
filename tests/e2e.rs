//! End-to-end: a real Denali proxy in front of a tiny upstream, driven over TCP.

use bytes::Bytes;
use denali::{config::Config, core::Mode, proxy::Proxy, server, state::AppState};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Upstream that echoes method, path and the forwarding headers it saw.
async fn spawn_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                    let xff = req
                        .headers()
                        .get("x-forwarded-for")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-")
                        .to_string();
                    let host = req
                        .headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-")
                        .to_string();
                    let line = format!("{} {} xff={} host={}", req.method(), req.uri(), xff, host);
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let out = format!("{line} body={}", String::from_utf8_lossy(&body));
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(Bytes::from(
                        out,
                    ))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

async fn spawn_denali(extra: &str) -> (SocketAddr, Arc<AppState>) {
    let up = spawn_upstream().await;
    let text = format!(
        r#"
[server]
upstream = "http://{up}"
max_body_bytes = 1024
[audit]
path = ""
[admin]
enabled = false
{extra}
"#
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

/// Send one raw HTTP/1.1 request and return (status, body).
async fn send(addr: SocketAddr, raw: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|x| x.1.to_string())
        .unwrap_or_default();
    (status, body)
}

fn get(path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nAccept-Language: en\r\nConnection: close\r\n\r\n"
    )
}

#[tokio::test]
async fn benign_request_is_forwarded_with_headers() {
    let (addr, _) = spawn_denali("").await;
    let (st, body) = send(addr, &get("/hello?x=1")).await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("GET /hello?x=1"), "{body}");
    assert!(body.contains("xff=127.0.0.1"), "{body}");
    assert!(body.contains("host=app.test"), "{body}");
}

#[tokio::test]
async fn post_body_reaches_upstream() {
    let (addr, _) = spawn_denali("").await;
    let raw = "POST /f HTTP/1.1\r\nHost: app.test\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    let (st, body) = send(addr, raw).await;
    assert_eq!(st, 200);
    assert!(body.contains("body=hello"), "{body}");
}

#[tokio::test]
async fn custom_rule_blocks_and_monitor_mode_allows() {
    let (addr, state) = spawn_denali(
        r#"
[[rule]]
id = "no-admin"
action = "block"
paths = ["/admin*"]
"#,
    )
    .await;
    let (st, body) = send(addr, &get("/admin/panel")).await;
    assert_eq!(st, 403);
    assert!(body.contains("Request blocked"));
    state.set_mode(Mode::Monitor);
    let (st, _) = send(addr, &get("/admin/panel")).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn banned_ip_is_blocked() {
    let (addr, state) = spawn_denali("").await;
    state.bans.ban("127.0.0.1".parse().unwrap(), 60, "test");
    let (st, _) = send(addr, &get("/")).await;
    assert_eq!(st, 403);
    state.bans.unban(&"127.0.0.1".parse().unwrap());
    let (st, _) = send(addr, &get("/")).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn oversized_body_is_rejected() {
    let (addr, _) = spawn_denali("").await;
    let big = "a".repeat(2048);
    let raw = format!(
        "POST / HTTP/1.1\r\nHost: app.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
        big.len()
    );
    let (st, _) = send(addr, &raw).await;
    assert_eq!(st, 413);
}

#[tokio::test]
async fn allow_list_bypasses_rules() {
    let (addr, _) = spawn_denali(
        r#"
[access]
allow = ["127.0.0.0/8"]
[[rule]]
id = "no-admin"
action = "block"
paths = ["/admin*"]
"#,
    )
    .await;
    let (st, _) = send(addr, &get("/admin")).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn dead_upstream_gives_502() {
    let mut cfg =
        Config::parse("[server]\nupstream = \"http://127.0.0.1:1\"\n[admin]\nenabled = false\n")
            .unwrap();
    cfg.audit.path = None;
    let state = AppState::new(cfg, None).unwrap();
    let px = Proxy::new(state).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(server::serve_http(px, l));
    let (st, _) = send(addr, &get("/")).await;
    assert_eq!(st, 502);
}

#[tokio::test]
async fn trap_path_blocks_and_bans() {
    let (addr, state) = spawn_denali("").await;
    let (st, _) = send(addr, &get("/.env")).await;
    assert_eq!(st, 403);
    assert!(
        state
            .bans
            .check(&"127.0.0.1".parse().unwrap(), denali::core::now_ms())
            .is_some()
    );
    let (st, _) = send(addr, &get("/")).await;
    assert_eq!(st, 403, "banned client stays blocked");
}

#[tokio::test]
async fn rate_limit_returns_429_with_retry_after() {
    let (addr, _) = spawn_denali("[bot]\nrate_rps = 1.0\nrate_burst = 3.0\n").await;
    let mut codes = Vec::new();
    for _ in 0..6 {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(get("/").as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).to_string();
        let code: u16 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
        if code == 429 {
            assert!(text.to_ascii_lowercase().contains("retry-after:"), "{text}");
        }
        codes.push(code);
    }
    assert_eq!(&codes[..3], &[200, 200, 200], "{codes:?}");
    assert!(codes[3..].iter().all(|c| *c == 429), "{codes:?}");
}
