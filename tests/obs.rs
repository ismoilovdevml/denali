//! Operational metrics through a real proxy: error classes are counted where they happen.

use denali::metrics::{ErrorKind, error_counts};
use denali::{config::Config, proxy::Proxy, server, state::AppState};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn count(kind: ErrorKind) -> u64 {
    error_counts().iter().find(|(k, _)| *k == kind).unwrap().1
}

async fn spawn(cfg_text: &str) -> SocketAddr {
    let mut cfg = Config::parse(cfg_text).unwrap();
    cfg.audit.path = None;
    let state = AppState::new(cfg, None).unwrap();
    let px = Proxy::new(state).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(server::serve_http(px, l));
    addr
}

async fn status(addr: SocketAddr, raw: &str) -> u16 {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf)
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn upstream_connect_failure_is_counted() {
    let addr =
        spawn("[server]\nupstream = \"http://127.0.0.1:1\"\n[admin]\nenabled = false\n").await;
    let before = count(ErrorKind::UpstreamConnect);
    let st = status(
        addr,
        "GET / HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 502);
    assert!(count(ErrorKind::UpstreamConnect) > before);
}

#[tokio::test]
async fn slow_body_is_counted_as_body_too_slow() {
    // The upstream is never reached: the body check fails first.
    let addr = spawn(
        "[server]\nupstream = \"http://127.0.0.1:1\"\nbody_timeout_secs = 30\nmin_body_rate_bytes = 1024\nmin_body_rate_grace_secs = 1\n[admin]\nenabled = false\n",
    )
    .await;
    let before = count(ErrorKind::BodyTooSlow);
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"POST /f HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: text/plain\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut buf = Vec::new();
    for _ in 0..40 {
        if s.write_all(b"aaaa").await.is_err() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if count(ErrorKind::BodyTooSlow) > before {
            break;
        }
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), s.read_to_end(&mut buf)).await;
    assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 408"));
    assert!(count(ErrorKind::BodyTooSlow) > before);
}
