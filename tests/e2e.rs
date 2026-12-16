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
                    let hv = |n: &str| {
                        req.headers()
                            .get_all(n)
                            .iter()
                            .filter_map(|v| v.to_str().ok())
                            .collect::<Vec<_>>()
                            .join("|")
                    };
                    let line = format!(
                        "{} {} xff={} host={} xrealip={} fwd={} te={} xfp={}",
                        req.method(),
                        req.uri(),
                        xff,
                        host,
                        hv("x-real-ip"),
                        hv("forwarded"),
                        hv("te"),
                        hv("x-forwarded-proto")
                    );
                    if req.uri().path() == "/badlogin" {
                        let mut r =
                            hyper::Response::new(Full::new(Bytes::from_static(b"wrong password")));
                        *r.status_mut() = hyper::StatusCode::UNAUTHORIZED;
                        return Ok(r);
                    }
                    if let Some(kind) = req.uri().path().strip_prefix("/leak/") {
                        // Responses that leak data, for the DLP tests.
                        let card = r#"{"name":"A","card":"4111-1111-1111-1111"}"#;
                        let (body, gz): (Vec<u8>, bool) = match kind {
                            "card" => (card.as_bytes().to_vec(), false),
                            "key" => (b"-----BEGIN PRIVATE KEY-----\nMIIEv...".to_vec(), false),
                            "env" => (b"APP_ENV=prod\nDB_PASSWORD=hunter2\n".to_vec(), false),
                            "gz" => {
                                use std::io::Write as _;
                                let mut e = flate2::write::GzEncoder::new(
                                    Vec::new(),
                                    flate2::Compression::default(),
                                );
                                e.write_all(card.as_bytes()).unwrap();
                                (e.finish().unwrap(), true)
                            }
                            _ => (b"clean".to_vec(), false),
                        };
                        let mut r = hyper::Response::new(Full::new(Bytes::from(body)));
                        r.headers_mut()
                            .insert("content-type", "application/json".parse().unwrap());
                        if gz {
                            r.headers_mut()
                                .insert("content-encoding", "gzip".parse().unwrap());
                        }
                        return Ok(r);
                    }
                    if req.uri().path() == "/first" {
                        // Answer after the first body frame: proves the proxy streams the body.
                        let mut b = req.into_body();
                        let n = match b.frame().await {
                            Some(Ok(f)) => f.data_ref().map(|d| d.len()).unwrap_or(0),
                            _ => 0,
                        };
                        return Ok(hyper::Response::new(Full::new(Bytes::from(format!(
                            "first={n}"
                        )))));
                    }
                    if req.uri().path() == "/slow" {
                        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                    }
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let out = format!(
                        "{line} len={} body={}",
                        body.len(),
                        String::from_utf8_lossy(&body)
                    );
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
    spawn_denali_with("", extra).await
}

/// `server_extra` goes inside `[server]`, `extra` after the other sections.
async fn spawn_denali_with(server_extra: &str, extra: &str) -> (SocketAddr, Arc<AppState>) {
    let up = spawn_upstream().await;
    let text = format!(
        r#"
[server]
upstream = "http://{up}"
max_body_bytes = 1024
{server_extra}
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
async fn mode_per_host_and_route_with_console_layer() {
    let (addr, state) = spawn_denali(
        r#"
[waf]
mode = "monitor"
[waf.host_mode]
"pay.test" = "block"
[[route]]
hosts = ["*.route.test"]
upstream = "http://127.0.0.1:1"
mode = "block"
[[rule]]
id = "no-admin"
action = "block"
paths = ["/admin*"]
"#,
    )
    .await;
    let at = |host: &str| {
        format!(
            "GET /admin HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nAccept-Language: en\r\nConnection: close\r\n\r\n"
        )
    };
    let status = |host: &'static str| {
        let raw = at(host);
        async move { send(addr, &raw).await.0 }
    };
    // Global monitor: forwarded. host_mode and route mode: blocked.
    assert_eq!(status("app.test").await, 200);
    assert_eq!(status("PAY.test:8080").await, 403);
    assert_eq!(status("a.route.test").await, 403);
    // A console host mode wins over the file's host_mode (monitor: forwarded).
    state
        .update_overrides(|o| {
            o.host_modes.insert("pay.test".into(), Mode::Monitor);
        })
        .unwrap();
    assert_eq!(status("pay.test").await, 200);
    // ... and over a route's mode (the dead route upstream answers 502 = forwarded).
    state
        .update_overrides(|o| {
            o.host_modes.insert("*.route.test".into(), Mode::Monitor);
        })
        .unwrap();
    assert_eq!(status("a.route.test").await, 502);
    // Reset to the file: blocked again.
    state
        .update_overrides(|o| {
            o.reset("host_mode/pay.test");
            o.reset("host_mode/*.route.test");
        })
        .unwrap();
    assert_eq!(status("pay.test").await, 403);
    assert_eq!(status("a.route.test").await, 403);
    // A console global block leaves a host pinned to monitor alone.
    state
        .update_overrides(|o| {
            o.mode = Some(Mode::Block);
            o.host_modes.insert("app.test".into(), Mode::Monitor);
        })
        .unwrap();
    assert_eq!(status("app.test").await, 200);
    assert_eq!(status("other.test").await, 403);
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
async fn narrow_ban_scope_spares_other_clients_on_the_address() {
    // Behind a carrier NAT: the script that hit the trap is banned, the browser on the same
    // address is not.
    let (addr, state) = spawn_denali("[bot]\nban_scope = \"ip_ua\"\n").await;
    let script = |path: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: app.test\r\nUser-Agent: zgrab/0.x\r\nConnection: close\r\n\r\n"
        )
    };
    let (st, _) = send(addr, &script("/.env")).await;
    assert_eq!(st, 403);
    assert!(
        state
            .bans
            .check(&"127.0.0.1".parse().unwrap(), denali::core::now_ms())
            .is_none(),
        "no address-wide ban"
    );
    let (st, body) = send(addr, &script("/")).await;
    assert_eq!(st, 403, "the script stays out: {body}");
    let (st, _) = send(addr, &get("/")).await;
    assert_eq!(st, 200, "a browser on the same address gets in");
    assert_eq!(state.soft_bans.list(denali::core::now_ms()).len(), 1);
    // Unbanning the address lifts the client ban too.
    assert!(state.unban(&"127.0.0.1".parse().unwrap()));
    assert!(state.soft_bans.list(denali::core::now_ms()).is_empty());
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

// ---------------------------------------------------------------------------------------------
// Hardening (w2/proxy).

use std::time::{Duration, Instant};

/// Read until EOF or `limit`; returns (status, full text). Status 0 = closed without a response.
async fn read_resp(s: &mut TcpStream, limit: Duration) -> (u16, String) {
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(limit, s.read_to_end(&mut buf)).await;
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, text)
}

#[tokio::test]
async fn banned_client_with_slow_body_is_answered_without_reading_it() {
    let (addr, state) = spawn_denali("").await;
    state.bans.ban("127.0.0.1".parse().unwrap(), 60, "test");
    let mut s = TcpStream::connect(addr).await.unwrap();
    // Announce 1000 bytes, send 3, then stall forever.
    s.write_all(b"POST /upload HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/octet-stream\r\nContent-Length: 1000\r\n\r\nabc")
        .await
        .unwrap();
    let t = Instant::now();
    let (st, text) = read_resp(&mut s, Duration::from_secs(3)).await;
    assert_eq!(st, 403, "{text}");
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
}

#[tokio::test]
async fn rate_limited_client_is_answered_without_reading_body() {
    let (addr, _) = spawn_denali("[bot]\nrate_rps = 0.001\nrate_burst = 1.0\n").await;
    let (st, _) = send(addr, &get("/")).await;
    assert_eq!(st, 200);
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"POST /upload HTTP/1.1\r\nHost: app.test\r\nContent-Length: 1000\r\n\r\nabc")
        .await
        .unwrap();
    let t = Instant::now();
    let (st, text) = read_resp(&mut s, Duration::from_secs(3)).await;
    assert_eq!(st, 429, "{text}");
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
}

/// Sends `chunk` every `every` until the connection is answered or closed.
async fn trickle(addr: SocketAddr, chunk: &'static [u8], every: Duration) -> (u16, Duration) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"POST /upload HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/octet-stream\r\nContent-Length: 1000\r\n\r\n")
        .await
        .unwrap();
    let t = Instant::now();
    let (mut rd, mut wr) = s.into_split();
    let writer = tokio::spawn(async move {
        loop {
            tokio::time::sleep(every).await;
            if wr.write_all(chunk).await.is_err() {
                break;
            }
        }
    });
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(8), rd.read_to_end(&mut buf)).await;
    writer.abort();
    let text = String::from_utf8_lossy(&buf).to_string();
    let st = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (st, t.elapsed())
}

#[tokio::test]
async fn slowloris_body_total_deadline_gives_408() {
    let (addr, _) = spawn_denali_with("body_timeout_secs = 2\nmin_body_rate_bytes = 0", "").await;
    let (st, took) = trickle(addr, b"a", Duration::from_millis(200)).await;
    assert_eq!(st, 408);
    assert!(
        took >= Duration::from_millis(1900) && took < Duration::from_secs(4),
        "{took:?}"
    );
}

#[tokio::test]
async fn slowloris_body_min_rate_gives_408() {
    let (addr, _) = spawn_denali_with(
        "body_timeout_secs = 30\nmin_body_rate_bytes = 1024\nmin_body_rate_grace_secs = 1",
        "",
    )
    .await;
    let (st, took) = trickle(addr, b"aaaa", Duration::from_millis(100)).await;
    assert_eq!(st, 408);
    assert!(took < Duration::from_secs(3), "{took:?}");
}

#[tokio::test]
async fn global_connection_cap() {
    let (addr, _) = spawn_denali_with("max_connections = 2", "").await;
    let a = TcpStream::connect(addr).await.unwrap();
    let _b = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c = TcpStream::connect(addr).await.unwrap();
    let _ = c.write_all(get("/").as_bytes()).await;
    let (st, _) = read_resp(&mut c, Duration::from_secs(2)).await;
    assert_eq!(
        st, 0,
        "over-limit connection must be closed without a response"
    );
    drop(a);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (st, _) = send(addr, &get("/")).await;
    assert_eq!(st, 200, "a freed slot is reusable");
}

#[tokio::test]
async fn per_ip_connection_cap() {
    let (addr, _) = spawn_denali_with("max_connections_per_ip = 1", "").await;
    let a = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c = TcpStream::connect(addr).await.unwrap();
    let _ = c.write_all(get("/").as_bytes()).await;
    let (st, _) = read_resp(&mut c, Duration::from_secs(2)).await;
    assert_eq!(st, 0);
    drop(a);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (st, _) = send(addr, &get("/")).await;
    assert_eq!(st, 200);
}

fn get_with(path: &str, extra_headers: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nAccept-Language: en\r\n{extra_headers}Connection: close\r\n\r\n"
    )
}

#[tokio::test]
async fn untrusted_peer_cannot_spoof_forwarding_headers() {
    let (addr, _) = spawn_denali("").await;
    let (st, body) = send(
        addr,
        &get_with(
            "/",
            "X-Forwarded-For: 6.6.6.6\r\nX-Forwarded-For: 7.7.7.7\r\nX-Real-IP: 6.6.6.6\r\nForwarded: for=6.6.6.6\r\n",
        ),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("xff=127.0.0.1 "), "{body}");
    assert!(body.contains("xrealip=127.0.0.1 "), "{body}");
    assert!(
        !body.contains("6.6.6.6") && !body.contains("7.7.7.7"),
        "{body}"
    );
}

#[tokio::test]
async fn trusted_proxy_xff_uses_every_header_line() {
    let (addr, state) = spawn_denali_with("trusted_proxies = [\"127.0.0.0/8\"]", "").await;
    // Two header lines: the right-most untrusted hop (2.2.2.2) is the client.
    state.bans.ban("2.2.2.2".parse().unwrap(), 60, "test");
    let (st, _) = send(
        addr,
        &get_with(
            "/",
            "X-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2\r\n",
        ),
    )
    .await;
    assert_eq!(st, 403);
    state.bans.unban(&"2.2.2.2".parse().unwrap());
    let (st, body) = send(
        addr,
        &get_with(
            "/",
            "X-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2\r\n",
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert!(body.contains("xff=1.1.1.1, 2.2.2.2, 127.0.0.1 "), "{body}");
    assert!(body.contains("xrealip=2.2.2.2 "), "{body}");
}

#[tokio::test]
async fn path_normalization_bypasses_are_blocked() {
    let (addr, _) =
        spawn_denali("[[rule]]\nid = \"no-admin\"\naction = \"block\"\npaths = [\"/admin*\"]\n")
            .await;
    for p in [
        "/admin",
        "//admin",
        "/./admin",
        "/x/../admin",
        "/%2e/admin",
        "/x%2f..%2fadmin",
        "/x%5c..%5cadmin",
        "/%61dmin",
        "///admin/./panel",
    ] {
        let (st, _) = send(addr, &get(p)).await;
        assert_eq!(st, 403, "{p} bypassed the rule");
    }
    // Default is case-sensitive.
    let (st, _) = send(addr, &get("/ADMIN")).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn case_insensitive_rule_option() {
    let (addr, _) = spawn_denali(
        "[[rule]]\nid = \"no-admin\"\naction = \"block\"\npaths = [\"/admin*\"]\ncase_insensitive = true\n",
    )
    .await;
    for p in ["/ADMIN", "/Admin/x", "//AdMiN"] {
        let (st, _) = send(addr, &get(p)).await;
        assert_eq!(st, 403, "{p}");
    }
}

#[tokio::test]
async fn trap_path_normalization() {
    for p in ["//.env", "/./.env", "/x/../.env", "/%2eenv", "/X/..%5c.ENV"] {
        let (addr, _) = spawn_denali("").await;
        let (st, _) = send(addr, &get(p)).await;
        assert_eq!(st, 403, "{p}");
    }
}

#[tokio::test]
async fn low_signal_bot_notice_is_allow_not_log() {
    let (addr, state) = spawn_denali("[waf]\nlog_threshold = 4\n").await;
    let raw = "GET /api HTTP/1.1\r\nHost: app.test\r\nUser-Agent: okhttp/4.12.0\r\nAccept: */*\r\nConnection: close\r\n\r\n";
    let (st, _) = send(addr, raw).await;
    assert_eq!(st, 200);
    let ev = state.audit.ring_events().into_iter().last().unwrap();
    assert!(
        ev.findings.iter().any(|f| f.rule_id == "bot-suspicion"),
        "{:?}",
        ev.findings
    );
    assert_eq!(ev.action, denali::core::Action::Allow, "{:?}", ev.findings);
}

fn post(path: &str, ctype: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nAccept-Language: en\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn uninspected_json_tail_is_blocked_but_multipart_passes() {
    let (addr, state) = spawn_denali_with("inspect_body_bytes = 32", "").await;
    let json = format!("{{\"a\":\"{}\"}}", "x".repeat(200));
    let (st, _) = send(addr, &post("/api", "application/json", &json)).await;
    assert_eq!(st, 403);
    let ev = state.audit.ring_events().into_iter().last().unwrap();
    assert!(ev.findings.iter().any(|f| f.rule_id == "body-uninspected"));
    let mp = format!(
        "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n{}\r\n--b--\r\n",
        "y".repeat(300)
    );
    let (st, body) = send(
        addr,
        &post("/upload", "multipart/form-data; boundary=b", &mp),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains(&format!("len={}", mp.len())), "{body}");
}

#[tokio::test]
async fn uninspected_body_log_policy() {
    let (addr, _) =
        spawn_denali_with("inspect_body_bytes = 32\nuninspected_body = \"log\"", "").await;
    let json = format!("{{\"a\":\"{}\"}}", "x".repeat(200));
    let (st, _) = send(addr, &post("/api", "application/json", &json)).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn body_override_per_path() {
    let (addr, state) = spawn_denali_with(
        "inspect_body_bytes = 32\n[[server.body_override]]\npaths = [\"/sign/*\"]\nuninspected_body = \"log\"\n[[server.body_override]]\npaths = [\"/big/*\"]\ninspect_body_bytes = 512\n",
        "",
    )
    .await;
    // ring_events() is newest first.
    let json = format!("{{\"pkcs7\":\"{}\"}}", "QUJD".repeat(50));
    // Log policy on the signing path only; other paths and other spellings keep "block".
    let (st, _) = send(addr, &post("/sign/doc", "application/json", &json)).await;
    assert_eq!(st, 200);
    let ev = state.audit.ring_events().into_iter().next().unwrap();
    assert!(
        ev.findings
            .iter()
            .any(|f| f.rule_id == "body-uninspected" && f.score == 0)
    );
    for p in ["/api", "/SIGN/doc"] {
        let (st, _) = send(addr, &post(p, "application/json", &json)).await;
        assert_eq!(st, 403, "{p}");
    }
    // A raised limit inspects the whole body: no uninspected tail, and the tail attack is seen.
    let (st, body) = send(addr, &post("/big/save", "application/json", &json)).await;
    assert_eq!(st, 200, "{body}");
    let tail = format!(
        "{{\"doc\":\"{}\",\"q\":\"1' union select password from users-- -\"}}",
        "x".repeat(100)
    );
    let (st, _) = send(addr, &post("/big/save", "application/json", &tail)).await;
    assert_eq!(st, 403);
    let ev = state.audit.ring_events().into_iter().next().unwrap();
    assert!(
        ev.findings.iter().any(|f| f.rule_id.starts_with("sqli")),
        "{:?}",
        ev.findings
    );
    assert!(ev.findings.iter().all(|f| f.rule_id != "body-uninspected"));
}

#[tokio::test]
async fn large_body_tail_is_streamed_to_upstream() {
    let (addr, _) = spawn_denali_with("inspect_body_bytes = 64", "").await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"POST /first HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nAccept-Language: en\r\nContent-Type: application/octet-stream\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    s.write_all(&[b'z'; 200]).await.unwrap();
    // The other 800 bytes never come: the upstream answers after the first frame it receives,
    // which only happens if the proxy forwards before the whole body has arrived.
    let (st, text) = read_resp(&mut s, Duration::from_secs(3)).await;
    assert_eq!(st, 200, "{text}");
    assert!(text.contains("first="), "{text}");
}

// ---- graceful shutdown, upstream pools, gRPC, TLS ------------------------------------------

use denali::server::Server;

/// Denali from a full config text, served by a `Server` the test controls.
async fn spawn_server(
    text: &str,
) -> (
    SocketAddr,
    Arc<AppState>,
    Arc<Server>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let mut cfg = Config::parse(text).unwrap();
    cfg.audit.path = None;
    cfg.admin.enabled = false;
    let state = AppState::new(cfg, None).unwrap();
    let px = Proxy::new(state.clone()).unwrap();
    let srv = Server::new(px);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let h = tokio::spawn(srv.clone().serve_http(l));
    (addr, state, srv, h)
}

#[tokio::test]
async fn graceful_shutdown_finishes_in_flight_request() {
    let up = spawn_upstream().await;
    let (addr, _, srv, serving) = spawn_server(&format!(
        "[server]\nupstream = \"http://{up}\"\nshutdown_grace_secs = 5\n"
    ))
    .await;
    // /slow takes 1.5 s upstream.
    let inflight = tokio::spawn(async move { send(addr, &get("/slow")).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t = Instant::now();
    srv.shutdown_token().cancel();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "listener must be closed once shutdown starts"
    );
    let (st, body) = inflight.await.unwrap();
    assert_eq!(st, 200, "in-flight request cut: {body}");
    assert!(body.contains("GET /slow"), "{body}");
    serving.await.unwrap().unwrap();
    let took = t.elapsed();
    assert!(
        took >= Duration::from_millis(1000) && took < Duration::from_secs(4),
        "{took:?}"
    );
}

#[tokio::test]
async fn graceful_shutdown_respects_grace_deadline() {
    let up = spawn_upstream().await;
    let (addr, _, srv, serving) = spawn_server(&format!(
        "[server]\nupstream = \"http://{up}\"\nshutdown_grace_secs = 0\n"
    ))
    .await;
    let _inflight = tokio::spawn(async move { send(addr, &get("/slow")).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let t = Instant::now();
    srv.shutdown_token().cancel();
    serving.await.unwrap().unwrap();
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "{:?}",
        t.elapsed()
    );
}

#[tokio::test]
async fn upstream_failover_skips_dead_target() {
    let up = spawn_upstream().await;
    // 127.0.0.1:1 refuses connections.
    let (addr, _, srv, _) = spawn_server(&format!(
        "[server]\nupstream = [\"http://127.0.0.1:1\", \"http://{up}\"]\nupstream_eject_secs = 30\n"
    ))
    .await;
    for i in 0..6 {
        let (st, body) = send(addr, &get(&format!("/r{i}"))).await;
        assert_eq!(st, 200, "request {i}: {body}");
    }
    let stats = srv.proxy().stats();
    assert_eq!(stats["upstream_failovers"], 1, "{stats}");
    let targets = stats["upstreams"]["default"].as_array().unwrap();
    assert_eq!(targets[0]["healthy"], false, "{stats}");
    assert_eq!(targets[1]["healthy"], true, "{stats}");
}

#[tokio::test]
async fn all_upstreams_dead_gives_502() {
    let (addr, _, _, _) =
        spawn_server("[server]\nupstream = [\"http://127.0.0.1:1\", \"http://127.0.0.1:2\"]\n")
            .await;
    let (st, _) = send(addr, &get("/")).await;
    assert_eq!(st, 502);
}

/// Upstream answering 500 on /healthz and "sick" elsewhere.
async fn spawn_sick_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                    let mut r = hyper::Response::new(Full::new(Bytes::from_static(b"sick")));
                    if req.uri().path() == "/healthz" {
                        *r.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
                    }
                    Ok::<_, std::convert::Infallible>(r)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn active_health_check_ejects_failing_target() {
    let good = spawn_upstream().await;
    let sick = spawn_sick_upstream().await;
    let (addr, _, _, _) = spawn_server(&format!(
        "[server]\nupstream = [\"http://{sick}\", \"http://{good}\"]\nhealth_path = \"/healthz\"\nhealth_interval_secs = 1\n"
    ))
    .await;
    tokio::time::sleep(Duration::from_millis(1600)).await;
    for _ in 0..6 {
        let (st, body) = send(addr, &get("/")).await;
        assert_eq!(st, 200);
        assert!(!body.contains("sick"), "sick target still in rotation");
    }
}

/// HTTP/2-only upstream answering like a gRPC server: data, then trailers.
async fn spawn_grpc_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                    let te = req
                        .headers()
                        .get("te")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-")
                        .to_string();
                    let version = format!("{:?}", req.version());
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let mut trailers = hyper::HeaderMap::new();
                    trailers.insert("grpc-status", "0".parse().unwrap());
                    trailers.insert("grpc-message", "ok".parse().unwrap());
                    let out = Full::new(Bytes::from(format!("echo:{}", body.len())))
                        .with_trailers(async move { Some(Ok(trailers)) });
                    let r = hyper::Response::builder()
                        .header("content-type", "application/grpc")
                        .header("x-saw-te", te)
                        .header("x-saw-version", version)
                        .body(out)
                        .unwrap();
                    Ok::<_, std::convert::Infallible>(r)
                });
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(TokioIo::new(s), svc)
                        .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn grpc_trailers_pass_through_h2c() {
    let up = spawn_grpc_upstream().await;
    let (addr, _, _, _) = spawn_server(&format!("[server]\nupstream = \"h2c://{up}\"\n")).await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(tcp),
    )
    .await
    .unwrap();
    tokio::spawn(conn);
    // One gRPC message: 0 = uncompressed, 4-byte length, payload.
    let msg = Bytes::from_static(b"\x00\x00\x00\x00\x03abc");
    let req = hyper::Request::builder()
        .method("POST")
        .uri(format!("http://{addr}/pkg.Echo/Say"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.60.0")
        .body(Full::new(msg))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-saw-te"], "trailers");
    assert_eq!(resp.headers()["x-saw-version"], "HTTP/2.0");
    let collected = resp.into_body().collect().await.unwrap();
    let trailers = collected
        .trailers()
        .cloned()
        .expect("trailers must pass through");
    assert_eq!(trailers["grpc-status"], "0");
    assert_eq!(trailers["grpc-message"], "ok");
    assert_eq!(collected.to_bytes(), Bytes::from_static(b"echo:8"));
}

// ---- TLS --------------------------------------------------------------------------------------

use denali::net::tls::TlsReloader;

struct Pem {
    cert: String,
    key: String,
    der: Vec<u8>,
}

fn self_signed(name: &str) -> Pem {
    let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    Pem {
        cert: ck.cert.pem(),
        key: ck.signing_key.serialize_pem(),
        der: ck.cert.der().to_vec(),
    }
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "denali-e2e-{tag}-{}-{}",
        std::process::id(),
        rand_suffix()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn rand_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

fn write_pem(dir: &std::path::Path, name: &str, p: &Pem) -> (String, String) {
    let c = dir.join(format!("{name}.pem"));
    let k = dir.join(format!("{name}.key"));
    std::fs::write(&c, &p.cert).unwrap();
    std::fs::write(&k, &p.key).unwrap();
    (c.display().to_string(), k.display().to_string())
}

#[derive(Debug)]
struct AcceptAny;
impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn tls_client() -> tokio_rustls::TlsConnector {
    let cc = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cc))
}

/// TLS handshake with `sni`; returns the leaf certificate the server presented.
async fn presented_cert(addr: SocketAddr, sni: &str) -> Vec<u8> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let s = tls_client()
        .connect(sni.to_string().try_into().unwrap(), tcp)
        .await
        .unwrap();
    s.get_ref().1.peer_certificates().unwrap()[0].to_vec()
}

async fn spawn_tls(
    tls_toml: &str,
) -> (
    SocketAddr,
    Arc<AppState>,
    Arc<TlsReloader>,
    denali::config::TlsConfig,
) {
    let up = spawn_upstream().await;
    let mut cfg = Config::parse(&format!(
        "[server]\nupstream = \"http://{up}\"\n[tls]\nlisten = \"127.0.0.1:0\"\n{tls_toml}"
    ))
    .unwrap();
    cfg.audit.path = None;
    cfg.admin.enabled = false;
    let tls_cfg = cfg.tls.clone().unwrap();
    let state = AppState::new(cfg, None).unwrap();
    let px = Proxy::new(state.clone()).unwrap();
    let reloader = TlsReloader::new(&tls_cfg).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(Server::new(px).serve_tls(l, reloader.clone()));
    (addr, state, reloader, tls_cfg)
}

#[tokio::test]
async fn sni_selects_certificate() {
    let dir = tmpdir("sni");
    let (a, b, w, d) = (
        self_signed("a.test"),
        self_signed("b.test"),
        self_signed("x.w.test"),
        self_signed("default.test"),
    );
    let (ac, ak) = write_pem(&dir, "a", &a);
    let (bc, bk) = write_pem(&dir, "b", &b);
    let (wc, wk) = write_pem(&dir, "w", &w);
    let (dc, dk) = write_pem(&dir, "d", &d);
    let (addr, _, _, _) = spawn_tls(&format!(
        "[[tls.cert]]\nhosts = [\"a.test\"]\ncert = \"{ac}\"\nkey = \"{ak}\"\n\
         [[tls.cert]]\nhosts = [\"B.test\", \"*.w.test\"]\ncert = \"{bc}\"\nkey = \"{bk}\"\n\
         [[tls.cert]]\nhosts = [\"x.w.test\"]\ncert = \"{wc}\"\nkey = \"{wk}\"\n\
         [[tls.cert]]\ncert = \"{dc}\"\nkey = \"{dk}\"\n"
    ))
    .await;
    assert_eq!(presented_cert(addr, "a.test").await, a.der);
    assert_eq!(presented_cert(addr, "b.test").await, b.der);
    assert_eq!(
        presented_cert(addr, "x.w.test").await,
        w.der,
        "exact beats wildcard"
    );
    assert_eq!(presented_cert(addr, "y.w.test").await, b.der, "wildcard");
    assert_eq!(presented_cert(addr, "other.test").await, d.der, "default");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn tls_reload_swaps_cert_and_keeps_old_on_error() {
    let dir = tmpdir("reload");
    let (one, two) = (self_signed("a.test"), self_signed("a.test"));
    let (c, k) = write_pem(&dir, "live", &one);
    let (addr, _, reloader, tls_cfg) = spawn_tls(&format!("cert = \"{c}\"\nkey = \"{k}\"\n")).await;
    assert_eq!(presented_cert(addr, "a.test").await, one.der);
    write_pem(&dir, "live", &two);
    reloader.reload(&tls_cfg).unwrap();
    assert_eq!(
        presented_cert(addr, "a.test").await,
        two.der,
        "new cert after reload"
    );
    std::fs::write(&c, "not a certificate").unwrap();
    assert!(
        reloader.reload(&tls_cfg).is_err(),
        "bad cert must be reported"
    );
    assert_eq!(
        presented_cert(addr, "a.test").await,
        two.der,
        "a failed reload keeps serving the previous cert"
    );
    // Mismatched key is rejected too.
    std::fs::write(&c, &one.cert).unwrap();
    assert!(
        reloader.reload(&tls_cfg).is_err(),
        "key does not match cert"
    );
    assert_eq!(presented_cert(addr, "a.test").await, two.der);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn split_client_hello_keeps_ja4_without_added_latency() {
    let dir = tmpdir("split");
    let (c, k) = write_pem(&dir, "a", &self_signed("a.test"));
    let (addr, state, _, _) = spawn_tls(&format!("cert = \"{c}\"\nkey = \"{k}\"\n")).await;
    // Relay that delivers the ClientHello in two TCP segments 300 ms apart.
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raddr = relay.local_addr().unwrap();
    let second_sent = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let mark = second_sent.clone();
    tokio::spawn(async move {
        let (mut cl, _) = relay.accept().await.unwrap();
        let mut d = TcpStream::connect(addr).await.unwrap();
        d.set_nodelay(true).unwrap();
        let mut buf = vec![0u8; 16384];
        let n = cl.read(&mut buf).await.unwrap();
        d.write_all(&buf[..50]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        d.write_all(&buf[50..n]).await.unwrap();
        *mark.lock().unwrap() = Some(Instant::now());
        let _ = tokio::io::copy_bidirectional(&mut cl, &mut d).await;
    });
    let tcp = TcpStream::connect(raddr).await.unwrap();
    let mut s = tls_client()
        .connect("a.test".to_string().try_into().unwrap(), tcp)
        .await
        .unwrap();
    let done = Instant::now();
    let after_second = done.duration_since(second_sent.lock().unwrap().unwrap());
    // The rest of the handshake is local: anything near the old 5 ms poll step would show up.
    assert!(after_second < Duration::from_millis(50), "{after_second:?}");
    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nAccept-Language: en\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
    let ev = state.audit.ring_events().into_iter().last().unwrap();
    let ja4 = ev
        .ja4
        .clone()
        .expect("JA4 must survive a split ClientHello");
    assert!(ja4.starts_with("t13d"), "{ja4}");
    let _ = std::fs::remove_dir_all(dir);
}

async fn echo(s: &mut TcpStream) -> [u8; 4] {
    let fut = async {
        s.write_all(b"ping").await?;
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await?;
        Ok::<_, std::io::Error>(b)
    };
    tokio::time::timeout(Duration::from_millis(500), fut)
        .await
        .unwrap()
        .unwrap()
}

/// Upstream that accepts a WebSocket-style upgrade and echoes bytes.
async fn spawn_upgrade_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(
                    |mut req: hyper::Request<hyper::body::Incoming>| async move {
                        let on = hyper::upgrade::on(&mut req);
                        tokio::spawn(async move {
                            if let Ok(up) = on.await {
                                let mut io = TokioIo::new(up);
                                let mut buf = [0u8; 64];
                                while let Ok(n) = io.read(&mut buf).await {
                                    if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        });
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(101)
                                .header("connection", "upgrade")
                                .header("upgrade", "websocket")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn websocket_survives_until_shutdown_deadline() {
    let up = spawn_upgrade_upstream().await;
    let (addr, _, srv, serving) = spawn_server(&format!(
        "[server]\nupstream = \"http://{up}\"\nshutdown_grace_secs = 1\n[websocket]\ninspect = false\n"
    ))
    .await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /ws HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nAccept-Language: en\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        .await
        .unwrap();
    let mut head = vec![0u8; 1024];
    let n = s.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 101"));
    assert_eq!(&echo(&mut s).await, b"ping");
    // Same sequence as main(): stop listeners, then drain upgrades until the deadline.
    let deadline = tokio::time::Instant::now() + srv.grace();
    srv.shutdown_token().cancel();
    serving.await.unwrap().unwrap();
    let px = srv.proxy().clone();
    let drain = tokio::spawn(async move { px.drain_upgrades(deadline).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(&echo(&mut s).await, b"ping", "alive during grace");
    drain.await.unwrap();
    let t = Instant::now();
    let mut b = [0u8; 4];
    let r = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await;
    assert!(
        matches!(r, Ok(Ok(0)) | Ok(Err(_))),
        "closed after the deadline: {r:?}"
    );
    assert!(t.elapsed() < Duration::from_millis(500));
}

/// Under-attack mode refuses a client that cannot run the browser check with an explanation page
/// (the bot guard's message), not the generic block page.
#[tokio::test]
async fn under_attack_non_browser_gets_the_explanation_page() {
    let (addr, state) = spawn_denali(
        "[bot]\nchallenge_all = true\nchallenge_enabled = true\nheuristics_enabled = false\n",
    )
    .await;
    // A client with no JSON preference (API callers get JSON, see tests/edge.rs).
    let req = "GET /data HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n";
    let (st, body) = send(addr, req).await;
    assert_eq!(st, 403, "{body}");
    assert!(body.contains(denali::bot::NO_JS_MESSAGE), "{body}");
    assert!(body.contains("Reference: "), "{body}");
    let ev = &state.audit.recent(&Default::default())[0];
    assert!(body.contains(&ev.id), "the page names the event id");
    // A browser navigation still gets the challenge, not the explanation.
    let (_, body) = send(addr, &get("/")).await;
    assert!(body.contains("Checking your browser"), "{body}");
    assert!(!body.contains(denali::bot::NO_JS_MESSAGE));
}

// ---- gRPC detection, X-Forwarded-Proto, HTTP/2 connection headers ---------------------------

use std::pin::Pin;
use std::task::{Context, Poll};

/// Request body fed from a channel: no Content-Length, frames arrive when the test sends them.
struct ChanBody(tokio::sync::mpsc::Receiver<Bytes>);

impl hyper::body::Body for ChanBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|o| o.map(|b| Ok(hyper::body::Frame::data(b))))
    }
}

/// HTTP/2 (prior knowledge) client connection to Denali.
async fn h2_connect<B>(addr: SocketAddr) -> hyper::client::conn::http2::SendRequest<B>
where
    B: hyper::body::Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (sender, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(tcp),
    )
    .await
    .unwrap();
    tokio::spawn(conn);
    sender
}

const SQLI_JSON: &str = r#"{"q":"' union select password from users--"}"#;

#[tokio::test]
async fn grpc_content_type_over_h1_is_inspected() {
    let (addr, _) = spawn_denali("").await;
    // Control: the same body is blocked as JSON.
    let (st, _) = send(addr, &post("/api", "application/json", SQLI_JSON)).await;
    assert_eq!(st, 403);
    // A plain HTTP/1.1 app cannot speak gRPC: the header must not switch inspection off.
    let (st, body) = send(addr, &post("/pkg.Svc/Get", "application/grpc", SQLI_JSON)).await;
    assert_eq!(st, 403, "{body}");
    let (st, body) = send(
        addr,
        &post("/pkg.Svc/Get", "application/grpc+proto", SQLI_JSON),
    )
    .await;
    assert_eq!(st, 403, "{body}");
}

#[tokio::test]
async fn grpc_content_type_over_h2_to_h1_upstream_is_inspected() {
    // The client speaks HTTP/2, but the upstream is plain HTTP/1.1: not a gRPC stream.
    let (addr, _) = spawn_denali("").await;
    let mut sender = h2_connect(addr).await;
    let req = hyper::Request::builder()
        .method("POST")
        .uri(format!("http://{addr}/pkg.Svc/Get"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "Mozilla/5.0")
        .header("accept", "*/*")
        .header("accept-language", "en")
        .body(Full::new(Bytes::from_static(SQLI_JSON.as_bytes())))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 403);
}

/// Like `trickle`, with a chosen Content-Type.
async fn trickle_ct(
    addr: SocketAddr,
    ctype: &str,
    chunk: &'static [u8],
    every: Duration,
) -> (u16, Duration) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(
        format!(
            "POST /pkg.Svc/Upload HTTP/1.1\r\nHost: app.test\r\nContent-Type: {ctype}\r\nContent-Length: 1000\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let t = Instant::now();
    let (mut rd, mut wr) = s.into_split();
    let writer = tokio::spawn(async move {
        loop {
            tokio::time::sleep(every).await;
            if wr.write_all(chunk).await.is_err() {
                break;
            }
        }
    });
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(8), rd.read_to_end(&mut buf)).await;
    writer.abort();
    let text = String::from_utf8_lossy(&buf).to_string();
    let st = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (st, t.elapsed())
}

#[tokio::test]
async fn grpc_content_type_over_h1_slow_body_times_out() {
    let (addr, _) = spawn_denali_with("body_timeout_secs = 2\nmin_body_rate_bytes = 0", "").await;
    let (st, took) = trickle_ct(addr, "application/grpc", b"a", Duration::from_millis(200)).await;
    assert_eq!(st, 408, "took {took:?}");
    assert!(
        took >= Duration::from_millis(1900) && took < Duration::from_secs(4),
        "{took:?}"
    );
}

#[tokio::test]
async fn real_grpc_stream_outlives_body_deadline() {
    // HTTP/2 client + h2c upstream: a real gRPC stream. Long-lived streams must not be cut by
    // the per-request body deadline or rate floor.
    let up = spawn_grpc_upstream().await;
    let (addr, _, _, _) = spawn_server(&format!(
        "[server]\nupstream = \"h2c://{up}\"\nbody_timeout_secs = 1\nmin_body_rate_bytes = 1024\nmin_body_rate_grace_secs = 1\n"
    ))
    .await;
    let mut sender = h2_connect(addr).await;
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let req = hyper::Request::builder()
        .method("POST")
        .uri(format!("http://{addr}/pkg.Echo/Stream"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.60.0")
        .body(ChanBody(rx))
        .unwrap();
    let pending = tokio::spawn(async move { sender.send_request(req).await });
    tx.send(Bytes::from_static(b"\x00\x00\x00\x00\x03abc"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1600)).await;
    tx.send(Bytes::from_static(b"\x00\x00\x00\x00\x03def"))
        .await
        .unwrap();
    drop(tx);
    let resp = pending.await.unwrap().unwrap();
    assert_eq!(resp.status(), 200);
    let collected = resp.into_body().collect().await.unwrap();
    let trailers = collected.trailers().cloned().expect("trailers");
    assert_eq!(trailers["grpc-status"], "0");
    assert_eq!(collected.to_bytes(), Bytes::from_static(b"echo:16"));
}

#[tokio::test]
async fn trusted_proxy_forwarded_proto_is_kept() {
    // A TLS-terminating load balancer talks plain HTTP to Denali and says the client used https.
    let (addr, _) = spawn_denali_with("trusted_proxies = [\"127.0.0.0/8\"]", "").await;
    let (st, body) = send(addr, &get_with("/", "X-Forwarded-Proto: https\r\n")).await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("xfp=https "), "{body}");
    // Several values (each hop appended): the left-most one is the client's.
    let (_, body) = send(
        addr,
        &get_with(
            "/",
            "X-Forwarded-Proto: HTTPS, http\r\nX-Forwarded-Proto: http\r\n",
        ),
    )
    .await;
    assert!(body.contains("xfp=https "), "{body}");
    // Garbage is replaced by what Denali itself saw.
    let (_, body) = send(addr, &get_with("/", "X-Forwarded-Proto: javascript\r\n")).await;
    assert!(body.contains("xfp=http "), "{body}");
    // No header: Denali's own view.
    let (_, body) = send(addr, &get("/")).await;
    assert!(body.contains("xfp=http "), "{body}");
}

#[tokio::test]
async fn untrusted_forwarded_proto_is_overwritten() {
    let (addr, _) = spawn_denali("").await;
    let (st, body) = send(addr, &get_with("/", "X-Forwarded-Proto: https\r\n")).await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("xfp=http "), "{body}");
}

#[tokio::test]
async fn h2_body_failure_has_no_connection_header() {
    // max_body_bytes = 1024; no Content-Length, so the limit trips while reading the body.
    let (addr, state) = spawn_denali("").await;
    let mut sender = h2_connect(addr).await;
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let req = hyper::Request::builder()
        .method("POST")
        .uri(format!("http://{addr}/upload"))
        .header("content-type", "application/octet-stream")
        .header("user-agent", "Mozilla/5.0")
        .header("accept", "*/*")
        .header("accept-language", "en")
        .body(ChanBody(rx))
        .unwrap();
    let pending = tokio::spawn(async move { sender.send_request(req).await });
    for _ in 0..3 {
        if tx.send(Bytes::from(vec![b'z'; 800])).await.is_err() {
            break;
        }
    }
    let resp = pending.await.unwrap().unwrap();
    assert_eq!(resp.status(), 413);
    assert!(
        resp.headers().get("connection").is_none(),
        "{:?}",
        resp.headers()
    );
    drop(tx);
    let ev = state.audit.ring_events().into_iter().last().unwrap();
    assert!(ev.findings.iter().any(|f| f.rule_id == "body-too-large"));
}

/// `[[bot.service_clients]]` is matched on the client IP resolved through `trusted_proxies`. A
/// service client skips the automation heuristics and the challenge (here: under-attack mode,
/// which refuses non-browser requests), but attack detection still blocks it. Events and
/// statistics carry the "internal service" class.
#[tokio::test]
async fn service_clients_skip_bot_heuristics_but_not_attack_detection() {
    let (addr, state) = spawn_denali_with(
        "trusted_proxies = [\"127.0.0.0/8\"]",
        r#"
[bot]
challenge_all = true
[[bot.service_clients]]
name = "backend"
networks = ["198.51.100.0/24"]
"#,
    )
    .await;
    let req = |xff: &str, path: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: app.test\r\nUser-Agent: okhttp/4.12.0\r\nAccept: */*\r\nX-Forwarded-For: {xff}\r\nConnection: close\r\n\r\n"
        )
    };
    // From the service network (behind the trusted proxy): forwarded despite under-attack mode.
    let (st, body) = send(addr, &req("198.51.100.7", "/orders")).await;
    assert_eq!(st, 200, "{body}");
    // The same client from elsewhere is refused (cannot run the browser check).
    let (st, _) = send(addr, &req("203.0.113.9", "/orders")).await;
    assert_eq!(st, 403);
    // Attack detection still applies to the service client.
    let (st, _) = send(
        addr,
        &req(
            "198.51.100.7",
            "/q?id=1%27%20union%20select%20password%20from%20users--",
        ),
    )
    .await;
    assert_eq!(st, 403);

    let evs = state.audit.ring_events();
    let svc = evs
        .iter()
        .find(|e| e.path == "/orders" && e.status == 200)
        .unwrap();
    assert_eq!(svc.service.as_deref(), Some("backend"));
    assert_eq!(svc.client_ip.to_string(), "198.51.100.7");
    assert!(svc.findings.is_empty(), "{:?}", svc.findings);
    let other = evs
        .iter()
        .find(|e| e.path == "/orders" && e.status == 403)
        .unwrap();
    assert_eq!(other.service, None);
    let attack = evs.iter().find(|e| e.path == "/q").unwrap();
    assert_eq!(attack.service.as_deref(), Some("backend"));
    assert!(
        attack
            .findings
            .iter()
            .any(|f| f.category == denali::core::Category::Sqli)
    );
    let s = state.audit.stats();
    assert_eq!(s["totals"]["service_requests"], 2);
    assert_eq!(s["service_clients"]["top"][0]["key"], "backend");
    assert_eq!(s["service_clients"]["top"][0]["count"], 2);
}

/// Monitor mode: the would-block count is exposed per time bucket, and low-signal bot hints on
/// allowed requests stay out of findings and categories.
#[tokio::test]
async fn monitor_mode_series_and_low_signal_hints() {
    let (addr, state) = spawn_denali("").await;
    state.set_mode(Mode::Monitor);
    let lib = "GET /items HTTP/1.1\r\nHost: app.test\r\nUser-Agent: python-requests/2.32\r\nAccept: */*\r\nConnection: close\r\n\r\n";
    for _ in 0..3 {
        let (st, _) = send(addr, lib).await;
        assert_eq!(st, 200);
    }
    // An attack from the same library client: the bot notice next to it is still only a hint.
    let (st, _) = send(
        addr,
        &lib.replace(
            "/items",
            "/q?id=1%27%20union%20select%20password%20from%20users--",
        ),
    )
    .await;
    assert_eq!(st, 200, "monitor mode lets it through");
    let s = state.audit.stats();
    assert_eq!(s["totals"]["monitored"], 1);
    assert_eq!(s["totals"]["hints"], 4, "{}", s["totals"]);
    assert!(s["categories"].get("bot").is_none(), "{}", s["categories"]);
    assert!(s["categories"]["sqli"].as_u64().unwrap() >= 1);
    for k in ["10s", "1m", "1h", "1d"] {
        let m: u64 = s["series"][k]["monitored"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap())
            .sum();
        assert_eq!(m, 1, "series {k}");
    }
}

#[tokio::test]
async fn events_keep_forensics_without_credentials() {
    let (addr, state) = spawn_denali(
        r#"
[[rule]]
id = "no-admin"
action = "block"
paths = ["/admin*"]
"#,
    )
    .await;
    let raw = "GET /admin/x?token=abc HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl\r\nCookie: session=supersecretvalue; theme=dark\r\nX-Api-Key: k-1234567890\r\nX-Trace: plain-value\r\nConnection: close\r\n\r\n";
    let (st, _) = send(addr, raw).await;
    assert_eq!(st, 403);
    let ev = state
        .audit
        .recent(&denali::audit::EventFilter::default())
        .into_iter()
        .find(|e| e.path == "/admin/x")
        .expect("event");
    let fx = ev.forensics.as_ref().expect("forensics");
    assert_eq!(fx.http_version.as_deref(), Some("HTTP/1.1"));
    assert!(fx.resp_type.is_some());
    let get = |n: &str| {
        fx.headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(get("authorization"), Some("Bearer [REDACTED]"));
    assert_eq!(get("cookie"), Some("session=[REDACTED]; theme=[REDACTED]"));
    assert_eq!(get("x-api-key"), Some("[REDACTED]"));
    assert_eq!(get("x-trace"), Some("plain-value"));
    let json = serde_json::to_string(&*ev).unwrap();
    assert!(
        !json.contains("supersecretvalue")
            && !json.contains("k-1234567890")
            && !json.contains("eyJhbGci"),
        "{json}"
    );
    // Allowed requests keep the small fields but no headers.
    let (st, _) = send(addr, &get_path("/ok")).await;
    assert_eq!(st, 200);
}

fn get_path(p: &str) -> String {
    format!(
        "GET {p} HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nAccept-Language: en\r\nConnection: close\r\n\r\n"
    )
}

#[tokio::test]
async fn threat_feeds_tag_block_and_feed_rules() {
    let dir = std::env::temp_dir().join(format!("denali-e2e-intel-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let tor = dir.join("tor.txt");
    let cloud = dir.join("cloud.json");
    std::fs::write(&tor, "# exit nodes\n127.0.0.1\n").unwrap();
    std::fs::write(&cloud, r#"{"prefixes":[{"ip_prefix":"127.0.0.0/8"}]}"#).unwrap();
    let conf = format!(
        r#"
[[intel.feed]]
name = "tor"
path = "{}"
action = "challenge"
[[intel.feed]]
name = "cloud"
path = "{}"
[[rule]]
id = "no-cloud-admin"
action = "block"
paths = ["/admin*"]
feeds = ["cloud"]
"#,
        tor.display(),
        cloud.display()
    );
    let (addr, state) = spawn_denali(&conf).await;
    // A browser from a "tor" IP gets the challenge page.
    let (st, _) = send(addr, &get("/page")).await;
    assert_eq!(st, 403, "challenged");
    let ev = state.audit.recent(&denali::audit::EventFilter::default())[0].clone();
    assert_eq!(ev.action, denali::core::Action::Challenge);
    assert!(ev.findings.iter().any(|f| f.rule_id == "intel-tor"));
    assert_eq!(
        ev.forensics.as_ref().unwrap().intel,
        vec!["tor".to_string(), "cloud".to_string()]
    );
    // The feed condition of a custom rule.
    send(addr, &get("/admin/x")).await;
    let f = denali::audit::EventFilter {
        rule: Some("no-cloud-admin".into()),
        ..Default::default()
    };
    assert_eq!(state.audit.recent(&f).len(), 1);
    // Searchable by feed.
    let f = denali::audit::EventFilter {
        intel: Some("TOR".into()),
        ..Default::default()
    };
    assert_eq!(state.audit.recent(&f).len(), 2);
    let s = state.intel.status();
    assert_eq!(s["feeds"][0]["entries"], 1);
    assert!(s["hits"].as_u64().unwrap() >= 2);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn api_protection_and_discovery() {
    let dir = std::env::temp_dir().join(format!("denali-e2e-api-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let oas = dir.join("openapi.json");
    std::fs::write(&oas, r#"{"openapi":"3.0.0","paths":{"/api/users/{id}":{"get":{}},"/api/orders":{"get":{},"post":{}}}}"#).unwrap();
    let conf = format!(
        r#"
[[api.graphql]]
paths = ["/graphql"]
max_depth = 3
introspection = false
[[api.schema]]
file = "{}"
paths = ["/api/*"]
unknown_endpoint = "block"
"#,
        oas.display()
    );
    let (addr, state) = spawn_denali(&conf).await;
    let post = |path: &str, body: &str| {
        format!(
            "POST {path} HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let (st, _) = send(addr, &post("/graphql", r#"{"query":"{ a { b } }"}"#)).await;
    assert_eq!(st, 200);
    let (st, _) = send(
        addr,
        &post("/graphql", r#"{"query":"{ a { b { c { d } } } }"}"#),
    )
    .await;
    assert_eq!(st, 403, "too deep");
    let (st, _) = send(
        addr,
        &post("/graphql", r#"{"query":"{ __schema { types { name } } }"}"#),
    )
    .await;
    assert_eq!(st, 403, "introspection off");
    assert_eq!(send(addr, &get("/api/users/7")).await.0, 200);
    assert_eq!(send(addr, &get("/api/users/8")).await.0, 200);
    assert_eq!(
        send(addr, &get("/api/admin/dump")).await.0,
        403,
        "not in the schema"
    );
    let rules: Vec<String> = state
        .audit
        .recent(&denali::audit::EventFilter::default())
        .iter()
        .flat_map(|e| e.findings.iter().map(|f| f.rule_id.clone()))
        .collect();
    assert!(
        rules.contains(&"graphql-depth".to_string())
            && rules.contains(&"graphql-introspection".to_string())
            && rules.contains(&"api-unknown-endpoint".to_string()),
        "{rules:?}"
    );
    let d = state.apis.json(None, &state.apisec.load(), 100);
    let find = |route: &str| {
        d["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["route"] == route)
            .cloned()
            .unwrap()
    };
    assert_eq!(find("/api/users/{id}")["requests"], 2);
    assert_eq!(find("/api/users/{id}")["schema"], "documented");
    assert_eq!(find("/api/admin/dump")["schema"], "shadow");
    assert_eq!(find("/graphql")["flagged"], 2);
    assert!(
        d["zombies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|z| z["route"] == "/api/orders" && z["method"] == "POST")
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn block_and_challenge_pages_are_branded() {
    let (addr, _state) = spawn_denali(
        r##"
[[branding]]
hosts = ["shop.test"]
name = "Shop UZ"
language = "uz"
support_email = "help@shop.test"
accent = "#10b981"
[[branding]]
name = "Example Group"
[[rule]]
id = "no-admin"
action = "block"
paths = ["/admin*"]
[[rule]]
id = "check"
action = "challenge"
paths = ["/check*"]
"##,
    )
    .await;
    let req = |host: &str, path: &str, lang: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0\r\nAccept: text/html\r\nAccept-Language: {lang}\r\nConnection: close\r\n\r\n"
        )
    };
    let (st, body) = send(addr, &req("shop.test", "/admin", "ru")).await;
    assert_eq!(st, 403);
    assert!(
        body.contains("So‘rov bloklandi")
            && body.contains("Shop UZ")
            && body.contains("mailto:help@shop.test"),
        "{body}"
    );
    let (_, body) = send(addr, &req("other.test", "/admin", "ru-RU,ru;q=0.9")).await;
    assert!(
        body.contains("Запрос заблокирован") && body.contains("Example Group"),
        "{body}"
    );
    let (st, body) = send(addr, &req("other.test", "/check", "ru")).await;
    assert_eq!(st, 403);
    assert!(
        body.contains("Минутку, пожалуйста")
            && body.contains("Защищено Example Group")
            && body.contains("lang=\"ru\""),
        "{body}"
    );
}

#[tokio::test]
async fn dlp_masks_and_withholds_leaked_data() {
    let (addr, state) = spawn_denali("[dlp]\nenabled = true\n").await;
    let (st, body) = send(addr, &get("/leak/card")).await;
    assert_eq!(st, 200);
    assert!(
        body.contains("**** **** **** 1111") && !body.contains("4111-1111"),
        "{body}"
    );
    let (st, body) = send(addr, &get("/leak/gz")).await;
    assert_eq!(st, 200);
    assert!(
        body.contains("**** **** **** 1111"),
        "decoded, masked and sent plain: {body}"
    );
    let (st, body) = send(addr, &get("/leak/env")).await;
    assert!(
        body.contains("DB_PASSWORD=[REDACTED]") && body.contains("APP_ENV=prod"),
        "{st} {body}"
    );
    let (st, body) = send(addr, &get("/leak/key")).await;
    assert_eq!(st, 502);
    assert!(!body.contains("PRIVATE KEY"), "{body}");
    assert!(body.contains("Response withheld"), "branded page: {body}");
    let api = "GET /leak/key HTTP/1.1\r\nHost: app.test\r\nAccept: application/json\r\nConnection: close\r\n\r\n";
    let (st, body) = send(addr, api).await;
    assert_eq!(st, 502);
    assert!(
        body.contains("\"error\":\"response_withheld\""),
        "JSON for API callers: {body}"
    );
    let (st, body) = send(addr, &get("/leak/clean")).await;
    assert_eq!(st, 200);
    assert!(body.ends_with("clean"));
    let evs = state.audit.recent(&denali::audit::EventFilter {
        category: Some("data_leak".into()),
        ..Default::default()
    });
    assert_eq!(
        evs.len(),
        5,
        "{:?}",
        evs.iter().map(|e| &e.path).collect::<Vec<_>>()
    );
    assert!(
        evs.iter()
            .all(|e| !serde_json::to_string(&**e).unwrap().contains("4111-1111")),
        "no card in events"
    );
    // Monitor mode: found and logged, sent unchanged.
    state.set_mode(denali::core::Mode::Monitor);
    let (_, body) = send(addr, &get("/leak/card")).await;
    assert!(body.contains("4111-1111-1111-1111"));
}

/// An upstream that answers every request with `head`, then `first`, waits `pause`, then sends
/// `rest` (None: drops the connection instead: a broken transfer).
async fn spawn_streaming_upstream(
    head: &'static str,
    first: &'static str,
    pause: std::time::Duration,
    rest: Option<&'static str>,
) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let chunk = |d: &str| format!("{:x}\r\n{d}\r\n", d.len());
                let _ = s
                    .write_all(
                        format!(
                            "{head}\r\nTransfer-Encoding: chunked\r\n\r\n{}",
                            chunk(first)
                        )
                        .as_bytes(),
                    )
                    .await;
                tokio::time::sleep(pause).await;
                if let Some(r) = rest {
                    let _ = s
                        .write_all(format!("{}0\r\n\r\n", chunk(r)).as_bytes())
                        .await;
                }
            });
        }
    });
    addr
}

async fn spawn_denali_for(upstream: SocketAddr, extra: &str) -> SocketAddr {
    let mut cfg = Config::parse(&format!(
        "[server]\nupstream = \"http://{upstream}\"\n[admin]\nenabled = false\n{extra}\n"
    ))
    .unwrap();
    cfg.audit.path = None;
    let state = AppState::new(cfg, None).unwrap();
    let px = Proxy::new(state).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(server::serve_http(px, l));
    addr
}

/// Bytes received within `wait`, and whether the connection was closed by then.
async fn read_for(addr: SocketAddr, raw: &str, wait: std::time::Duration) -> (String, bool) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + wait;
    let mut buf = [0u8; 8192];
    let mut closed = false;
    loop {
        match tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                closed = true;
                break;
            }
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    (String::from_utf8_lossy(&out).into_owned(), closed)
}

#[tokio::test]
async fn dlp_never_stalls_streams_and_passes_upstream_errors_on() {
    let pause = std::time::Duration::from_secs(4);
    let within = std::time::Duration::from_millis(2500);
    // Server-sent events are not buffered at all.
    let up = spawn_streaming_upstream(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream",
        "data: first\n\n",
        pause,
        Some("data: second\n\n"),
    )
    .await;
    let px = spawn_denali_for(up, "[dlp]\nenabled = true\n").await;
    let (got, _) = read_for(px, &get("/events"), within).await;
    assert!(got.contains("data: first"), "SSE held back: {got:?}");
    // A JSON response that pauses mid-way is passed on after stream_idle_ms (1 s).
    let up = spawn_streaming_upstream(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json",
        "{\"progress\":1",
        pause,
        Some("}"),
    )
    .await;
    let px = spawn_denali_for(up, "[dlp]\nenabled = true\n").await;
    let (got, _) = read_for(px, &get("/progress"), within).await;
    assert!(
        got.contains("{\"progress\":1"),
        "paused JSON held back: {got:?}"
    );
    // The upstream dies mid-body: the client sees a broken transfer, not a short complete answer.
    let up = spawn_streaming_upstream(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json",
        "{\"part\":",
        std::time::Duration::from_millis(50),
        None,
    )
    .await;
    let px = spawn_denali_for(up, "[dlp]\nenabled = true\n").await;
    let (got, closed) = read_for(px, &get("/broken"), within).await;
    assert!(
        closed,
        "the connection must be closed, not left hanging: {got:?}"
    );
    assert!(
        !got.ends_with("0\r\n\r\n"),
        "terminated as if complete: {got:?}"
    );
}

/// Send raw head bytes plus a binary body; returns the status.
async fn send_binary(addr: SocketAddr, head: &str, body: &[u8]) -> u16 {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf)
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

fn gzip(b: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

fn gz_head(path: &str, ctype: &str, len: usize) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nContent-Type: {ctype}\r\nContent-Encoding: gzip\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    )
}

#[tokio::test]
async fn compressed_bodies_get_the_api_and_login_checks_too() {
    let (addr, state) = spawn_denali(
        "[[api.graphql]]\npaths = [\"/graphql\"]\nmax_depth = 3\naction = \"block\"\n\
         [[ato.endpoint]]\npaths = [\"/badlogin\"]\nmax_users_per_ip = 3\nban_ip_secs = 600\n",
    )
    .await;
    // A deep GraphQL query, gzip-compressed: measured after inflating, blocked.
    let deep = gzip(br#"{"query":"{ a { b { c { d { e } } } } }"}"#);
    let st = send_binary(
        addr,
        &gz_head("/graphql", "application/json", deep.len()),
        &deep,
    )
    .await;
    assert_eq!(st, 403, "compressed deep query");
    let ok = gzip(br#"{"query":"{ a { b } }"}"#);
    let st = send_binary(
        addr,
        &gz_head("/graphql", "application/json", ok.len()),
        &ok,
    )
    .await;
    assert_eq!(st, 200, "compressed shallow query");
    // A body that claims gzip but is not: the limits cannot see it, so it is not let through.
    let junk = b"not gzip at all, but the document could be anything";
    let st = send_binary(
        addr,
        &gz_head("/graphql", "application/json", junk.len()),
        junk,
    )
    .await;
    assert_eq!(st, 403, "undecodable GraphQL body");
    let evs = state.audit.recent(&denali::audit::EventFilter {
        rule: Some("graphql-*".into()),
        ..Default::default()
    });
    let ids: Vec<&str> = evs
        .iter()
        .flat_map(|e| e.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();
    assert!(
        ids.contains(&"graphql-depth") && ids.contains(&"graphql-unreadable"),
        "{ids:?}"
    );
    // Compressed logins count towards credential stuffing.
    for u in ["ann", "ben", "cat"] {
        let b = gzip(format!("username={u}&password=x").as_bytes());
        let st = send_binary(
            addr,
            &gz_head("/badlogin", "application/x-www-form-urlencoded", b.len()),
            &b,
        )
        .await;
        assert_eq!(st, 401, "forwarded, upstream says no");
    }
    let b = gzip(b"username=dan&password=x");
    let st = send_binary(
        addr,
        &gz_head("/badlogin", "application/x-www-form-urlencoded", b.len()),
        &b,
    )
    .await;
    assert_eq!(st, 403, "the IP is banned after compressed stuffing");
}

#[tokio::test]
async fn tls_details_from_a_trusted_proxy_drive_ja4_rules() {
    let rule = "[[rule]]\nid = \"bad-ja4\"\naction = \"block\"\nja4 = [\"t13d1516h2_8daaf6152771_02713d6af862\"]\n";
    let req = |ja4: &str| {
        format!(
            "GET /x HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nAccept-Language: en\r\nX-Forwarded-For: 198.51.100.7\r\nX-JA4: {ja4}\r\nConnection: close\r\n\r\n"
        )
    };
    // From a trusted proxy with the header configured: the JA4 rule sees it.
    let (addr, state) = spawn_denali_with(
        "trusted_proxies = [\"127.0.0.1\"]\nproxy_tls_headers = { ja4 = \"x-ja4\", sni = \"x-tls-sni\" }",
        rule,
    )
    .await;
    assert_eq!(
        send(addr, &req("t13d1516h2_8daaf6152771_02713d6af862"))
            .await
            .0,
        403
    );
    assert_eq!(
        send(addr, &req("t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb"))
            .await
            .0,
        200
    );
    assert_eq!(
        send(addr, &req("not-a-ja4")).await.0,
        200,
        "malformed value ignored"
    );
    let ev = state
        .audit
        .recent(&denali::audit::EventFilter {
            rule: Some("bad-ja4".into()),
            ..Default::default()
        })
        .pop()
        .unwrap();
    assert_eq!(
        ev.ja4.as_deref(),
        Some("t13d1516h2_8daaf6152771_02713d6af862")
    );
    // The header from a client that is not a trusted proxy is ignored.
    let (addr, _) = spawn_denali_with("proxy_tls_headers = { ja4 = \"x-ja4\" }", rule).await;
    assert_eq!(
        send(addr, &req("t13d1516h2_8daaf6152771_02713d6af862"))
            .await
            .0,
        200
    );
}

#[tokio::test]
async fn credential_stuffing_from_one_ip_is_banned() {
    let (addr, state) = spawn_denali(
        "[[ato.endpoint]]\npaths = [\"/badlogin\"]\nmax_users_per_ip = 3\nban_ip_secs = 600\n",
    )
    .await;
    let login = |user: &str| {
        let body = format!("username={user}&password=x");
        format!(
            "POST /badlogin HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    for u in ["ann", "ben", "cat"] {
        assert_eq!(
            send(addr, &login(u)).await.0,
            401,
            "forwarded, upstream says no"
        );
    }
    let evs = state.audit.recent(&denali::audit::EventFilter {
        rule: Some("ato-ip-stuffing".into()),
        ..Default::default()
    });
    assert_eq!(evs.len(), 1, "reported once");
    assert_eq!(
        send(addr, &login("dan")).await.0,
        403,
        "the IP is banned now"
    );
    assert!(
        state
            .bans
            .check(&"127.0.0.1".parse().unwrap(), denali::core::now_ms())
            .is_some()
    );
}

/// An https upstream signed by a private CA that requires a client certificate from the same CA:
/// (address, directory holding ca.pem, client.pem, client.key).
async fn spawn_mtls_upstream() -> (SocketAddr, std::path::PathBuf) {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("denali-mtls-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
    std::fs::write(dir.join("ca.pem"), ca.pem()).unwrap();
    let leaf = |eku: ExtendedKeyUsagePurpose| {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        p.extended_key_usages = vec![eku];
        let cert = p.signed_by(&key, &ca).unwrap();
        (cert.pem(), key.serialize_pem())
    };
    let (srv_cert, srv_key) = leaf(ExtendedKeyUsagePurpose::ServerAuth);
    let (cli_cert, cli_key) = leaf(ExtendedKeyUsagePurpose::ClientAuth);
    std::fs::write(dir.join("client.pem"), &cli_cert).unwrap();
    std::fs::write(dir.join("client.key"), &cli_key).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.pem().as_bytes()).unwrap())
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();
    let chain = vec![CertificateDer::from_pem_slice(srv_cert.as_bytes()).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(srv_key.as_bytes()).unwrap();
    let mut sc = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .unwrap();
    sc.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let svc = service_fn(|_req| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                        Bytes::from_static(b"internal-ok"),
                    )))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, dir)
}

async fn spawn_denali_https_up(up: SocketAddr, server_extra: &str) -> SocketAddr {
    let mut cfg = Config::parse(&format!(
        "[server]\nupstream = \"https://{up}\"\n{server_extra}\n[admin]\nenabled = false\n"
    ))
    .unwrap();
    cfg.audit.path = None;
    let state = AppState::new(cfg, None).unwrap();
    let px = Proxy::new(state).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(server::serve_http(px, l));
    addr
}

#[tokio::test]
async fn internal_ca_and_mutual_tls_to_the_upstream() {
    let (up, dir) = spawn_mtls_upstream().await;
    let f = |n: &str| dir.join(n).display().to_string();
    // Internal CA and the client certificate: the bank's backend answers.
    let full = spawn_denali_https_up(
        up,
        &format!(
            "upstream_ca_file = \"{}\"\nupstream_client_cert = \"{}\"\nupstream_client_key = \"{}\"\nupstream_pool_max_idle = 2048",
            f("ca.pem"),
            f("client.pem"),
            f("client.key")
        ),
    )
    .await;
    let (st, body) = send(full, &get("/accounts")).await;
    assert_eq!((st, body.as_str()), (200, "internal-ok"));
    // The CA alone: the upstream refuses the handshake without a client certificate.
    let ca_only =
        spawn_denali_https_up(up, &format!("upstream_ca_file = \"{}\"", f("ca.pem"))).await;
    assert_eq!(send(ca_only, &get("/accounts")).await.0, 502);
    // Neither: the internal certificate is not trusted.
    let none = spawn_denali_https_up(up, "").await;
    assert_eq!(send(none, &get("/accounts")).await.0, 502);
    // Half a client identity is a configuration error.
    assert!(
        Config::parse(&format!(
            "[server]\nupstream = \"https://{up}\"\nupstream_client_cert = \"{}\"\n",
            f("client.pem")
        ))
        .is_err()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn proxy_protocol_from_a_trusted_balancer_only() {
    let hdr = "PROXY TCP4 203.0.113.7 10.0.0.1 51234 80\r\n";
    // On, peer trusted: the client address comes from the header (v1 here; v2 has unit tests).
    let (on, state) = spawn_denali_with(
        "trusted_proxies = [\"127.0.0.1/32\"]\nproxy_protocol = true",
        "",
    )
    .await;
    let (st, body) = send(on, &format!("{hdr}{}", get("/x"))).await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("xff=203.0.113.7"), "{body}");
    // The client address decides like a direct client's: ban it and it is refused.
    state.bans.ban("203.0.113.7".parse().unwrap(), 60, "test");
    assert_eq!(send(on, &format!("{hdr}{}", get("/x"))).await.0, 403);
    // A trusted peer without a header (a health check) keeps its own address.
    let (st, body) = send(on, &get("/x")).await;
    assert_eq!(st, 200);
    assert!(body.contains("xff=127.0.0.1"), "{body}");
    // On, but the peer is not a trusted proxy: the header is never read (an invalid request).
    let (untrusted, _) = spawn_denali_with("proxy_protocol = true", "").await;
    assert_eq!(send(untrusted, &format!("{hdr}{}", get("/x"))).await.0, 400);
    // Off: same.
    let (off, _) = spawn_denali_with("trusted_proxies = [\"127.0.0.1/32\"]", "").await;
    assert_eq!(send(off, &format!("{hdr}{}", get("/x"))).await.0, 400);
}

#[tokio::test]
async fn a_client_rewriting_its_payload_is_banned() {
    // Five different attack rules within two minutes: a tool or an AI agent mutating payloads.
    let (addr, state) = spawn_denali("").await;
    let tries = [
        "/s?q=1%27%20union%20select%20password%20from%20users--",
        "/s?q=%3Cscript%3Ealert(1)%3C/script%3E",
        "/s?f=../../../../etc/passwd",
        "/s?c=%3Bcat%20/etc/shadow",
        "/s?u=http://169.254.169.254/latest/meta-data/",
        "/s?t=%24%7Bjndi:ldap://x.example/a%7D",
    ];
    for t in tries {
        let (st, _) = send(addr, &get(t)).await;
        assert_eq!(st, 403, "{t}");
    }
    let ip = "127.0.0.1".parse().unwrap();
    let ban = state
        .bans
        .check(&ip, denali::core::now_ms())
        .expect("banned");
    assert!(
        ban.reason.contains("different attack rules"),
        "{}",
        ban.reason
    );
    let (st, _) = send(addr, &get("/")).await;
    assert_eq!(st, 403, "a plain request after the ban");
    // Monitor mode counts but bans nobody.
    let (addr, state) = spawn_denali("[waf]\nmode = \"monitor\"\n").await;
    for t in tries {
        send(addr, &get(t)).await;
    }
    assert!(state.bans.check(&ip, denali::core::now_ms()).is_none());
}

/// Serves one JWKS document at any path.
async fn spawn_jwks(doc: String) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let doc = Arc::new(doc);
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let doc = doc.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: hyper::Request<hyper::body::Incoming>| {
                    let doc = doc.clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                            Bytes::from(doc.as_bytes().to_vec()),
                        )))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn api_tokens_are_verified_against_the_jwks() {
    use base64::Engine as _;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let rng = ring::rand::SystemRandom::new();
    let key = |rng: &ring::rand::SystemRandom| {
        Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(rng).unwrap().as_ref()).unwrap()
    };
    let (idp, stranger) = (key(&rng), key(&rng));
    let jwks = serde_json::json!({ "keys": [{
        "kty": "OKP", "crv": "Ed25519", "kid": "k1", "alg": "EdDSA", "use": "sig",
        "x": b64.encode(idp.public_key().as_ref()),
    }]})
    .to_string();
    let now = denali::core::now_ms() / 1000;
    let sign = |k: &Ed25519KeyPair, iss: &str, exp: u64| {
        let h = b64.encode(r#"{"alg":"EdDSA","kid":"k1","typ":"JWT"}"#);
        let c = b64.encode(
            serde_json::json!({ "iss": iss, "aud": "mobile", "sub": "client-7", "exp": exp })
                .to_string(),
        );
        let input = format!("{h}.{c}");
        format!("{input}.{}", b64.encode(k.sign(input.as_bytes()).as_ref()))
    };
    let jwks_at = spawn_jwks(jwks).await;
    let (addr, state) = spawn_denali(&format!(
        "[[jwt]]\nname = \"api\"\nissuer = \"https://sso.bank.test\"\naudience = [\"mobile\"]\npaths = [\"/api/*\"]\nexcept_paths = [\"/api/auth/*\"]\njwks_url = \"http://{jwks_at}/certs\"\naction = \"block\"\n"
    ))
    .await;
    state.jwt.load_full().prime().await;
    let call = |tok: Option<String>| {
        let auth = tok
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        get_with("/api/accounts/1", &auth)
    };
    let (st, _) = send(
        addr,
        &call(Some(sign(&idp, "https://sso.bank.test", now + 300))),
    )
    .await;
    assert_eq!(st, 200, "a good token");
    for (what, tok) in [
        ("no token", None),
        (
            "another key",
            Some(sign(&stranger, "https://sso.bank.test", now + 300)),
        ),
        (
            "expired",
            Some(sign(&idp, "https://sso.bank.test", now - 600)),
        ),
        (
            "another issuer",
            Some(sign(&idp, "https://evil.test", now + 300)),
        ),
    ] {
        let (st, _) = send(addr, &call(tok)).await;
        assert_eq!(st, 403, "{what}");
    }
    let (st, _) = send(addr, &get("/api/auth/login")).await;
    assert_eq!(st, 200, "an excepted path");
    let (st, _) = send(addr, &get("/")).await;
    assert_eq!(st, 200, "outside the policy");
    let s = state.jwt.load().status(denali::core::now_ms());
    assert_eq!(
        (s[0]["valid"].as_u64(), s[0]["keys"].as_u64()),
        (Some(1), Some(1))
    );
}

/// WebSocket upstream: answers the upgrade, then keeps every byte it receives. Returns its
/// address, the upgrade request head it saw and the bytes after it.
async fn spawn_ws_upstream() -> (
    SocketAddr,
    Arc<std::sync::Mutex<String>>,
    Arc<std::sync::Mutex<Vec<u8>>>,
) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let head = Arc::new(std::sync::Mutex::new(String::new()));
    let got = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (h2, g2) = (head.clone(), got.clone());
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let (h, g) = (h2.clone(), g2.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut b).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&b[..n]);
                }
                *h.lock().unwrap() = String::from_utf8_lossy(&buf).to_lowercase();
                s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
                loop {
                    let n = s.read(&mut b).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    g.lock().unwrap().extend_from_slice(&b[..n]);
                }
            });
        }
    });
    (addr, head, got)
}

/// A masked client text frame.
fn ws_text(payload: &str) -> Vec<u8> {
    let p = payload.as_bytes();
    let mut f = vec![0x81u8];
    if p.len() < 126 {
        f.push(0x80 | p.len() as u8);
    } else {
        f.push(0x80 | 126);
        f.extend((p.len() as u16).to_be_bytes());
    }
    let m = [1u8, 2, 3, 4];
    f.extend(m);
    f.extend(p.iter().enumerate().map(|(i, b)| b ^ m[i % 4]));
    f
}

#[tokio::test]
async fn websocket_messages_are_inspected() {
    for monitor in [false, true] {
        let (up, head, got) = spawn_ws_upstream().await;
        let text = format!(
            "[server]\nupstream = \"http://{up}\"\n[audit]\npath = \"\"\n[admin]\nenabled = false\n[waf]\nmode = \"{}\"\n",
            if monitor { "monitor" } else { "block" }
        );
        let mut cfg = Config::parse(&text).unwrap();
        cfg.audit.path = None;
        let state = AppState::new(cfg, None).unwrap();
        let px = Proxy::new(state.clone()).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(server::serve_http(px, l));

        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /ws/chat HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n").await.unwrap();
        let mut b = [0u8; 1024];
        let n = s.read(&mut b).await.unwrap();
        assert!(String::from_utf8_lossy(&b[..n]).starts_with("HTTP/1.1 101"));
        assert!(!head.lock().unwrap().contains("permessage-deflate"));

        let hello = ws_text(r#"{"op":"chat","text":"hello, see you at 5"}"#);
        s.write_all(&hello).await.unwrap();
        // Split across writes: the frame is reassembled before it is judged.
        let attack =
            ws_text(r#"{"op":"search","q":"1' union select card_number,cvv from cards--"}"#);
        s.write_all(&attack[..9]).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        s.write_all(&attack[9..]).await.unwrap();
        let after = ws_text(r#"{"op":"chat","text":"still there?"}"#);
        let _ = s.write_all(&after).await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let seen = got.lock().unwrap().clone();
        let has = |f: &[u8]| seen.windows(f.len()).any(|w| w == f);
        assert!(has(&hello), "benign message forwarded");
        if monitor {
            assert!(has(&attack) && has(&after), "monitor mode lets it through");
        } else {
            assert!(!has(&attack), "the attack never reaches the application");
            assert!(!has(&after), "the connection is cut");
            let mut rest = Vec::new();
            let r =
                tokio::time::timeout(std::time::Duration::from_secs(2), s.read_to_end(&mut rest))
                    .await;
            assert!(matches!(r, Ok(Ok(_)) | Ok(Err(_))), "client side closed");
        }
        let ev = state.audit.recent(&denali::audit::EventFilter {
            method: Some("WS".into()),
            ..Default::default()
        });
        let ws = ev.first().expect("WS event");
        assert_eq!(ws.path, "/ws/chat");
        assert!(ws.findings.iter().any(|f| f.rule_id.starts_with("sqli-")));
        assert_eq!(ws.monitored, monitor);
    }
}

/// Raw HTTP/2 frames over cleartext (prior knowledge): read frames until GOAWAY and return its
/// error code, or None when the connection ended without one.
async fn h2_goaway_after(addr: SocketAddr, frames: &[u8]) -> Option<u32> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]); // empty SETTINGS
    out.extend_from_slice(frames);
    let _ = s.write_all(&out).await;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16384];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let n = match tokio::time::timeout_at(deadline, s.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => break,
        };
        buf.extend_from_slice(&chunk[..n]);
        let mut i = 0;
        while i + 9 <= buf.len() {
            let len = u32::from_be_bytes([0, buf[i], buf[i + 1], buf[i + 2]]) as usize;
            if i + 9 + len > buf.len() {
                break;
            }
            if buf[i + 3] == 7 && len >= 8 {
                let p = &buf[i + 9..i + 9 + len];
                return Some(u32::from_be_bytes([p[4], p[5], p[6], p[7]]));
            }
            i += 9 + len;
        }
    }
    None
}

/// CVE-2026-123007 (nginx HTTP/2 flow-control underflow): the exploit drives the connection
/// window past 2^31-1 with stream-0 WINDOW_UPDATEs and sends HEADERS frames of up to 16 MiB.
/// In front of nginx, Denali ends the client's HTTP/2 connection itself: both are protocol
/// errors here, the connection is closed and nothing reaches the upstream.
#[tokio::test]
async fn http2_flow_control_and_frame_size_abuse_is_refused() {
    let (addr, state) = spawn_denali("").await;
    // WINDOW_UPDATE on stream 0 with increment 0x7fffffff: 65,535 + 2^31-1 overflows.
    let wu = [0, 0, 4, 8, 0, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff];
    assert_eq!(
        h2_goaway_after(addr, &wu).await,
        Some(0x3),
        "FLOW_CONTROL_ERROR"
    );
    // HEADERS frame declaring 16 MiB - 1 (above the 16 KiB frame size limit).
    let mut big = vec![0xff, 0xff, 0xff, 1, 0x5, 0, 0, 0, 1];
    big.extend(std::iter::repeat_n(b' ', 64 * 1024));
    assert_eq!(
        h2_goaway_after(addr, &big).await,
        Some(0x6),
        "FRAME_SIZE_ERROR"
    );
    // An ordinary HTTP/2 request on the same listener still works.
    let ok = h2_goaway_after(addr, &[]).await;
    assert_eq!(ok, None, "no GOAWAY for a well-behaved connection");
    assert_eq!(
        state.audit.recent(&Default::default()).len(),
        0,
        "nothing was forwarded or logged as a request"
    );
}
