//! SIEM sinks against local fake receivers (HTTP, UDP, TCP, TLS).

use super::sink::*;
use super::*;
use crate::core::{Category, Finding, Location};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::collections::VecDeque;
use tokio::io::{AsyncBufReadExt, AsyncReadExt};
use tokio::net::{TcpListener, UdpSocket};

fn event(i: u64, action: Action) -> Event {
    Event {
        id: format!("s{i:04}"),
        ts_ms: now_ms(),
        client_ip: "198.51.100.9".parse().unwrap(),
        method: "GET".into(),
        host: "Shop.Example:443".into(),
        path: "/login".into(),
        query: "user=a|b&token=topsecret".into(),
        user_agent: "sqlmap/1.8".into(),
        ja4: None,
        action,
        monitored: false,
        status: 403,
        score: 8,
        findings: if action == Action::Allow {
            vec![]
        } else {
            vec![Finding {
                rule_id: "sqli-1".into(),
                category: Category::Sqli,
                score: 8,
                location: Location::Query("user".into()),
                evidence: "a|b = c".into(),
                message: "SQL | tautology".into(),
            }]
        },
        waf_us: 12,
        upstream_ms: None,
        bytes_in: 0,
        country: Some("DE".into()),
        asn: None,
        as_org: None,
        loc: None,
        service: None,
        forensics: None,
    }
}

#[derive(Clone, Debug)]
struct Req {
    path: String,
    headers: http::HeaderMap,
    body: Vec<u8>,
}

/// HTTP receiver answering with the given statuses in turn (then 200). Returns (base url, log).
async fn http_receiver(statuses: Vec<u16>) -> (String, Arc<Mutex<Vec<Req>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let log: Arc<Mutex<Vec<Req>>> = Arc::default();
    let plan = Arc::new(Mutex::new(VecDeque::from(statuses)));
    let log2 = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            let (log, plan) = (log2.clone(), plan.clone());
            tokio::spawn(async move {
                let svc =
                    hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let (log, plan) = (log.clone(), plan.clone());
                        async move {
                            let path = req.uri().path().to_string();
                            let headers = req.headers().clone();
                            let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                            log.lock().push(Req {
                                path,
                                headers,
                                body,
                            });
                            let st = plan.lock().pop_front().unwrap_or(200);
                            Ok::<_, std::convert::Infallible>(
                                http::Response::builder()
                                    .status(st)
                                    .body(Full::new(Bytes::from_static(b"{\"text\":\"ok\"}")))
                                    .unwrap(),
                            )
                        }
                    });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (base, log)
}

fn auditor(sinks: Vec<SinkConfig>) -> Auditor {
    Auditor::new(&AuditConfig {
        path: None,
        sinks,
        ..Default::default()
    })
    .unwrap()
}

async fn wait_for(mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() && t.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_batches_signs_and_filters() {
    let (base, log) = http_receiver(vec![]).await;
    let a = auditor(vec![SinkConfig {
        kind: SinkKind::Webhook,
        url: Some(format!("{base}/hook?key=abc")),
        hmac_secret: Some("hook-secret".into()),
        batch_size: 3,
        flush_ms: 50,
        ..Default::default()
    }]);
    for i in 0..5 {
        a.record(event(i, Action::Block));
    }
    a.record(event(99, Action::Allow)); // not "logged": skipped by default
    a.record_admin("tester", "ban", serde_json::json!({"ip": "192.0.2.1"}))
        .await;
    a.flush().await;
    let reqs = log.lock().clone();
    let mut ids = Vec::new();
    for r in &reqs {
        assert_eq!(r.path, "/hook");
        assert_eq!(r.headers["content-type"], "application/json");
        let sig = r.headers["x-denali-signature"].to_str().unwrap();
        assert_eq!(
            sig,
            sign("hook-secret", &r.body),
            "HMAC over the exact body"
        );
        let arr: Vec<serde_json::Value> = serde_json::from_slice(&r.body).unwrap();
        assert!(arr.len() <= 3, "batch_size respected");
        for v in arr {
            ids.push(
                v["id"]
                    .as_str()
                    .map(String::from)
                    .unwrap_or_else(|| v["kind"].as_str().unwrap().to_string()),
            );
            if v["id"].is_string() {
                assert!(
                    !v["query"].as_str().unwrap().contains("topsecret"),
                    "redacted before sinks"
                );
            }
        }
    }
    ids.sort();
    assert_eq!(ids, ["admin", "s0000", "s0001", "s0002", "s0003", "s0004"]);
    let st = &a.sinks_json()[0];
    assert_eq!(st["sent"], 6);
    assert_eq!(st["failed"], 0);
    assert_eq!(st["dropped"], 0);
    assert_eq!(
        st["target"],
        format!("{base}/hook"),
        "no query/credentials shown"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_retries_with_backoff_then_gives_up_on_4xx() {
    let (base, log) = http_receiver(vec![503, 502]).await;
    let a = auditor(vec![SinkConfig {
        kind: SinkKind::Webhook,
        url: Some(format!("{base}/hook")),
        backoff_ms: 20,
        flush_ms: 20,
        ..Default::default()
    }]);
    a.record(event(1, Action::Block));
    a.flush().await;
    assert_eq!(log.lock().len(), 3, "two failures, then success");
    let st = &a.sinks_json()[0];
    assert_eq!(st["sent"], 1);
    assert_eq!(st["retries"], 2);
    assert!(st["last_error"].as_str().unwrap().contains("HTTP 502"));

    let (base, log) = http_receiver(vec![400]).await;
    let a = auditor(vec![SinkConfig {
        kind: SinkKind::Webhook,
        url: Some(format!("{base}/hook")),
        backoff_ms: 20,
        ..Default::default()
    }]);
    a.record(event(1, Action::Block));
    a.flush().await;
    assert_eq!(log.lock().len(), 1, "4xx is not retried");
    let st = &a.sinks_json()[0];
    assert_eq!(
        (
            st["sent"].as_u64(),
            st["failed"].as_u64(),
            st["retries"].as_u64()
        ),
        (Some(0), Some(1), Some(0))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loki_streams_by_action_category_host() {
    let (base, log) = http_receiver(vec![]).await;
    let a = auditor(vec![SinkConfig {
        kind: SinkKind::Loki,
        url: Some(format!("{base}/loki/api/v1/push")),
        tenant: Some("team-a".into()),
        events: SinkEvents::All,
        include_admin: false,
        ..Default::default()
    }]);
    a.record(event(1, Action::Block));
    a.record(event(2, Action::Block));
    a.record(event(3, Action::Allow));
    a.flush().await;
    let reqs = log.lock().clone();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].headers["x-scope-orgid"], "team-a");
    let v: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
    let streams = v["streams"].as_array().unwrap();
    assert_eq!(streams.len(), 2);
    let blk = streams
        .iter()
        .find(|s| s["stream"]["action"] == "block")
        .unwrap();
    assert_eq!(blk["stream"]["category"], "sqli");
    assert_eq!(blk["stream"]["host"], "shop.example");
    assert_eq!(blk["stream"]["job"], "denali");
    assert_eq!(blk["values"].as_array().unwrap().len(), 2);
    let ts = blk["values"][0][0].as_str().unwrap();
    assert!(
        ts.len() >= 19 && ts.bytes().all(|b| b.is_ascii_digit()),
        "ns timestamp string: {ts}"
    );
    let line: serde_json::Value =
        serde_json::from_str(blk["values"][0][1].as_str().unwrap()).unwrap();
    assert_eq!(line["id"], "s0001");
    let alw = streams
        .iter()
        .find(|s| s["stream"]["action"] == "allow")
        .unwrap();
    assert_eq!(alw["stream"]["category"], "none");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn splunk_hec_sends_token_and_event_objects() {
    let (base, log) = http_receiver(vec![]).await;
    let a = auditor(vec![SinkConfig {
        kind: SinkKind::SplunkHec,
        url: Some(format!("{base}/services/collector/event")),
        token: Some("hec-token-1".into()),
        index: Some("waf".into()),
        ..Default::default()
    }]);
    a.record(event(1, Action::Block));
    a.record(event(2, Action::Challenge));
    a.flush().await;
    let reqs = log.lock().clone();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].headers["authorization"], "Splunk hec-token-1");
    let text = String::from_utf8(reqs[0].body.clone()).unwrap();
    let objs: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(objs.len(), 2);
    assert_eq!(objs[0]["sourcetype"], "denali:event");
    assert_eq!(objs[0]["index"], "waf");
    assert_eq!(objs[0]["event"]["id"], "s0001");
    assert!(objs[0]["time"].as_f64().unwrap() > 1.7e9);
    // A splunk sink without a token is a config error.
    assert!(
        sink::start(
            &SinkConfig {
                kind: SinkKind::SplunkHec,
                url: Some(base),
                ..Default::default()
            },
            0
        )
        .is_err()
    );
}

fn parse_5424(m: &str) -> (u16, Vec<&str>, &str) {
    let close = m.find('>').unwrap();
    let pri: u16 = m[1..close].parse().unwrap();
    let rest = &m[close + 1..];
    // VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
    let mut parts = rest.splitn(8, ' ');
    let head: Vec<&str> = (0..7).map(|_| parts.next().unwrap()).collect();
    (pri, head, parts.next().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn syslog_udp_json() {
    let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = auditor(vec![SinkConfig {
        kind: SinkKind::Syslog,
        address: Some(rx.local_addr().unwrap().to_string()),
        protocol: SyslogProtocol::Udp,
        format: SyslogFormat::Json,
        hostname: Some("edge-1".into()),
        ..Default::default()
    }]);
    a.record(event(1, Action::Block));
    a.flush().await;
    let mut buf = vec![0u8; 65536];
    let n = tokio::time::timeout(Duration::from_secs(5), rx.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let m = std::str::from_utf8(&buf[..n]).unwrap();
    let (pri, head, msg) = parse_5424(m);
    assert_eq!(pri, 16 * 8 + 4, "local0.warning for a block");
    assert_eq!(head[0], "1");
    assert!(
        head[1].ends_with('Z') && head[1].contains('T'),
        "RFC 3339 time: {}",
        head[1]
    );
    assert_eq!(head[2], "edge-1");
    assert_eq!(head[3], "denali");
    assert_eq!(head[5], "event");
    assert_eq!(head[6], "-");
    let v: serde_json::Value = serde_json::from_str(msg).unwrap();
    assert_eq!(v["id"], "s0001");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn syslog_tcp_cef_with_octet_counting() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let a = auditor(vec![SinkConfig {
        kind: SinkKind::Syslog,
        address: Some(addr),
        protocol: SyslogProtocol::Tcp,
        format: SyslogFormat::Cef,
        ..Default::default()
    }]);
    a.record(event(1, Action::Block));
    a.record(event(2, Action::Log));
    a.flush().await;
    let (mut s, _) = l.accept().await.unwrap();
    let msgs = read_frames(&mut s, 2).await;
    assert_eq!(msgs.len(), 2);
    let (_, _, cef) = parse_5424(&msgs[0]);
    assert!(cef.starts_with("CEF:0|Denali|Denali WAF|"), "{cef}");
    assert!(
        cef.contains("|sqli-1|SQL \\| tautology|8|"),
        "header escaping: {cef}"
    );
    assert!(cef.contains("src=198.51.100.9"));
    assert!(
        cef.contains("request=/login?user\\=a|b&token\\=[REDACTED]"),
        "extension escaping: {cef}"
    );
    assert!(cef.contains("act=block"));
}

async fn read_frames<R: tokio::io::AsyncRead + Unpin>(s: &mut R, n: usize) -> Vec<String> {
    let mut r = tokio::io::BufReader::new(s);
    let mut out = Vec::new();
    for _ in 0..n {
        let mut len = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), r.read_until(b' ', &mut len))
            .await
            .unwrap()
            .unwrap();
        let len: usize = std::str::from_utf8(&len).unwrap().trim().parse().unwrap();
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf).await.unwrap();
        out.push(String::from_utf8(buf).unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn syslog_over_tls_with_custom_ca() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let d = std::env::temp_dir().join(format!("denali-sink-tls-{}", rand::random::<u32>()));
    std::fs::create_dir_all(&d).unwrap();
    let ca = d.join("ca.pem");
    std::fs::write(&ca, ck.cert.pem()).unwrap();
    let cert = rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec());
    let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let sc = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let a = auditor(vec![SinkConfig {
        kind: SinkKind::Syslog,
        address: Some(format!("127.0.0.1:{port}")),
        server_name: Some("localhost".into()),
        protocol: SyslogProtocol::Tls,
        ca_file: Some(ca.display().to_string()),
        ..Default::default()
    }]);
    a.record(event(7, Action::Block));
    let server = tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        let mut t = acceptor.accept(s).await.unwrap();
        read_frames(&mut t, 1).await
    });
    a.flush().await;
    let msgs = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .unwrap()
        .unwrap();
    let (_, head, msg) = parse_5424(&msgs[0]);
    assert_eq!(head[5], "event");
    assert!(msg.contains("\"id\":\"s0007\""));
    assert_eq!(a.sinks_json()[0]["sent"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_queue_drops_and_never_blocks() {
    // Nothing listens on this port; long backoff keeps the worker busy retrying.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let a = auditor(vec![SinkConfig {
        kind: SinkKind::Webhook,
        url: Some(format!("http://{dead}/x")),
        queue_size: 16,
        batch_size: 4,
        flush_ms: 10,
        backoff_ms: 5_000,
        ..Default::default()
    }]);
    let t = Instant::now();
    for i in 0..2_000 {
        a.record(event(i, Action::Block));
    }
    let took = t.elapsed();
    assert!(
        took < Duration::from_millis(500),
        "record() must not wait on a sink: {took:?}"
    );
    wait_for(|| a.sinks_json()[0]["dropped"].as_u64().unwrap() > 0).await;
    let st = &a.sinks_json()[0];
    assert!(st["dropped"].as_u64().unwrap() >= 2_000 - 16 - 4, "{st}");
    let mut m = String::new();
    a.prometheus(&mut m);
    super::tests::check_prometheus(&m);
    assert!(m.contains(
        "denali_audit_sink_records_total{sink=\"webhook-1\",type=\"webhook\",result=\"dropped\"}"
    ));
}

#[test]
fn sink_config_parses_from_toml_and_validates() {
    let cfg: crate::config::Config = toml::from_str(
        r#"
        [server]
        upstream = "http://127.0.0.1:1"
        [audit]
        path = ""
        redact_params = ["X-Tenant"]
        [[audit.sink]]
        type = "loki"
        url = "http://loki:3100/loki/api/v1/push"
        [[audit.sink]]
        type = "syslog"
        address = "siem.example:6514"
        protocol = "tls"
        format = "cef"
        [[audit.sink]]
        type = "splunk_hec"
        name = "splunk-prod"
        url = "https://splunk:8088/services/collector/event"
        token = "x"
        "#,
    )
    .unwrap();
    assert_eq!(cfg.audit.sinks.len(), 3);
    assert_eq!(cfg.audit.sinks[1].protocol, SyslogProtocol::Tls);
    assert_eq!(cfg.audit.sinks[1].format, SyslogFormat::Cef);
    assert_eq!(cfg.audit.redact_params, ["X-Tenant"]);
    for bad in [
        SinkConfig {
            kind: SinkKind::Webhook,
            url: None,
            ..Default::default()
        },
        SinkConfig {
            kind: SinkKind::Webhook,
            url: Some("ftp://x/".into()),
            ..Default::default()
        },
        SinkConfig {
            kind: SinkKind::Syslog,
            address: Some("nohost".into()),
            ..Default::default()
        },
    ] {
        assert!(sink::start(&bad, 0).is_err(), "{bad:?}");
    }
}
