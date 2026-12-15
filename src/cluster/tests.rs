//! In-process cluster tests: three real nodes (AppState + replication over loopback HTTP), each
//! directed link running through a TCP forwarder that the test can cut to make a partition.

use super::*;
use crate::core::{Action, Mode};
use crate::rules::RuleConfig;
use std::net::SocketAddr;
use std::time::Instant;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const TOKEN: &str = "cluster-test-token-0123456789";
const SECRET: &str = "shared-challenge-secret-0123456789abcdef";

/// A TCP forwarder for one direction of one link. `cut(true)` refuses new connections and kills
/// open ones: a network partition as seen by the nodes.
struct Link {
    url: String,
    cut: watch::Sender<bool>,
}

impl Link {
    async fn new(target: SocketAddr) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let (cut, rx) = watch::channel(false);
        tokio::spawn(async move {
            loop {
                let Ok((mut down, _)) = l.accept().await else {
                    continue;
                };
                if *rx.borrow() {
                    drop(down);
                    continue;
                }
                let mut rx = rx.clone();
                tokio::spawn(async move {
                    let Ok(mut up) = TcpStream::connect(target).await else {
                        return;
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut down, &mut up) => {}
                        _ = rx.wait_for(|c| *c) => {}
                    }
                });
            }
        });
        Self { url, cut }
    }

    fn set_cut(&self, c: bool) {
        self.cut.send_replace(c);
    }
}

fn base_cfg(name: &str, peers: Vec<String>) -> Config {
    let mut cfg = Config::default();
    cfg.server.upstream = "http://127.0.0.1:1".into();
    cfg.audit.path = None;
    cfg.bot.challenge_secret = SECRET.into();
    cfg.bot.rate_rps = 0.001;
    cfg.bot.rate_burst = 30.0;
    cfg.bot.path_limits.clear();
    cfg.bot.rate_ban_after = 0;
    cfg.bot.heuristics_enabled = false;
    cfg.bot.challenge_enabled = false;
    cfg.bot.trap_enabled = false;
    cfg.bot.scanner_enabled = false;
    cfg.bot.ai_default_action = Action::Allow;
    cfg.cluster = ClusterConfig {
        node_name: name.into(),
        peers,
        token: Some(TOKEN.into()),
        sync_interval_secs: 0.15,
        peer_timeout_secs: 0.6,
        request_timeout_secs: 1.0,
        rate_scale: RateScale::Divide,
        ..Default::default()
    };
    cfg
}

/// Serve the cluster routes the way the admin listener will after integration (`handle`, no mTLS).
async fn serve_admin_mount(l: TcpListener, c: Arc<Cluster>) {
    loop {
        let Ok((s, _)) = l.accept().await else {
            continue;
        };
        let c = c.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let c = c.clone();
                async move { Ok::<_, std::convert::Infallible>(c.handle(req, false).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(s), svc)
                .await;
        });
    }
}

async fn eventually(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(secs) {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out after {secs} s waiting for: {what}");
}

/// Requests admitted from a fresh client IP in one instant: the effective rate-limit burst.
fn burst_admitted(st: &AppState) -> usize {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let ip = format!("10.{}.{}.{}", (n >> 16) & 255, (n >> 8) & 255, n & 255);
    let uri: ::http::Uri = "/".parse().unwrap();
    let m = ::http::Method::GET;
    let h = ::http::HeaderMap::new();
    (0..100)
        .filter(|_| {
            let v = crate::core::ReqView {
                client_ip: ip.parse().unwrap(),
                method: &m,
                uri: &uri,
                path: "/",
                query: "",
                headers: &h,
                body: b"",
                body_truncated: false,
                tls: None,
            };
            st.bot.check(&v, 5_000_000).status != Some(429)
        })
        .count()
}

fn banned(st: &AppState, ip: &str) -> bool {
    st.bans.check(&ip.parse().unwrap(), now_ms()).is_some()
}

fn ai(st: &AppState, name: &str) -> Option<Action> {
    st.overrides.lock().bot.ai_crawlers.get(name).copied()
}

/// A console edit plus what the integrator's hook in `AppState::update_overrides` does. The hook
/// runs under the overrides lock there; `apply_lock` gives the test the same atomicity against
/// remote application.
fn console(st: &AppState, c: &Cluster, f: impl FnOnce(&mut Overrides)) {
    let _g = c.apply_lock.lock();
    let prev = st.overrides.lock().clone();
    st.update_overrides(f).unwrap();
    let next = st.overrides.lock().clone();
    c.record_overrides(&prev, &next);
}

fn digests(nodes: &[(Arc<AppState>, Arc<Cluster>)]) -> Vec<Vec<String>> {
    nodes.iter().map(|n| n.1.store.lock().digest()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_nodes_converge_through_a_partition_and_heal() {
    // Listeners first, so links can point at them before the nodes exist.
    let mut ls = Vec::new();
    for _ in 0..3 {
        ls.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    let addrs: Vec<SocketAddr> = ls.iter().map(|l| l.local_addr().unwrap()).collect();
    // links[i][j]: node i -> node j. Node 0 also lists itself (must recognise itself).
    let mut links: Vec<Vec<Link>> = Vec::new();
    for _ in 0..3 {
        let mut row = Vec::new();
        for a in &addrs {
            row.push(Link::new(*a).await);
        }
        links.push(row);
    }
    let names = ["a", "b", "c"];
    let mut nodes: Vec<(Arc<AppState>, Arc<Cluster>)> = Vec::new();
    for (i, l) in ls.into_iter().enumerate() {
        let peers = (0..3)
            .filter(|j| *j != i || i == 0)
            .map(|j| links[i][j].url.clone())
            .collect();
        let st = AppState::new(base_cfg(names[i], peers), None).unwrap();
        let c = Cluster::start(st.clone()).await.unwrap().unwrap();
        tokio::spawn(serve_admin_mount(l, c.clone()));
        nodes.push((st, c));
    }
    let (a, ca) = (&nodes[0].0, &nodes[0].1);
    let (b, cb) = (&nodes[1].0, &nodes[1].1);
    let (c, cc) = (&nodes[2].0, &nodes[2].1);

    // Heartbeat: everyone sees three live nodes (node a's own URL is not counted twice),
    // and rate_scale = "divide" cuts the burst of 30 to 10 on every node.
    eventually("3 live nodes everywhere", 10, || {
        nodes.iter().all(|n| n.1.live_nodes() == 3)
    })
    .await;
    eventually("divided limits applied", 5, || {
        burst_admitted(a) == 10 && burst_admitted(c) == 10
    })
    .await;
    assert_eq!(
        ca.status().nodes.len(),
        3,
        "self + 2 peers, self link hidden"
    );

    // Changes on different nodes: automatic ban on a, console policy on b, console rule on c.
    a.bans.ban("198.51.100.10".parse().unwrap(), 0, "trap");
    ca.record_ban("198.51.100.10".parse().unwrap(), 0, "trap");
    console(b, cb, |o| {
        o.bot.challenge_all = Some(true);
        o.bot.ai_crawlers.insert("GPTBot".into(), Action::Block);
    });
    console(c, cc, |o| {
        o.rules.push(RuleConfig {
            id: "ui-c1".into(),
            action: Some(Action::Block),
            countries: vec!["XX".into()],
            ..Default::default()
        })
    });
    eventually("first round converged", 10, || {
        nodes.iter().all(|(st, _)| {
            banned(st, "198.51.100.10")
                && st.cfg.load().bot.challenge_all
                && ai(st, "GPTBot") == Some(Action::Block)
                && st.cfg.load().rules.iter().any(|r| r.id == "ui-c1")
        }) && digests(&nodes).windows(2).all(|w| w[0] == w[1])
    })
    .await;

    // Partition: c is cut off from a and b in both directions.
    for (i, j) in [(0, 2), (1, 2), (2, 0), (2, 1)] {
        links[i][j].set_cut(true);
    }
    eventually("a and b see 2 nodes, c sees 1", 10, || {
        ca.live_nodes() == 2 && cb.live_nodes() == 2 && cc.live_nodes() == 1
    })
    .await;
    eventually("limits follow the live count", 5, || {
        burst_admitted(a) == 15 && burst_admitted(c) == 30
    })
    .await;

    // Writes on both sides of the partition, including a conflict on the same key.
    a.bans.unban(&"198.51.100.10".parse().unwrap());
    ca.record_unban("198.51.100.10".parse().unwrap());
    console(a, ca, |o| {
        o.bot.ai_crawlers.insert("GPTBot".into(), Action::Allow);
        o.mode = Some(Mode::Monitor);
    });
    console(b, cb, |o| {
        o.rules.push(RuleConfig {
            id: "ui-b1".into(),
            action: Some(Action::Log),
            paths: vec!["/b".into()],
            ..Default::default()
        })
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    c.bans
        .ban("198.51.100.20".parse().unwrap(), 3600, "rate limit");
    cc.record_ban("198.51.100.20".parse().unwrap(), 3600, "rate limit");
    console(c, cc, |o| {
        o.bot.ai_crawlers.insert("GPTBot".into(), Action::Challenge);
    });
    // a and b converge with each other; c does not see their writes, nor they c's.
    eventually("majority side converged", 10, || {
        !banned(b, "198.51.100.10")
            && b.mode() == Mode::Monitor
            && a.cfg.load().rules.iter().any(|r| r.id == "ui-b1")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(banned(c, "198.51.100.10"), "partition leaked the unban");
    assert!(!banned(a, "198.51.100.20"), "partition leaked c's ban");
    assert_eq!(ai(c, "GPTBot"), Some(Action::Challenge));
    assert_eq!(ai(a, "GPTBot"), Some(Action::Allow));
    assert_eq!(c.mode(), Mode::Block);
    let sc = cc.status();
    let down: Vec<_> = sc.nodes.iter().filter(|n| n.state == "down").collect();
    assert_eq!(down.len(), 2, "{:?}", sc.nodes);
    assert!(down.iter().all(|n| n.outbox > 0 && n.last_error.is_some()));
    assert!(!sc.errors.is_empty());

    // Heal.
    for row in &links {
        for l in row {
            l.set_cut(false);
        }
    }
    eventually("all converged after heal", 15, || {
        nodes.iter().all(|(st, cl)| {
            !banned(st, "198.51.100.10")
                && banned(st, "198.51.100.20")
                && ai(st, "GPTBot") == Some(Action::Challenge)
                && st.mode() == Mode::Monitor
                && ["ui-c1", "ui-b1"]
                    .iter()
                    .all(|id| st.cfg.load().rules.iter().any(|r| r.id == *id))
                && cl.live_nodes() == 3
        }) && digests(&nodes).windows(2).all(|w| w[0] == w[1])
    })
    .await;
    eventually("outboxes drained", 10, || {
        nodes.iter().all(|n| {
            n.1.status()
                .nodes
                .iter()
                .all(|p| p.outbox == 0 && p.state != "down")
        })
    })
    .await;
    // Rules are in the same order everywhere (by creation stamp).
    let order = |st: &AppState| -> Vec<String> {
        st.overrides
            .lock()
            .rules
            .iter()
            .map(|r| r.id.clone())
            .collect()
    };
    assert_eq!(order(a), order(b));
    assert_eq!(order(b), order(c));
    // A converged node's overrides equal its store: a full diff is empty (nothing to echo).
    for (st, cl) in &nodes {
        let ov = st.overrides.lock().clone();
        let s = cl.store.lock();
        assert!(keys::diff(&ov, &s, || Hlc::new(0, 0, "x")).is_empty());
    }
    eventually("limits back to a third", 5, || burst_admitted(c) == 10).await;
    let s = ca.status();
    assert_eq!(s.live_nodes, 3);
    assert!(
        s.nodes
            .iter()
            .skip(1)
            .all(|n| n.version == VERSION && n.last_seen_ms > 0)
    );
    eprintln!("converged: entries={} counters={:?}", s.entries, s.counters);
}

#[tokio::test]
async fn peers_without_a_challenge_secret_refuse_to_start() {
    let mut cfg = base_cfg("x", vec!["http://127.0.0.1:1".into()]);
    cfg.bot.challenge_secret.clear();
    let e = validate(&cfg).unwrap_err().to_string();
    assert!(e.contains("bot.challenge_secret is empty"), "{e}");
    assert!(e.contains("challenge page"), "{e}");
    let st = AppState::new(cfg, None).unwrap();
    assert!(Cluster::start(st).await.is_err());

    let mut cfg = base_cfg("x", vec!["http://127.0.0.1:1".into()]);
    cfg.cluster.token = Some("short".into());
    let st = AppState::new(cfg, None).unwrap();
    let e = Cluster::start(st).await.err().unwrap().to_string();
    assert!(e.contains("shorter than 16"), "{e}");

    // No peers: cluster off, nothing to check.
    let mut cfg = base_cfg("x", vec![]);
    cfg.bot.challenge_secret.clear();
    assert!(validate(&cfg).is_ok());
}

#[tokio::test]
async fn bad_token_and_bad_changes_are_refused() {
    let st = AppState::new(base_cfg("solo", vec!["http://127.0.0.1:1".into()]), None).unwrap();
    let c = Cluster::start(st.clone()).await.unwrap().unwrap();
    let req = |auth: &str, method: &str, path: &str, body: &str| {
        ::http::Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", auth)
            .body(http_body_util::Full::new(bytes::Bytes::from(
                body.to_string(),
            )))
            .unwrap()
    };
    let r = c
        .handle(req("Bearer wrong", "GET", "/cluster/v1/digest", ""), false)
        .await;
    assert_eq!(r.status(), 401);
    let good = format!("Bearer {TOKEN}");
    let r = c
        .handle(req(&good, "GET", "/cluster/v1/digest", ""), false)
        .await;
    assert_eq!(r.status(), 200);
    let future = now_ms() + 3_600_000;
    let body = json!({
        "from": "evil",
        "instance": "x",
        "changes": [
            { "key": "etc/passwd", "value": 1, "hlc": { "wall": 1, "logical": 0, "node": "evil" } },
            { "key": "ban/192.0.2.1", "value": keys::ban_value(1, 0, "x", false),
              "hlc": { "wall": future, "logical": 0, "node": "evil" } },
            { "key": "ban/192.0.2.2", "value": keys::ban_value(1, 0, "ok", false),
              "hlc": { "wall": 5, "logical": 0, "node": "evil" } }
        ]
    });
    let r = c
        .handle(
            req(&good, "POST", "/cluster/v1/changes", &body.to_string()),
            false,
        )
        .await;
    assert_eq!(r.status(), 200);
    let b = http_body_util::BodyExt::collect(r.into_body())
        .await
        .unwrap()
        .to_bytes();
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v, json!({ "applied": 1, "ignored": 0, "rejected": 2 }));
    assert!(banned(&st, "192.0.2.2"));
    assert!(!banned(&st, "192.0.2.1"));
    // The unreachable peer adds its own connection errors; count only the two rejections.
    let rejected = c
        .status()
        .errors
        .iter()
        .filter(|e| e.peer == "evil" && e.error.starts_with("rejected"))
        .count();
    assert_eq!(rejected, 2);
}

#[tokio::test]
async fn restart_with_stale_overrides_does_not_resurrect_deleted_state() {
    let dir = std::env::temp_dir().join(format!(
        "denali-cluster-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let mut cfg = base_cfg("n1", vec!["http://127.0.0.1:1".into()]);
    cfg.admin.state_file = Some(dir.join("console.json").display().to_string());
    // Old console file: rule "old" and a console ban, saved at t=1000.
    let old = Overrides {
        updated_ms: 1000,
        rules: vec![RuleConfig {
            id: "old".into(),
            action: Some(Action::Block),
            paths: vec!["/x".into()],
            ..Default::default()
        }],
        bans: vec![crate::admin::overrides::SavedBan {
            ip: "192.0.2.50".parse().unwrap(),
            created_ms: 900,
            until_ms: 0,
            reason: "manual".into(),
        }],
        ..Default::default()
    };
    old.save(&dir.join("console.json")).unwrap();
    // Cluster state saved later: the rule and the ban were deleted at t=2000 elsewhere, and an
    // automatic ban is still running.
    let mut store = Store::default();
    let t = Hlc::new(2000, 0, "n2");
    store.merge(Change {
        key: "rule/old".into(),
        value: Value::Null,
        hlc: t.clone(),
    });
    store.merge(Change {
        key: "ban/192.0.2.50".into(),
        value: Value::Null,
        hlc: t.clone(),
    });
    store.merge(Change {
        key: "ban/192.0.2.60".into(),
        value: keys::ban_value(1500, 0, "trap", false),
        hlc: t,
    });
    write_atomic(
        &dir.join("denali-cluster.json"),
        &serde_json::to_vec(&StateFile {
            node: "n1".into(),
            changes: store.all_changes(),
        })
        .unwrap(),
    )
    .unwrap();

    let st = AppState::new(cfg, None).unwrap();
    assert!(st.cfg.load().rules.iter().any(|r| r.id == "old"));
    let c = Cluster::start(st.clone()).await.unwrap().unwrap();
    assert!(!st.cfg.load().rules.iter().any(|r| r.id == "old"));
    assert!(st.overrides.lock().bans.is_empty());
    assert!(!banned(&st, "192.0.2.50"));
    assert!(
        banned(&st, "192.0.2.60"),
        "automatic ban survives the restart"
    );
    // And a newer local change still wins and is saved for the next start.
    c.record_ban("192.0.2.70".parse().unwrap(), 0, "trap");
    c.save_state().unwrap();
    let f: StateFile =
        serde_json::from_slice(&std::fs::read(dir.join("denali-cluster.json")).unwrap()).unwrap();
    assert!(f.changes.iter().any(|c| c.key == "ban/192.0.2.70"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Mutual TLS on `cluster.listen` with certificates made by the openssl CLI (skipped if absent).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutual_tls_listener_replicates_and_refuses_strangers() {
    let dir = std::env::temp_dir().join(format!(
        "denali-mtls-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let sh = |args: &[&str]| {
        std::process::Command::new("openssl")
            .args(args)
            .current_dir(&dir)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    std::fs::write(
        dir.join("ext.cnf"),
        "subjectAltName=DNS:denali-cluster,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n",
    )
    .unwrap();
    let ec = [
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
    ];
    let ok = sh(&[
        &["req", "-x509"][..],
        &ec[..],
        &[
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "2",
            "-subj",
            "/CN=denali-test-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign",
        ][..],
    ]
    .concat())
        && sh(&[
            &["req"][..],
            &ec[..],
            &[
                "-keyout",
                "node.key",
                "-out",
                "node.csr",
                "-subj",
                "/CN=denali-cluster",
            ][..],
        ]
        .concat())
        && sh(&[
            "x509",
            "-req",
            "-in",
            "node.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "node.pem",
            "-days",
            "2",
            "-extfile",
            "ext.cnf",
        ]);
    if !ok {
        eprintln!("SKIPPED: openssl CLI not available to make test certificates");
        return;
    }
    let p = |f: &str| Some(dir.join(f).display().to_string());
    let ports: Vec<u16> = {
        let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        vec![
            a.local_addr().unwrap().port(),
            b.local_addr().unwrap().port(),
        ]
    };
    let mut nodes = Vec::new();
    for i in 0..2 {
        let mut cfg = base_cfg(
            ["m1", "m2"][i],
            vec![format!("https://127.0.0.1:{}", ports[1 - i])],
        );
        cfg.cluster.listen = Some(format!("127.0.0.1:{}", ports[i]));
        cfg.cluster.tls_cert = p("node.pem");
        cfg.cluster.tls_key = p("node.key");
        cfg.cluster.tls_ca = p("ca.pem");
        cfg.cluster.require_client_cert = true;
        let st = AppState::new(cfg, None).unwrap();
        let c = Cluster::start(st.clone()).await.unwrap().unwrap();
        nodes.push((st, c));
    }
    eventually("mTLS peers live", 10, || {
        nodes.iter().all(|n| n.1.live_nodes() == 2)
    })
    .await;
    nodes[0]
        .0
        .bans
        .ban("192.0.2.99".parse().unwrap(), 0, "trap");
    nodes[0]
        .1
        .record_ban("192.0.2.99".parse().unwrap(), 0, "trap");
    eventually("ban replicated over mTLS", 10, || {
        banned(&nodes[1].0, "192.0.2.99")
    })
    .await;

    let target = PeerUrl::parse(&format!("https://127.0.0.1:{}", ports[0])).unwrap();
    // Right CA and token, no client certificate: the TLS handshake is refused.
    let mut no_cert = nodes[1].1.cfg.clone();
    no_cert.tls_cert = None;
    no_cert.tls_key = None;
    let cl = transport::Client::new(&no_cert, TOKEN.into(), true).unwrap();
    assert!(
        cl.call(&target, ::http::Method::GET, "/cluster/v1/digest", None)
            .await
            .is_err()
    );
    // Valid certificate, wrong token: 401.
    let cl =
        transport::Client::new(&nodes[1].1.cfg, "wrong-token-0123456789".into(), true).unwrap();
    let e = cl
        .call(&target, ::http::Method::GET, "/cluster/v1/digest", None)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("401"), "{e}");
    // Same node through a plain (admin) mount: refused, mTLS is required.
    let r = nodes[0]
        .1
        .handle(
            ::http::Request::builder()
                .uri("/cluster/v1/digest")
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(http_body_util::Full::new(bytes::Bytes::new()))
                .unwrap(),
            false,
        )
        .await;
    assert_eq!(r.status(), 403);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Queues of one change: almost every push is dropped, anti-entropy still delivers everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_pushes_are_repaired_by_anti_entropy() {
    let ls = [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ];
    let urls: Vec<String> = ls
        .iter()
        .map(|l| format!("http://{}", l.local_addr().unwrap()))
        .collect();
    let mut nodes = Vec::new();
    for (i, l) in ls.into_iter().enumerate() {
        let mut cfg = base_cfg(["q1", "q2"][i], vec![urls[1 - i].clone()]);
        cfg.cluster.queue_size = 1;
        cfg.cluster.batch_size = 1;
        let st = AppState::new(cfg, None).unwrap();
        let c = Cluster::start(st.clone()).await.unwrap().unwrap();
        tokio::spawn(serve_admin_mount(l, c.clone()));
        nodes.push((st, c));
    }
    eventually("peers live", 10, || {
        nodes.iter().all(|n| n.1.live_nodes() == 2)
    })
    .await;
    for i in 0..50u8 {
        nodes[0]
            .1
            .record_ban(format!("192.0.2.{i}").parse().unwrap(), 0, "trap");
    }
    assert!(
        nodes[0].1.status().counters.dropped > 0,
        "the tiny queues must overflow"
    );
    eventually("all 50 bans on the other node", 10, || {
        (0..50u8).all(|i| banned(&nodes[1].0, &format!("192.0.2.{i}")))
    })
    .await;
}

/// A keep-alive HTTP/1.1 test server that answers 200 `{}` and counts accepted TCP connections.
async fn counting_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let n = accepts.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                continue;
            };
            n.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|_req| async {
                    Ok::<_, std::convert::Infallible>(::http::Response::new(
                        http_body_util::Full::new(bytes::Bytes::from_static(b"{}")),
                    ))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, accepts)
}

/// Peer calls reuse one pooled keep-alive connection instead of a new TCP connection per call.
#[tokio::test]
async fn peer_calls_reuse_one_connection() {
    let (addr, accepts) = counting_server().await;
    let peer = PeerUrl::parse(&format!("http://{addr}")).unwrap();
    let cfg = base_cfg("ka", vec![]).cluster;
    let cl = transport::Client::new(&cfg, TOKEN.into(), false).unwrap();
    for _ in 0..20 {
        cl.call(&peer, ::http::Method::GET, "/cluster/v1/digest", None)
            .await
            .unwrap();
        cl.call(
            &peer,
            ::http::Method::POST,
            "/cluster/v1/changes",
            Some(b"{}".to_vec()),
        )
        .await
        .unwrap();
        settle().await;
    }
    // One connection, or two when a loaded test run lets a call start before the previous
    // connection is back in the pool; without pooling it would be 40.
    let n = accepts.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&n),
        "40 sequential calls must share a pooled connection, got {n}"
    );
}

/// A sequential caller waits briefly so the finished connection is back in the pool before the
/// next call; without it a slow (CI) runner can check out before the return and dial again.
async fn settle() {
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A node with its own plain `cluster.listen` and one unreachable peer (no traffic of its own on
/// the listener).
async fn listening_node(
    name: &str,
    edit: impl FnOnce(&mut Config),
) -> (Arc<AppState>, Arc<Cluster>, SocketAddr) {
    // free_port() picks a port that another test may bind before this node does: try again with a
    // fresh one instead of failing on the race.
    let mut base = base_cfg(name, vec!["http://127.0.0.1:1".into()]);
    edit(&mut base);
    let mut last = None;
    for _ in 0..5 {
        let addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
        let mut cfg = base.clone();
        cfg.cluster.listen = Some(addr.to_string());
        let st = AppState::new(cfg, None).unwrap();
        match Cluster::start(st.clone()).await {
            Ok(Some(c)) => return (st, c, addr),
            Ok(None) => panic!("cluster not enabled"),
            Err(e) => last = Some(e),
        }
    }
    panic!("no free port for the cluster listener: {last:?}")
}

/// An authenticated `GET /cluster/v1/status` on a new keep-alive connection; the connection
/// stays open (holding a listener slot) while the returned sender lives.
async fn open_status_conn(
    addr: SocketAddr,
) -> anyhow::Result<hyper::client::conn::http1::SendRequest<http_body_util::Full<bytes::Bytes>>> {
    let tcp = TcpStream::connect(addr).await?;
    let (mut tx, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp)).await?;
    tokio::spawn(conn);
    let req = ::http::Request::builder()
        .uri("/cluster/v1/status")
        .header("host", addr.to_string())
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(http_body_util::Full::new(bytes::Bytes::new()))?;
    let r = tokio::time::timeout(Duration::from_secs(2), tx.send_request(req)).await??;
    anyhow::ensure!(r.status() == 200, "status {}", r.status());
    http_body_util::BodyExt::collect(r.into_body()).await?;
    Ok(tx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cluster_listener_caps_open_connections() {
    let (_st, _c, addr) = listening_node("cap", |c| c.cluster.max_connections = 2).await;
    let a = open_status_conn(addr).await.unwrap();
    let _b = open_status_conn(addr).await.unwrap();
    // Third connection: accepted by the kernel, closed by the listener before any request.
    let mut third = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 16];
    let r = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::io::AsyncReadExt::read(&mut third, &mut buf),
    )
    .await
    .expect("an over-cap connection must be closed at once, not left waiting");
    assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
    assert!(open_status_conn(addr).await.is_err());
    // Closing one held connection frees its slot.
    drop(a);
    let t = Instant::now();
    loop {
        if open_status_conn(addr).await.is_ok() {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "slot never freed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Shutdown closes `cluster.listen` at once, lets a push that is still uploading finish with 200,
/// stops every replication task and saves the state file, all within the grace period.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_drains_in_flight_push_and_saves_state() {
    let dir = std::env::temp_dir().join(format!(
        "denali-cl-shutdown-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let state_file = dir.join("cluster.json");
    let sf = state_file.display().to_string();
    let (_st, c, addr) = listening_node("drain", |c| c.cluster.state_file = Some(sf)).await;
    c.record_ban("192.0.2.77".parse().unwrap(), 0, "trap");

    let body = json!({ "from": "other", "instance": "other-instance", "changes": [] }).to_string();
    let (head, tail) = body.split_at(body.len() / 2);
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST /cluster/v1/changes HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {TOKEN}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{head}",
        body.len()
    );
    tokio::io::AsyncWriteExt::write_all(&mut s, req.as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let t0 = Instant::now();
    let grace = Duration::from_secs(5);
    let stopping = {
        let c = c.clone();
        tokio::spawn(async move { c.shutdown(tokio::time::Instant::now() + grace).await })
    };
    // The listener goes away immediately...
    loop {
        if TcpStream::connect(addr).await.is_err() {
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "listener still accepting"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // ...while the push in flight keeps shutdown waiting.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !stopping.is_finished(),
        "shutdown must wait for the request in flight"
    );
    tokio::io::AsyncWriteExt::write_all(&mut s, tail.as_bytes())
        .await
        .unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        tokio::io::AsyncReadExt::read_to_end(&mut s, &mut resp),
    )
    .await
    .expect("connection closed after the response")
    .unwrap();
    let resp = String::from_utf8_lossy(&resp);
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("\"applied\":0"), "{resp}");

    tokio::time::timeout(Duration::from_secs(3), stopping)
        .await
        .expect("shutdown finished after the drain")
        .unwrap();
    assert!(t0.elapsed() < grace, "{:?}", t0.elapsed());
    assert!(
        c.tasks.is_empty(),
        "{} cluster tasks still running",
        c.tasks.len()
    );
    let saved = std::fs::read_to_string(&state_file).unwrap();
    assert!(saved.contains("ban/192.0.2.77"), "{saved}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Test PKI made with rcgen: one CA, leaves for 127.0.0.1 usable as server and client.
struct Pki {
    dir: std::path::PathBuf,
    ca: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
}

struct Leaf {
    cert_pem: String,
    key_pem: String,
    der: Vec<u8>,
}

impl Pki {
    fn new() -> Self {
        use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
        let dir = std::env::temp_dir().join(format!(
            "denali-cl-pki-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
        std::fs::write(dir.join("ca.pem"), ca.pem()).unwrap();
        Self { dir, ca }
    }

    fn leaf(&self) -> Leaf {
        use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair};
        let key = KeyPair::generate().unwrap();
        let mut p =
            CertificateParams::new(vec!["127.0.0.1".to_string(), "denali-cluster".to_string()])
                .unwrap();
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let cert = p.signed_by(&key, &self.ca).unwrap();
        Leaf {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            der: cert.der().to_vec(),
        }
    }

    fn path(&self, f: &str) -> String {
        self.dir.join(f).display().to_string()
    }

    fn install(&self, leaf: &Leaf, cert: &str, key: &str) {
        std::fs::write(self.path(cert), &leaf.cert_pem).unwrap();
        std::fs::write(self.path(key), &leaf.key_pem).unwrap();
    }

    fn roots(&self) -> rustls::RootCertStore {
        use rustls::pki_types::pem::PemObject;
        let mut r = rustls::RootCertStore::empty();
        r.add(rustls::pki_types::CertificateDer::from_pem_slice(self.ca.pem().as_bytes()).unwrap())
            .unwrap();
        r
    }

    fn certified(
        leaf: &Leaf,
    ) -> (
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        use rustls::pki_types::pem::PemObject;
        (
            vec![rustls::pki_types::CertificateDer::from(leaf.der.clone())],
            rustls::pki_types::PrivateKeyDer::from_pem_slice(leaf.key_pem.as_bytes()).unwrap(),
        )
    }
}

#[allow(deprecated)]
fn ring() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A mutual-TLS peer stand-in: answers 200 `{}`, counts TCP accepts and records the client
/// certificate of every connection.
async fn counting_mtls_server(
    pki: &Pki,
    leaf: &Leaf,
) -> (SocketAddr, Arc<AtomicUsize>, Arc<Mutex<Vec<Vec<u8>>>>) {
    let v =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(pki.roots()), ring())
            .build()
            .unwrap();
    let (certs, key) = Pki::certified(leaf);
    let sc = rustls::ServerConfig::builder_with_provider(ring())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(v)
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let client_certs = Arc::new(Mutex::new(Vec::new()));
    let (n, seen) = (accepts.clone(), client_certs.clone());
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                continue;
            };
            n.fetch_add(1, Ordering::SeqCst);
            let (acceptor, seen) = (acceptor.clone(), seen.clone());
            tokio::spawn(async move {
                let Ok(s) = acceptor.accept(s).await else {
                    return;
                };
                if let Some(c) = s.get_ref().1.peer_certificates().and_then(|c| c.first()) {
                    seen.lock().push(c.as_ref().to_vec());
                }
                let svc = hyper::service::service_fn(|_req| async {
                    Ok::<_, std::convert::Infallible>(::http::Response::new(
                        http_body_util::Full::new(bytes::Bytes::from_static(b"{}")),
                    ))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, accepts, client_certs)
}

/// The certificate `cluster.listen` presents to a client with a valid client certificate.
async fn listener_cert(pki: &Pki, client: &Leaf, addr: SocketAddr) -> Vec<u8> {
    let (certs, key) = Pki::certified(client);
    let cc = rustls::ClientConfig::builder_with_provider(ring())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_client_auth_cert(certs, key)
        .unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let s = tokio_rustls::TlsConnector::from(Arc::new(cc))
        .connect(
            rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    s.get_ref().1.peer_certificates().unwrap()[0]
        .as_ref()
        .to_vec()
}

/// Pooled mTLS peer calls reuse one TLS connection; a TLS reload swaps the certificate of
/// `cluster.listen` and the client certificate sent to peers; a failed reload changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_reload_swaps_listener_and_client_certificates() {
    let pki = Pki::new();
    let (a, b, peer_leaf) = (pki.leaf(), pki.leaf(), pki.leaf());
    pki.install(&a, "node.pem", "node.key");
    let (peer_addr, accepts, client_certs) = counting_mtls_server(&pki, &peer_leaf).await;
    let port = free_port();
    // The configured peer is unreachable, so the only calls to the counting server are ours.
    let mut cfg = base_cfg("tls", vec!["https://127.0.0.1:1".into()]);
    cfg.cluster.listen = Some(format!("127.0.0.1:{port}"));
    cfg.cluster.tls_cert = Some(pki.path("node.pem"));
    cfg.cluster.tls_key = Some(pki.path("node.key"));
    cfg.cluster.tls_ca = Some(pki.path("ca.pem"));
    cfg.cluster.require_client_cert = true;
    let st = AppState::new(cfg, None).unwrap();
    let c = Cluster::start(st.clone()).await.unwrap().unwrap();
    let listen: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let peer = PeerUrl::parse(&format!("https://{peer_addr}")).unwrap();
    let call = || {
        c.client
            .call(&peer, ::http::Method::GET, "/cluster/v1/digest", None)
    };

    for _ in 0..10 {
        call().await.unwrap();
        settle().await;
    }
    // The pool reuses the connection. Under a loaded test run a response can come back before its
    // connection is idle again, so the pool may dial once more: allow that, not one per call.
    let first = accepts.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&first),
        "10 mTLS calls reuse the connection, got {first}"
    );
    assert!(client_certs.lock().iter().all(|c| *c == a.der));
    assert_eq!(listener_cert(&pki, &peer_leaf, listen).await, a.der);

    // Renewal: new files in place, then the SIGHUP reload.
    pki.install(&b, "node.pem", "node.key");
    assert!(c.reload_tls().unwrap());
    assert_eq!(listener_cert(&pki, &peer_leaf, listen).await, b.der);
    for _ in 0..5 {
        call().await.unwrap();
        settle().await;
    }
    let after = accepts.load(Ordering::SeqCst);
    assert!(
        after > first && after <= first + 2,
        "the reload opens a new connection and the pool reuses it: {first} -> {after}"
    );
    assert!(
        client_certs.lock()[first..].iter().all(|c| *c == b.der),
        "every connection after the reload presents the new client certificate"
    );

    // A broken key: the reload fails and both sides keep B.
    std::fs::write(pki.path("node.key"), "not a key").unwrap();
    assert!(c.reload_tls().is_err());
    assert_eq!(listener_cert(&pki, &peer_leaf, listen).await, b.der);
    call().await.unwrap();
    assert!(client_certs.lock()[first..].iter().all(|c| *c == b.der));
    let _ = std::fs::remove_dir_all(&pki.dir);
}

/// Without any TLS there is nothing to reload.
#[tokio::test]
async fn tls_reload_without_tls_is_a_no_op() {
    let (_st, c, _) = listening_node("plain", |_| {}).await;
    assert!(!c.reload_tls().unwrap());
}

#[tokio::test]
async fn console_searches_span_the_cluster() {
    let la = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lb = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (ua, ub) = (
        format!("http://{}", la.local_addr().unwrap()),
        format!("http://{}", lb.local_addr().unwrap()),
    );
    let a = AppState::new(base_cfg("a", vec![ub.clone()]), None).unwrap();
    let ca = Cluster::start(a.clone()).await.unwrap().unwrap();
    let _ = a.cluster.set(ca.clone());
    tokio::spawn(serve_admin_mount(la, ca.clone()));
    let b = AppState::new(base_cfg("b", vec![ua.clone()]), None).unwrap();
    let cb = Cluster::start(b.clone()).await.unwrap().unwrap();
    let _ = b.cluster.set(cb.clone());
    tokio::spawn(serve_admin_mount(lb, cb.clone()));
    eventually("2 live nodes", 10, || {
        ca.live_nodes() == 2 && cb.live_nodes() == 2
    })
    .await;
    let ev = |ip: &str, action: Action| {
        let mut e = crate::audit::host_stats::test_event(ip, "shop.test", "/x", action);
        e.id = crate::core::new_event_id();
        e
    };
    for _ in 0..5 {
        a.audit.record(ev("198.51.100.1", Action::Block));
    }
    for _ in 0..7 {
        b.audit.record(ev("198.51.100.2", Action::Log));
    }
    let json = |r: crate::admin::http_util_pub::Resp| async move {
        use http_body_util::BodyExt as _;
        let b = r.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice::<serde_json::Value>(&b).unwrap()
    };
    let e = json(crate::admin::explore::events(&a, "scope=cluster&limit=10").await).await;
    assert_eq!(e["total"], 12, "{e}");
    assert_eq!(e["count"], 10);
    assert_eq!(e["nodes"].as_array().unwrap().len(), 2);
    assert!(
        e["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["ok"] == true),
        "{e}"
    );
    let f =
        json(crate::admin::explore::facets(&a, "scope=cluster&fields=ip,action&buckets=10").await)
            .await;
    assert_eq!(f["total"], 12, "{f}");
    assert_eq!(f["by_action"]["block"], 5);
    assert_eq!(f["by_action"]["log"], 7);
    assert_eq!(f["facets"]["ip"]["values"][0]["value"], "198.51.100.2");
    let hist: u64 = f["histogram"]["buckets"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|r| r.as_array().unwrap().iter().map(|x| x.as_u64().unwrap()))
        .sum();
    assert_eq!(hist, 12);
    // Without the cluster flag: this node only.
    let e = json(crate::admin::explore::events(&a, "limit=10").await).await;
    assert_eq!(e["total"], 5);
}

#[tokio::test]
async fn login_attack_blocks_replicate() {
    let ls = [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ];
    let urls: Vec<String> = ls
        .iter()
        .map(|l| format!("http://{}", l.local_addr().unwrap()))
        .collect();
    let mut nodes = Vec::new();
    for (i, l) in ls.into_iter().enumerate() {
        let mut cfg = base_cfg(["a1", "a2"][i], vec![urls[1 - i].clone()]);
        cfg.ato.endpoints = vec![crate::ato::AtoEndpoint {
            name: "login".into(),
            paths: vec!["/login".into()],
            user_fields: vec!["username".into()],
            ..Default::default()
        }];
        let st = AppState::new(cfg, None).unwrap();
        let c = Cluster::start(st.clone()).await.unwrap().unwrap();
        tokio::spawn(serve_admin_mount(l, c.clone()));
        nodes.push((st, c));
    }
    eventually("peers live", 10, || {
        nodes.iter().all(|n| n.1.live_nodes() == 2)
    })
    .await;
    let blocked = |st: &AppState| {
        st.ato.load().json(now_ms(), 10)["blocked"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|b| {
                        format!(
                            "{}:{}",
                            b["kind"].as_str().unwrap_or(""),
                            b["value"].as_str().unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    let until = now_ms() + 600_000;
    // As `Ato::observe` does: blocked here, then told to the peers.
    nodes[0]
        .0
        .ato
        .load()
        .restore("login", "account", "victim@bank.uz", until, 9, now_ms());
    assert_eq!(blocked(&nodes[0].0), ["account:victim@bank.uz"]);
    nodes[0].1.record_ato(
        "login",
        "account",
        "victim@bank.uz",
        serde_json::json!({ "until_ms": until, "count": 9 }),
    );
    eventually("the account block on the other node", 10, || {
        blocked(&nodes[1].0) == ["account:victim@bank.uz"]
    })
    .await;
    // The other node now refuses that account too.
    let (m, u) = (::http::Method::POST, ::http::Uri::from_static("/login"));
    let mut h = ::http::HeaderMap::new();
    h.insert("content-type", "application/json".parse().unwrap());
    let body = br#"{"username":"Victim@Bank.uz","password":"x"}"#;
    let view = crate::core::ReqView {
        client_ip: "198.51.100.4".parse().unwrap(),
        method: &m,
        uri: &u,
        path: "/login",
        query: "",
        headers: &h,
        body,
        body_truncated: false,
        tls: None,
    };
    let ato = nodes[1].0.ato.load();
    let decoded = crate::detect::decode_body(&view, &nodes[1].0.cfg.load().detect);
    let l = ato.login(&view, &decoded, "/login").expect("a login");
    assert!(ato.check(&l, &view, now_ms()).is_some());
    // A lift on the second node reaches the first.
    nodes[1]
        .1
        .record_ato("login", "account", "victim@bank.uz", Value::Null);
    nodes[1]
        .0
        .ato
        .load()
        .restore("login", "account", "victim@bank.uz", 0, 0, now_ms());
    eventually("the lift on the first node", 10, || {
        blocked(&nodes[0].0).is_empty()
    })
    .await;
}
