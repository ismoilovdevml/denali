use super::config::*;
use super::eval::*;
use crate::audit::host_stats::test_event;
use crate::core::{Action, Event};
use std::sync::Arc;

fn ev(ip: &str, status: u16, action: Action) -> Event {
    let mut e = test_event(ip, "api.example.com", "/login", action);
    e.id = crate::core::new_event_id();
    e.status = status;
    e
}

fn rule(name: &str, kind: RuleKind, filter: &str, threshold: f64) -> AlertRule {
    AlertRule {
        name: name.into(),
        kind,
        filter: filter.into(),
        threshold,
        window_secs: 60,
        cooldown_secs: 300,
        ..Default::default()
    }
}

fn cfg(rules: Vec<AlertRule>) -> AlertConfig {
    AlertConfig {
        rules,
        ..Default::default()
    }
}

#[test]
fn config_is_validated() {
    let ok = |c: AlertConfig| c.validate().map_err(|e| e.to_string());
    let tg = ChannelConfig {
        name: "tg".into(),
        kind: ChannelKind::Telegram,
        bot_token: Some("t".into()),
        chat_id: Some("1".into()),
        ..Default::default()
    };
    assert!(
        ok(AlertConfig {
            channels: vec![tg.clone()],
            rules: vec![rule("a", RuleKind::Threshold, "action=block", 5.0)],
            ..Default::default()
        })
        .is_ok()
    );
    let bad = |c: AlertConfig, want: &str| {
        let e = ok(c).unwrap_err();
        assert!(e.contains(want), "{e}");
    };
    bad(
        AlertConfig {
            channels: vec![ChannelConfig {
                chat_id: None,
                ..tg.clone()
            }],
            ..Default::default()
        },
        "chat_id",
    );
    bad(
        AlertConfig {
            channels: vec![tg.clone(), tg.clone()],
            ..Default::default()
        },
        "twice",
    );
    bad(
        AlertConfig {
            channels: vec![ChannelConfig {
                name: "w".into(),
                kind: ChannelKind::Webhook,
                url: Some("ftp://x".into()),
                ..Default::default()
            }],
            ..Default::default()
        },
        "http",
    );
    bad(
        cfg(vec![AlertRule {
            channels: vec!["nope".into()],
            ..rule("a", RuleKind::Threshold, "", 5.0)
        }]),
        "no alert.channel",
    );
    bad(
        cfg(vec![rule("a", RuleKind::Threshold, "", 0.0)]),
        "threshold",
    );
    bad(
        cfg(vec![rule("a", RuleKind::Ratio, "status=5xx", 150.0)]),
        "percent",
    );
    bad(
        cfg(vec![rule("a", RuleKind::Event, "", 0.0)]),
        "needs a filter",
    );
    bad(cfg(vec![rule("a", RuleKind::Ops, "", 1.0)]), "check");
    bad(
        cfg(vec![rule("a", RuleKind::Threshold, "since_ms=5", 1.0)]),
        "window",
    );
    bad(
        cfg(vec![AlertRule {
            window_secs: 5,
            ..rule("a", RuleKind::Threshold, "", 1.0)
        }]),
        "window_secs",
    );
    // Through the whole config file.
    let e = crate::config::Config::parse(
        "[server]\nupstream = \"http://127.0.0.1:1\"\n[[alert.rule]]\nname = \"x\"\nfilter = \"action=block\"\nthreshold = 3\nchannels = [\"missing\"]\n",
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("missing"), "{e}");
}

#[test]
fn threshold_fires_repeats_and_resolves() {
    let mut e = Evaluator::new(
        &cfg(vec![rule(
            "blocks",
            RuleKind::Threshold,
            "action=block",
            5.0,
        )]),
        None,
    );
    let ops = OpsSnapshot::default();
    let t0 = 1_800_000_000_000;
    for i in 0..4 {
        assert!(
            e.observe(&ev(&format!("203.0.113.{i}"), 403, Action::Block), t0)
                .is_empty()
        );
        e.observe(&ev("203.0.113.9", 200, Action::Allow), t0);
    }
    assert!(e.tick(t0 + 500, &ops).is_empty(), "4 of 5");
    e.observe(&ev("203.0.113.1", 403, Action::Block), t0 + 1_000);
    let f = e.tick(t0 + 1_500, &ops);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].state, FireState::Firing);
    assert_eq!(f[0].value, 5.0);
    assert!(
        f[0].summary.contains("5 matching events in 60 s"),
        "{}",
        f[0].summary
    );
    let ips = &f[0].top.iter().find(|(n, _)| n == "IPs").unwrap().1;
    assert_eq!(ips[0], ("203.0.113.1".to_string(), 2));
    // Still above: silent until the cooldown, then a repeat.
    assert!(e.tick(t0 + 30_000, &ops).is_empty());
    for _ in 0..6 {
        e.observe(&ev("203.0.113.2", 403, Action::Block), t0 + 299_000);
    }
    assert_eq!(e.tick(t0 + 302_000, &ops)[0].state, FireState::Repeat);
    // The window empties: resolved, once.
    let f = e.tick(t0 + 400_000, &ops);
    assert_eq!(f[0].state, FireState::Resolved);
    assert!(e.tick(t0 + 401_000, &ops).is_empty());
    let st = &e.status()[0];
    assert_eq!(st["fired"], 1);
    assert_eq!(st["firing"], false);
}

#[test]
fn ratio_needs_min_events() {
    let mut r = rule("5xx", RuleKind::Ratio, "status=5xx", 25.0);
    r.min_events = 10;
    let mut e = Evaluator::new(&cfg(vec![r]), None);
    let ops = OpsSnapshot::default();
    let t0 = 1_800_000_000_000;
    for i in 0..5 {
        e.observe(
            &ev("192.0.2.1", if i < 3 { 502 } else { 200 }, Action::Allow),
            t0,
        );
    }
    assert!(e.tick(t0 + 100, &ops).is_empty(), "60% but only 5 events");
    for _ in 0..10 {
        e.observe(&ev("192.0.2.1", 200, Action::Allow), t0 + 200);
    }
    let f = e.tick(t0 + 300, &ops);
    assert_eq!(f.len(), 0, "3 of 15 = 20% is under 25%: {f:?}");
    e.observe(&ev("192.0.2.1", 503, Action::Allow), t0 + 400);
    let f = e.tick(t0 + 500, &ops);
    assert_eq!(f[0].state, FireState::Firing);
    assert_eq!(f[0].value, 25.0);
    assert!(f[0].summary.contains("(4 of 16)"), "{}", f[0].summary);
}

#[test]
fn event_rules_group_with_a_cooldown() {
    let mut r = rule("high", RuleKind::Event, "min_score=10", 0.0);
    r.group_by = GroupBy::Ip;
    r.cooldown_secs = 60;
    let mut e = Evaluator::new(&cfg(vec![r]), None);
    let t0 = 1_800_000_000_000;
    let hot = |ip: &str| {
        let mut x = ev(ip, 403, Action::Block);
        x.score = 15;
        x
    };
    assert_eq!(e.observe(&hot("198.51.100.1"), t0).len(), 1);
    assert!(
        e.observe(&hot("198.51.100.1"), t0 + 1_000).is_empty(),
        "same IP within the cooldown"
    );
    let f = e.observe(&hot("198.51.100.2"), t0 + 2_000);
    assert_eq!(f[0].group.as_deref(), Some("198.51.100.2"));
    assert_eq!(f[0].event.as_ref().unwrap().client_ip, "198.51.100.2");
    assert!(
        e.observe(&ev("198.51.100.3", 403, Action::Block), t0 + 3_000)
            .is_empty(),
        "score 0"
    );
    assert_eq!(
        e.observe(&hot("198.51.100.1"), t0 + 61_000).len(),
        1,
        "after the cooldown"
    );
}

#[test]
fn ops_checks_counters_and_peers() {
    let mut a = rule("drops", RuleKind::Ops, "", 1.0);
    a.check = Some(OpsCheck::AuditDropped);
    a.window_secs = 60;
    let mut p = rule("peers", RuleKind::Ops, "", 1.0);
    p.check = Some(OpsCheck::PeerDown);
    let mut e = Evaluator::new(&cfg(vec![a, p]), None);
    let t0 = 1_800_000_000_000;
    let mut ops = OpsSnapshot {
        audit_dropped: 7,
        ..Default::default()
    };
    assert!(
        e.tick(t0, &ops).is_empty(),
        "drops before start are a baseline"
    );
    ops.audit_dropped = 9;
    ops.peers_down = vec!["waf-2".into()];
    let f = e.tick(t0 + 5_000, &ops);
    assert_eq!(f.len(), 2);
    assert!(f.iter().any(|x| x.rule == "drops" && x.value == 2.0));
    assert!(
        f.iter()
            .any(|x| x.rule == "peers" && x.summary.contains("waf-2"))
    );
    ops.peers_down.clear();
    let f = e.tick(t0 + 70_000, &ops);
    assert_eq!(
        f.len(),
        2,
        "both clear: no new drops in the window, the peer is back"
    );
    assert!(f.iter().all(|x| x.state == FireState::Resolved));
}

#[test]
fn reload_keeps_state_of_unchanged_rules() {
    let a = rule("a", RuleKind::Threshold, "action=block", 2.0);
    let b = rule("b", RuleKind::Threshold, "action=block", 2.0);
    let mut e = Evaluator::new(&cfg(vec![a.clone(), b.clone()]), None);
    let t0 = 1_800_000_000_000;
    for _ in 0..2 {
        e.observe(&ev("203.0.113.1", 403, Action::Block), t0);
    }
    assert_eq!(e.tick(t0 + 100, &OpsSnapshot::default()).len(), 2);
    let b2 = AlertRule {
        threshold: 50.0,
        ..b
    };
    let mut e = Evaluator::new(&cfg(vec![a, b2]), Some(e));
    let st = e.status();
    assert_eq!(st[0]["firing"], true, "a unchanged: still firing");
    assert_eq!(st[1]["firing"], false, "b changed: starts over");
    assert!(
        e.tick(t0 + 200, &OpsSnapshot::default()).is_empty(),
        "no second Firing for a"
    );
}

// ------------------------------------------------------------------ end to end with a mock server

type Seen = Arc<parking_lot::Mutex<Vec<(String, http::HeaderMap, String)>>>;

/// HTTP server that records every request and answers `status`.
async fn mock(status: u16) -> (String, Seen) {
    use http_body_util::BodyExt;
    let seen: Seen = Default::default();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = l.accept().await else {
                return;
            };
            let seen = s2.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let seen = seen.clone();
                        async move {
                            let path = req.uri().path().to_string();
                            let h = req.headers().clone();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|b| b.to_bytes())
                                .unwrap_or_default();
                            seen.lock().push((
                                path,
                                h,
                                String::from_utf8_lossy(&body).into_owned(),
                            ));
                            let mut r = hyper::Response::new(http_body_util::Full::new(bytes::Bytes::from_static(b"{\"ok\":false,\"description\":\"Bad Request: chat not found\"}")));
                            *r.status_mut() = http::StatusCode::from_u16(status).unwrap();
                            Ok::<_, std::convert::Infallible>(r)
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(sock), svc)
                    .await;
            });
        }
    });
    (base, seen)
}

async fn wait_for(seen: &Seen, n: usize) {
    for _ in 0..100 {
        if seen.lock().len() >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("expected {n} requests, got {}", seen.lock().len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_delivers_to_every_channel_and_mutes() {
    let (ok_base, seen) = mock(200).await;
    let (bad_base, bad_seen) = mock(400).await;
    let mut cfg = crate::config::Config::default();
    cfg.server.upstream = "http://127.0.0.1:1".into();
    cfg.audit.path = None;
    cfg.alert = AlertConfig {
        console_url: Some("https://waf.example.com:9090".into()),
        node_name: Some("waf-1".into()),
        channels: vec![
            ChannelConfig {
                name: "tg".into(),
                kind: ChannelKind::Telegram,
                bot_token: Some("123:SECRET".into()),
                chat_id: Some("-100".into()),
                api_url: ok_base.clone(),
                ..Default::default()
            },
            ChannelConfig {
                name: "hook".into(),
                kind: ChannelKind::Webhook,
                url: Some(format!("{ok_base}/hook")),
                hmac_secret: Some("0123456789abcdef".into()),
                ..Default::default()
            },
            ChannelConfig {
                name: "slack".into(),
                kind: ChannelKind::Slack,
                url: Some(format!("{ok_base}/slack")),
                min_severity: Severity::Critical,
                ..Default::default()
            },
            ChannelConfig {
                name: "broken".into(),
                kind: ChannelKind::Telegram,
                bot_token: Some("999:TOPSECRET".into()),
                chat_id: Some("1".into()),
                api_url: bad_base.clone(),
                max_attempts: 1,
                ..Default::default()
            },
        ],
        rules: vec![AlertRule {
            channels: vec!["tg".into(), "hook".into(), "slack".into()],
            ..rule("blocks", RuleKind::Threshold, "action=block", 3.0)
        }],
        ..Default::default()
    };
    let st = crate::state::AppState::new(cfg, None).unwrap();
    let e = st.audit.alerts().expect("engine started");
    for _ in 0..3 {
        st.audit.record(ev("203.0.113.5", 403, Action::Block));
    }
    wait_for(&seen, 2).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let reqs = seen.lock().clone();
    assert_eq!(reqs.len(), 2, "slack wants critical only: {reqs:?}");
    let tg = reqs
        .iter()
        .find(|r| r.0 == "/bot123:SECRET/sendMessage")
        .expect("telegram call");
    let body: serde_json::Value = serde_json::from_str(&tg.2).unwrap();
    assert_eq!(body["chat_id"], "-100");
    let text = body["text"].as_str().unwrap();
    assert!(
        text.starts_with("[WARNING] blocks on waf-1\n3 matching events in 60 s (threshold 3)"),
        "{text}"
    );
    assert!(text.contains("Top ips: 203.0.113.5 (3)"), "{text}");
    assert!(
        text.contains("https://waf.example.com:9090/#events?action=block&from="),
        "{text}"
    );
    let hook = reqs.iter().find(|r| r.0 == "/hook").expect("webhook call");
    let want = crate::audit::sink::sign("0123456789abcdef", hook.2.as_bytes());
    assert_eq!(hook.1["x-denali-signature"].to_str().unwrap(), want);
    let hb: serde_json::Value = serde_json::from_str(&hook.2).unwrap();
    assert_eq!(hb["alert"]["rule"], "blocks");
    assert_eq!(hb["alert"]["state"], "firing");
    assert_eq!(hb["node"], "waf-1");
    // History records the delivery.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let s = e.status();
    let h = &s["history"][0];
    assert_eq!(h["rule"], "blocks");
    assert!(
        h["delivery"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["state"] == "sent"),
        "{h}"
    );
    assert_eq!(s["rules"][0]["firing"], true);

    // Test messages: one that works, one that fails without leaking the token or URL.
    assert_eq!(e.test("tg").await.unwrap(), 1);
    let er = e.test("broken").await.unwrap_err();
    assert!(
        er.contains("chat not found") && !er.contains("TOPSECRET") && !er.contains("127.0.0.1"),
        "{er}"
    );
    assert_eq!(
        bad_seen.lock().len(),
        1,
        "max_attempts = 1; 4xx is not retried anyway"
    );
    let s = e.status();
    let broken = s["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "broken")
        .unwrap()
        .clone();
    assert_eq!(broken["failed"], 1);
    assert!(!broken.to_string().contains("TOPSECRET"));
    assert!(e.test("nope").await.is_err());

    // Muted: recorded, not sent.
    e.mute("blocks", 10).unwrap();
    assert!(e.mute("nope", 10).is_err());
    let before = seen.lock().len();
    e.reconfigure(&AlertConfig {
        rules: vec![AlertRule {
            channels: vec!["tg".into()],
            ..rule("blocks", RuleKind::Threshold, "action=block", 4.0)
        }],
        ..st.cfg.load().alert.clone()
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    for _ in 0..4 {
        st.audit.record(ev("203.0.113.6", 403, Action::Block));
    }
    for _ in 0..40 {
        if e.status()["history"][0]["muted"] == true {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        e.status()["history"][0]["muted"],
        true,
        "{}",
        e.status()["history"][0]
    );
    assert_eq!(seen.lock().len(), before, "nothing sent while muted");
    assert!(e.status()["rules"][0]["muted_until_ms"].as_u64().is_some());
}

#[test]
fn event_rules_cap_messages_per_cooldown() {
    let mut r = rule("jndi", RuleKind::Event, "action=block", 0.0);
    r.cooldown_secs = 60;
    r.max_messages = 3;
    let mut e = Evaluator::new(&cfg(vec![r]), None);
    let t0 = 1_800_000_000_000;
    let mut sent = 0;
    for i in 0..10 {
        sent += e
            .observe(
                &ev(&format!("198.51.100.{i}"), 403, Action::Block),
                t0 + i * 100,
            )
            .len();
    }
    assert_eq!(sent, 3, "ten IPs, three messages");
    assert_eq!(e.status()[0]["suppressed"], 7);
    let f = e.observe(&ev("198.51.100.50", 403, Action::Block), t0 + 61_000);
    assert!(
        f[0].summary.contains("7 more matched without a message"),
        "{}",
        f[0].summary
    );
    assert_eq!(e.status()[0]["suppressed"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scheduled_report_is_sent_once_per_slot() {
    use base64::Engine as _;
    let (base, seen) = mock(200).await;
    let dir = std::env::temp_dir().join(format!("denali-sched-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = crate::config::Config::default();
    cfg.server.upstream = "http://127.0.0.1:1".into();
    cfg.audit.path = None;
    cfg.admin.state_file = Some(
        dir.join("denali-console.json")
            .to_string_lossy()
            .into_owned(),
    );
    let report = ReportSchedule {
        name: "daily".into(),
        every: Every::Daily,
        at: "08:00".into(),
        channels: vec!["tg".into(), "hook".into()],
        ..Default::default()
    };
    cfg.alert = AlertConfig {
        node_name: Some("waf-1".into()),
        channels: vec![
            ChannelConfig {
                name: "tg".into(),
                kind: ChannelKind::Telegram,
                bot_token: Some("123:SECRET".into()),
                chat_id: Some("-100".into()),
                api_url: base.clone(),
                ..Default::default()
            },
            ChannelConfig {
                name: "hook".into(),
                kind: ChannelKind::Webhook,
                url: Some(format!("{base}/hook")),
                hmac_secret: Some("0123456789abcdef".into()),
                ..Default::default()
            },
        ],
        reports: vec![report.clone()],
        ..Default::default()
    };
    cfg.alert.validate().unwrap();
    let st = crate::state::AppState::new(cfg.clone(), None).unwrap();
    for _ in 0..3 {
        st.audit.record(ev("203.0.113.5", 403, Action::Block));
    }
    // Just after today's 08:00 UTC slot: sent once, not again on the next tick.
    let slot = crate::alert::schedule::last_slot(&report, crate::core::now_ms()).unwrap();
    crate::admin::schedule::tick(&st, slot + 60_000).await;
    wait_for(&seen, 2).await;
    crate::admin::schedule::tick(&st, slot + 120_000).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let reqs = seen.lock().clone();
    assert_eq!(
        reqs.len(),
        2,
        "{:?}",
        reqs.iter().map(|r| &r.0).collect::<Vec<_>>()
    );
    let tg = reqs
        .iter()
        .find(|r| r.0 == "/bot123:SECRET/sendDocument")
        .expect("telegram sendDocument");
    let ct = tg.1["content-type"].to_str().unwrap();
    assert!(ct.starts_with("multipart/form-data; boundary="), "{ct}");
    assert!(tg.2.contains("name=\"chat_id\"\r\n\r\n-100\r\n"));
    assert!(tg.2.contains("Denali report \"daily\" from waf-1"));
    assert!(tg.2.contains("name=\"document\"; filename=\"denali-report-24h-"));
    assert!(tg.2.contains("Content-Type: application/pdf\r\n\r\n%PDF-"));
    let hook = reqs.iter().find(|r| r.0 == "/hook").expect("webhook");
    assert!(hook.1.contains_key("x-denali-signature"));
    let j: serde_json::Value = serde_json::from_str(&hook.2).unwrap();
    assert_eq!(j["type"], "denali.report");
    assert_eq!(j["name"], "daily");
    let pdf = base64::engine::general_purpose::STANDARD
        .decode(j["file_base64"].as_str().unwrap())
        .unwrap();
    assert!(pdf.starts_with(b"%PDF-"));
    assert_eq!(j["size"], pdf.len());
    assert!(
        j["summary"].as_str().unwrap().contains("Threats blocked"),
        "{}",
        j["summary"]
    );
    // The handled slot survives a restart: a new state does not send it again.
    let v = crate::admin::schedule::status(&st);
    assert_eq!(v["schedules"][0]["last"]["what"], "sent", "{v}");
    assert!(dir.join("denali-report-schedule.json").exists());
    drop(st);
    let st2 = crate::state::AppState::new(cfg, None).unwrap();
    crate::admin::schedule::tick(&st2, slot + 180_000).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(seen.lock().len(), 2);
    // A slot that passed over an hour ago is skipped, not sent late.
    let next = crate::alert::schedule::next_slot(&report, slot + 1).unwrap();
    crate::admin::schedule::tick(&st2, next + 2 * 3_600_000).await;
    assert_eq!(seen.lock().len(), 2);
    let v = crate::admin::schedule::status(&st2);
    assert_eq!(v["schedules"][0]["last"]["what"], "missed", "{v}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn report_schedules_are_validated() {
    let tg = ChannelConfig {
        name: "tg".into(),
        kind: ChannelKind::Telegram,
        bot_token: Some("t".into()),
        chat_id: Some("1".into()),
        ..Default::default()
    };
    let check = |r: ReportSchedule| {
        AlertConfig {
            channels: vec![tg.clone()],
            reports: vec![r],
            ..Default::default()
        }
        .validate()
        .map_err(|e| e.to_string())
    };
    let ok = ReportSchedule {
        name: "w".into(),
        channels: vec!["tg".into()],
        ..Default::default()
    };
    assert!(check(ok.clone()).is_ok());
    for (r, want) in [
        (
            ReportSchedule {
                at: "25:00".into(),
                ..ok.clone()
            },
            "HH:MM",
        ),
        (
            ReportSchedule {
                utc_offset: "5".into(),
                ..ok.clone()
            },
            "utc_offset",
        ),
        (
            ReportSchedule {
                day: Some("funday".into()),
                ..ok.clone()
            },
            "mon, tue",
        ),
        (
            ReportSchedule {
                every: Every::Monthly,
                day: Some("31".into()),
                ..ok.clone()
            },
            "1 to 28",
        ),
        (
            ReportSchedule {
                format: "doc".into(),
                ..ok.clone()
            },
            "pdf or xlsx",
        ),
        (
            ReportSchedule {
                channels: vec!["nope".into()],
                ..ok.clone()
            },
            "no alert.channel",
        ),
        (
            ReportSchedule {
                channels: vec![],
                ..ok.clone()
            },
            "needs channels",
        ),
    ] {
        let e = check(r).unwrap_err();
        assert!(e.contains(want), "{e}");
    }
}
