use super::*;
use crate::audit::explore::Facets;
use crate::audit::host_stats::test_event;
use crate::core::{Action, Category, Finding, Location};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "denali-index-{name}-{}-{}",
        std::process::id(),
        crate::core::new_event_id()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn cfg(dir: &Path) -> IndexConfig {
    IndexConfig {
        enabled: true,
        path: Some(dir.join("ix.redb").to_string_lossy().into()),
        retention_days: 0,
        max_mb: 0,
        backfill: false,
        ..Default::default()
    }
}

/// Deterministic pseudo-random events spread over `span_ms` ending at `end_ms`.
fn events(n: usize, end_ms: u64, span_ms: u64) -> Vec<Event> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let hosts = [
        "app.example.com",
        "App.Example.com:8443",
        "api.example.com",
        "shop.example.org.",
    ];
    let rules = [
        ("sqli-001", Category::Sqli),
        ("sqli-002", Category::Sqli),
        ("xss-001", Category::Xss),
        ("bot-trap-path", Category::Trap),
    ];
    let acts = [Action::Block, Action::Challenge, Action::Log, Action::Allow];
    (0..n)
        .map(|i| {
            let r = next();
            let mut e = test_event(
                &format!("203.0.113.{}", r % 23),
                hosts[(r >> 8) as usize % hosts.len()],
                &format!("/p/{}/{}", (r >> 12) % 7, i),
                Action::Allow,
            );
            e.id = format!("{:028x}", i as u64 + 1);
            e.ts_ms = end_ms - span_ms + (i as u64 * span_ms) / n as u64;
            e.action = acts[(r >> 16) as usize % 4];
            e.monitored = e.action == Action::Allow && (r >> 20) % 5 == 0;
            e.status = [200, 403, 404, 429, 502][(r >> 24) as usize % 5];
            e.method = ["GET", "POST", "get"][(r >> 28) as usize % 3].into();
            e.country =
                ((r >> 32) % 4 != 0).then(|| ["DE", "nl", "US"][(r >> 34) as usize % 3].into());
            e.asn = e
                .country
                .as_ref()
                .map(|_| [14061, 16509, 64496][(r >> 36) as usize % 3]);
            e.ja4 = ((r >> 38) % 3 != 0).then(|| format!("T13d_{}", (r >> 40) % 4));
            e.score = ((r >> 44) % 20) as u32;
            e.waf_us = (r >> 48) % 5000;
            e.user_agent = ["sqlmap/1.7", "Mozilla/5.0", "curl/8"][(r >> 52) as usize % 3].into();
            e.findings = (0..((r >> 56) % 3))
                .map(|k| {
                    let (id, c) = rules[((r >> (58 - k)) as usize + k as usize) % rules.len()];
                    Finding {
                        rule_id: id.into(),
                        category: c,
                        score: 5,
                        location: Location::Path,
                        evidence: "x".into(),
                        message: "m".into(),
                    }
                })
                .collect();
            e
        })
        .collect()
}

fn open_filled(name: &str, evs: &[Event]) -> (Arc<Index>, PathBuf) {
    let dir = tmp(name);
    let ix = Index::open(&cfg(&dir), None, None).unwrap();
    for e in evs {
        ix.offer(&Arc::new(e.clone()));
    }
    ix.flush_blocking();
    (ix, dir)
}

/// Brute force: every match, newest first (ties by insertion order, newest first).
fn brute(evs: &[Event], f: &EventFilter) -> Vec<String> {
    let mut m: Vec<(u64, usize, &Event)> = evs
        .iter()
        .enumerate()
        .filter(|(_, e)| f.matches(e))
        .map(|(i, e)| (e.ts_ms, i, e))
        .collect();
    m.sort_by_key(|x| std::cmp::Reverse((x.0, x.1)));
    m.into_iter().map(|(_, _, e)| e.id.clone()).collect()
}

fn filter(q: &str) -> EventFilter {
    crate::admin::filter_for_tests(q)
}

#[test]
fn index_answers_exactly_like_the_filter() {
    let end = 1_800_000_000_000;
    let evs = events(3_000, end, 3_600_000);
    let (ix, dir) = open_filled("equiv", &evs);
    let t = |ms: u64| end - 3_600_000 + ms;
    let cases = [
        String::new(),
        "ip=203.0.113.5".into(),
        "ip=203.0.113.5,203.0.113.7".into(),
        "ip=203.0.113.0/28".into(),
        "ip=203.0.113.1*".into(),
        "host=app.example.com".into(),
        "host=app.example.com:8443".into(),
        "host=*.example.com".into(),
        "rule=SQLI-001".into(),
        "rule=sqli-*".into(),
        "category=sqli,trap".into(),
        "country=DE".into(),
        "country=NL".into(),
        "asn=AS14061".into(),
        "asn=nope".into(),
        "ja4=t13d_1".into(),
        "ja4=T13D_*".into(),
        "action=block".into(),
        "action=!allow".into(),
        "action=monitored".into(),
        "status=4xx".into(),
        "status=502,200".into(),
        "method=get".into(),
        "ua=SQLMAP&status=403".into(),
        "min_score=15&action=block".into(),
        "min_waf_us=4000&max_waf_us=4500".into(),
        "q=/p/3".into(),
        "path=/p/2&not_country=DE".into(),
        "rule=sqli-*&not_status=4xx&not_ip=203.0.113.1".into(),
        format!("since_ms={}&until_ms={}", t(600_000), t(1_200_000)),
        format!("action=block&since_ms={}", t(3_000_000)),
        format!("ip=203.0.113.9&until_ms={}", t(1_000_000)),
        "id=0000000000000000000000000064".into(),
        "id=0000000000000000000000000064,0000000000000000000000000065&action=block".into(),
    ];
    for q in &cases {
        let f = filter(q);
        let want = brute(&evs, &f);
        for (offset, limit) in [(0, 50), (37, 25), (want.len().saturating_sub(5), 10)] {
            let (page, run) = ix.page(&f, offset, limit, Budget::default()).unwrap();
            let got: Vec<String> = page.events.iter().map(|e| e.id.clone()).collect();
            let exp: Vec<String> = want.iter().skip(offset).take(limit).cloned().collect();
            assert_eq!(
                page.total as usize,
                want.len(),
                "total for {q:?} (plan {})",
                run.plan
            );
            assert_eq!(
                got, exp,
                "page {offset}+{limit} for {q:?} (plan {})",
                run.plan
            );
            assert!(!run.partial);
        }
        // Facets see every match.
        let (acc, _) = ix
            .facets(
                &f,
                Facets::new(&["ip".into(), "rule".into()], None, None, 10),
                Budget::default(),
            )
            .unwrap();
        assert_eq!(
            acc.finish(5)["total"].as_u64().unwrap() as usize,
            want.len(),
            "facets for {q:?}"
        );
    }
    // The planner uses the index for selective conditions and counts exact ones from keys.
    let (_, run) = ix
        .page(&filter("ip=203.0.113.5"), 0, 10, Budget::default())
        .unwrap();
    assert_eq!(run.plan, "ip (exact)");
    assert!(run.scanned <= 10, "only the page is read: {run:?}");
    let (_, run) = ix
        .page(&filter("q=/p/3"), 0, 10, Budget::default())
        .unwrap();
    assert_eq!(run.plan, "time");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn duplicates_retention_and_size_cap() {
    let now = now_ms();
    let dir = tmp("housekeep");
    // 600 events over 3 days: the oldest third is past a 2-day retention.
    // Ending a second ago keeps every event off the exact cutoff, which moves with the clock.
    let evs = events(600, now - 1_000, 3 * 86_400_000);
    let mut c = cfg(&dir);
    c.retention_days = 2;
    let ix = Index::open(&c, None, None).unwrap();
    for e in evs.iter().chain(evs.iter().take(50)) {
        ix.offer(&Arc::new(e.clone()));
    }
    ix.flush_blocking();
    let s = ix.status();
    assert_eq!(s["written"], 600);
    assert_eq!(s["duplicates"], 50, "the same event id is stored once");
    let w = Writer {
        db: ix.db.clone(),
        n: ix.n.clone(),
        cfg: c.clone(),
        backfill: None,
        redactor: None,
    };
    w.housekeep();
    let cutoff = now - 2 * 86_400_000;
    let kept = evs.iter().filter(|e| e.ts_ms >= cutoff).count();
    let s = ix.status();
    assert_eq!(s["events"].as_u64().unwrap() as usize, kept);
    assert!(s["oldest_ms"].as_u64().unwrap() >= cutoff);
    // Deleted events leave no index entries behind.
    let old_ip = evs[0].client_ip.to_string();
    let f = filter(&format!("ip={old_ip}&until_ms={}", cutoff - 1));
    assert_eq!(ix.page(&f, 0, 10, Budget::default()).unwrap().0.total, 0);
    let (p, run) = ix
        .page(&filter("rule=sqli-001"), 0, 1000, Budget::default())
        .unwrap();
    assert!(p.events.iter().all(|e| e.ts_ms >= cutoff), "{}", run.plan);
    assert_eq!(
        p.total as usize,
        brute(&evs, &filter(&format!("rule=sqli-001&since_ms={cutoff}"))).len()
    );

    // Size cap: stored bytes end at or below 90% of max_mb, oldest gone first.
    let bytes = store::meta(&ix.db, "bytes");
    assert!(bytes > 0);
    let mut c2 = c.clone();
    c2.retention_days = 0;
    c2.max_mb = 1;
    let w = Writer {
        db: ix.db.clone(),
        n: ix.n.clone(),
        cfg: c2,
        backfill: None,
        redactor: None,
    };
    // Grow past 1 MiB, then trim.
    let more = events(3_000, now, 3_600_000);
    let more: Vec<Event> = more
        .into_iter()
        .enumerate()
        .map(|(i, mut e)| {
            e.id = format!("m{i:027x}");
            e
        })
        .collect();
    for e in &more {
        ix.offer(&Arc::new(e.clone()));
    }
    ix.flush_blocking();
    let cap = 1024 * 1024 / FILE_PER_DATA;
    assert!(
        store::meta(&ix.db, "bytes") > cap,
        "test data must exceed the cap"
    );
    w.housekeep();
    let after = store::meta(&ix.db, "bytes");
    assert!(after <= cap / 10 * 9 && after > cap / 2, "{after}");
    let (n, oldest, newest) = store::span(&ix.db).unwrap();
    assert!(n > 0 && oldest.unwrap() <= newest.unwrap());
    // What remains is the newest.
    let (p, _) = ix
        .page(&EventFilter::default(), 0, 1, Budget::default())
        .unwrap();
    assert_eq!(p.events[0].ts_ms, newest.unwrap());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn backfills_from_the_audit_log_and_dedupes_live_events() {
    let dir = tmp("backfill");
    let log = dir.join("audit.jsonl");
    let now = now_ms();
    let evs = events(400, now, 600_000);
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let a = crate::audit::Auditor::new(&crate::audit::AuditConfig {
                path: Some(log.to_string_lossy().into()),
                log_allowed: true,
                stats_snapshot_secs: 0,
                ..Default::default()
            })
            .unwrap();
            for e in &evs {
                a.record(e.clone());
            }
            a.flush().await;
        });
    }
    let mut c = cfg(&dir);
    c.backfill = true;
    let ix = Index::open(&c, Some(&log.to_string_lossy()), None).unwrap();
    // A live event that is also in the log arrives during or after the backfill.
    ix.offer(&Arc::new(evs[10].clone()));
    ix.flush_blocking();
    let deadline = Instant::now() + Duration::from_secs(20);
    while ix.status()["backfilling"] == true || ix.status()["written"].as_u64().unwrap() < 400 {
        assert!(
            Instant::now() < deadline,
            "backfill did not finish: {}",
            ix.status()
        );
        std::thread::sleep(Duration::from_millis(50));
        ix.flush_blocking();
    }
    let s = ix.status();
    assert_eq!(s["written"], 400, "{s}");
    assert_eq!(s["duplicates"], 1, "{s}");
    assert_eq!(s["backfill_read"], 400, "{s}");
    let f = filter("action=block");
    assert_eq!(
        ix.page(&f, 0, 1000, Budget::default()).unwrap().0.total as usize,
        brute(&evs, &f).len()
    );
    drop(ix);
    // Reopened: not filled twice.
    let ix = Index::open(&c, Some(&log.to_string_lossy()), None).unwrap();
    ix.flush_blocking();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(ix.status()["backfill_read"], 0);
    assert_eq!(ix.status()["events"], 400);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn budget_marks_partial_results() {
    let end = 1_800_000_000_000;
    let evs = events(2_000, end, 600_000);
    let (ix, dir) = open_filled("budget", &evs);
    let f = filter("q=/p/");
    let (page, run) = ix
        .page(
            &f,
            0,
            10,
            Budget {
                max_scan: 500,
                max_ms: 60_000,
            },
        )
        .unwrap();
    assert!(run.partial);
    assert_eq!(run.scanned, 500);
    assert_eq!(page.total, 500, "a lower bound");
    let _ = std::fs::remove_dir_all(dir);
}

/// Load and query numbers for the docs. Run on a quiet machine:
/// `cargo test --release --lib index_bench -- --ignored --nocapture`
/// (`DENALI_INDEX_BENCH_N` events, default 1,000,000, over 7 days, 50,000 client IPs).
#[test]
#[ignore]
fn index_bench() {
    let n: usize = std::env::var("DENALI_INDEX_BENCH_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000_000);
    let now = now_ms();
    let mut evs = events(n, now, 7 * 86_400_000);
    let mut x: u64 = 42;
    for e in &mut evs {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let k = (x >> 33) % 50_000;
        e.client_ip = format!("10.{}.{}.{}", k / 65_536, (k / 256) % 256, k % 256)
            .parse()
            .unwrap();
    }
    let dir = tmp("bench");
    let mut c = cfg(&dir);
    c.queue_size = 1 << 20;
    c.cache_mb = 256;
    let ix = Index::open(&c, None, None).unwrap();
    let t = Instant::now();
    for chunk in evs.chunks(100_000) {
        for e in chunk {
            ix.offer(&Arc::new(e.clone()));
        }
        ix.flush_blocking();
    }
    let secs = t.elapsed().as_secs_f64();
    let s = ix.status();
    println!(
        "insert: {n} events in {secs:.1} s = {:.0} events/s, dropped {}, file {:.0} MiB, stored {:.0} MiB",
        n as f64 / secs,
        s["dropped"],
        s["file_bytes"].as_u64().unwrap() as f64 / 1048576.0,
        s["stored_bytes"].as_u64().unwrap() as f64 / 1048576.0
    );
    let day = now - 86_400_000;
    let ip = evs[n / 2].client_ip.to_string();
    let cases: Vec<(&str, String)> = vec![
        ("page, everything", String::new()),
        ("page, last 24 h", format!("since_ms={day}")),
        ("page, one IP", format!("ip={ip}")),
        ("page, rule prefix", "rule=sqli-*".into()),
        (
            "page, status 5xx & not GET, 24 h",
            format!("status=5xx&not_method=GET&since_ms={day}"),
        ),
        (
            "page, text in path, 24 h",
            format!("q=/p/3/&since_ms={day}"),
        ),
        ("page, text in path, 7 days", "q=/p/3/".into()),
    ];
    for (name, q) in &cases {
        let f = filter(q);
        let t = Instant::now();
        let (p, run) = ix.page(&f, 0, 100, Budget::default()).unwrap();
        println!(
            "{name:40} {:>7.1} ms  total {:>8}{}  scanned {:>8}  plan {}",
            t.elapsed().as_secs_f64() * 1e3,
            p.total,
            if run.partial { "+" } else { " " },
            run.scanned,
            run.plan
        );
    }
    let fields: Vec<String> = [
        "action", "rule", "category", "ip", "host", "status", "method", "ja4", "ua",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for (name, q) in [
        ("facets, one IP", format!("ip={ip}")),
        (
            "facets, blocked, last 24 h",
            format!("action=block&since_ms={day}"),
        ),
        ("facets, last 24 h", format!("since_ms={day}")),
        ("facets, everything (7 days)", String::new()),
    ] {
        let f = filter(&q);
        let t = Instant::now();
        let (acc, run) = ix
            .facets(
                &f,
                Facets::new(&fields, f.since_ms, None, 60),
                Budget::default(),
            )
            .unwrap();
        let v = acc.finish(8);
        println!(
            "{name:40} {:>7.1} ms  total {:>8}{}  scanned {:>8}  plan {}",
            t.elapsed().as_secs_f64() * 1e3,
            v["total"],
            if run.partial { "+" } else { " " },
            run.scanned,
            run.plan
        );
    }
    drop(ix);
    let _ = std::fs::remove_dir_all(dir);
}

/// File size against the logical size cap in steady state: fill, trim to a cap, keep writing.
/// `cargo test --release --lib index_size_bench -- --ignored --nocapture`
#[test]
#[ignore]
fn index_size_bench() {
    let now = now_ms();
    let dir = tmp("sizebench");
    let mut c = cfg(&dir);
    c.queue_size = 1 << 20;
    let ix = Index::open(&c, None, None).unwrap();
    let mb = |v: &serde_json::Value| v.as_u64().unwrap_or(0) as f64 / 1048576.0;
    let fill = |from: usize, count: usize| {
        let evs = events(count, now - 1_000 + from as u64, 86_400_000);
        for (i, mut e) in evs.into_iter().enumerate() {
            e.id = format!("z{:027x}", from + i);
            ix.offer(&Arc::new(e));
        }
        ix.flush_blocking();
    };
    for round in 0..6 {
        fill(round * 200_000, 200_000);
        let s = ix.status();
        // Cap the logical size at 120 MiB after the first round, then keep trimming each round.
        let mut c2 = c.clone();
        c2.max_mb = 120;
        let w = Writer {
            db: ix.db.clone(),
            n: ix.n.clone(),
            cfg: c2,
            backfill: None,
            redactor: None,
        };
        w.housekeep();
        let t = ix.status();
        println!(
            "round {round}: before trim stored {:.0} MiB file {:.0} MiB · after trim stored {:.0} MiB file {:.0} MiB, {} events",
            mb(&s["stored_bytes"]),
            mb(&s["file_bytes"]),
            mb(&t["stored_bytes"]),
            mb(&t["file_bytes"]),
            t["events"]
        );
    }
    drop(ix);
    let _ = std::fs::remove_dir_all(dir);
}
