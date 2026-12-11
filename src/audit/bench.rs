//! Micro-benchmarks for the audit hot path. Ignored by default; run with
//!
//! ```text
//! cargo test --release --lib audit::bench -- --ignored --nocapture --test-threads=1
//! ```

use super::*;
use crate::core::{Category, Finding, Location};
use std::sync::Barrier;

fn long_event(i: usize, cc: &str) -> Event {
    // Paths up to the proxy's 512-byte cap and user agents at its 256-byte cap (both > 300 bytes
    // would also be fine): 64 distinct values, so after warm-up every key is a repeat.
    let path = format!("/api/v1/{:03}/{}", i % 64, "x".repeat(490));
    let ua = format!("Mozilla/5.0 {:03} {}", i % 64, "y".repeat(400));
    Event {
        id: format!("ev{i}"),
        ts_ms: now_ms(),
        client_ip: format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i % 250 + 1)
            .parse()
            .unwrap(),
        method: "GET".into(),
        host: "shop.example".into(),
        path,
        query: "q=1%27%20or%201%3D1--&page=2".into(),
        user_agent: ua,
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
            evidence: "1' or 1=1--".into(),
            message: "SQL tautology".into(),
        }],
        waf_us: 40,
        upstream_ms: None,
        bytes_in: 0,
        country: Some(cc.into()),
        asn: Some(64496),
        as_org: Some("Example Net".into()),
        loc: None,
        service: None,
        forensics: None,
    }
}

/// Run `per_thread` calls of `f` on each of `threads` threads; returns ns per call (wall time / total).
fn run_threads(threads: usize, per_thread: usize, f: impl Fn(usize) + Sync) -> f64 {
    let barrier = Barrier::new(threads + 1);
    let mut elapsed = Duration::ZERO;
    std::thread::scope(|s| {
        for t in 0..threads {
            let (barrier, f) = (&barrier, &f);
            s.spawn(move || {
                barrier.wait();
                for i in 0..per_thread {
                    f(t * per_thread + i);
                }
                barrier.wait();
            });
        }
        barrier.wait();
        let start = Instant::now();
        barrier.wait();
        elapsed = start.elapsed();
    });
    elapsed.as_nanos() as f64 / (threads * per_thread) as f64
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn bench_record_long_keys() {
    let cfg = AuditConfig {
        path: None,
        ..Default::default()
    };
    let a = Auditor::new(&cfg).unwrap();
    // Events are built outside the timed loop.
    let evs: Vec<Event> = (0..20_000).map(|i| long_event(i, "DE")).collect();
    for e in evs.iter().take(2000) {
        a.record(e.clone());
    }
    for threads in [1usize, 16] {
        let per = 320_000 / threads;
        let ns = run_threads(threads, per, |i| a.record(evs[i % evs.len()].clone()));
        // Subtract the clone cost so the number is record() alone.
        let clone_ns = run_threads(threads, per, |i| {
            drop(std::hint::black_box(evs[i % evs.len()].clone()))
        });
        println!(
            "BENCH record() long path+UA, {threads:>2} thread(s): {:.0} ns/event wall ({:.0} ns incl. clone, clone {:.0} ns)",
            ns - clone_ns,
            ns,
            clone_ns
        );
    }
}

#[test]
#[ignore]
fn bench_geo_one_country_16_threads() {
    let g = geo_stats::GeoStats::default();
    let evs: Vec<Event> = (0..4096).map(|i| long_event(i, "DE")).collect();
    for e in &evs {
        g.observe(e);
    }
    for threads in [1usize, 16] {
        let per = 3_200_000 / threads;
        let ns = run_threads(threads, per, |i| g.observe(&evs[i % evs.len()]));
        println!(
            "BENCH GeoStats::observe one country, {threads:>2} thread(s): {ns:.1} ns/event wall, {:.2} M events/s",
            1000.0 / ns
        );
    }
}
