use super::*;
use crate::core::{Category, Finding, Location};
use std::path::Path;

const KEY: &[u8] = b"0123456789abcdef-test-key";

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "denali-audit-{name}-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn ev(i: u64, action: Action) -> Event {
    Event {
        id: format!("ev{i:04}"),
        ts_ms: now_ms(),
        client_ip: format!("10.0.0.{}", i % 250 + 1).parse().unwrap(),
        method: "GET".into(),
        host: "example.test".into(),
        path: format!("/p/{i}"),
        query: "a=1".into(),
        user_agent: "curl/8".into(),
        ja4: Some("t13d1516h2_8daaf6152771_02713d6af862".into()),
        action,
        monitored: false,
        status: if action == Action::Block { 403 } else { 200 },
        score: if action == Action::Allow { 0 } else { 5 },
        findings: if action == Action::Allow {
            vec![]
        } else {
            vec![Finding {
                rule_id: "sqli-1".into(),
                category: Category::Sqli,
                score: 5,
                location: Location::Query("q".into()),
                evidence: "' or 1=1--".into(),
                message: "SQL tautology".into(),
            }]
        },
        waf_us: 10 + i,
        upstream_ms: Some(1.5),
        bytes_in: 0,
        country: None,
        asn: None,
        as_org: None,
    }
}

/// Write `n` records directly through a sink (no thread) with the given limits.
fn write_n(path: &Path, key: Option<&[u8]>, n: u64, start: u64, max_bytes: u64, max_files: usize) {
    let hasher = chain::Hasher::new(key.map(|k| k.to_vec()));
    let (mut sink, mut head) =
        chain::FileSink::open(path.to_path_buf(), max_bytes, max_files, false).unwrap();
    for i in start..start + n {
        let rec = serde_json::to_vec(&ev(i, Action::Block)).unwrap();
        let line = chain::chain_line(&hasher, &mut head, &rec);
        sink.write_line(&line).unwrap();
    }
    sink.flush().unwrap();
}

fn lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect()
}

fn write_lines(path: &Path, l: &[String]) {
    std::fs::write(path, l.join("\n") + "\n").unwrap();
}

#[test]
fn chain_write_and_verify_sha256() {
    let d = tmpdir("sha");
    let p = d.join("a.jsonl");
    write_n(&p, None, 20, 0, 0, 3);
    let r = verify_with_key(&p, None).unwrap();
    assert!(r.ok, "{}", r.message);
    assert_eq!(r.records, 20);
    assert_eq!(r.first_seq, Some(0));
    assert_eq!(r.last_seq, Some(19));
    assert_eq!(r.alg.as_deref(), Some("sha256"));
    // Every line is valid JSON with the event fields intact plus the chain fields.
    let first: serde_json::Value = serde_json::from_str(&lines(&p)[0]).unwrap();
    assert_eq!(first["id"], "ev0000");
    assert_eq!(first["prev"], chain::GENESIS);
    assert_eq!(first["seq"], 0);
}

#[test]
fn tamper_edit_byte_detected() {
    let d = tmpdir("edit");
    let p = d.join("a.jsonl");
    write_n(&p, None, 10, 0, 0, 3);
    let mut l = lines(&p);
    l[4] = l[4].replace("/p/4", "/p/X");
    write_lines(&p, &l);
    let r = verify_with_key(&p, None).unwrap();
    assert!(!r.ok);
    assert_eq!(r.first_bad_line, Some(5));
    assert!(r.message.contains("hash mismatch"), "{}", r.message);
}

#[test]
fn tamper_delete_line_detected() {
    let d = tmpdir("del");
    let p = d.join("a.jsonl");
    write_n(&p, None, 10, 0, 0, 3);
    let mut l = lines(&p);
    l.remove(3);
    write_lines(&p, &l);
    let r = verify_with_key(&p, None).unwrap();
    assert!(!r.ok);
    assert_eq!(r.first_bad_line, Some(4));
    assert!(r.message.contains("sequence break"), "{}", r.message);
}

#[test]
fn tamper_swap_lines_detected() {
    let d = tmpdir("swap");
    let p = d.join("a.jsonl");
    write_n(&p, None, 10, 0, 0, 3);
    let mut l = lines(&p);
    l.swap(2, 6);
    write_lines(&p, &l);
    let r = verify_with_key(&p, None).unwrap();
    assert!(!r.ok);
    assert_eq!(r.first_bad_line, Some(3));
}

#[test]
fn tamper_truncated_middle_line_detected() {
    let d = tmpdir("trunc");
    let p = d.join("a.jsonl");
    write_n(&p, None, 10, 0, 0, 3);
    let mut l = lines(&p);
    let half = l[5].len() / 2;
    l[5].truncate(half);
    write_lines(&p, &l);
    let r = verify_with_key(&p, None).unwrap();
    assert!(!r.ok);
    assert_eq!(r.first_bad_line, Some(6));
}

#[test]
fn tamper_recomputed_sha_chain_is_caught_only_by_hmac() {
    // An attacker without the key rewrites a record and recomputes the whole SHA-256 chain.
    let d = tmpdir("forge");
    let p = d.join("a.jsonl");
    write_n(&p, Some(KEY), 5, 0, 0, 3);
    let forged = d.join("forged.jsonl");
    write_n(&forged, None, 5, 0, 0, 3);
    let r = verify_with_key(&forged, Some(KEY)).unwrap();
    assert!(!r.ok, "a sha256 chain must not pass as HMAC");
    assert!(r.message.contains("unauthenticated"), "{}", r.message);
    let r = verify_with_key(&p, Some(KEY)).unwrap();
    assert!(r.ok, "{}", r.message);
}

#[test]
fn hmac_needs_the_right_key() {
    let d = tmpdir("hmac");
    let p = d.join("a.jsonl");
    write_n(&p, Some(KEY), 8, 0, 0, 3);
    let r = verify_with_key(&p, Some(KEY)).unwrap();
    assert!(r.ok, "{}", r.message);
    assert_eq!(r.alg.as_deref(), Some("hmac-sha256"));
    let r = verify_with_key(&p, None).unwrap();
    assert!(!r.ok);
    assert!(r.message.contains("DENALI_AUDIT_KEY"), "{}", r.message);
    let r = verify_with_key(&p, Some(b"wrong-key-wrong-key")).unwrap();
    assert!(!r.ok);
    assert_eq!(r.first_bad_line, Some(1));
    assert!(r.message.contains("wrong key"), "{}", r.message);
}

#[test]
fn rotation_keeps_the_chain() {
    let d = tmpdir("rot");
    let p = d.join("a.jsonl");
    // ~700 bytes per line: 4 KiB files hold a handful of lines each.
    write_n(&p, Some(KEY), 40, 0, 4096, 20);
    assert!(chain::rotated(&p, 1).exists());
    assert!(chain::rotated(&p, 2).exists());
    let files = chain::chain_files(&p);
    assert!(files.len() >= 3);
    // First line of the active file links to the last hash of .1
    let prev_last: serde_json::Value =
        serde_json::from_str(lines(&chain::rotated(&p, 1)).last().unwrap()).unwrap();
    let cur_first: serde_json::Value = serde_json::from_str(&lines(&p)[0]).unwrap();
    assert_eq!(cur_first["prev"], prev_last["hash"]);
    assert_eq!(
        cur_first["seq"].as_u64().unwrap(),
        prev_last["seq"].as_u64().unwrap() + 1
    );
    let r = verify_with_key(&p, Some(KEY)).unwrap();
    assert!(r.ok, "{}", r.message);
    assert_eq!(r.records, 40);
    // Deleting a whole rotated file in the middle breaks the chain.
    std::fs::remove_file(chain::rotated(&p, 2)).unwrap();
    let r = verify_with_key(&p, Some(KEY)).unwrap();
    assert!(!r.ok);
    assert_eq!(r.first_bad_line, Some(1));
    assert!(r.first_bad_file.unwrap().ends_with("a.jsonl.1"));
    assert!(r.message.contains("sequence break"), "{}", r.message);
}

#[test]
fn rotation_respects_max_files() {
    let d = tmpdir("rotmax");
    let p = d.join("a.jsonl");
    write_n(&p, None, 60, 0, 2048, 2);
    assert!(chain::rotated(&p, 2).exists());
    assert!(!chain::rotated(&p, 3).exists());
    let r = verify_with_key(&p, None).unwrap();
    assert!(r.ok, "{}", r.message);
    assert!(r.first_seq.unwrap() > 0);
    assert_eq!(r.last_seq, Some(59));
    assert!(r.message.contains("rotated-out"));
}

#[test]
fn restart_resumes_chain() {
    let d = tmpdir("resume");
    let p = d.join("a.jsonl");
    write_n(&p, Some(KEY), 3, 0, 0, 3);
    write_n(&p, Some(KEY), 4, 3, 0, 3);
    let r = verify_with_key(&p, Some(KEY)).unwrap();
    assert!(r.ok, "{}", r.message);
    assert_eq!(r.records, 7);
    assert_eq!(r.last_seq, Some(6));
}

#[test]
fn restart_after_partial_line_repairs_tail() {
    let d = tmpdir("partial");
    let p = d.join("a.jsonl");
    write_n(&p, None, 3, 0, 0, 3);
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"{\"id\":\"half-writ").unwrap();
    }
    write_n(&p, None, 2, 3, 0, 3);
    let r = verify_with_key(&p, None).unwrap();
    assert!(r.ok, "{}", r.message);
    assert_eq!(r.records, 5);
}

#[test]
fn restart_resumes_from_rotated_file_when_active_is_empty() {
    let d = tmpdir("resume-rot");
    let p = d.join("a.jsonl");
    write_n(&p, None, 3, 0, 0, 3);
    std::fs::rename(&p, chain::rotated(&p, 1)).unwrap();
    write_n(&p, None, 2, 3, 0, 3);
    let r = verify_with_key(&p, None).unwrap();
    assert!(r.ok, "{}", r.message);
    assert_eq!(r.records, 5);
}

#[tokio::test]
async fn auditor_end_to_end_with_admin_records() {
    let d = tmpdir("e2e");
    let p = d.join("audit.jsonl");
    let cfg = AuditConfig {
        path: Some(p.display().to_string()),
        hmac_key: Some(String::from_utf8(KEY.to_vec()).unwrap()),
        ..Default::default()
    };
    let a = Auditor::new(&cfg).unwrap();
    let mut sub = a.subscribe();
    for i in 0..30 {
        a.record(ev(
            i,
            if i % 3 == 0 {
                Action::Block
            } else {
                Action::Allow
            },
        ));
    }
    a.record_admin(
        "127.0.0.1 (token)",
        "mode",
        serde_json::json!({"mode": "monitor"}),
    )
    .await;
    a.flush().await;
    assert_eq!(sub.recv().await.unwrap().id, "ev0000");
    let r = verify_with_key(&p, Some(KEY)).unwrap();
    assert!(r.ok, "{}", r.message);
    assert_eq!(
        r.records, 11,
        "10 blocked events + 1 admin record (allowed ones are not written)"
    );
    let (next, hash) = a.chain_head();
    assert_eq!(next, 11);
    assert_eq!(Some(hash), r.last_hash);
    assert_eq!(a.dropped(), 0);
    let last: serde_json::Value = serde_json::from_str(lines(&p).last().unwrap()).unwrap();
    assert_eq!(last["kind"], "admin");
}

#[tokio::test]
async fn auditor_rejects_short_key() {
    let cfg = AuditConfig {
        path: None,
        hmac_key: Some("short".into()),
        ..Default::default()
    };
    assert!(Auditor::new(&cfg).is_err());
}

#[tokio::test]
async fn ring_filter_and_lookup() {
    let cfg = AuditConfig {
        path: None,
        ring_size: 50,
        ..Default::default()
    };
    let a = Auditor::new(&cfg).unwrap();
    for i in 0..120 {
        a.record(ev(
            i,
            if i % 4 == 0 {
                Action::Block
            } else {
                Action::Allow
            },
        ));
    }
    // Ring keeps only the newest 50 (ids 70..119), newest first.
    let all = a.recent(&EventFilter {
        limit: Some(1000),
        ..Default::default()
    });
    assert_eq!(all.len(), 50);
    assert_eq!(all[0].id, "ev0119");
    assert_eq!(all[49].id, "ev0070");
    let blocked = a.recent(&EventFilter {
        action: Some("block".into()),
        limit: Some(1000),
        ..Default::default()
    });
    assert_eq!(blocked.len(), 12); // 72, 76, ... 116
    assert!(blocked.iter().all(|e| e.action == Action::Block));
    let non_allow = a.recent(&EventFilter {
        action: Some("!allow".into()),
        ..Default::default()
    });
    assert_eq!(non_allow.len(), 12);
    let by_cat = a.recent(&EventFilter {
        category: Some("sqli".into()),
        limit: Some(5),
        ..Default::default()
    });
    assert_eq!(by_cat.len(), 5);
    let by_ip = a.recent(&EventFilter {
        ip: Some("10.0.0.101".into()),
        ..Default::default()
    });
    assert!(
        by_ip
            .iter()
            .all(|e| e.client_ip.to_string() == "10.0.0.101")
    );
    assert_eq!(by_ip.len(), 1); // i = 100 only (350 is out of range)
    let q = a.recent(&EventFilter {
        q: Some("/P/100".into()),
        ..Default::default()
    });
    assert_eq!(q.len(), 1);
    let q = a.recent(&EventFilter {
        q: Some("OR 1=1".into()),
        limit: Some(500),
        ..Default::default()
    });
    assert_eq!(q.len(), 12, "evidence is searched case-insensitively");
    assert!(a.get("ev0100").is_some());
    assert!(a.get("ev0001").is_none());
}

#[tokio::test]
async fn stats_aggregation_and_percentiles() {
    let cfg = AuditConfig {
        path: None,
        ..Default::default()
    };
    let a = Auditor::new(&cfg).unwrap();
    for i in 0..1000u64 {
        let mut e = ev(
            i,
            if i % 10 == 0 {
                Action::Block
            } else {
                Action::Allow
            },
        );
        e.waf_us = i + 1; // 1..=1000 µs
        e.upstream_ms = Some((i % 100) as f64 + 1.0); // 1..=100 ms
        a.record(e);
    }
    let s = a.stats();
    assert_eq!(s["totals"]["requests"], 1000);
    assert_eq!(s["totals"]["block"], 100);
    assert_eq!(s["totals"]["allow"], 900);
    assert!((s["totals"]["block_rate"].as_f64().unwrap() - 0.1).abs() < 1e-9);
    assert_eq!(s["categories"]["sqli"], 100);
    assert_eq!(s["status"]["4xx"], 100);
    assert_eq!(s["status"]["2xx"], 900);
    let w = &s["latency"]["waf_us"];
    let within = |got: f64, want: f64| (got - want).abs() / want < 0.07;
    assert!(
        within(w["p50"].as_f64().unwrap(), 500.0),
        "p50 {}",
        w["p50"]
    );
    assert!(
        within(w["p95"].as_f64().unwrap(), 950.0),
        "p95 {}",
        w["p95"]
    );
    assert!(
        within(w["p99"].as_f64().unwrap(), 990.0),
        "p99 {}",
        w["p99"]
    );
    assert!(within(w["recent"]["p95"].as_f64().unwrap(), 950.0));
    assert_eq!(w["max"], 1000.0);
    let u = &s["latency"]["upstream_ms"];
    assert!(
        within(u["p50"].as_f64().unwrap(), 50.0),
        "upstream p50 {}",
        u["p50"]
    );
    assert!(
        within(u["p99"].as_f64().unwrap(), 99.0),
        "upstream p99 {}",
        u["p99"]
    );
    // Series: everything landed in the current 10 s bucket.
    let s10 = &s["series"]["10s"];
    assert_eq!(s10["requests"].as_array().unwrap().len(), 360);
    let req: u64 = s10["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .sum();
    let blk: u64 = s10["blocked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .sum();
    assert_eq!((req, blk), (1000, 100));
    assert_eq!(
        s["series"]["1m"]["requests"].as_array().unwrap().len(),
        1440
    );
    // Top tables only count non-allowed events.
    let ips = s["top"]["ips"].as_array().unwrap();
    let total: u64 = ips.iter().map(|x| x["count"].as_u64().unwrap()).sum();
    assert!(total <= 100 && !ips.is_empty());
    assert_eq!(s["top"]["rules"][0]["key"], "sqli-1");
    assert_eq!(s["top"]["rules"][0]["count"], 100);
}

#[test]
fn topk_is_bounded_and_keeps_heavy_hitters() {
    let t = stats::TopK::new(64);
    for i in 0..10_000 {
        t.add(&format!("noise-{i}"), 1);
        if i % 3 == 0 {
            t.add("attacker", 1);
        }
    }
    assert!(t.len() <= 65, "len {}", t.len());
    assert_eq!(t.top(1)[0].0, "attacker");
}

#[test]
fn prometheus_text_format_parses() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let a = rt.block_on(async {
        Auditor::new(&AuditConfig {
            path: None,
            ..Default::default()
        })
        .unwrap()
    });
    for i in 0..50 {
        a.record(ev(
            i,
            if i % 5 == 0 {
                Action::Block
            } else {
                Action::Allow
            },
        ));
    }
    let mut out = String::new();
    a.prometheus(&mut out);
    check_prometheus(&out);
    assert!(out.contains("denali_requests_total{action=\"block\"} 10"));
    assert!(out.contains("denali_findings_total{category=\"sqli\"} 10"));
    assert!(out.contains("denali_waf_latency_microseconds_bucket{le=\"+Inf\"} 50"));
    assert!(out.contains("denali_upstream_latency_milliseconds_count 50"));
    assert!(out.contains("denali_audit_dropped_total 0"));
    assert!(out.contains("denali_audit_chain_seq -1"));
}

/// Minimal Prometheus text-format (0.0.4) checker: HELP/TYPE comments, metric names, label syntax,
/// float values, histogram buckets cumulative with a +Inf bucket equal to _count.
pub(crate) fn check_prometheus(text: &str) {
    use std::collections::HashMap;
    let mut types: HashMap<String, String> = HashMap::new();
    let mut buckets: HashMap<String, Vec<(f64, f64)>> = HashMap::new();
    let mut counts: HashMap<String, f64> = HashMap::new();
    let name_ok = |n: &str| {
        !n.is_empty()
            && n.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == ':')
            && n.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
    };
    assert!(text.ends_with('\n'), "must end with newline");
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# ") {
            let mut parts = rest.splitn(3, ' ');
            let kind = parts.next().unwrap();
            let name = parts.next().unwrap_or("");
            assert!(name_ok(name), "bad name in comment: {line}");
            if kind == "TYPE" {
                let t = parts.next().unwrap_or("");
                assert!(
                    ["counter", "gauge", "histogram", "summary", "untyped"].contains(&t),
                    "bad type: {line}"
                );
                assert!(
                    types.insert(name.to_string(), t.to_string()).is_none(),
                    "duplicate TYPE: {line}"
                );
            } else {
                assert_eq!(kind, "HELP", "unknown comment: {line}");
            }
            continue;
        }
        assert!(!line.is_empty(), "blank line");
        let (series, value) = line
            .rsplit_once(' ')
            .unwrap_or_else(|| panic!("no value: {line}"));
        let v: f64 = match value {
            "+Inf" => f64::INFINITY,
            "-Inf" => f64::NEG_INFINITY,
            "NaN" => f64::NAN,
            x => x.parse().unwrap_or_else(|_| panic!("bad value: {line}")),
        };
        let (name, labels) = match series.split_once('{') {
            Some((n, l)) => {
                let l = l
                    .strip_suffix('}')
                    .unwrap_or_else(|| panic!("unclosed labels: {line}"));
                (n, l)
            }
            None => (series, ""),
        };
        assert!(name_ok(name), "bad metric name: {line}");
        let mut le = None;
        if !labels.is_empty() {
            for kv in labels.split("\",") {
                let (k, v) = kv
                    .split_once("=\"")
                    .unwrap_or_else(|| panic!("bad label: {line}"));
                assert!(name_ok(k), "bad label name: {line}");
                let v = v.trim_end_matches('"');
                if k == "le" {
                    le = Some(if v == "+Inf" {
                        f64::INFINITY
                    } else {
                        v.parse::<f64>().unwrap()
                    });
                }
            }
        }
        let base = ["_bucket", "_sum", "_count"]
            .iter()
            .find_map(|s| {
                name.strip_suffix(s)
                    .filter(|b| types.get(*b).map(String::as_str) == Some("histogram"))
            })
            .unwrap_or(name);
        assert!(types.contains_key(base), "sample without TYPE: {line}");
        if name.ends_with("_bucket") && base != name {
            buckets
                .entry(base.to_string())
                .or_default()
                .push((le.expect("bucket without le"), v));
        }
        if name.ends_with("_count") && base != name {
            counts.insert(base.to_string(), v);
        }
    }
    for (name, b) in &buckets {
        assert!(
            b.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 <= w[1].1),
            "{name} buckets not cumulative"
        );
        let last = b.last().unwrap();
        assert!(last.0.is_infinite(), "{name} has no +Inf bucket");
        assert_eq!(Some(&last.1), counts.get(name), "{name} +Inf != _count");
    }
}
