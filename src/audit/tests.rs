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
        loc: None,
        service: None,
        forensics: None,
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

#[test]
fn filter_by_host_id_path_and_rule() {
    let mut a = ev(1, Action::Block);
    a.host = "App.Example.com:8443".into();
    a.path = "/api/v1/Items/796".into();
    let mut b = ev(2, Action::Block);
    b.host = "api.example.com".into();
    b.findings[0].rule_id = "xss-3".into();
    let c = ev(3, Action::Allow);
    let f = |set: fn(&mut EventFilter)| {
        let mut f = EventFilter::default();
        set(&mut f);
        [&a, &b, &c]
            .iter()
            .filter(|e| f.matches(e))
            .map(|e| e.id.clone())
            .collect::<Vec<_>>()
    };
    // Host: case-insensitive, port ignored unless given, `*.` for subdomains.
    assert_eq!(f(|f| f.host = Some("app.example.com".into())), ["ev0001"]);
    assert_eq!(
        f(|f| f.host = Some("app.example.com:8443".into())),
        ["ev0001"]
    );
    assert!(f(|f| f.host = Some("app.example.com:443".into())).is_empty());
    assert_eq!(
        f(|f| f.host = Some("*.example.com".into())),
        ["ev0001", "ev0002"]
    );
    assert!(f(|f| f.host = Some("*.app.example.com".into())).is_empty());
    assert!(f(|f| f.host = Some("example.com".into())).is_empty());
    assert_eq!(f(|f| f.host = Some("example.test".into())), ["ev0003"]);
    // Event id: exact, not a substring.
    assert_eq!(f(|f| f.id = Some(" ev0002 ".into())), ["ev0002"]);
    assert!(f(|f| f.id = Some("ev000".into())).is_empty());
    // Path: case-insensitive substring of the path only (not the query).
    assert_eq!(f(|f| f.path = Some("/items/".into())), ["ev0001"]);
    assert!(f(|f| f.path = Some("a=1".into())).is_empty());
    // Rule: exact id or a prefix with `*`.
    assert_eq!(f(|f| f.rule = Some("SQLI-1".into())), ["ev0001"]);
    assert_eq!(f(|f| f.rule = Some("xss-*".into())), ["ev0002"]);
    assert!(f(|f| f.rule = Some("sqli".into())).is_empty());
    // Conditions combine with AND.
    assert!(
        f(|f| {
            f.host = Some("api.example.com".into());
            f.rule = Some("sqli-1".into());
        })
        .is_empty()
    );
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

/// Keys over 300 bytes are stored truncated; repeats must find that entry (no insert, last_ms kept).
#[test]
fn topk_long_keys_hit_the_existing_entry() {
    let t = stats::TopK::new(64);
    let long = format!("/{}", "a".repeat(400));
    for i in 0..100 {
        t.add(&long, 1000 + i);
    }
    let top = t.top(1);
    assert_eq!(top.len(), 1);
    assert_eq!(top[0].1, 100);
    assert_eq!(top[0].2, 1099, "last_ms must follow the newest hit");
    assert_eq!(t.count(&long), 100, "count() takes the untruncated key");
    assert_eq!(
        t.inserts(),
        1,
        "repeats of a long key must not take the insert path"
    );
    // Multi-byte characters across the cut must not split a char or create a second entry.
    let wide = "é".repeat(200);
    t.add(&wide, 5);
    t.add(&wide, 6);
    assert_eq!(t.count(&wide), 2);
    assert_eq!(t.len(), 2);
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

#[test]
fn geo_stats_concurrent_one_country_is_exact() {
    let g = geo_stats::GeoStats::default();
    let base = now_ms();
    std::thread::scope(|s| {
        for t in 0..16u64 {
            let g = &g;
            s.spawn(move || {
                for i in 0..5_000u64 {
                    let mut e = ev(t * 5_000 + i, Action::Block);
                    e.ts_ms = base;
                    e.country = Some("DE".into());
                    e.asn = Some(64496 + (i % 3) as u32);
                    e.as_org = Some(format!("Net {}", i % 3));
                    g.observe(&e);
                }
            });
        }
    });
    let c = g.countries_json(10);
    assert_eq!(c[0]["cc"], "DE");
    assert_eq!(c[0]["hits"], 80_000);
    assert_eq!(c[0]["groups"]["exploit"], 80_000);
    assert_eq!(c[0]["categories"][0]["category"], "sqli");
    assert_eq!(c[0]["categories"][0]["count"], 80_000);
    assert_eq!(c[0]["unique_ips"], 250);
    assert_eq!(c[0]["asn_count"], 3);
    let top_asn_sum: u64 = c[0]["top_asns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["count"].as_u64().unwrap())
        .sum();
    assert_eq!(top_asn_sum, 80_000);
    let b = g.buckets_json(base);
    let last = b["buckets"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["countries"]["DE"][0], 80_000);
    assert_eq!(g.asn_name(64497).as_deref(), Some("Net 1"));
    // Bad codes are counted as dropped, not stored.
    let mut e = ev(1, Action::Block);
    e.country = Some("EUR".into());
    g.observe(&e);
    assert_eq!(g.dropped(), 1);
    assert_eq!(g.country_count(), 1);
}

#[test]
fn geo_stats_rollover_folds_into_the_timeline() {
    let g = geo_stats::GeoStats::default();
    let t0 = 1_800_000_000_000u64 / geo_stats::BUCKET_MS * geo_stats::BUCKET_MS;
    for (dt, n) in [
        (0u64, 3u64),
        (geo_stats::BUCKET_MS, 2),
        (2 * geo_stats::BUCKET_MS, 1),
    ] {
        for i in 0..n {
            let mut e = ev(i, Action::Block);
            e.ts_ms = t0 + dt + 5;
            e.country = Some("FR".into());
            g.observe(&e);
        }
    }
    let b = g.buckets_json(t0 + 2 * geo_stats::BUCKET_MS + 10);
    let bk = b["buckets"].as_array().unwrap();
    let n = bk.len();
    assert_eq!(bk[n - 3]["countries"]["FR"][0], 3);
    assert_eq!(bk[n - 2]["countries"]["FR"][0], 2);
    assert_eq!(bk[n - 1]["countries"]["FR"][0], 1);
    // Snapshot round trip keeps aggregates and the timeline.
    let snap = g.snapshot(t0 + 2 * geo_stats::BUCKET_MS + 10);
    let g2 = geo_stats::GeoStats::default();
    g2.restore(&snap, t0 + 2 * geo_stats::BUCKET_MS + 10);
    assert_eq!(g2.buckets_json(t0 + 2 * geo_stats::BUCKET_MS + 10), b);
    assert_eq!(g2.countries_json(5), g.countries_json(5));
}

#[test]
fn located_events_become_map_points() {
    let g = geo_stats::GeoStats::default();
    for (i, (lat, lon, city)) in [
        (41.31f32, 69.28f32, "Tashkent"),
        (41.32, 69.27, "Tashkent"),
        (52.52, 13.40, "Berlin"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut e = ev(i as u64, Action::Block);
        e.country = Some(if city == "Berlin" { "DE" } else { "UZ" }.into());
        e.loc = Some(crate::core::GeoLoc {
            lat,
            lon,
            city: Some(city.into()),
        });
        g.observe(&e);
    }
    // An event without a location only counts in its country.
    let mut e = ev(9, Action::Block);
    e.country = Some("FR".into());
    g.observe(&e);
    let p = g.points_json(10);
    let p = p.as_array().unwrap();
    assert_eq!(p.len(), 2, "{p:?}");
    assert_eq!(p[0]["cc"], "UZ");
    assert_eq!(p[0]["city"], "Tashkent");
    assert_eq!(p[0]["hits"], 2);
    let (lat, lon) = (p[0]["lat"].as_f64().unwrap(), p[0]["lon"].as_f64().unwrap());
    assert!(
        (lat - 41.31).abs() < 0.25 && (lon - 69.28).abs() < 0.25,
        "{lat},{lon}"
    );
    assert_eq!(p[1]["city"], "Berlin");
}

const JWT: &str =
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSIsImV4cCI6MTk5OTk5OTk5OX0.c2lnbmF0dXJlLXNpZ25hdHVyZQ";

/// A `?token=…&q=1' or 1=1` event keeps the attack evidence but never the token: not in the ring,
/// the live feed, the chained file (which still verifies) or an export.
#[tokio::test]
async fn secrets_are_redacted_before_ring_disk_and_export() {
    let d = tmpdir("redact");
    let p = d.join("audit.jsonl");
    let cfg = AuditConfig {
        path: Some(p.display().to_string()),
        hmac_key: Some(String::from_utf8(KEY.to_vec()).unwrap()),
        ..Default::default()
    };
    let a = Auditor::new(&cfg).unwrap();
    let mut sub = a.subscribe();
    let mut e = ev(1, Action::Block);
    e.query = format!("token={JWT}&q=1' or 1=1&api_key=abc123&page=2");
    e.findings[0].location = Location::Query("q".into());
    e.findings[0].evidence = "1' or 1=1".into();
    let mut sess = e.findings[0].clone();
    sess.location = Location::Cookie("session".into());
    sess.evidence = "s3cr3t-session-value".into();
    e.findings.push(sess);
    a.record(e);
    a.flush().await;

    let check = |q: &str, ev0: &str, ev1: &str, what: &str| {
        assert!(
            !q.contains(JWT) && !q.contains("abc123"),
            "{what}: token left in {q}"
        );
        assert!(q.contains("q=1' or 1=1"), "{what}: attack lost in {q}");
        assert!(q.contains("page=2"), "{what}: {q}");
        assert_eq!(ev0, "1' or 1=1", "{what}: attack evidence must stay");
        assert!(
            !ev1.contains("s3cr3t"),
            "{what}: cookie evidence left: {ev1}"
        );
    };
    let r = a.get("ev0001").unwrap();
    check(
        &r.query,
        &r.findings[0].evidence,
        &r.findings[1].evidence,
        "ring",
    );
    let live = sub.recv().await.unwrap();
    check(
        &live.query,
        &live.findings[0].evidence,
        &live.findings[1].evidence,
        "live",
    );

    let text = std::fs::read_to_string(&p).unwrap();
    assert!(!text.contains(JWT) && !text.contains("s3cr3t") && !text.contains("abc123"));
    let v: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    check(
        v["query"].as_str().unwrap(),
        v["findings"][0]["evidence"].as_str().unwrap(),
        v["findings"][1]["evidence"].as_str().unwrap(),
        "disk",
    );
    let r = verify_with_key(&p, Some(KEY)).unwrap();
    assert!(r.ok, "the chain hashes what is written: {}", r.message);

    // Exports from the ring and from the file.
    let row = export::csv_row(&a.get("ev0001").unwrap());
    assert!(!row.contains(JWT) && row.contains("or 1=1"), "{row}");
    let mut seen = 0;
    export::scan_audit_file(&p, &export::Window::default(), 10, |ev| {
        check(
            &ev.query,
            &ev.findings[0].evidence,
            &ev.findings[1].evidence,
            "file export",
        );
        seen += 1;
        true
    })
    .unwrap();
    assert_eq!(seen, 1);
}

/// A restart must not reset the overview: totals, series (incl. the daily one), top lists, geo and
/// the data start are reloaded from the snapshot.
#[tokio::test]
async fn statistics_survive_a_restart() {
    let d = tmpdir("persist");
    let cfg = AuditConfig {
        path: Some(d.join("audit.jsonl").display().to_string()),
        ..Default::default()
    };
    assert_eq!(cfg.stats_file(), Some(d.join(persist::FILE_NAME)));
    let (since, before) = {
        let a = Auditor::new(&cfg).unwrap();
        for i in 0..40 {
            let mut e = ev(
                i,
                if i % 4 == 0 {
                    Action::Block
                } else {
                    Action::Allow
                },
            );
            e.country = Some("NL".into());
            e.asn = Some(64500);
            e.as_org = Some("Example AS".into());
            a.record(e);
        }
        a.count_low_signal();
        a.count_low_signal();
        a.flush().await;
        let s = a.stats();
        (s["since_ms"].as_u64().unwrap(), s)
    };
    let saved = std::fs::read(d.join(persist::FILE_NAME)).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(v["format"], persist::FORMAT);
    assert_eq!(v["version"], persist::VERSION);
    let leftovers = std::fs::read_dir(&d)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .count();
    assert_eq!(leftovers, 0);

    std::thread::sleep(Duration::from_millis(5));
    let a = Auditor::new(&cfg).unwrap();
    let after = a.stats();
    assert_eq!(
        after["since_ms"].as_u64().unwrap(),
        since,
        "data start is kept"
    );
    for k in [
        "requests",
        "allow",
        "block",
        "findings",
        "low_signal_allowed",
    ] {
        assert_eq!(after["totals"][k], before["totals"][k], "totals.{k}");
    }
    assert_eq!(after["totals"]["low_signal_allowed"], 2);
    for k in ["1m", "1h", "1d"] {
        let sum = |v: &serde_json::Value| -> u64 {
            v["series"][k]["requests"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_u64().unwrap())
                .sum()
        };
        assert_eq!(sum(&after), 40, "series {k}");
    }
    assert_eq!(
        after["series"]["1d"]["requests"].as_array().unwrap().len(),
        30
    );
    assert_eq!(after["top"]["rules"], before["top"]["rules"]);
    assert_eq!(after["top"]["countries"][0]["key"], "NL");
    assert_eq!(after["categories"], before["categories"]);
    assert_eq!(after["latency"]["waf_us"]["count"], 40);
    let g = a.geo(10);
    assert_eq!(g["countries"][0]["cc"], "NL");
    assert_eq!(g["countries"][0]["hits"], 10);
    assert_eq!(a.persist_json()["loaded_snapshot_saved_ms"], v["saved_ms"]);

    // Another version is ignored, not misread.
    drop(a);
    let mut bad = v.clone();
    bad["version"] = serde_json::json!(persist::VERSION + 1);
    std::fs::write(d.join(persist::FILE_NAME), bad.to_string()).unwrap();
    let a = Auditor::new(&cfg).unwrap();
    assert_eq!(a.stats()["totals"]["requests"], 0);
    assert!(
        a.persist_json()["last_error"]
            .as_str()
            .unwrap()
            .contains("version")
    );
}

#[tokio::test]
async fn statistics_are_saved_periodically() {
    let d = tmpdir("persist-tick");
    let cfg = AuditConfig {
        path: None,
        stats_path: Some(d.join("s.json").display().to_string()),
        stats_snapshot_secs: 1,
        ..Default::default()
    };
    let a = Auditor::new(&cfg).unwrap();
    a.record(ev(1, Action::Block));
    let t = Instant::now();
    // The file appears on rename; the counter moves just after it.
    while (!d.join("s.json").exists() || a.persist_json()["saves"].as_u64().unwrap_or(0) == 0)
        && t.elapsed() < Duration::from_secs(10)
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_, snap) = persist::decode(&std::fs::read(d.join("s.json")).unwrap()).unwrap();
    assert_eq!(snap.actions[Action::Block as usize], 1);
    assert!(a.persist_json()["saves"].as_u64().unwrap() >= 1);
    // stats_snapshot_secs = 0 turns persistence off.
    let off = AuditConfig {
        stats_snapshot_secs: 0,
        ..cfg.clone()
    };
    assert!(off.stats_file().is_none());
}

fn bot_notice(score: u32) -> Finding {
    Finding {
        rule_id: "bot-suspicion".into(),
        category: Category::Bot,
        score,
        location: Location::Header("user-agent".into()),
        evidence: "python-requests/2.32".into(),
        message: "automation suspicion 2: HTTP library user-agent".into(),
    }
}

fn series_total(j: &serde_json::Value, step: &str, key: &str) -> u64 {
    j["series"][step][key]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .sum()
}

/// Low-signal bot hints are kept out of findings and categories; a bot-suspicion notice counts as
/// a finding only when it alone stopped the request. Service-client requests and monitored
/// (would-block) requests have their own counters and per-bucket series, and all of it survives
/// a snapshot round trip.
#[test]
fn hints_services_and_monitored_series_are_counted_apart() {
    use stats::{Stats, StatsSnap};
    let s = Stats::new(64);
    // Allowed library client: a hint.
    let mut e = ev(1, Action::Allow);
    e.findings = vec![bot_notice(2)];
    s.observe(&e);
    // Logged (empty UA reaches the log threshold) but not stopped: still a hint.
    let mut e = ev(2, Action::Log);
    e.findings = vec![bot_notice(3)];
    s.observe(&e);
    // Blocked SQL injection from a library client: SQLi counts, the bot notice is a hint.
    let mut e = ev(3, Action::Block);
    e.findings.push(bot_notice(2));
    s.observe(&e);
    // Challenged on suspicion alone: a real bot finding.
    let mut e = ev(4, Action::Challenge);
    e.findings = vec![bot_notice(3)];
    s.observe(&e);
    // Would have been challenged on suspicion alone (monitor mode): a real bot finding.
    let mut e = ev(5, Action::Log);
    e.monitored = true;
    e.findings = vec![bot_notice(3)];
    s.observe(&e);
    // A service client.
    let mut e = ev(6, Action::Allow);
    e.service = Some("backend".into());
    s.observe(&e);

    let now = now_ms();
    let j = s.json(now, 10);
    assert_eq!(j["totals"]["requests"], 6);
    assert_eq!(j["totals"]["hints"], 3);
    assert_eq!(j["totals"]["findings"], 3, "SQLi + two bot findings");
    assert_eq!(j["categories"]["bot"], 2);
    assert_eq!(j["categories"]["sqli"], 1);
    assert_eq!(j["totals"]["service_requests"], 1);
    assert_eq!(j["service_clients"]["requests"], 1);
    assert_eq!(j["service_clients"]["top"][0]["key"], "backend");
    assert_eq!(j["totals"]["monitored"], 1);
    for k in ["10s", "1m", "1h", "1d"] {
        assert_eq!(series_total(&j, k, "monitored"), 1, "series {k}");
        assert_eq!(
            j["series"][k]["monitored"].as_array().unwrap().len(),
            j["series"][k]["requests"].as_array().unwrap().len()
        );
    }
    let mut prom = String::new();
    s.prometheus(&mut prom);
    assert!(prom.contains("denali_bot_hints_total 3\n"), "{prom}");
    assert!(prom.contains("denali_service_client_requests_total 1\n"));
    assert!(prom.contains("denali_findings_total{category=\"bot\"} 2\n"));

    // Through JSON, as on disk.
    let text = serde_json::to_string(&s.snapshot(now)).unwrap();
    let back: StatsSnap = serde_json::from_str(&text).unwrap();
    let r = Stats::new(64);
    r.restore(&back, now);
    let k = r.json(now, 10);
    for key in [
        "requests",
        "hints",
        "findings",
        "service_requests",
        "monitored",
    ] {
        assert_eq!(k["totals"][key], j["totals"][key], "totals.{key}");
    }
    assert_eq!(k["categories"], j["categories"]);
    assert_eq!(k["service_clients"]["top"][0]["count"], 1);
    for step in ["10s", "1m", "1h", "1d"] {
        assert_eq!(series_total(&k, step, "monitored"), 1, "restored {step}");
    }

    // A snapshot written before these counters existed still loads.
    let mut old: serde_json::Value = serde_json::from_str(&text).unwrap();
    for f in ["hints", "service", "services", "series_monitored"] {
        old.as_object_mut().unwrap().remove(f);
    }
    let old: StatsSnap = serde_json::from_value(old).unwrap();
    let r = Stats::new(64);
    r.restore(&old, now);
    let k = r.json(now, 10);
    assert_eq!(k["totals"]["requests"], 6);
    assert_eq!(k["totals"]["hints"], 0);
    assert_eq!(series_total(&k, "1m", "monitored"), 0);
}

#[test]
fn client_class_filter_finds_own_infrastructure() {
    use crate::audit::host_stats::test_event;
    let f = crate::admin::filter_from_query("action=block&client=internal,service");
    let internal = test_event("172.17.4.11", "imzo.example.uz", "/x", Action::Block);
    let mut service = test_event("203.0.113.9", "imzo.example.uz", "/x", Action::Block);
    service.service = Some("billing".into());
    let external = test_event("185.220.101.4", "imzo.example.uz", "/x", Action::Block);
    let cgnat = test_event("100.64.3.2", "imzo.example.uz", "/x", Action::Block);
    assert!(f.matches(&internal));
    assert!(f.matches(&service));
    assert!(f.matches(&cgnat));
    assert!(!f.matches(&external));
    let ext = crate::admin::filter_from_query("q=client:external");
    assert!(ext.matches(&external) && !ext.matches(&internal));
}
