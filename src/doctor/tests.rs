use super::files::Host;
use super::{Level, Report, live, statics, x509};
use std::path::{Path, PathBuf};
use std::time::Duration;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "denali-doctor-{name}-{}-{}",
            std::process::id(),
            crate::core::now_ms()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self, f: &str) -> String {
        self.0.join(f).display().to_string()
    }
    fn write(&self, f: &str, text: &str) -> String {
        let p = self.path(f);
        std::fs::write(&p, text).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A config that passes every static check: listeners on unused test ports, audit in `dir`.
fn base(dir: &TempDir, extra: &str) -> String {
    format!(
        "[server]\nlisten = \"0.0.0.0:29801\"\nupstream = \"http://127.0.0.1:29803\"\n\n[admin]\nlisten = \"127.0.0.1:29802\"\n\n[audit]\npath = \"{}\"\n\n{extra}",
        dir.path("audit.jsonl")
    )
}

fn check_text(dir: &TempDir, text: &str) -> Report {
    let p = dir.write("denali.toml", text);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
    }
    let mut r = Report::default();
    statics::run(Path::new(&p), &Host::default(), &mut r);
    r
}

fn codes(r: &Report, level: Level) -> Vec<&'static str> {
    r.findings
        .iter()
        .filter(|f| f.level == level)
        .map(|f| f.code)
        .collect()
}

fn ymd(ts: i64) -> (i32, u8, u8) {
    let d = x509::date(ts);
    (
        d[..4].parse().unwrap(),
        d[5..7].parse().unwrap(),
        d[8..10].parse().unwrap(),
    )
}

/// Self-signed certificate for `names` valid between the two Unix times; returns (cert, key) PEM.
fn cert(names: &[&str], not_before: i64, not_after: i64) -> (String, String) {
    let mut p =
        rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap();
    let (y, m, d) = ymd(not_before);
    p.not_before = rcgen::date_time_ymd(y, m, d);
    let (y, m, d) = ymd(not_after);
    p.not_after = rcgen::date_time_ymd(y, m, d);
    let key = rcgen::KeyPair::generate().unwrap();
    let c = p.self_signed(&key).unwrap();
    (c.pem(), key.serialize_pem())
}

const DAY: i64 = 86_400;

#[test]
fn clean_config_has_no_warnings_or_errors() {
    let dir = TempDir::new("clean");
    let r = check_text(&dir, &base(&dir, ""));
    assert_eq!(
        codes(&r, Level::Error),
        Vec::<&str>::new(),
        "{}",
        r.human("t")
    );
    assert_eq!(
        codes(&r, Level::Warn),
        Vec::<&str>::new(),
        "{}",
        r.human("t")
    );
    assert!(r.has("config-valid"));
    assert!(r.has("path-writable"));
    assert_eq!(r.exit_code(true), 0);
}

#[test]
fn typo_key_is_reported_with_suggestion() {
    let dir = TempDir::new("typo");
    let r = check_text(
        &dir,
        &base(&dir, "[waf]\nmode = \"block\"\nblock_treshold = 7\n")
            .replace("[server]\n", "[server]\nupstrem = \"x\"\n"),
    );
    let unknown: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.code == "unknown-key")
        .collect();
    assert_eq!(unknown.len(), 2, "{}", r.human("t"));
    assert_eq!(unknown[0].section, "server");
    assert!(unknown[0].message.contains("`server.upstrem`"));
    assert!(unknown[0].message.contains("did you mean `upstream`"));
    assert_eq!(unknown[1].section, "waf");
    assert!(
        unknown[1]
            .message
            .contains("did you mean `block_threshold`")
    );
    assert_eq!(unknown[0].level, Level::Warn);
    // A typo is a warning: the file still loads.
    assert!(r.has("config-valid"));
    assert_eq!(r.exit_code(false), 0);
    assert_eq!(r.exit_code(true), 1);
}

#[test]
fn parse_errors_and_invalid_values_are_errors() {
    let dir = TempDir::new("parse");
    let r = check_text(&dir, "[server\nupstream = 1\n");
    assert_eq!(codes(&r, Level::Error), vec!["config-parse"]);
    assert_eq!(r.exit_code(false), 2);
    let r = check_text(
        &dir,
        &base(&dir, "").replace("http://127.0.0.1:29803", "ftp://x"),
    );
    assert!(
        codes(&r, Level::Error).contains(&"config-invalid"),
        "{}",
        r.human("t")
    );
}

#[test]
fn certificates_expired_expiring_mismatched_missing() {
    let dir = TempDir::new("certs");
    let now = statics::now();
    let (good_c, good_k) = cert(&["a.example.com"], now - 30 * DAY, now + 200 * DAY);
    let (old_c, old_k) = cert(&["old.example.com"], now - 400 * DAY, now - 3 * DAY);
    let (soon_c, soon_k) = cert(&["soon.example.com"], now - 30 * DAY, now + 10 * DAY);
    let (_, other_k) = cert(&["x"], now - DAY, now + 100 * DAY);
    for (n, t) in [
        ("good.pem", &good_c),
        ("good.key", &good_k),
        ("old.pem", &old_c),
        ("old.key", &old_k),
        ("soon.pem", &soon_c),
        ("soon.key", &soon_k),
        ("other.key", &other_k),
    ] {
        dir.write(n, t);
    }
    let entry = |hosts: &str, c: &str, k: &str| {
        format!(
            "[[tls.cert]]\nhosts = [{hosts}]\ncert = \"{}\"\nkey = \"{}\"\n",
            dir.path(c),
            dir.path(k)
        )
    };
    let tls = format!(
        "[tls]\nlisten = \"0.0.0.0:29804\"\n{}{}{}{}{}",
        entry(
            "\"a.example.com\", \"b.example.com\"",
            "good.pem",
            "good.key"
        ),
        entry("\"old.example.com\"", "old.pem", "old.key"),
        entry("\"soon.example.com\"", "soon.pem", "soon.key"),
        entry("\"m.example.com\"", "good.pem", "other.key"),
        entry("\"gone.example.com\"", "missing.pem", "good.key"),
    );
    let r = check_text(&dir, &base(&dir, &tls));
    let human = r.human("t");
    let errors = codes(&r, Level::Error);
    assert!(errors.contains(&"tls-cert-expired"), "{human}");
    assert!(errors.contains(&"tls-key-mismatch"), "{human}");
    assert!(errors.contains(&"file-missing"), "{human}");
    let warns = codes(&r, Level::Warn);
    assert!(warns.contains(&"tls-cert-expiring"), "{human}");
    // b.example.com is not in the good certificate.
    let sni: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.code == "tls-sni-mismatch")
        .collect();
    assert_eq!(sni.len(), 2, "{human}"); // b.example.com and m.example.com (cert is for a.example.com)
    assert!(sni[0].message.contains("b.example.com"));
    let ok = r
        .findings
        .iter()
        .find(|f| f.code == "tls-cert")
        .expect("good cert reported");
    assert!(
        ok.message.contains("CN=") || ok.message.contains("SAN a.example.com"),
        "{}",
        ok.message
    );
    assert!(ok.message.contains("expires"));
    assert!(r.has("tls-key"));
    assert_eq!(r.exit_code(false), 2);
}

#[cfg(unix)]
#[test]
fn world_readable_token_and_missing_token_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("token");
    let tok = dir.write("admin.token", "0123456789abcdef0123456789abcdef\n");
    std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o644)).unwrap();
    let text = base(&dir, "").replace("[admin]\n", &format!("[admin]\ntoken_file = \"{tok}\"\n"));
    let r = check_text(&dir, &text);
    let f = r
        .findings
        .iter()
        .find(|f| f.code == "secret-file-perms")
        .expect("perms warning");
    assert_eq!(f.level, Level::Warn);
    assert!(
        f.message.contains("world-readable (mode 0644)"),
        "{}",
        f.message
    );
    assert!(f.hint.as_deref().unwrap().contains("chmod 640"));
    std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o640)).unwrap();
    let r = check_text(&dir, &text);
    assert!(!r.has("secret-file-perms"), "{}", r.human("t"));
    assert!(r.has("admin-auth"));
    // Missing token file: denali run fails to start, so it is an error.
    let r = check_text(&dir, &text.replace("admin.token", "nope.token"));
    assert!(
        codes(&r, Level::Error).contains(&"file-missing"),
        "{}",
        r.human("t")
    );
}

#[test]
fn admin_beyond_loopback_without_auth() {
    let dir = TempDir::new("admin");
    let r = check_text(
        &dir,
        &base(&dir, "").replace("127.0.0.1:29802", "0.0.0.0:29802"),
    );
    let f = r
        .findings
        .iter()
        .find(|f| f.code == "admin-exposed-no-auth")
        .expect("finding");
    assert_eq!(f.level, Level::Error);
    assert_eq!(f.section, "admin");
    assert!(f.hint.is_some());
    // With a token it is only noted.
    let r = check_text(
        &dir,
        &base(&dir, "")
            .replace("127.0.0.1:29802", "0.0.0.0:29802")
            .replace(
                "[admin]\n",
                "[admin]\ntoken = \"0123456789abcdef0123\"\nmetrics_public = true\n",
            ),
    );
    assert!(!r.has("admin-exposed-no-auth"));
    assert!(r.has("admin-public"));
    assert!(codes(&r, Level::Warn).contains(&"metrics-public"));
}

#[test]
fn risky_settings_are_warned() {
    let dir = TempDir::new("risk");
    let text = base(
        &dir,
        "[waf]\nmode = \"monitor\"\nblock_threshold = 5\nlog_threshold = 9\n\n[bot]\nchallenge_difficulty = 8\nchallenge_secret = \"short\"\n",
    )
    .replace(
        "[server]\n",
        "[server]\ninspect_body_bytes = 104857600\nuninspected_body = \"allow\"\ninspect_overload = \"allow\"\ntrusted_proxies = [\"0.0.0.0/0\"]\n",
    );
    let r = check_text(&dir, &text);
    let warns = codes(&r, Level::Warn);
    for c in [
        "mode-monitor",
        "log-threshold-high",
        "pow-difficulty",
        "challenge-secret-short",
        "inspect-body-large",
        "uninspected-allow",
        "overload-allow",
        "trusted-proxies-any",
    ] {
        assert!(warns.contains(&c), "{c} missing: {}", r.human("t"));
    }
    assert!(
        r.findings
            .iter()
            .all(|f| f.level < Level::Warn || f.hint.is_some())
    );
    // A loopback listener without trusted proxies looks proxied.
    let r = check_text(
        &dir,
        &base(&dir, "").replace("0.0.0.0:29801", "127.0.0.1:29801"),
    );
    assert!(codes(&r, Level::Warn).contains(&"trusted-proxies-empty"));
}

#[test]
fn listeners_conflict() {
    let dir = TempDir::new("listen");
    let r = check_text(
        &dir,
        &base(&dir, "").replace("127.0.0.1:29802", "127.0.0.1:29801"),
    );
    assert!(
        codes(&r, Level::Error).contains(&"listen-conflict"),
        "{}",
        r.human("t")
    );
}

#[test]
fn json_shape_and_exit_codes() {
    let dir = TempDir::new("json");
    let r = check_text(&dir, &base(&dir, "[waf]\nmode = \"monitor\"\n"));
    let v = r.json("check", Path::new("/etc/denali/denali.toml"), true);
    assert_eq!(v["command"], "check");
    assert_eq!(v["exit_code"], 1);
    assert_eq!(v["summary"]["warn"], 1);
    assert_eq!(v["summary"]["error"], 0);
    let list = v["findings"].as_array().unwrap();
    assert!(!list.is_empty());
    for f in list {
        let mut keys: Vec<&String> = f.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, vec!["code", "hint", "level", "message", "section"]);
        assert!(["ok", "info", "warn", "error"].contains(&f["level"].as_str().unwrap()));
    }
    let m = list.iter().find(|f| f["code"] == "mode-monitor").unwrap();
    assert_eq!(m["level"], "warn");
    assert_eq!(m["section"], "waf");
    assert!(m["hint"].as_str().unwrap().contains("block"));
    assert_eq!(r.exit_code(false), 0);
    let human = r.human("denali check x");
    assert!(
        human.contains("[waf]\n  ! waf.mode = \"monitor\""),
        "{human}"
    );
    assert!(human.contains("      fix: "));
    assert!(human.contains("1 warning, 0 errors"), "{human}");
}

#[test]
fn audit_tail_verifies_and_detects_tampering() {
    use crate::audit::chain::{Hasher, Head, chain_line};
    let dir = TempDir::new("tail");
    let h = Hasher::new(Some(b"0123456789abcdef0123".to_vec()));
    let mut head = Head::default();
    let mut log = Vec::new();
    for i in 0..50 {
        log.extend(chain_line(
            &h,
            &mut head,
            format!("{{\"id\":\"e{i}\",\"score\":{i}}}").as_bytes(),
        ));
    }
    let p = dir.0.join("audit.jsonl");
    std::fs::write(&p, &log).unwrap();
    let key = Ok(Some(b"0123456789abcdef0123".to_vec()));
    let f = live::audit_tail(&p, key.clone(), 20, 100, 10);
    let tail = f.iter().find(|f| f.code == "audit-chain-tail").unwrap();
    assert_eq!(tail.level, Level::Ok, "{}", tail.message);
    assert!(
        tail.message
            .contains("last 20 record(s) verified (seq 30..=49, hmac-sha256)"),
        "{}",
        tail.message
    );
    // Without the key only the linkage is checked.
    let f = live::audit_tail(&p, Err("denied".into()), 20, 100, 10);
    let tail = f.iter().find(|f| f.code == "audit-chain-tail").unwrap();
    assert_eq!(tail.level, Level::Info);
    // Edit a record near the end.
    let text = String::from_utf8(log)
        .unwrap()
        .replace("\"score\":45", "\"score\":0");
    std::fs::write(&p, text).unwrap();
    let f = live::audit_tail(&p, key, 20, 100, 10);
    let bad = f
        .iter()
        .find(|f| f.code == "audit-chain-broken")
        .expect("tamper found");
    assert_eq!(bad.level, Level::Error);
    assert!(bad.message.contains("seq 45"), "{}", bad.message);
}

#[test]
fn metrics_and_versions() {
    let text = "# HELP x\ndenali_audit_dropped_total 0\ndenali_audit_sink_records_total{sink=\"a\",type=\"loki\",result=\"failed\"} 3\ndenali_audit_sink_records_total{sink=\"b\",type=\"loki\",result=\"failed\"} 2\ndenali_audit_sink_records_total{sink=\"a\",type=\"loki\",result=\"sent\"} 9\n";
    assert_eq!(
        live::metric(text, "denali_audit_dropped_total", ""),
        Some(0.0)
    );
    assert_eq!(
        live::metric(text, "denali_audit_sink_records_total", "result=\"failed\""),
        Some(5.0)
    );
    assert_eq!(live::metric(text, "nope", ""), None);
    assert_eq!(live::version_tuple("v0.10.2"), Some((0, 10, 2)));
    assert!(live::version_tuple("v0.10.0").unwrap() > live::version_tuple("0.9.9-rc1").unwrap());
}

/// A tiny HTTP server answering every request with 200 "ok".
async fn test_upstream() -> (u16, tokio::task::JoinHandle<()>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (port, h)
}

#[tokio::test]
async fn doctor_upstream_reachable_and_unreachable() {
    let (up, server) = test_upstream().await;
    // A port that was just free: nothing listens there.
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let cfg = crate::config::Config::parse(&format!(
        "[server]\nlisten = \"127.0.0.1:0\"\nupstream = [\"http://127.0.0.1:{up}\", \"http://127.0.0.1:{dead}\"]\nhealth_path = \"/healthz\"\n[admin]\nenabled = false\n[audit]\npath = \"\"\n"
    ))
    .unwrap();
    let opts = live::Options {
        timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let mut r = Report::default();
    let t0 = std::time::Instant::now();
    live::run(&cfg, &opts, &mut r).await;
    assert!(t0.elapsed() < Duration::from_secs(10));
    let human = r.human("t");
    let ok = r
        .findings
        .iter()
        .find(|f| f.code == "upstream-reachable")
        .unwrap_or_else(|| panic!("{human}"));
    assert!(ok.message.contains(&format!("127.0.0.1:{up}")), "{human}");
    assert!(ok.message.contains("GET /healthz 200"), "{human}");
    let bad = r
        .findings
        .iter()
        .find(|f| f.code == "upstream-unreachable")
        .unwrap_or_else(|| panic!("{human}"));
    assert_eq!(bad.level, Level::Error);
    assert!(bad.message.contains(&dead.to_string()), "{human}");
    assert!(r.has("port-free"), "{human}");
    assert_eq!(r.exit_code(false), 2);
    server.abort();
}

#[tokio::test]
async fn doctor_port_in_use_is_reported() {
    let held = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = held.local_addr().unwrap().port();
    let (up, server) = test_upstream().await;
    let cfg = crate::config::Config::parse(&format!(
        "[server]\nlisten = \"127.0.0.1:{port}\"\nupstream = \"http://127.0.0.1:{up}\"\n[admin]\nenabled = false\n[audit]\npath = \"\"\n"
    ))
    .unwrap();
    let mut r = Report::default();
    live::run(&cfg, &live::Options::default(), &mut r).await;
    let f = r
        .findings
        .iter()
        .find(|f| f.code == "port-in-use" || f.code == "port-denali")
        .unwrap_or_else(|| panic!("{}", r.human("t")));
    // Held by this test process (not named denali): an error naming the owner when /proc shows it.
    assert_eq!(f.level, Level::Error, "{}", f.message);
    drop(held);
    server.abort();
}
