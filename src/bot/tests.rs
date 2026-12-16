//! End-to-end tests of `BotGuard` through its public contract.

use super::*;
use crate::core::TlsInfo;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};

const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const T0: u64 = 1_800_000_000_000;

struct Req {
    ip: IpAddr,
    method: Method,
    uri: Uri,
    path: String,
    query: String,
    headers: HeaderMap,
    tls: Option<TlsInfo>,
}

impl Req {
    fn get(ip: &str, target: &str, headers: &[(&str, &str)]) -> Self {
        let uri: Uri = target.parse().unwrap();
        let mut h = HeaderMap::new();
        for (k, v) in headers {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        Self {
            ip: ip.parse().unwrap(),
            method: Method::GET,
            path: uri.path().to_string(),
            query: uri.query().unwrap_or("").to_string(),
            uri,
            headers: h,
            tls: None,
        }
    }
    fn browser(ip: &str, target: &str) -> Self {
        Self::get(ip, target, &chrome_nav())
    }
    fn tls(mut self, ja4: &str) -> Self {
        self.tls = Some(TlsInfo {
            ja4: Some(ja4.into()),
            sni: Some("example.com".into()),
            alpn: Some("h2".into()),
        });
        self
    }
    fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
        self
    }
    fn view(&self) -> ReqView<'_> {
        ReqView {
            client_ip: self.ip,
            method: &self.method,
            uri: &self.uri,
            path: &self.path,
            query: &self.query,
            headers: &self.headers,
            body: b"",
            body_truncated: false,
            tls: self.tls.as_ref(),
        }
    }
}

fn chrome_nav() -> Vec<(&'static str, &'static str)> {
    vec![
        ("host", "example.com"),
        (
            "sec-ch-ua",
            "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
        ),
        ("sec-ch-ua-mobile", "?0"),
        ("sec-ch-ua-platform", "\"Windows\""),
        ("upgrade-insecure-requests", "1"),
        ("user-agent", CHROME_UA),
        (
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        ),
        ("sec-fetch-site", "none"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-user", "?1"),
        ("sec-fetch-dest", "document"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("accept-language", "en-US,en;q=0.9"),
    ]
}

/// Chrome UA but nothing else a browser sends: a typical scraper.
fn fake_chrome(ip: &str, target: &str) -> Req {
    Req::get(
        ip,
        target,
        &[("user-agent", CHROME_UA), ("accept", "text/html,*/*")],
    )
    .tls("t13d171100_ab0a1bf427ad_e44827223d20")
}

const CHROME_JA4: &str = "t13d1516h2_8daaf6152771_02713d6af862";

fn guard(f: impl FnOnce(&mut BotConfig)) -> BotGuard {
    let mut c = BotConfig::default();
    f(&mut c);
    BotGuard::new(&c)
}

fn cats(v: &BotVerdict) -> Vec<Category> {
    v.findings.iter().map(|f| f.category).collect()
}

#[test]
fn contract_types() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<BotGuard>();
    let d = BotConfig::default();
    assert!(d.enabled);
    assert_eq!(d.ai_default_action, Action::Log);
    assert_eq!(d.challenge_difficulty, 20);
    assert_eq!(d.challenge_difficulty_max, 22);
    // serde: empty and partial sections fill in defaults.
    let c: BotConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(c, d);
    let c: BotConfig = serde_json::from_value(serde_json::json!({
        "rate_rps": 5.0,
        "ai_crawlers": {"GPTBot": "block", "ClaudeBot": "allow"},
        "path_limits": [{"path": "/x*"}]
    }))
    .unwrap();
    assert_eq!(c.rate_rps, 5.0);
    assert_eq!(c.ai_crawlers["GPTBot"], Action::Block);
    assert_eq!(c.path_limits[0].burst, 10.0);
    assert!(c.trap_enabled);
}

#[test]
fn real_browser_is_clean() {
    let g = guard(|_| {});
    let r = Req::browser("198.51.100.7", "/products?id=3").tls(CHROME_JA4);
    let v = g.check(&r.view(), T0);
    assert!(v.findings.is_empty(), "{:?}", v.findings);
    assert_eq!(v.action, None);
}

#[test]
fn disabled_does_nothing() {
    let g = guard(|c| c.enabled = false);
    let v = g.check(&Req::get("192.0.2.1", "/.env", &[]).view(), T0);
    assert!(v.findings.is_empty() && v.action.is_none());
}

#[test]
fn trap_paths_ban() {
    let g = guard(|_| {});
    for p in [
        "/.env",
        "/%2eenv",
        "/.git/config",
        "/app/.env",
        "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
        "/PhpMyAdmin/",
        "/boaform/admin/formLogin",
        "/.aws/credentials",
    ] {
        let v = g.check(&Req::get("192.0.2.1", p, &[("user-agent", "x")]).view(), T0);
        assert_eq!(cats(&v), vec![Category::Trap], "{p}");
        assert_eq!(v.action, Some(Action::Block));
        assert_eq!(v.ban_secs, Some(600));
    }
    let v = g.check(&Req::browser("192.0.2.1", "/environment").view(), T0);
    assert!(v.findings.is_empty());
    assert_eq!(g.stats()["trap_hits"], 8);

    let g = guard(|c| {
        c.trap_paths_remove = vec!["/server-status".into()];
        c.trap_paths_add = vec!["/secret-admin*".into()];
        c.trap_ban_secs = 60;
    });
    assert!(
        g.check(&Req::browser("192.0.2.2", "/server-status").view(), T0)
            .findings
            .is_empty()
    );
    let v = g.check(&Req::browser("192.0.2.2", "/secret-admin/x").view(), T0);
    assert_eq!(v.ban_secs, Some(60));
    let g = guard(|c| c.trap_enabled = false);
    assert!(
        g.check(&Req::browser("192.0.2.3", "/.env").view(), T0)
            .findings
            .is_empty()
    );
}

#[test]
fn global_rate_limit() {
    let g = guard(|c| {
        c.rate_rps = 1.0;
        c.rate_burst = 3.0;
        c.rate_ban_after = 3;
        c.rate_ban_secs = 99;
    });
    let r = Req::browser("192.0.2.10", "/");
    for _ in 0..3 {
        assert_eq!(g.check(&r.view(), T0).action, None);
    }
    let v = g.check(&r.view(), T0);
    assert_eq!(cats(&v), vec![Category::RateLimit]);
    assert_eq!(
        (v.action, v.status, v.retry_after_secs, v.ban_secs),
        (Some(Action::Block), Some(429), Some(1), None)
    );
    // Another client is unaffected.
    assert_eq!(
        g.check(&Req::browser("192.0.2.11", "/").view(), T0).action,
        None
    );
    // One second later exactly one more token.
    assert_eq!(g.check(&r.view(), T0 + 1000).action, None);
    assert_eq!(g.check(&r.view(), T0 + 1000).status, Some(429));
    // Third consecutive denial -> ban request.
    assert_eq!(g.check(&r.view(), T0 + 1000).ban_secs, None);
    assert_eq!(g.check(&r.view(), T0 + 1000).ban_secs, Some(99));
    assert_eq!(g.stats()["rate_limit_bans"], 1);
}

#[test]
fn path_rate_limit_case_and_method() {
    let g = guard(|c| {
        c.path_limits = vec![PathLimit {
            path: "/login*".into(),
            rps: 0.1,
            burst: 2.0,
            methods: vec!["post".into()],
            ..Default::default()
        }];
    });
    let mut r = Req::browser("192.0.2.20", "/login");
    r.method = Method::POST;
    assert_eq!(g.check(&r.view(), T0).action, None);
    r.path = "/LOGIN".into(); // case does not dodge the limit
    assert_eq!(g.check(&r.view(), T0).action, None);
    let v = g.check(&r.view(), T0);
    assert_eq!(v.status, Some(429));
    assert!(v.findings[0].message.contains("/login*"));
    assert_eq!(v.retry_after_secs, Some(10));
    // GET to the same path and other paths are not limited by this rule.
    assert_eq!(
        g.check(&Req::browser("192.0.2.20", "/login").view(), T0)
            .action,
        None
    );
    let mut other = Req::browser("192.0.2.20", "/home");
    other.method = Method::POST;
    assert_eq!(g.check(&other.view(), T0).action, None);
    // Hot reload with new limits resets per-path buckets (generation change) but keeps stats.
    g.reconfigure(&BotConfig {
        path_limits: vec![PathLimit {
            path: "/login*".into(),
            rps: 0.1,
            burst: 1.0,
            methods: vec![],
            ..Default::default()
        }],
        ..Default::default()
    });
    assert_eq!(g.check(&r.view(), T0).action, None);
    assert_eq!(g.check(&r.view(), T0).status, Some(429));
    assert_eq!(g.stats()["rate_limited"], 2);
}

#[test]
fn ipv6_prefix_shares_bucket() {
    let g = guard(|c| {
        c.rate_rps = 0.0;
        c.rate_burst = 2.0;
    });
    assert_eq!(
        g.check(&Req::browser("2001:db8:1:2::1", "/").view(), T0)
            .action,
        None
    );
    assert_eq!(
        g.check(&Req::browser("2001:db8:1:2::ffff", "/").view(), T0)
            .action,
        None
    );
    assert_eq!(
        g.check(&Req::browser("2001:db8:1:2:abcd::9", "/").view(), T0)
            .status,
        Some(429)
    );
    assert_eq!(
        g.check(&Req::browser("2001:db8:1:3::1", "/").view(), T0)
            .action,
        None
    );
}

#[test]
fn flood_of_spoofed_ips_is_bounded() {
    // 1000 new clients per second against a 2000-entry table: memory stays bounded either way.
    for policy in [OverflowPolicy::Shared, OverflowPolicy::Evict] {
        let g = guard(|c| {
            c.max_tracked_ips = 2000;
            c.overflow = policy;
        });
        let mut limited = 0;
        for i in 0..60_000u32 {
            let ip = std::net::Ipv4Addr::from(0x6400_0000 + i).to_string();
            let v = g.check(
                &Req::get(&ip, "/", &[("user-agent", "x")]).view(),
                T0 + i as u64,
            );
            limited += (v.status == Some(429)) as u32;
        }
        let s = g.stats();
        assert!(s["tracked_ips"].as_u64().unwrap() <= 2000, "{s}");
        let n = |k: &str| s[k].as_u64().unwrap();
        assert!(n("evicted_ips") + n("overflow_requests") >= 58_000, "{s}");
        match policy {
            // Fail closed: newcomers beyond the table share 100 rps; the rest wait (429).
            OverflowPolicy::Shared => {
                assert!(n("overflow_requests") > 20_000, "{s}");
                assert!(
                    limited > 10_000 && n("overflow_limited") == limited as u64,
                    "{s}"
                );
            }
            // Fail open: every newcomer gets its own fresh bucket.
            OverflowPolicy::Evict => assert_eq!((limited, n("overflow_requests")), (0, 0)),
        }
    }
}

#[test]
fn ai_crawler_policy() {
    let g = guard(|c| {
        c.ai_crawlers = HashMap::from([
            ("gptbot".to_string(), Action::Block),
            ("ClaudeBot".to_string(), Action::Allow),
            ("PerplexityBot".to_string(), Action::Challenge),
        ]);
    });
    let ua = |s: &str| vec![("user-agent", s.to_string())];
    let mk = |ip: &str, u: &str, accept: &str| {
        let mut h: Vec<(&str, String)> = ua(u);
        h.push(("accept", accept.to_string()));
        let hv: Vec<(&str, &str)> = h.iter().map(|(k, v)| (*k, v.as_str())).collect();
        Req::get(ip, "/article", &hv)
    };
    // Default: log (finding, score 0, no forced action).
    let v = g.check(
        &mk(
            "192.0.2.30",
            "CCBot/2.0 (https://commoncrawl.org/faq/)",
            "*/*",
        )
        .view(),
        T0,
    );
    assert_eq!(cats(&v), vec![Category::AiCrawler]);
    assert_eq!((v.findings[0].score, v.action), (0, None));
    // Block override (case-insensitive name).
    let v = g.check(&mk("192.0.2.31", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", "*/*").view(), T0);
    assert_eq!(v.action, Some(Action::Block));
    // Allow: no finding at all, but counted.
    let v = g.check(
        &mk(
            "192.0.2.32",
            "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
            "*/*",
        )
        .view(),
        T0,
    );
    assert!(v.findings.is_empty() && v.action.is_none());
    // Challenge: only for requests that can run JS; otherwise logged.
    let pb = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)";
    assert_eq!(
        g.check(&mk("192.0.2.33", pb, "text/html").view(), T0)
            .action,
        Some(Action::Challenge)
    );
    // A challenge-policy crawler that cannot run JS is refused (challenge_non_html = "block")...
    let v = g.check(&mk("192.0.2.33", pb, "application/json").view(), T0);
    assert_eq!(
        (cats(&v), v.action, v.status, v.message.is_some()),
        (
            vec![Category::AiCrawler, Category::Bot],
            Some(Action::Block),
            Some(403),
            true
        )
    );
    // ...or only logged with challenge_non_html = "allow" (the 0.1 behaviour).
    let g_allow = guard(|c| {
        c.ai_crawlers = HashMap::from([("PerplexityBot".to_string(), Action::Challenge)]);
        c.challenge_non_html = NoJsPolicy::Allow;
    });
    let v = g_allow.check(&mk("192.0.2.33", pb, "application/json").view(), T0);
    assert_eq!((cats(&v), v.action), (vec![Category::AiCrawler], None));
    // Web Bot Auth header names the agent even with a browser UA.
    let v = g.check(
        &Req::browser("192.0.2.34", "/")
            .header("signature-agent", "\"https://chatgpt.com\"")
            .view(),
        T0,
    );
    assert!(v.findings[0].message.contains("ChatGPT Agent"));
    let s = g.stats();
    assert_eq!(s["ai_crawlers"]["GPTBot"], 1);
    assert_eq!(s["ai_crawlers"]["ClaudeBot"], 1);
    assert_eq!(s["ai_crawlers"]["PerplexityBot"], 2);
}

#[test]
fn heuristics_through_guard() {
    let g = guard(|_| {});
    // curl: notice-level finding, never blocked or challenged.
    let v = g.check(
        &Req::get(
            "192.0.2.40",
            "/",
            &[("user-agent", "curl/8.7.1"), ("accept", "*/*")],
        )
        .view(),
        T0,
    );
    assert_eq!(cats(&v), vec![Category::Bot]);
    assert_eq!((v.findings[0].score, v.action), (2, None));
    // Chrome-UA scraper on python's TLS stack: challenged on HTML GETs...
    let v = g.check(&fake_chrome("192.0.2.41", "/page").view(), T0);
    assert_eq!(v.action, Some(Action::Challenge));
    assert_eq!(v.findings[0].score, 3);
    assert!(
        v.findings[0].message.contains("TLS stack: python"),
        "{}",
        v.findings[0].message
    );
    // ...but only logged on exempt paths.
    assert_eq!(
        g.check(&fake_chrome("192.0.2.41", "/api/items").view(), T0)
            .action,
        None
    );
    // allow_agents exempts; block_threshold blocks.
    let g2 = guard(|c| {
        c.allow_agents = vec!["curl/".into()];
        c.block_threshold = 8;
    });
    assert!(
        g2.check(
            &Req::get("192.0.2.42", "/", &[("user-agent", "curl/8")]).view(),
            T0
        )
        .findings
        .is_empty()
    );
    assert_eq!(
        g2.check(&fake_chrome("192.0.2.43", "/page").view(), T0)
            .action,
        Some(Action::Block)
    );
    // Attack tool UA: critical finding.
    let v = g.check(
        &Req::get(
            "192.0.2.44",
            "/",
            &[("user-agent", "sqlmap/1.8#stable (https://sqlmap.org)")],
        )
        .view(),
        T0,
    );
    assert!(
        v.findings
            .iter()
            .any(|f| f.category == Category::Scanner && f.score == 5)
    );
}

/// Edge report 2026-12-16: under `ban_scope = "ip_ua"` a script's 404s tripped the scanner
/// threshold and the next request on the address, a browser with no errors of its own, took the
/// ban. The flag now belongs to the client whose error crossed the threshold.
#[test]
fn scanner_ban_goes_to_the_client_that_scanned() {
    let g = guard(|c| c.ban_scope = softban::BanScope::IpUa);
    let ip: IpAddr = "192.0.2.60".parse().unwrap();
    let script = "python-requests/2.32";
    for i in 0..25u64 {
        g.observe(
            ip,
            script,
            None,
            &format!("/api/files/{i}"),
            404,
            T0 + i * 400,
        );
    }
    // A browser on the same address (office NAT) is not the scanner.
    let v = g.check(&Req::browser("192.0.2.60", "/").view(), T0 + 11_000);
    assert!(cats(&v).is_empty(), "{:?}", v.findings);
    let s = Req::browser("192.0.2.60", "/next").header("user-agent", script);
    let v = g.check(&s.view(), T0 + 11_100);
    assert_eq!(cats(&v), vec![Category::Scanner]);
}

#[test]
fn scanner_behaviour_bans_on_next_check() {
    let g = guard(|_| {});
    let ip: IpAddr = "192.0.2.50".parse().unwrap();
    for i in 0..24u64 {
        g.observe(ip, "", None, &format!("/probe{i}.php"), 404, T0 + i * 500);
    }
    assert!(
        g.check(&Req::browser("192.0.2.50", "/").view(), T0 + 13_000)
            .findings
            .is_empty()
    );
    g.observe(ip, "", None, "/probe-last.php", 404, T0 + 13_000);
    let v = g.check(&Req::browser("192.0.2.50", "/").view(), T0 + 13_100);
    assert_eq!(cats(&v), vec![Category::Scanner]);
    assert_eq!((v.action, v.ban_secs), (Some(Action::Block), Some(600)));
    // Flag is consumed.
    assert!(
        g.check(&Req::browser("192.0.2.50", "/").view(), T0 + 13_200)
            .findings
            .is_empty()
    );
    // 200s and 500s never count; nor does a broken asset hit many times.
    let ip2: IpAddr = "192.0.2.51".parse().unwrap();
    for i in 0..100u64 {
        g.observe(ip2, "", None, "/missing.png", 404, T0 + i);
        g.observe(ip2, "", None, &format!("/x{i}"), 200, T0 + i);
        g.observe(ip2, "", None, &format!("/y{i}"), 500, T0 + i);
    }
    assert!(
        g.check(&Req::browser("192.0.2.51", "/").view(), T0 + 200)
            .findings
            .is_empty()
    );
    assert_eq!(g.stats()["scanner_bans"], 1);
}

fn attr<'a>(html: &'a str, name: &str) -> &'a str {
    let k = format!("{name}=\"");
    let i = html.find(&k).unwrap() + k.len();
    &html[i..i + html[i..].find('"').unwrap()]
}

fn solve(token: &str, d: u8) -> u64 {
    (0u64..)
        .find(|n| {
            challenge::leading_zero_bits(&challenge::pow_hash(token, &n.to_string())) >= d as u32
        })
        .unwrap()
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Full flow: challenge -> solve in Rust -> verify -> cookie -> no more challenges.
#[test]
fn pow_end_to_end() {
    let g = guard(|c| {
        c.challenge_all = true;
        c.challenge_difficulty = 10;
        c.adaptive_difficulty = false;
    });
    let ip = "203.0.113.9";
    let page_req = Req::browser(ip, "/docs/intro?lang=en").tls(CHROME_JA4);
    assert_eq!(
        g.check(&page_req.view(), T0).action,
        Some(Action::Challenge)
    );
    let resp = g.challenge_response(&page_req.view(), T0);
    assert_eq!(resp.status(), 403);
    let csp = resp.headers()["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("script-src 'sha256-") && !csp.contains("unsafe-inline"));
    let html = std::str::from_utf8(resp.body()).unwrap();
    assert!(html.contains("<noscript>"));
    let token = attr(html, "data-c").to_string();
    let d: u8 = attr(html, "data-d").parse().unwrap();
    assert_eq!(d, 10);
    assert_eq!(attr(html, "data-r"), "/docs/intro?lang=en");
    let nonce = solve(&token, d);

    let target = format!(
        "{VERIFY_PATH}?c={}&n={nonce}&r={}",
        enc(&token),
        enc("/docs/intro?lang=en")
    );
    let vreq = Req::browser(ip, &target).tls(CHROME_JA4);
    let resp = g
        .handle_internal(&vreq.view(), T0 + 2000)
        .expect("verify is ours");
    assert_eq!(resp.status(), 302);
    assert_eq!(resp.headers()["location"], "/docs/intro?lang=en");
    let set = resp.headers()["set-cookie"].to_str().unwrap().to_string();
    for attr in [
        "HttpOnly",
        "SameSite=Lax",
        "Path=/",
        "Secure",
        "Max-Age=86400",
    ] {
        assert!(set.contains(attr), "{set}");
    }
    let cookie = set.split(';').next().unwrap().to_string();

    // With the cookie: no challenge, same /24 accepted, other /24 or other UA not.
    let with = |ip: &str, ua: &str, ck: &str, t: u64| {
        let r = Req::browser(ip, "/docs/intro")
            .header("cookie", &format!("theme=dark; {ck}"))
            .header("user-agent", ua);
        g.check(&r.view(), t).action
    };
    assert_eq!(with(ip, CHROME_UA, &cookie, T0 + 3000), None);
    assert_eq!(with("203.0.113.200", CHROME_UA, &cookie, T0 + 3000), None);
    assert_eq!(
        with("198.51.100.9", CHROME_UA, &cookie, T0 + 3000),
        Some(Action::Challenge)
    );
    assert_eq!(
        with(ip, &CHROME_UA.replace("131", "132"), &cookie, T0 + 3000),
        Some(Action::Challenge)
    );
    // Expired.
    assert_eq!(
        with(ip, CHROME_UA, &cookie, T0 + 3000 + 86_401_000),
        Some(Action::Challenge)
    );
    // Tampered expiry / mac.
    let (name_exp, mac) = cookie.rsplit_once('.').unwrap();
    let forged = format!("{}9.{mac}", name_exp);
    assert_eq!(
        with(ip, CHROME_UA, &forged, T0 + 3000),
        Some(Action::Challenge)
    );
    let mut bad_mac = cookie.clone();
    let last = bad_mac.pop().unwrap();
    bad_mac.push(if last == '0' { '1' } else { '0' });
    assert_eq!(
        with(ip, CHROME_UA, &bad_mac, T0 + 3000),
        Some(Action::Challenge)
    );
    // A cookie minted under another secret is rejected (e.g. after a secret rotation).
    let other = guard(|c| {
        c.challenge_secret = "rotated".into();
        c.challenge_all = true;
    });
    let r = Req::browser(ip, "/").header("cookie", &cookie);
    assert_eq!(
        other.check(&r.view(), T0 + 3000).action,
        Some(Action::Challenge)
    );

    // Hot reload keeps the per-process secret and the counters.
    g.reconfigure(&BotConfig {
        challenge_all: true,
        adaptive_difficulty: false,
        ..Default::default()
    });
    assert_eq!(with(ip, CHROME_UA, &cookie, T0 + 4000), None);
    let s = g.stats();
    assert_eq!(s["challenges"]["issued"], 1);
    assert_eq!(s["challenges"]["passed"], 1);

    // Replaying the solution from another network fails.
    let vreq2 = Req::browser("198.51.100.9", &target);
    assert_eq!(
        g.handle_internal(&vreq2.view(), T0 + 2000)
            .unwrap()
            .status(),
        403
    );
    // Expired token.
    assert_eq!(
        g.handle_internal(&vreq.view(), T0 + 301_000)
            .unwrap()
            .status(),
        403
    );
    assert_eq!(g.stats()["challenges"]["failed"], 2);
}

#[test]
fn verify_rejects_open_redirects_and_bad_work() {
    let g = guard(|c| {
        c.challenge_difficulty = 6;
        c.verify_burst = 100.0;
    });
    let ip = "203.0.113.10";
    let base = Req::browser(ip, "/");
    let fresh = || {
        let html =
            String::from_utf8(g.challenge_response(&base.view(), T0).body().to_vec()).unwrap();
        let token = attr(&html, "data-c").to_string();
        let nonce = solve(&token, 6);
        (token, nonce)
    };
    for (r, want) in [
        ("//evil.example/x", "/"),
        ("https://evil.example/", "/"),
        ("/\\evil.example", "/"),
        ("javascript:alert(1)", "/"),
        ("/ok/path?q=1", "/ok/path?q=1"),
    ] {
        // Tokens are single use: one per verification.
        let (token, nonce) = fresh();
        let t = format!("{VERIFY_PATH}?c={}&n={nonce}&r={}", enc(&token), enc(r));
        let resp = g
            .handle_internal(&Req::browser(ip, &t).view(), T0 + 1000)
            .unwrap();
        assert_eq!(resp.status(), 302);
        assert_eq!(resp.headers()["location"], want, "{r}");
        // Plain HTTP: no Secure attribute.
        assert!(
            !resp.headers()["set-cookie"]
                .to_str()
                .unwrap()
                .contains("Secure")
        );
    }
    // The challenge page itself never embeds an unsafe return path.
    let evil = Req::browser(ip, "//evil.example/a");
    let html = String::from_utf8(g.challenge_response(&evil.view(), T0).body().to_vec()).unwrap();
    assert_eq!(attr(&html, "data-r"), "/");
    // A browser driven by WebDriver or headless solves it, and gets no pass.
    for (e, want) in [("1", 403), ("2", 403), ("8", 302), ("0", 302)] {
        let (token, nonce) = fresh();
        let t = format!("{VERIFY_PATH}?c={}&n={nonce}&e={e}&r=%2F", enc(&token));
        let resp = g
            .handle_internal(&Req::browser(ip, &t).view(), T0 + 1000)
            .unwrap();
        assert_eq!(resp.status(), want, "e={e}");
    }
    let ch = &g.stats()["challenges"];
    assert_eq!(
        (ch["automation"].as_u64(), ch["odd_browser"].as_u64()),
        (Some(2), Some(1))
    );
    // Wrong nonce.
    let (token, _) = fresh();
    let bad = (0u64..)
        .find(|n| challenge::leading_zero_bits(&challenge::pow_hash(&token, &n.to_string())) < 6)
        .unwrap();
    let t = format!("{VERIFY_PATH}?c={}&n={bad}&r=%2F", enc(&token));
    assert_eq!(
        g.handle_internal(&Req::browser(ip, &t).view(), T0 + 1000)
            .unwrap()
            .status(),
        403
    );
    // Not our path.
    assert!(
        g.handle_internal(&Req::browser(ip, "/.denali/other").view(), T0)
            .is_none()
    );
    assert!(
        g.handle_internal(&Req::browser(ip, "/x").view(), T0)
            .is_none()
    );
}

#[test]
fn verify_endpoint_is_rate_limited() {
    let g = guard(|c| {
        c.verify_burst = 3.0;
        c.verify_rps = 0.5;
    });
    let r = Req::browser("203.0.113.11", &format!("{VERIFY_PATH}?c=x&n=1"));
    for _ in 0..3 {
        assert_eq!(g.handle_internal(&r.view(), T0).unwrap().status(), 403);
    }
    assert_eq!(g.handle_internal(&r.view(), T0).unwrap().status(), 429);
    assert_eq!(
        g.handle_internal(&r.view(), T0 + 2000).unwrap().status(),
        403
    );
    assert_eq!(g.stats()["challenges"]["verify_rate_limited"], 1);
}

#[test]
fn challenge_only_where_js_can_run() {
    let g = guard(|c| {
        c.challenge_all = true;
        c.challenge_paths = vec![];
    });
    let mut post = Req::browser("203.0.113.12", "/form");
    post.method = Method::POST;
    let json = Req::get(
        "203.0.113.12",
        "/data",
        &[("user-agent", CHROME_UA), ("accept", "application/json")],
    );
    // Under attack, requests that cannot run the check are refused by default...
    assert_eq!(g.check(&post.view(), T0).action, Some(Action::Block));
    assert_eq!(g.check(&json.view(), T0).action, Some(Action::Block));
    assert_eq!(g.stats()["challenges"]["no_js_blocked"], 2);
    // ...and pass with non_browser_under_attack = "allow" (the 0.1 behaviour).
    let open = guard(|c| {
        c.challenge_all = true;
        c.non_browser_under_attack = NoJsPolicy::Allow;
    });
    assert_eq!(open.check(&post.view(), T0).action, None);
    assert_eq!(open.check(&json.view(), T0).action, None);
    // Suspicion-triggered challenges never block clients that cannot run JS.
    let g2 = guard(|_| {});
    let mut scraper = fake_chrome("203.0.113.15", "/data");
    scraper
        .headers
        .insert("accept", HeaderValue::from_static("application/json"));
    assert_eq!(g2.check(&scraper.view(), T0).action, None);
    assert_eq!(
        g.check(&Req::browser("203.0.113.12", "/api/v1/x").view(), T0)
            .action,
        None
    );
    assert_eq!(
        g.check(&Req::browser("203.0.113.12", "/robots.txt").view(), T0)
            .action,
        None
    );
    assert_eq!(
        g.check(&Req::browser("203.0.113.12", "/page").view(), T0)
            .action,
        Some(Action::Challenge)
    );
    // challenge_any_request opts in to challenging everything.
    let g = guard(|c| {
        c.challenge_all = true;
        c.challenge_any_request = true;
    });
    assert_eq!(g.check(&json.view(), T0).action, Some(Action::Challenge));
    // challenge_paths trigger.
    let g = guard(|c| c.challenge_paths = vec!["/checkout*".into()]);
    assert_eq!(
        g.check(&Req::browser("203.0.113.13", "/checkout/pay").view(), T0)
            .action,
        Some(Action::Challenge)
    );
    assert_eq!(
        g.check(&Req::browser("203.0.113.13", "/cart").view(), T0)
            .action,
        None
    );
}

#[test]
fn challenge_pages_do_not_count_as_scanner_errors() {
    let g = guard(|c| c.challenge_all = true);
    let ip = "203.0.113.14";
    for i in 0..40u64 {
        let r = Req::browser(ip, &format!("/page{i}"));
        assert_eq!(
            g.check(&r.view(), T0 + i * 100).action,
            Some(Action::Challenge)
        );
        g.observe(r.ip, "", None, &r.path, 403, T0 + i * 100);
    }
    let v = g.check(&Req::browser(ip, "/next").view(), T0 + 5000);
    assert!(!cats(&v).contains(&Category::Scanner));
    assert_eq!(g.stats()["scanner_bans"], 0);
}

#[test]
fn concurrent_use() {
    let g = Arc::new(guard(|c| c.max_tracked_ips = 500));
    let mut hs = Vec::new();
    for t in 0..8u32 {
        let g = g.clone();
        hs.push(std::thread::spawn(move || {
            for i in 0..5000u32 {
                let ip = std::net::Ipv4Addr::from(0x0a00_0000 + (t << 16) + (i % 700)).to_string();
                let r = Req::browser(&ip, "/x");
                g.check(&r.view(), T0 + i as u64);
                g.observe(r.ip, "", None, "/missing", 404, T0 + i as u64);
                if i % 1000 == 0 {
                    g.reconfigure(&BotConfig {
                        max_tracked_ips: 500,
                        ..Default::default()
                    });
                    let _ = g.stats();
                }
            }
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    assert!(g.stats()["tracked_ips"].as_u64().unwrap() <= 500 + 500 / 8);
}

/// Timing: `cargo test --release --lib bot::tests::bench_check -- --ignored --nocapture`.
#[test]
#[ignore]
fn bench_check() {
    let g = guard(|_| {});
    let cases = [
        (
            "chrome",
            Req::browser("198.51.100.1", "/products/42?ref=home").tls(CHROME_JA4),
        ),
        ("fake chrome", fake_chrome("198.51.100.2", "/products/42")),
        (
            "curl",
            Req::get(
                "198.51.100.3",
                "/api/x",
                &[("user-agent", "curl/8.7.1"), ("accept", "*/*")],
            ),
        ),
        (
            "GPTBot",
            Req::get(
                "198.51.100.4",
                "/a",
                &[(
                    "user-agent",
                    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
                )],
            ),
        ),
    ];
    for (name, r) in &cases {
        let n = 200_000u64;
        let t = std::time::Instant::now();
        for i in 0..n {
            std::hint::black_box(g.check(&r.view(), T0 + i * 1000));
        }
        let ns = t.elapsed().as_nanos() as f64 / n as f64;
        println!("check() {name}: {ns:.0} ns/op");
    }
}

#[test]
fn headless_navigation_is_challenged_empty_ua_only_logged() {
    let g = guard(|_| {});
    let ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36";
    let r = Req::get(
        "198.51.100.9",
        "/",
        &[
            ("user-agent", ua),
            ("accept", "text/html"),
            ("accept-language", "en-US"),
            ("accept-encoding", "gzip"),
        ],
    );
    assert_eq!(
        g.check(&r.view(), 1_000_000).action,
        Some(Action::Challenge)
    );
    // The same client on an exempt API path is only scored, never challenged.
    let r = Req::get(
        "198.51.100.9",
        "/api/items",
        &[("user-agent", ua), ("accept", "application/json")],
    );
    assert_ne!(
        g.check(&r.view(), 1_000_000).action,
        Some(Action::Challenge)
    );
    let r = Req::get(
        "198.51.100.10",
        "/",
        &[("user-agent", ""), ("accept", "*/*")],
    );
    assert_eq!(g.check(&r.view(), 1_000_000).action, None);
}

mod hardening;
mod service;

#[test]
fn path_limits_by_identity_keep_nat_users_apart() {
    use crate::core::ReqView;
    let mut c = BotConfig {
        rate_rps: 1000.0,
        rate_burst: 1000.0,
        ..Default::default()
    };
    c.path_limits = vec![PathLimit {
        path: "/api/*".into(),
        rps: 0.001,
        burst: 2.0,
        methods: vec![],
        key: "header:x-api-key".into(),
        ..Default::default()
    }];
    let g = BotGuard::new(&c);
    let m = http::Method::GET;
    let u: http::Uri = "/api/orders".parse().unwrap();
    let ip: std::net::IpAddr = "198.51.100.7".parse().unwrap();
    let req = |h: &http::HeaderMap| {
        g.check(
            &ReqView {
                client_ip: ip,
                method: &m,
                uri: &u,
                path: "/api/orders",
                query: "",
                headers: h,
                body: b"",
                body_truncated: false,
                tls: None,
            },
            1_800_000_000_000,
        )
        .findings
        .iter()
        .any(|f| f.rule_id == "bot-rate-limit")
    };
    let key = |k: &str| {
        let mut h = http::HeaderMap::new();
        h.insert(
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
                .parse()
                .unwrap(),
        );
        h.insert("accept", "text/html".parse().unwrap());
        h.insert("accept-language", "en".parse().unwrap());
        if !k.is_empty() {
            h.insert("x-api-key", k.parse().unwrap());
        }
        h
    };
    // Two users behind one address: each has its own burst of 2.
    assert!(!req(&key("alice")) && !req(&key("alice")));
    assert!(req(&key("alice")), "alice's third request is limited");
    assert!(
        !req(&key("bob")) && !req(&key("bob")),
        "bob is not limited by alice"
    );
    // Without the key the IP's own bucket applies.
    assert!(!req(&key("")) && !req(&key("")));
    assert!(req(&key("")));
}

#[test]
fn limit_keys_parse_and_read_identities() {
    use super::LimitKey;
    assert_eq!(LimitKey::parse("ip").unwrap(), LimitKey::Ip);
    assert_eq!(LimitKey::parse("").unwrap(), LimitKey::Ip);
    assert_eq!(
        LimitKey::parse("header:X-Api-Key").unwrap(),
        LimitKey::Header("x-api-key".into())
    );
    assert_eq!(
        LimitKey::parse("cookie:sid").unwrap(),
        LimitKey::Cookie("sid".into())
    );
    assert_eq!(LimitKey::parse("jwt_sub").unwrap(), LimitKey::JwtSub);
    assert!(LimitKey::parse("header:").is_err());
    assert!(LimitKey::parse("user").is_err());
    let e = crate::config::Config::parse("[server]\nupstream = \"http://127.0.0.1:1\"\n[[bot.path_limits]]\npath = \"/x\"\nkey = \"bogus\"\n").unwrap_err().to_string();
    assert!(e.contains("bogus"), "{e}");
}

#[test]
fn limit_keys_read_jwt_sub_and_cookies() {
    use super::LimitKey;
    use crate::core::ReqView;
    use base64::Engine as _;
    let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
    let jwt = format!(
        "{}.{}.sig",
        b64(r#"{"alg":"HS256"}"#),
        b64(r#"{"sub":"user-42","exp":1}"#)
    );
    let mut h = http::HeaderMap::new();
    h.insert("authorization", format!("Bearer {jwt}").parse().unwrap());
    h.insert("cookie", "theme=dark; sid=abc123".parse().unwrap());
    let m = http::Method::GET;
    let u: http::Uri = "/".parse().unwrap();
    let r = ReqView {
        client_ip: "192.0.2.1".parse().unwrap(),
        method: &m,
        uri: &u,
        path: "/",
        query: "",
        headers: &h,
        body: b"",
        body_truncated: false,
        tls: None,
    };
    assert_eq!(LimitKey::JwtSub.identity(&r).as_deref(), Some("user-42"));
    assert_eq!(
        LimitKey::Cookie("sid".into()).identity(&r).as_deref(),
        Some("abc123")
    );
    assert_eq!(LimitKey::Cookie("nope".into()).identity(&r), None);
    assert_eq!(LimitKey::Header("x-api-key".into()).identity(&r), None);
    let mut bad = http::HeaderMap::new();
    bad.insert("authorization", "Bearer not-a-jwt".parse().unwrap());
    let r2 = ReqView { headers: &bad, ..r };
    assert_eq!(LimitKey::JwtSub.identity(&r2), None, "falls back to the IP");
}

#[test]
fn a_new_identity_per_request_still_meets_the_per_address_ceiling() {
    use crate::core::ReqView;
    let mut c = BotConfig {
        rate_rps: 1000.0,
        rate_burst: 1000.0,
        ..Default::default()
    };
    c.path_limits = vec![PathLimit {
        path: "/api/login".into(),
        rps: 0.001,
        burst: 2.0,
        key: "header:x-api-key".into(),
        ip_ceiling: 5.0,
        ..Default::default()
    }];
    let g = BotGuard::new(&c);
    let m = http::Method::POST;
    let u: http::Uri = "/api/login".parse().unwrap();
    let limited = |ip: &str, k: &str| {
        let mut h = http::HeaderMap::new();
        h.insert(
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
                .parse()
                .unwrap(),
        );
        h.insert("accept", "text/html".parse().unwrap());
        h.insert("accept-language", "en".parse().unwrap());
        h.insert("x-api-key", k.parse().unwrap());
        g.check(
            &ReqView {
                client_ip: ip.parse().unwrap(),
                method: &m,
                uri: &u,
                path: "/api/login",
                query: "",
                headers: &h,
                body: b"",
                body_truncated: false,
                tls: None,
            },
            1_800_000_000_000,
        )
        .findings
        .iter()
        .any(|f| f.rule_id == "bot-rate-limit")
    };
    // A fresh key each time from one address: 5 x burst 2 = 10 pass, then the ceiling holds.
    let passed = (0..30)
        .filter(|n| !limited("198.51.100.9", &format!("k{n}")))
        .count();
    assert_eq!(passed, 10);
    // Another address is not affected.
    assert!(!limited("198.51.100.10", "k-other"));
}

#[test]
fn client_state_shows_progress_towards_the_scanner_threshold() {
    let g = guard(|_| {});
    let ip: IpAddr = "192.0.2.60".parse().unwrap();
    let s = g.client_state(ip, T0);
    assert_eq!(s["seen"], false);
    g.check(&Req::browser("192.0.2.60", "/").view(), T0);
    for i in 0..6u64 {
        g.observe(ip, "", None, &format!("/missing{i}.php"), 404, T0 + i * 100);
    }
    g.observe(ip, "", None, "/missing0.php", 404, T0 + 700);
    let s = g.client_state(ip, T0 + 1_000);
    assert_eq!(s["seen"], true, "{s}");
    assert_eq!(s["state"]["scanner"]["errors"], 7);
    assert_eq!(s["state"]["scanner"]["distinct_paths"], 6);
    assert_eq!(s["state"]["scanner"]["min_errors"], 25);
    // A minute later the window has moved on.
    let s = g.client_state(ip, T0 + 120_000);
    assert_eq!(s["state"]["scanner"]["errors"], 0);
    assert!(s["state"]["rate"]["tokens"].as_f64().unwrap() > 0.0);
}
