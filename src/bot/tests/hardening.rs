//! Regression tests for the external audit of the bot guard and the ban list (December 2026).
//! Each test reproduces one audit finding through the public contract.

use super::*;
use crate::core::now_ms;
use crate::state::Bans;

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "denali-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn app_cfg(dir: &std::path::Path) -> crate::config::Config {
    let mut cfg = crate::config::Config::default();
    cfg.server.upstream = "http://127.0.0.1:1".into();
    cfg.audit.path = Some(dir.join("audit.jsonl").display().to_string());
    cfg
}

fn bot_cfg(v: serde_json::Value) -> BotConfig {
    serde_json::from_value(v).unwrap()
}

// ---------------------------------------------------------------------------------------------
// Item 2: ban list

#[test]
fn ban_covers_the_ipv6_prefix() {
    let b = Bans::default();
    b.ban("2001:db8:1:2::1".parse().unwrap(), 60, "trap");
    // Moving inside the same /64 does not escape the ban.
    assert!(
        b.check(&"2001:db8:1:2:ffff::9".parse().unwrap(), now_ms())
            .is_some()
    );
    assert!(
        b.check(&"2001:db8:1:3::1".parse().unwrap(), now_ms())
            .is_none()
    );
}

#[test]
fn ban_list_is_capped_oldest_expiry_first() {
    let b = Bans::default();
    let n = 210_000u32;
    for i in 0..n {
        let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
        b.ban(ip, 10_000 + i as u64, "auto");
    }
    assert!(b.len() <= 200_000, "{} bans", b.len());
    // The entries that expire first were dropped; the latest survive.
    let first = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000));
    let last = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + n - 1));
    assert!(b.check(&first, now_ms()).is_none());
    assert!(b.check(&last, now_ms()).is_some());
}

// ---------------------------------------------------------------------------------------------
// Item 3: persistence

#[test]
fn bans_survive_restart() {
    let dir = tmp_dir("bans");
    let ip: IpAddr = "198.51.100.77".parse().unwrap();
    {
        let st = crate::state::AppState::new(app_cfg(&dir), None).unwrap();
        st.bans.ban(ip, 600, "trap path");
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut found = false;
    while std::time::Instant::now() < deadline && !found {
        let st = crate::state::AppState::new(app_cfg(&dir), None).unwrap();
        found = st.bans.check(&ip, now_ms()).is_some();
        if !found {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    assert!(found, "automatic ban lost on restart");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn generated_challenge_secret_survives_restart() {
    let dir = tmp_dir("secret");
    let mut cfg = app_cfg(&dir);
    cfg.bot.challenge_all = true;
    cfg.bot.challenge_difficulty = 8;
    let ip = "203.0.113.50";
    let page = Req::browser(ip, "/").tls(CHROME_JA4);
    let cookie = {
        let st = crate::state::AppState::new(cfg.clone(), None).unwrap();
        let resp = st.bot.challenge_response(&page.view(), T0);
        let html = std::str::from_utf8(resp.body()).unwrap();
        let token = attr(html, "data-c").to_string();
        let d: u8 = attr(html, "data-d").parse().unwrap();
        let n = solve(&token, d);
        let v = Req::browser(ip, &format!("{VERIFY_PATH}?c={}&n={n}&r=%2F", enc(&token)))
            .tls(CHROME_JA4);
        let r = st.bot.handle_internal(&v.view(), T0 + 1000).unwrap();
        assert_eq!(r.status(), 302);
        let set = r.headers()["set-cookie"].to_str().unwrap().to_string();
        set.split(';').next().unwrap().to_string()
    };
    let st = crate::state::AppState::new(cfg, None).unwrap();
    let r = Req::browser(ip, "/")
        .tls(CHROME_JA4)
        .header("cookie", &cookie);
    assert_eq!(
        st.bot.check(&r.view(), T0 + 2000).action,
        None,
        "pass cookie rejected after restart"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// Item 4: CGNAT-safe defaults

#[test]
fn scanner_ignores_401_and_static_assets() {
    let g = guard(|_| {});
    let ip: IpAddr = "100.64.3.4".parse().unwrap();
    // Expired tokens on an SPA: many 401s on distinct API paths.
    for i in 0..60u64 {
        g.observe(ip, "", None, &format!("/api/item/{i}"), 401, T0 + i * 100);
    }
    let v = g.check(&Req::browser("100.64.3.4", "/").view(), T0 + 7000);
    assert!(!cats(&v).contains(&Category::Scanner), "401s counted");
    // A deploy that removed old hashed bundles: 404s on many distinct assets.
    let ip2: IpAddr = "100.64.3.5".parse().unwrap();
    for i in 0..60u64 {
        g.observe(
            ip2,
            "",
            None,
            &format!("/static/js/chunk.{i:08x}.js"),
            404,
            T0 + i * 100,
        );
    }
    let v = g.check(&Req::browser("100.64.3.5", "/").view(), T0 + 7000);
    assert!(!cats(&v).contains(&Category::Scanner), "asset 404s counted");
}

#[test]
fn cgnat_safe_ban_durations() {
    let d = BotConfig::default();
    assert_eq!(
        (d.trap_ban_secs, d.scanner_ban_secs, d.rate_ban_secs),
        (600, 600, 300)
    );
}

#[test]
fn trusted_networks_are_never_auto_banned() {
    let g = BotGuard::new(&bot_cfg(serde_json::json!({
        "trusted_networks": ["100.64.0.0/10", "2001:db8:aa::/48"]
    })));
    for ip in ["100.64.9.9", "2001:db8:aa:1::5"] {
        let v = g.check(&Req::get(ip, "/.env", &[("user-agent", "x")]).view(), T0);
        assert_eq!(v.action, Some(Action::Block), "{ip}");
        assert_eq!(v.ban_secs, None, "{ip} would be banned");
    }
    // Outside the trusted range: banned as before.
    let v = g.check(
        &Req::get("198.51.100.1", "/.env", &[("user-agent", "x")]).view(),
        T0,
    );
    assert!(v.ban_secs.is_some());
}

#[test]
fn auto_ban_master_switch() {
    let g = BotGuard::new(&bot_cfg(serde_json::json!({ "auto_ban": false })));
    let v = g.check(
        &Req::get("198.51.100.2", "/.env", &[("user-agent", "x")]).view(),
        T0,
    );
    assert_eq!((v.action, v.ban_secs), (Some(Action::Block), None));
}

// ---------------------------------------------------------------------------------------------
// Item 5: challenge hardening

fn solved_verify(g: &BotGuard, ip: &str, ja4: &str) -> (String, Req) {
    let page = Req::browser(ip, "/").tls(ja4);
    let resp = g.challenge_response(&page.view(), T0);
    let html = std::str::from_utf8(resp.body()).unwrap();
    let token = attr(html, "data-c").to_string();
    let d: u8 = attr(html, "data-d").parse().unwrap();
    let n = solve(&token, d);
    let v = Req::browser(ip, &format!("{VERIFY_PATH}?c={}&n={n}&r=%2F", enc(&token))).tls(ja4);
    (token, v)
}

#[test]
fn solved_token_is_single_use() {
    let g = guard(|c| {
        c.challenge_difficulty = 8;
        c.verify_burst = 100.0;
    });
    let (_, v) = solved_verify(&g, "203.0.113.60", CHROME_JA4);
    assert_eq!(
        g.handle_internal(&v.view(), T0 + 1000).unwrap().status(),
        302
    );
    assert_eq!(
        g.handle_internal(&v.view(), T0 + 2000).unwrap().status(),
        403,
        "replayed solution minted a second pass cookie"
    );
}

#[test]
fn difficulty_defaults_and_adapts() {
    assert_eq!(BotConfig::default().challenge_difficulty, 20);
    let d = |g: &BotGuard, r: &Req| {
        let resp = g.challenge_response(&r.view(), T0);
        attr(std::str::from_utf8(resp.body()).unwrap(), "data-d")
            .parse::<u8>()
            .unwrap()
    };
    let normal = guard(|_| {});
    assert_eq!(d(&normal, &Req::browser("203.0.113.61", "/")), 20);
    let under_attack = guard(|c| c.challenge_all = true);
    assert_eq!(d(&under_attack, &Req::browser("203.0.113.61", "/")), 22);
    // Never above the maximum, even for a suspicious client under attack.
    let r = fake_chrome("203.0.113.62", "/page");
    assert_eq!(
        under_attack.check(&r.view(), T0).action,
        Some(Action::Challenge)
    );
    assert_eq!(d(&under_attack, &r), 22);
    // A lower base leaves room for both steps: 16 + 2 (attack) + 2 (suspicion).
    let low = guard(|c| {
        c.challenge_all = true;
        c.challenge_difficulty = 16;
    });
    assert_eq!(low.check(&r.view(), T0).action, Some(Action::Challenge));
    assert_eq!(d(&low, &r), 20);
}

#[test]
fn under_attack_blocks_clients_that_cannot_run_js() {
    let g = guard(|c| c.challenge_all = true);
    let mut post = Req::browser("203.0.113.62", "/form");
    post.method = Method::POST;
    let v = g.check(&post.view(), T0);
    assert_eq!((v.action, v.status), (Some(Action::Block), Some(403)));
    let curl = Req::get(
        "203.0.113.63",
        "/page",
        &[("user-agent", "curl/8.7.1"), ("accept", "*/*")],
    );
    assert_eq!(g.check(&curl.view(), T0).action, Some(Action::Block));
    // Exempt paths still pass.
    let api = Req::get(
        "203.0.113.63",
        "/api/v1/x",
        &[("user-agent", "curl/8.7.1"), ("accept", "*/*")],
    );
    assert_eq!(g.check(&api.view(), T0).action, None);
}

#[test]
fn challenge_policy_crawler_cannot_skip_with_non_html_accept() {
    let g = guard(|c| {
        c.ai_crawlers = HashMap::from([("PerplexityBot".to_string(), Action::Challenge)]);
    });
    let pb = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)";
    let r = Req::get(
        "192.0.2.90",
        "/article",
        &[("user-agent", pb), ("accept", "*/*")],
    );
    assert_eq!(g.check(&r.view(), T0).action, Some(Action::Block));
}

#[test]
fn pass_cookie_can_bind_to_ja4() {
    let g = BotGuard::new(&bot_cfg(serde_json::json!({
        "challenge_all": true,
        "challenge_difficulty": 8,
        "pass_bind_ja4": true
    })));
    let ip = "203.0.113.64";
    let (_, v) = solved_verify(&g, ip, CHROME_JA4);
    let r = g.handle_internal(&v.view(), T0 + 1000).unwrap();
    assert_eq!(r.status(), 302);
    let cookie = r.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let same = Req::browser(ip, "/")
        .tls(CHROME_JA4)
        .header("cookie", &cookie);
    assert_eq!(g.check(&same.view(), T0 + 2000).action, None);
    // Same cookie, same UA, but a python TLS stack: the cookie was stolen.
    let other = Req::browser(ip, "/")
        .tls("t13d181000_85036bcba153_d41ae481755e")
        .header("cookie", &cookie);
    assert_eq!(
        g.check(&other.view(), T0 + 2000).action,
        Some(Action::Challenge)
    );
}

#[test]
fn worker_script_is_served_under_strict_csp() {
    let g = guard(|c| c.challenge_all = true);
    let r = g
        .handle_internal(
            &Req::browser("203.0.113.70", challenge::WORKER_PATH).view(),
            T0,
        )
        .expect("worker path is ours");
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers()["content-type"],
        "text/javascript; charset=utf-8"
    );
    assert_eq!(r.headers()["content-security-policy"], "default-src 'none'");
    assert!(
        r.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("max-age")
    );
    let js = std::str::from_utf8(r.body()).unwrap();
    assert!(
        js.contains("self.onmessage") && !js.contains("eval(") && !js.contains("importScripts")
    );
    // The challenge page allows exactly this worker and points at it.
    let page = g.challenge_response(&Req::browser("203.0.113.70", "/").view(), T0);
    let csp = page.headers()["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("worker-src 'self'") && !csp.contains("blob:") && !csp.contains("unsafe"));
    let html = std::str::from_utf8(page.body()).unwrap();
    assert_eq!(attr(html, "data-w"), challenge::WORKER_PATH);
    assert!(html.contains("<progress id=\"denali-p\""));
}

/// Writes the real challenge page (token placeholder), its CSP and the worker script for the
/// browser timing harness: `DENALI_DUMP_DIR=... cargo test --lib dump_challenge_assets -- --ignored`.
#[test]
#[ignore]
fn dump_challenge_assets() {
    let dir = std::path::PathBuf::from(std::env::var("DENALI_DUMP_DIR").unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("page.html"),
        challenge::render_page("@@TOKEN@@", 99, "/"),
    )
    .unwrap();
    std::fs::write(dir.join("csp.txt"), challenge::PageAssets::new().csp).unwrap();
    std::fs::write(dir.join("worker.js"), challenge::WORKER_JS).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Item 6: JA4 data

#[test]
fn foxio_mapping_tools_are_known() {
    // Cobalt Strike 4.9.1 over winhttp (FoxIO ja4plus-mapping.csv) claiming to be Chrome.
    let g = guard(|_| {});
    let r = Req::browser("198.51.100.80", "/").tls("t12d210800_76e208dd3e22_16bbda4055b2");
    g.check(&r.view(), T0);
    assert_eq!(g.stats()["ja4_tool_matches"], 1);
}

#[test]
fn ja4_db_file_extends_the_table() {
    let dir = tmp_dir("ja4db");
    let p = dir.join("ja4.csv");
    std::fs::write(
        &p,
        "Application,Library,Device,OS,ja4,ja4s,ja4h,ja4x,ja4t,ja4tscan,Notes\nAcme Scraper,,,,t13d1111h2_aaaaaaaaaaaa_bbbbbbbbbbbb,,,,,,\n",
    )
    .unwrap();
    let g = BotGuard::new(&bot_cfg(serde_json::json!({ "ja4_db": p })));
    let r = Req::browser("198.51.100.81", "/").tls("t13d1111h2_aaaaaaaaaaaa_bbbbbbbbbbbb");
    let v = g.check(&r.view(), T0);
    assert!(
        v.findings
            .iter()
            .any(|f| f.message.contains("TLS stack: Acme Scraper")),
        "{:?}",
        v.findings
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// Item 7: Signature-Agent

#[test]
fn unverified_signature_agent_gets_no_identity_policy() {
    // An operator allows the verified ChatGPT agent. A scraper that only copies the header
    // must not inherit that allowance (draft-ietf-webbotauth-httpsig-protocol-01, 4.1).
    let g = guard(|c| {
        c.ai_crawlers = HashMap::from([("ChatGPT Agent".to_string(), Action::Allow)]);
    });
    let r =
        fake_chrome("198.51.100.90", "/page").header("signature-agent", "\"https://chatgpt.com\"");
    let v = g.check(&r.view(), T0);
    assert_eq!(v.action, Some(Action::Challenge), "{:?}", v.findings);
}

/// A signature that verifies against the configured agent's key directory allows the agent by
/// identity, whatever its User-Agent and TLS stack look like. Vector: draft-ietf-webbotauth-
/// httpsig-protocol-01 Appendix E.2.1 (RFC 9421 test key, allowed only in tests).
#[test]
fn verified_agent_is_allowed_by_identity() {
    let g = guard(|c| {
        c.verified_agents =
            HashMap::from([("https://signature-agent.test/".to_string(), Action::Allow)]);
    });
    let jwks = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}]}"#;
    let signed = |ip: &str| {
        fake_chrome(ip, "/page")
            .header("host", "example.com")
            .header("signature-agent", r#"sig2="https://signature-agent.test""#)
            .header("signature-input", r#"sig2=("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth""#)
            .header("signature", "sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:")
    };
    // Keys not fetched yet (no runtime here): unverified, judged like any other client.
    let v = g.check(&signed("198.51.100.91").view(), T0);
    assert_eq!(v.action, Some(Action::Challenge));
    assert_eq!(g.stats()["web_bot_auth"]["unverified"], 1);
    // Keys cached: verified, allowed by identity.
    g.keys().insert_for_test(
        "https://signature-agent.test",
        webbotauth::parse_jwks(jwks.as_bytes(), true).unwrap(),
    );
    let v = g.check(&signed("198.51.100.92").view(), T0);
    assert_eq!(v.action, None, "{:?}", v.findings);
    assert!(v.findings.is_empty(), "{:?}", v.findings);
    assert_eq!(g.stats()["web_bot_auth"]["verified"], 1);
    assert_eq!(g.stats()["ai_crawlers"]["https://signature-agent.test"], 1);
    // The same headers over plain HTTP are not trusted (draft section 6.1).
    let mut plain = signed("198.51.100.93");
    plain.tls = None;
    let v = g.check(&plain.view(), T0);
    assert!(cats(&v).contains(&Category::Bot), "{:?}", v.findings);
    assert_eq!(g.stats()["web_bot_auth"]["verified"], 1);
    // A tampered signature is not.
    let forged = signed("198.51.100.94").header(
        "signature",
        "sig2=:CGolAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:",
    );
    assert_eq!(g.check(&forged.view(), T0).action, Some(Action::Challenge));
}

// ---------------------------------------------------------------------------------------------
// Item 1: benchmark (run with --release --ignored --nocapture)

/// p50/p99/p99.9/max latency of `check()` while 1M distinct client addresses arrive.
#[test]
#[ignore]
fn bench_check_under_1m_distinct_ips() {
    let g = guard(|c| c.max_tracked_ips = 100_000);
    let n = 1_000_000u32;
    let mut lat = Vec::with_capacity(n as usize);
    let reqs: Vec<Req> = (0..1000u32)
        .map(|i| Req::browser(&std::net::Ipv4Addr::from(0x0b00_0000 + i).to_string(), "/x"))
        .collect();
    let t_all = std::time::Instant::now();
    for i in 0..n {
        let mut r = Req::browser("192.0.2.1", "/x");
        r.ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
        // 1M clients over 100 s of simulated time (10k new clients per second).
        let now = T0 + (i as u64) / 10;
        let t = std::time::Instant::now();
        std::hint::black_box(g.check(&r.view(), now));
        lat.push(t.elapsed().as_nanos() as u64);
        if i % 1000 == 0 {
            std::hint::black_box(g.check(&reqs[(i / 1000 % 1000) as usize].view(), now));
        }
    }
    let total = t_all.elapsed();
    let over = |ns: u64| lat.iter().filter(|&&l| l > ns).count();
    let (o100us, o1ms) = (over(100_000), over(1_000_000));
    lat.sort_unstable();
    let p = |q: f64| lat[((lat.len() as f64 * q) as usize).min(lat.len() - 1)];
    println!(
        "check() x {n} distinct IPs (cap 100k): p50 {} ns, p99 {} ns, p99.9 {} ns, p99.99 {} ns, max {} ns, calls >100us {o100us}, >1ms {o1ms}, total {:.2?}",
        p(0.5),
        p(0.99),
        p(0.999),
        p(0.9999),
        lat[lat.len() - 1],
        total
    );
    println!("stats: {}", g.stats());
}
