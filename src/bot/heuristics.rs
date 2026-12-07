//! Automation / agent heuristics: a small additive suspicion score from the User-Agent,
//! header consistency with the browser the UA claims, and the JA4 TLS fingerprint.
//!
//! Points are deliberately small per signal so an honest API client (curl, python-requests)
//! only reaches notice level; a script that pretends to be Chrome but lacks the headers and
//! TLS stack of Chrome accumulates enough to be challenged.

use super::agents::{
    BROWSER_CIPHER_HASHES, Family, TOOL_CIPHER_HASHES, UaClass, browser_claim, ja4_parts,
};
use crate::core::ReqView;
use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct Suspicion {
    pub points: u32,
    pub reasons: Vec<&'static str>,
    /// Name of the non-browser TLS stack, when the JA4 identified one.
    pub tls_tool: Option<String>,
}

impl Suspicion {
    fn add(&mut self, p: u32, why: &'static str) {
        self.points += p;
        self.reasons.push(why);
    }
}

/// True when the request reached us over HTTPS (directly, or via a TLS-terminating hop that says so).
pub fn secure_context(req: &ReqView) -> bool {
    req.tls.is_some()
        || req
            .header("x-forwarded-proto")
            .is_some_and(|p| p.eq_ignore_ascii_case("https"))
}

/// Look up a JA4 in the user's table (full JA4 or JA4_b), then the built-in tool table.
fn tls_tool(ja4: &str, extra: &HashMap<String, String>) -> Option<String> {
    if let Some(n) = extra.get(ja4) {
        return Some(n.clone());
    }
    let (_, b, _) = ja4_parts(ja4)?;
    if let Some(n) = extra.get(b) {
        return Some(n.clone());
    }
    TOOL_CIPHER_HASHES
        .iter()
        .find(|(h, _)| *h == b)
        .map(|(_, n)| (*n).to_string())
}

pub fn score(
    req: &ReqView,
    ua: &str,
    class: &UaClass,
    ja4_extra: &HashMap<String, String>,
) -> Suspicion {
    let mut s = Suspicion::default();
    if ua.trim().is_empty() {
        s.add(3, "empty user-agent");
        return s;
    }
    if class.headless.is_some()
        || req
            .header("sec-ch-ua")
            .is_some_and(|v| v.contains("HeadlessChrome"))
        || req
            .headers
            .contains_key("x-devtools-emulate-network-conditions-client-id")
    {
        // Headless browsers are how most AI agents and scrapers browse; enough to challenge HTML navigations.
        s.add(6, "headless / automation browser");
    }
    let ja4 = req.ja4();
    let claim = if class.declared {
        None
    } else {
        browser_claim(ua)
    };
    let Some((family, ver)) = claim else {
        if class.library.is_some() {
            s.add(2, "HTTP library user-agent");
        }
        return s;
    };

    // The UA claims a mainstream browser: check what every such browser always sends.
    let h = |n: &str| req.headers.contains_key(n);
    if !h("accept") {
        s.add(2, "browser UA without Accept");
    }
    if !h("accept-language") {
        s.add(2, "browser UA without Accept-Language");
    }
    if !h("accept-encoding") {
        s.add(1, "browser UA without Accept-Encoding");
    }
    let secure = secure_context(req);
    match family {
        Family::Chromium => {
            // Fetch metadata since Chrome 76, UA client hints since Chrome 89, secure contexts only.
            if secure && ver >= 90 {
                if !h("sec-fetch-mode") {
                    s.add(2, "Chromium UA without Sec-Fetch-*");
                }
                if !h("sec-ch-ua") {
                    s.add(1, "Chromium UA without Sec-CH-UA");
                }
            }
        }
        Family::Firefox => {
            if secure && ver >= 90 && !h("sec-fetch-mode") {
                s.add(1, "Firefox UA without Sec-Fetch-*");
            }
            if h("sec-ch-ua") {
                s.add(2, "Firefox UA with Chromium client hints");
            }
        }
        Family::Safari => {
            if h("sec-ch-ua") {
                s.add(2, "Safari UA with Chromium client hints");
            }
        }
    }

    // TLS fingerprint vs the claimed browser.
    if let Some(ja4) = ja4 {
        if let Some(tool) = tls_tool(ja4, ja4_extra) {
            s.add(4, "browser UA over a non-browser TLS stack (JA4)");
            s.tls_tool = Some(tool);
        } else if let Some((a, b, _)) = ja4_parts(ja4) {
            if let Some((_, fam)) = BROWSER_CIPHER_HASHES.iter().find(|(h, _)| *h == b)
                && *fam != family
            {
                s.add(3, "JA4 belongs to a different browser family");
            }
            let alpn = &a[8..10];
            let websocket = req
                .header("upgrade")
                .is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
            if alpn == "00" {
                s.add(2, "browser UA without ALPN");
            } else if alpn != "h2" && !websocket {
                s.add(1, "browser UA did not offer h2 first");
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bot::agents::UaMatcher;
    use crate::core::TlsInfo;
    use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};

    const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    const FIREFOX_UA: &str =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0";
    const SAFARI_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15";

    pub(crate) fn headers(list: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in list {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    /// Real navigation header sets (as sent by the browsers on a top-level HTTPS navigation).
    pub(crate) fn chrome_headers() -> HeaderMap {
        headers(&[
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
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
            ),
            ("sec-fetch-site", "none"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-user", "?1"),
            ("sec-fetch-dest", "document"),
            ("accept-encoding", "gzip, deflate, br, zstd"),
            ("accept-language", "en-US,en;q=0.9"),
            ("priority", "u=0, i"),
        ])
    }
    fn firefox_headers() -> HeaderMap {
        headers(&[
            ("host", "example.com"),
            ("user-agent", FIREFOX_UA),
            (
                "accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            ),
            ("accept-language", "en-US,en;q=0.5"),
            ("accept-encoding", "gzip, deflate, br, zstd"),
            ("upgrade-insecure-requests", "1"),
            ("sec-fetch-dest", "document"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("sec-fetch-user", "?1"),
            ("priority", "u=0, i"),
            ("te", "trailers"),
        ])
    }
    fn safari_headers() -> HeaderMap {
        headers(&[
            ("host", "example.com"),
            ("sec-fetch-dest", "document"),
            ("user-agent", SAFARI_UA),
            (
                "accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            ),
            ("sec-fetch-site", "none"),
            ("sec-fetch-mode", "navigate"),
            ("accept-language", "en-GB,en;q=0.9"),
            ("priority", "u=0, i"),
            ("accept-encoding", "gzip, deflate, br"),
        ])
    }

    fn run(h: &HeaderMap, tls: Option<&TlsInfo>) -> Suspicion {
        let m = UaMatcher::new(&[]);
        let uri: Uri = "/".parse().unwrap();
        let req = ReqView {
            client_ip: "192.0.2.1".parse().unwrap(),
            method: &Method::GET,
            uri: &uri,
            path: "/",
            query: "",
            headers: h,
            body: b"",
            body_truncated: false,
            tls,
        };
        let ua = req.user_agent();
        score(&req, ua, &m.classify(ua), &HashMap::new())
    }

    fn tls(ja4: &str) -> TlsInfo {
        TlsInfo {
            ja4: Some(ja4.into()),
            sni: Some("example.com".into()),
            alpn: Some("h2".into()),
        }
    }

    #[test]
    fn real_browsers_score_zero() {
        // JA4 values from the FoxIO mapping/reference captures for each family.
        let c = tls("t13d1516h2_8daaf6152771_02713d6af862");
        let f = tls("t13d1715h2_5b57614c22b0_7121afd63204");
        let s = tls("t13d2014h2_a09f3c656075_14788d8d241b");
        for (h, t) in [
            (chrome_headers(), &c),
            (firefox_headers(), &f),
            (safari_headers(), &s),
        ] {
            let r = run(&h, Some(t));
            assert_eq!(r.points, 0, "{:?} {:?}", r.reasons, h.get("user-agent"));
            // Also over plain HTTP without TLS info.
            assert_eq!(run(&h, None).points, 0);
        }
    }

    #[test]
    fn curl_and_libraries_are_low() {
        let h = headers(&[("user-agent", "curl/8.7.1"), ("accept", "*/*")]);
        let r = run(&h, Some(&tls("t13d4907h2_0d8feac7bc37_7395dae3b2f3")));
        assert_eq!(r.points, 2, "{:?}", r.reasons);
        let h = headers(&[("user-agent", "python-requests/2.32.3"), ("accept", "*/*")]);
        assert_eq!(run(&h, None).points, 2);
        let h = headers(&[]);
        assert_eq!(run(&h, None).points, 3);
    }

    #[test]
    fn spoofed_chrome_is_high() {
        // A script that copied Chrome's UA but nothing else, over python's TLS stack.
        let h = headers(&[
            ("user-agent", CHROME_UA),
            ("accept", "*/*"),
            ("accept-encoding", "gzip, deflate"),
        ]);
        let r = run(&h, Some(&tls("t13d171100_ab0a1bf427ad_e44827223d20")));
        // no Accept-Language 2 + no Sec-Fetch 2 + no Sec-CH-UA 1 + tool TLS 4 + no ALPN 0 (tool branch)
        assert_eq!(r.points, 9, "{:?}", r.reasons);
        assert_eq!(r.tls_tool.as_deref(), Some("python"));
        // Chrome UA over Firefox's TLS stack with full headers: family mismatch.
        let r = run(
            &chrome_headers(),
            Some(&tls("t13d1715h2_5b57614c22b0_7121afd63204")),
        );
        assert_eq!(r.points, 3, "{:?}", r.reasons);
        // Firefox UA that sends Chromium client hints.
        let mut h = firefox_headers();
        h.insert(
            "sec-ch-ua",
            HeaderValue::from_static("\"Chromium\";v=\"131\""),
        );
        assert_eq!(run(&h, None).points, 2);
        // Chrome UA over TLS with no ALPN.
        let r = run(
            &chrome_headers(),
            Some(&tls("t13d151600_8daaf6152771_02713d6af862")),
        );
        assert_eq!(r.points, 2, "{:?}", r.reasons);
    }

    #[test]
    fn headless_marker() {
        let mut h = chrome_headers();
        h.insert(
            "user-agent",
            HeaderValue::from_static("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36"),
        );
        let r = run(&h, None);
        assert_eq!(r.points, 6, "{:?}", r.reasons);
    }

    #[test]
    fn declared_crawlers_are_not_browser_claims() {
        let h = headers(&[(
            "user-agent",
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; +http://www.google.com/bot.html) Chrome/131.0.6778.204 Safari/537.36",
        )]);
        assert_eq!(
            run(&h, Some(&tls("t13d1516h2_8daaf6152771_02713d6af862"))).points,
            0
        );
    }
}
