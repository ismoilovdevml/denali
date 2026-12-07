//! User-agent tables: AI crawlers/agents, HTTP libraries, headless browsers, attack tools,
//! declared crawlers; plus JA4 cipher-hash families. One Aho-Corasick pass classifies a UA.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};

/// Known AI crawler / AI agent user-agent tokens.
///
/// Source: the ai-robots-txt project, `robots.json` at
/// github.com/ai-robots-txt/ai.robots.txt commit 4e3d7fe6 (2026-12-07), plus `Novellum`.
/// Left out on purpose because they are ordinary words that would match unrelated user
/// agents: Code, Codex, Cursor, Devin, Dot, Instinct, LCC, Muse, nbot, OpenAI, Operator,
/// Spider, Trae, UseAI, YaK. `Scrapy` is handled as an HTTP library instead.
/// Robots.txt-only tokens (Google-Extended, Applebot-Extended) are harmless and kept.
pub const AI_AGENTS: &[&str] = &[
    "AddSearchBot",
    "AgentDataBot",
    "AgentTimes",
    "AGI Agent",
    "AI2Bot",
    "AI2Bot-DeepResearchEval",
    "Ai2Bot-Dolma",
    "aiHitBot",
    "AIWebIndex",
    "amazon-kendra",
    "amazon-QBusiness",
    "Amazonbot",
    "AmazonBuyForMe",
    "Amzn-SearchBot",
    "Amzn-User",
    "Andibot",
    "Anomura",
    "anthropic-ai",
    "ApifyBot",
    "ApifyWebsiteContentCrawler",
    "Applebot",
    "Applebot-Extended",
    "Aranet-SearchBot",
    "atlassian-bot",
    "Awario",
    "AzureAI-SearchBot",
    "bedrockbot",
    "bigsur.ai",
    "BixelBot",
    "Bravebot",
    "Brightbot",
    "BuddyBot",
    "Bytespider",
    "CartAI Agentic Commerce",
    "CCBot",
    "Channel3Bot",
    "ChatGLM-Spider",
    "ChatGPT Agent",
    "ChatGPT-User",
    "Claude-Agent",
    "Claude-Code",
    "Claude-SearchBot",
    "Claude-User",
    "Claude-Web",
    "ClaudeBot",
    "CledaraBot",
    "Cloudflare-AutoRAG",
    "CloudflareBrowserRenderingCrawler",
    "CloudVertexBot",
    "cohere-ai",
    "cohere-training-data-crawler",
    "Cotoyogi",
    "CragCrawler",
    "Crawl4AI",
    "Crawlspace",
    "Datenbank Crawler",
    "DeepSeekBot",
    "Diffbot",
    "Diffbot-User",
    "DoubaoBot",
    "DuckAssistBot",
    "Echobot Bot",
    "EchoboxBot",
    "ElevenlabsBot",
    "ElevenlabsCrawler",
    "ERNIEBot",
    "ExaBot",
    "ExaSearchBot",
    "ExaUser",
    "FacebookBot",
    "facebookexternalhit",
    "Factset_spyderbot",
    "FirecrawlAgent",
    "FreeSerpAIBot",
    "FriendlyCrawler",
    "GeistHaus-PageFetcher",
    "Gemini-Deep-Research",
    "GeneralRetrievalBot",
    "Google-Agent",
    "Google-CloudVertexBot",
    "Google-Extended",
    "Google-Firebase",
    "Google-Gemini-CLI",
    "Google-GeminiNotebook",
    "Google-NotebookLM",
    "GoogleAgent-Mariner",
    "GoogleAgent-URLContext",
    "GoogleOther",
    "GoogleOther-Image",
    "GoogleOther-Video",
    "GPTBot",
    "Grok Bot",
    "GrokAppAndroid",
    "GrokBot",
    "Haiku-SearchBot",
    "HarkBot",
    "HatchFeed",
    "HenkBot",
    "Hunyuan",
    "iAskBot",
    "iaskspider",
    "ICC-Crawler",
    "ImagesiftBot",
    "imageSpider",
    "img2dataset",
    "ISSCyberRiskCrawler",
    "kagi-fetcher",
    "Kangaroo Bot",
    "KeenableBot",
    "Kimi-Agent",
    "Kimi-SearchBot",
    "Kimi-User",
    "KimiBot",
    "KlaviyoAIBot",
    "KunatoCrawler",
    "laion-huggingface-processor",
    "LAIONDownloader",
    "Lightpanda",
    "Liner-User",
    "LinerBot",
    "Linguee Bot",
    "LinkupBot",
    "Manus-User",
    "meta-externalagent",
    "meta-externalfetcher",
    "meta-webindexer",
    "MiniMaxAgent",
    "MistralAI-Index",
    "MistralAI-Training",
    "MistralAI-User",
    "MoonshotBot",
    "Mozilla-Tabstack",
    "MyCentralAIScraperBot",
    "NagetBot",
    "netEstate Imprint Crawler",
    "newsai",
    "NotebookLM",
    "NovaAct",
    "Novellum",
    "OAI-AdsBot",
    "OAI-SearchBot",
    "omgili",
    "omgilibot",
    "opencode",
    "PanguBot",
    "Panscient",
    "panscient.com",
    "Payhawk Invoice Fetching Agent",
    "Perplexity-User",
    "PerplexityBot",
    "PetalBot",
    "PhindBot",
    "Poggio-Citations",
    "Poseidon Research Crawler",
    "qodercli",
    "QualifiedBot",
    "Querit-SearchBot",
    "QueritBot",
    "QuillBot",
    "quillbot.com",
    "QwenBot",
    "Reflectionbot",
    "SBIntuitionsBot",
    "ScryBot",
    "SemrushBot-OCOB",
    "SemrushBot-SWA",
    "Shap-User",
    "ShapBot",
    "Sidetrade indexer bot",
    "Sofya-User",
    "SofyaBot",
    "TavilyBot",
    "Terra Cotta",
    "TerraCotta",
    "Thinkbot",
    "TikTokSpider",
    "Timpibot",
    "TongyiBot",
    "TwinAgent",
    "VelenPublicWebCrawler",
    "WARDBot",
    "Webzio-Extended",
    "wpbot",
    "WRTNBot",
    "xAI-Grok",
    "YandexAdditional",
    "YandexAdditionalBot",
    "YiBot",
    "YiyanBot",
    "YouBot",
    "ZanistaBot",
];

/// Generic HTTP client libraries and CLIs (honest, often legitimate API clients).
const LIBRARIES: &[&str] = &[
    "curl/",
    "Wget/",
    "python-requests",
    "python-urllib",
    "Python-urllib",
    "python-httpx",
    "httpx/",
    "aiohttp",
    "Go-http-client",
    "node-fetch",
    "undici",
    "axios/",
    "okhttp",
    "Java/",
    "Apache-HttpClient",
    "libwww-perl",
    "LWP::Simple",
    "WWW-Mechanize",
    "Scrapy",
    "GuzzleHttp",
    "Ruby",
    "Faraday",
    "http.rb",
    "RestSharp",
    "reqwest",
    "hyper/",
    "PostmanRuntime",
    "insomnia",
    "HTTPie",
    "PowerShell",
    "WinHttp",
    "Dart/",
    "colly",
    "got (https://github.com/sindresorhus/got)",
    "Deno/",
    "Bun/",
    "php/",
    "PHP/",
];

/// Headless / automation browser markers.
const HEADLESS: &[&str] = &[
    "HeadlessChrome",
    "PhantomJS",
    "Puppeteer",
    "Playwright",
    "Selenium",
    "WebDriver",
    "SlimerJS",
    "HtmlUnit",
    "Nightmare",
    "headless",
];

/// Self-declared attack / scanning tools.
const SCANNER_TOOLS: &[&str] = &[
    "sqlmap",
    "Nikto",
    "Nuclei",
    "masscan",
    "zgrab",
    "Nmap Scripting Engine",
    "WPScan",
    "gobuster",
    "DirBuster",
    "Fuzz Faster U Fool",
    "feroxbuster",
    "Acunetix",
    "Netsparker",
    "OpenVAS",
    "WhatWeb",
    "jaeles",
    "Arachni",
    "w3af",
    "commix",
    "dirsearch",
    "Hydra",
    "XSStrike",
    "CensysInspect",
    "Expanse",
    "l9explore",
    "l9tcpid",
    "Keydrop",
];

/// Generic "I am a crawler" markers (search engines and other honest bots). These switch off the
/// browser-consistency heuristics because the client does not claim to be a browser.
const DECLARED: &[&str] = &[
    "bot",
    "crawler",
    "spider",
    "+http",
    "Googlebot",
    "bingbot",
    "Slurp",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ai,
    Library,
    Headless,
    ScannerTool,
    Declared,
}

/// One compiled UA classifier (rebuilt on reconfigure).
pub struct UaMatcher {
    ac: AhoCorasick,
    kinds: Vec<Kind>,
    names: Vec<String>,
}

/// What a single pass over the UA found.
#[derive(Debug, Default)]
pub struct UaClass<'m> {
    pub ai: Option<&'m str>,
    pub library: Option<&'m str>,
    pub headless: Option<&'m str>,
    pub scanner: Option<&'m str>,
    pub declared: bool,
}

impl UaMatcher {
    pub fn new(ai_extra: &[String]) -> Self {
        let mut pats: Vec<String> = Vec::new();
        let mut kinds = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut add = |p: &str, k: Kind, pats: &mut Vec<String>, kinds: &mut Vec<Kind>| {
            let p = p.trim();
            if !p.is_empty() && seen.insert(p.to_ascii_lowercase()) {
                pats.push(p.to_string());
                kinds.push(k);
            }
        };
        for p in AI_AGENTS
            .iter()
            .copied()
            .chain(ai_extra.iter().map(|s| s.as_str()))
        {
            add(p, Kind::Ai, &mut pats, &mut kinds);
        }
        for p in SCANNER_TOOLS {
            add(p, Kind::ScannerTool, &mut pats, &mut kinds);
        }
        for p in HEADLESS {
            add(p, Kind::Headless, &mut pats, &mut kinds);
        }
        for p in LIBRARIES {
            add(p, Kind::Library, &mut pats, &mut kinds);
        }
        for p in DECLARED {
            add(p, Kind::Declared, &mut pats, &mut kinds);
        }
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostLongest)
            .build(&pats)
            .expect("static UA patterns compile");
        Self {
            ac,
            kinds,
            names: pats,
        }
    }

    pub fn classify<'m>(&'m self, ua: &str) -> UaClass<'m> {
        let mut c = UaClass::default();
        let b = ua.as_bytes();
        for m in self.ac.find_iter(ua) {
            let i = m.pattern().as_usize();
            let name = self.names[i].as_str();
            match self.kinds[i] {
                Kind::Ai => {
                    // Token boundary on both sides so "Dot" never matches "Dotnet" and
                    // "GPTBot" never matches inside a longer unrelated word.
                    let before_ok = m.start() == 0 || !b[m.start() - 1].is_ascii_alphanumeric();
                    let after_ok = m.end() == b.len() || !b[m.end()].is_ascii_alphanumeric();
                    if before_ok && after_ok && c.ai.is_none() {
                        c.ai = Some(name);
                    }
                    c.declared = true;
                }
                Kind::Library => {
                    c.library.get_or_insert(name);
                }
                Kind::Headless => {
                    c.headless.get_or_insert(name);
                }
                Kind::ScannerTool => {
                    c.scanner.get_or_insert(name);
                }
                Kind::Declared => c.declared = true,
            }
        }
        c
    }
}

/// Browser engine family a UA claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Chromium,
    Firefox,
    Safari,
}

/// (family, major version) when the UA claims to be a mainstream browser.
pub fn browser_claim(ua: &str) -> Option<(Family, u32)> {
    if !ua.starts_with("Mozilla/5.0 ") {
        return None;
    }
    // iOS browsers all run WebKit and use its TLS stack.
    if ua.contains("CriOS/") || ua.contains("FxiOS/") || ua.contains("EdgiOS/") {
        return Some((Family::Safari, version_after(ua, "Version/").unwrap_or(17)));
    }
    if let Some(v) = version_after(ua, "Firefox/") {
        return Some((Family::Firefox, v));
    }
    if let Some(v) = version_after(ua, "Chrome/") {
        return Some((Family::Chromium, v));
    }
    if ua.contains("Safari/") && ua.contains("AppleWebKit/") {
        return Some((Family::Safari, version_after(ua, "Version/").unwrap_or(0)));
    }
    None
}

fn version_after(ua: &str, key: &str) -> Option<u32> {
    let i = ua.find(key)? + key.len();
    let digits: &str = &ua[i..];
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    digits[..end].parse().ok()
}

/// JA4_b (cipher hash) values of mainstream browser TLS stacks.
/// Source: FoxIO `ja4plus-mapping.csv` (github.com/FoxIO-LLC/ja4, main, fetched 2026-12-07)
/// and the FoxIO reference captures used in the JA4 tests.
pub const BROWSER_CIPHER_HASHES: &[(&str, Family)] = &[
    ("8daaf6152771", Family::Chromium),
    ("5b57614c22b0", Family::Firefox),
    ("a09f3c656075", Family::Safari),
];

/// JA4_b values of non-browser TLS clients (HTTP libraries and CLIs). A browser user agent
/// arriving with one of these is lying about what it is.
/// Sources: FoxIO `ja4plus-mapping.csv` (Python, Go rows) and ClientHellos captured on
/// 2026-12-07 from local tools (curl 8.7.1/LibreSSL 3.3.6, curl 8.23.0/OpenSSL 4.1.1,
/// Python 3.15 urllib/OpenSSL 4.1.1, Go 1.27 net/http, Node 26, GNU Wget 1.25/OpenSSL).
pub const TOOL_CIPHER_HASHES: &[(&str, &str)] = &[
    ("85036bcba153", "python"),
    ("c7886603b240", "python"),
    ("ab0a1bf427ad", "python"),
    ("9dc949149365", "go"),
    ("cbb2034c60b8", "go"),
    ("e33ad33b3d25", "go"),
    ("8cdfa2d4673b", "go"),
    ("f57a46bbacb6", "go"),
    ("0d8feac7bc37", "curl"),
    ("1d37bd780c83", "curl"),
    ("b262b3658495", "node"),
    ("13e0e9e1c501", "wget"),
];

/// Split a JA4 into (a, b, c) sections.
pub fn ja4_parts(ja4: &str) -> Option<(&str, &str, &str)> {
    let mut it = ja4.splitn(3, '_');
    let a = it.next()?;
    let b = it.next()?;
    let c = it.next()?;
    (a.len() == 10 && b.len() == 12 && c.len() == 12).then_some((a, b, c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_names_with_boundaries() {
        let m = UaMatcher::new(&[]);
        let cases = [
            (
                "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
                "GPTBot",
            ),
            (
                "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
                "ClaudeBot",
            ),
            ("Claude-User/1.0", "Claude-User"),
            (
                "Mozilla/5.0 (compatible; Claude-SearchBot/1.0)",
                "Claude-SearchBot",
            ),
            (
                "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
                "meta-externalagent",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
                "Applebot",
            ),
            ("CCBot/2.0 (https://commoncrawl.org/faq/)", "CCBot"),
            (
                "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
                "Bytespider",
            ),
            (
                "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
                "PerplexityBot",
            ),
        ];
        for (ua, want) in cases {
            assert_eq!(m.classify(ua).ai, Some(want), "{ua}");
        }
        // Not AI: browsers, plain words, embedded tokens.
        for ua in [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "MyGPTBotanist/1.0",
            "curl/8.7.1",
        ] {
            assert_eq!(m.classify(ua).ai, None, "{ua}");
        }
        let m2 = UaMatcher::new(&["AcmeAI".into()]);
        assert_eq!(m2.classify("AcmeAI/2").ai, Some("AcmeAI"));
    }

    #[test]
    fn libraries_and_tools() {
        let m = UaMatcher::new(&[]);
        assert_eq!(m.classify("curl/8.7.1").library, Some("curl/"));
        assert_eq!(
            m.classify("python-requests/2.32.3").library,
            Some("python-requests")
        );
        assert_eq!(
            m.classify("Go-http-client/2.0").library,
            Some("Go-http-client")
        );
        assert!(m.classify("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36").headless.is_some());
        assert_eq!(
            m.classify("sqlmap/1.8#stable (https://sqlmap.org)").scanner,
            Some("sqlmap")
        );
        assert!(
            m.classify("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
                .declared
        );
    }

    #[test]
    fn families() {
        assert_eq!(
            browser_claim(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"
            ),
            Some((Family::Chromium, 131))
        );
        assert_eq!(
            browser_claim(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
            ),
            Some((Family::Firefox, 133))
        );
        assert_eq!(
            browser_claim(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
            ),
            Some((Family::Safari, 18))
        );
        assert_eq!(
            browser_claim("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/126.0.6478.54 Mobile/15E148 Safari/604.1").map(|x| x.0),
            Some(Family::Safari)
        );
        assert_eq!(browser_claim("curl/8.0"), None);
        assert_eq!(
            ja4_parts("t13d1516h2_8daaf6152771_e5627efa2ab1"),
            Some(("t13d1516h2", "8daaf6152771", "e5627efa2ab1"))
        );
        assert_eq!(ja4_parts("junk"), None);
    }
}
