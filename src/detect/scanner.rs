//! Security scanners: User-Agent signatures, scanner-specific headers, and out-of-band
//! interaction domains (Burp Collaborator, interactsh, ...) in any value.

use super::Hit;
use super::rules::Rule;
use aho_corasick::{AhoCorasick, MatchKind};

const UA_TOKENS: &[&str] = &[
    "sqlmap",
    "nikto",
    "nuclei",
    "acunetix",
    "wpscan",
    "masscan",
    "zgrab",
    "fuzz faster u fool",
    "ffuf",
    "gobuster",
    "dirbuster",
    "nmap scripting engine",
    "nmap",
    "openvas",
    "nessus",
    "jaeles",
    "xray",
    "arachni",
    "w3af",
    "netsparker",
    "appscan",
    "commix",
    "wfuzz",
    "dirb",
    "hydra",
    "whatweb",
    "skipfish",
    "joomscan",
    "havij",
    "zmeu",
    "morfeus",
    "fimap",
    "bsqlbf",
    "webinspect",
    "qualys was",
    "interactsh",
    "feroxbuster",
    "dalfox",
    "katana",
    "vega/",
    ".nasl",
];

const OAST: &[&str] = &[
    "burpcollaborator.net",
    "oastify.com",
    "interact.sh",
    "interactsh.com",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
    "dnslog.cn",
    "ceye.io",
    "bxss.me",
    "xss.ht",
    "canarytokens.com",
    "requestrepo.com",
    "dnslog.link",
    "eyes.sh",
];

pub const SCANNER_HEADERS: &[&str] = &[
    "x-scanner",
    "acunetix-aspect",
    "acunetix-aspect-password",
    "acunetix-aspect-queries",
    "x-wipp",
    "x-request-memo",
    "x-requestmanager-memo",
    "x-scan-memo",
    "x-nuclei",
    "x-sqlmap",
];

pub struct Scanner {
    ua: AhoCorasick,
    oast: AhoCorasick,
}

impl Scanner {
    pub fn new() -> Self {
        Scanner {
            ua: AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(UA_TOKENS)
                .unwrap(),
            oast: AhoCorasick::builder().build(OAST).unwrap(),
        }
    }

    pub fn user_agent(&self, lower: &str, out: &mut Vec<Hit>) {
        let b = lower.as_bytes();
        for m in self.ua.find_iter(lower) {
            let before_ok = m.start() == 0
                || !b[m.start()].is_ascii_alphanumeric()
                || !b[m.start() - 1].is_ascii_alphanumeric();
            // Long, distinctive tokens may be glued to a suffix ("OpenVASVT").
            let after_ok =
                m.end() - m.start() >= 6 || m.end() >= b.len() || !b[m.end()].is_ascii_alphabetic();
            if before_ok && after_ok {
                out.push(Hit {
                    rule: Rule::ScanUserAgent,
                    start: m.start(),
                    end: m.end(),
                });
                return;
            }
        }
    }

    pub fn oast(&self, lower: &str, out: &mut Vec<Hit>) {
        if let Some(m) = self.oast.find(lower) {
            out.push(Hit {
                rule: Rule::ScanOast,
                start: m.start(),
                end: m.end(),
            });
        }
    }
}
