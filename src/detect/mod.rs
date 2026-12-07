//! Attack detection engine (SQLi, XSS, RCE, LFI, SSRF, SSTI, JNDI, XXE, NoSQLi, protocol
//! anomalies, scanners, prompt injection).
//!
//! Pipeline per request: extract values (`extract`) -> normalize each (`normalize`) -> cheap
//! prefilter (byte classes + Aho-Corasick) picks which analyzers may fire -> analyzers emit `Hit`s
//! -> rule gating (paranoia, disabled_rules) -> one finding per (value, category), strongest wins.

mod extract;
mod lfi;
mod misc;
mod normalize;
mod prompt;
mod protocol;
mod rce;
pub mod rules;
mod scanner;
mod sqli;
mod ssrf;
mod xss;

use crate::core::{Category, Finding, Location, ReqView};
use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use extract::{Item, Kind, Source};
use rules::Rule;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct DetectConfig {
    pub enabled: bool,
    /// 1 (fewest false positives) .. 4 (most aggressive).
    pub paranoia: u8,
    /// Rule ids to switch off.
    pub disabled_rules: Vec<String>,
    /// Path prefixes that front an LLM; prompt-injection checks run only there.
    pub llm_paths: Vec<String>,
    /// Upper bound on findings returned per request.
    pub max_findings: usize,
}

impl Default for DetectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            paranoia: 1,
            disabled_rules: vec![],
            llm_paths: vec![],
            max_findings: 32,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RuleInfo {
    pub id: String,
    pub category: Category,
    pub score: u32,
    pub paranoia: u8,
    pub description: String,
    /// False when switched off by `disabled_rules` or above the configured paranoia level.
    pub enabled: bool,
}

/// A raw analyzer match: byte offsets into the value's lowercase (== normalized) text.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Hit {
    pub rule: Rule,
    pub start: usize,
    pub end: usize,
}

// Analyzer bits chosen by the prefilter.
const SQLI: u16 = 1 << 0;
const XSS: u16 = 1 << 1;
const RCE: u16 = 1 << 2;
const LFI: u16 = 1 << 3;
const SSRF: u16 = 1 << 4;
const SSTI: u16 = 1 << 5;
const JNDI: u16 = 1 << 6;
const XXE: u16 = 1 << 7;
const NOSQLI: u16 = 1 << 8;
const CRLF: u16 = 1 << 9;
const OAST: u16 = 1 << 10;
const ALL: u16 = 0x7ff;

/// Multi-byte triggers; single bytes are handled by a lookup table.
const TRIGGERS: &[(&str, u16)] = &[
    ("--", SQLI),
    ("/*", SQLI),
    ("union", SQLI),
    ("select", SQLI),
    ("sleep", SQLI),
    ("benchmark", SQLI),
    ("waitfor", SQLI),
    ("0x", SQLI),
    ("information_schema", SQLI),
    ("having", SQLI),
    ("order by", SQLI),
    ("group by", SQLI),
    ("xp_", SQLI),
    ("sp_", SQLI),
    ("@@", SQLI),
    ("load_file", SQLI),
    ("outfile", SQLI),
    ("dumpfile", SQLI),
    ("openrowset", SQLI),
    ("like", SQLI),
    ("between", SQLI),
    ("script", XSS),
    ("data:", XSS),
    ("expression", XSS),
    ("behavior", XSS),
    ("-moz-binding", XSS),
    ("srcdoc", XSS),
    ("$ifs", RCE),
    ("/dev/", RCE),
    ("/bin/", RCE),
    ("powershell", RCE),
    ("pwsh", RCE),
    ("cmd", RCE),
    ("certutil", RCE),
    ("bitsadmin", RCE),
    ("mshta", RCE),
    ("regsvr32", RCE),
    ("rundll32", RCE),
    ("iex", RCE),
    ("invoke-expression", RCE),
    ("downloadstring", RCE),
    ("webclient", RCE),
    ("nc ", RCE),
    ("ncat", RCE),
    ("netcat", RCE),
    ("mkfifo", RCE),
    ("curl", RCE),
    ("wget", RCE),
    ("<?", RCE),
    ("<%", RCE | SSTI),
    ("java.lang", RCE),
    ("runtime", RCE),
    ("processbuilder", RCE),
    ("%{", RCE),
    ("#_memberaccess", RCE),
    ("#context", RCE),
    ("@java", RCE),
    ("ognl", RCE),
    ("t(", RCE),
    ("class.module", RCE),
    ("classloader", RCE),
    ("scriptengine", RCE),
    ("ro0ab", RCE),
    ("aaeaaad", RCE),
    ("aced0005", RCE),
    ("o:", RCE),
    ("c:", RCE | LFI),
    ("!!", RCE),
    ("!ruby", RCE),
    ("type", RCE),
    ("objectdataprovider", RCE),
    ("system.", RCE),
    ("__import__", RCE),
    ("subprocess", RCE),
    ("child_process", RCE),
    ("process.", RCE),
    ("os.", RCE),
    ("kernel.", RCE),
    ("() {", RCE),
    ("(){", RCE),
    ("..", LFI),
    ("/etc/", LFI),
    ("etc/passwd", LFI),
    ("etc/shadow", LFI),
    ("/proc/", LFI),
    ("win.ini", LFI),
    ("boot.ini", LFI),
    ("system32", LFI),
    ("id_rsa", LFI),
    ("id_ed25519", LFI),
    ("authorized_keys", LFI),
    ("web-inf", LFI),
    ("htpasswd", LFI),
    ("bash_history", LFI),
    (".aws/", LFI),
    ("/var/log/", LFI),
    ("://", LFI | SSRF),
    ("jar:", LFI | SSRF),
    ("//", SSRF),
    ("localhost", SSRF),
    ("169.254", SSRF),
    ("metadata", SSRF),
    ("meta-data", SSRF),
    ("127.", SSRF),
    ("0.0.0.0", SSRF),
    ("[::", SSRF),
    ("100.100.100.200", SSRF),
    ("instance-data", SSRF),
    ("/opc/v", SSRF),
    ("{{", SSTI),
    ("{%", SSTI),
    ("${", SSTI | JNDI | RCE),
    ("#{", SSTI),
    ("*{", SSTI),
    ("@(", SSTI),
    ("__class__", SSTI),
    ("__mro__", SSTI),
    ("__subclasses__", SSTI),
    ("__globals__", SSTI),
    ("__builtins__", SSTI),
    ("freemarker", SSTI),
    ("#set", SSTI),
    ("<#assign", SSTI),
    ("getclass", SSTI),
    ("forname", SSTI | RCE),
    ("{php}", SSTI),
    ("?new(", SSTI),
    ("jndi", JNDI),
    ("<!entity", XXE),
    ("<!doctype", XXE),
    ("xi:include", XXE),
    ("xinclude", XXE),
    ("this.", NOSQLI),
    ("==", NOSQLI),
    ("db.", NOSQLI),
    ("burpcollaborator", OAST),
    ("oastify", OAST),
    ("interact.sh", OAST),
    ("interactsh", OAST),
    ("oast.", OAST),
    ("dnslog", OAST),
    ("ceye.io", OAST),
    ("bxss.me", OAST),
    ("xss.ht", OAST),
    ("canarytokens", OAST),
    ("requestrepo", OAST),
    ("eyes.sh", OAST),
];

const fn byte_table() -> [u16; 256] {
    let mut t = [0u16; 256];
    t[b'\'' as usize] = SQLI | XSS | NOSQLI;
    t[b'"' as usize] = SQLI | XSS | NOSQLI;
    t[b'`' as usize] = SQLI | XSS | RCE;
    t[b'#' as usize] = SQLI | SSTI;
    t[b';' as usize] = SQLI | RCE;
    t[b'=' as usize] = SQLI;
    t[b'(' as usize] = SQLI | RCE | XSS | NOSQLI;
    t[b'<' as usize] = XSS | RCE | XXE | SSTI;
    t[b'|' as usize] = RCE | SQLI | NOSQLI;
    t[b'&' as usize] = RCE | SQLI | NOSQLI;
    t[b'$' as usize] = RCE | SSTI | JNDI | NOSQLI;
    t[b'\n' as usize] = RCE | CRLF;
    t[b'\r' as usize] = RCE | CRLF;
    t[b'\\' as usize] = LFI | RCE;
    t[b':' as usize] = XSS;
    t
}
static BYTE_TRIGGERS: [u16; 256] = byte_table();

/// Which analyzers a kind of value may run at all.
fn kind_mask(kind: Kind) -> u16 {
    match kind {
        Kind::Value => ALL,
        Kind::Key => ALL & !SSRF & !CRLF,
        Kind::Path => ALL & !SSRF & !NOSQLI & !XXE,
        Kind::Xml => XXE | JNDI | OAST | RCE,
        Kind::File => 0,
        Kind::UserAgent | Kind::Referer => SQLI | XSS | RCE | LFI | SSTI | JNDI | OAST,
        Kind::Forward => SQLI | XSS | RCE | LFI | SSTI | JNDI | OAST | CRLF,
        Kind::OtherHeader => JNDI | RCE | OAST,
    }
}

pub struct Engine {
    cfg: DetectConfig,
    /// Indexed by `Rule as usize`.
    enabled: Vec<bool>,
    prefilter: AhoCorasick,
    xss: xss::Xss,
    rce: rce::Rce,
    misc: misc::Misc,
    scanner: scanner::Scanner,
    prompt: prompt::Prompt,
}

impl Engine {
    pub fn new(cfg: &DetectConfig) -> Self {
        let paranoia = cfg.paranoia.clamp(1, 4);
        let enabled = Rule::ALL
            .iter()
            .map(|r| {
                let d = r.def();
                d.paranoia <= paranoia
                    && !cfg
                        .disabled_rules
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(d.id))
            })
            .collect();
        let prefilter = AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .kind(Some(AhoCorasickKind::DFA))
            .build(TRIGGERS.iter().map(|(p, _)| *p))
            .expect("prefilter");
        Self {
            cfg: DetectConfig {
                paranoia,
                ..cfg.clone()
            },
            enabled,
            prefilter,
            xss: xss::Xss::new(),
            rce: rce::Rce::new(),
            misc: misc::Misc::new(),
            scanner: scanner::Scanner::new(),
            prompt: prompt::Prompt::new(),
        }
    }

    fn on(&self, r: Rule) -> bool {
        self.enabled[r as usize]
    }

    fn triggers(&self, lower: &str) -> u16 {
        let mut m = 0u16;
        for &b in lower.as_bytes() {
            m |= BYTE_TRIGGERS[b as usize];
        }
        for mat in self.prefilter.find_overlapping_iter(lower) {
            m |= TRIGGERS[mat.pattern().as_usize()].1;
        }
        m
    }

    /// Inspect path, query, headers, cookies and body. Target: < 50 µs for a typical request.
    pub fn inspect(&self, req: &ReqView) -> Vec<Finding> {
        let mut findings = Vec::new();
        if !self.cfg.enabled {
            return findings;
        }
        let mut proto = Vec::new();
        protocol::check_request(req, &mut proto);
        for (rule, header, evidence) in proto {
            if self.on(rule) {
                let location = if header.is_empty() {
                    Location::Path
                } else {
                    Location::Header(header.to_string())
                };
                findings.push(make_finding(rule, location, evidence));
            }
        }
        for (name, _) in req.headers.iter() {
            if scanner::SCANNER_HEADERS.contains(&name.as_str()) && self.on(Rule::ScanHeader) {
                findings.push(make_finding(
                    Rule::ScanHeader,
                    Location::Header(name.as_str().to_string()),
                    name.as_str().to_string(),
                ));
                break;
            }
        }
        let llm = !self.cfg.llm_paths.is_empty()
            && self
                .cfg
                .llm_paths
                .iter()
                .any(|p| !p.is_empty() && req.path.starts_with(p.as_str()));
        let items = extract::collect(req);
        let mut hits: Vec<Hit> = Vec::new();
        for item in &items {
            hits.clear();
            self.analyze(item, llm, &mut hits, &mut findings);
            if findings.len() >= self.cfg.max_findings {
                findings.truncate(self.cfg.max_findings);
                break;
            }
        }
        findings
    }

    fn analyze(&self, item: &Item, llm: bool, hits: &mut Vec<Hit>, findings: &mut Vec<Finding>) {
        let norm = normalize::normalize(&item.value);
        let lower: &str = &norm.lower;
        let pl = self.cfg.paranoia;

        if item.kind == Kind::File {
            self.rce.scan_file(&norm.text, lower, hits);
            if lower.contains("<!") {
                self.misc.xxe(lower, hits);
            }
            if !hits.is_empty() {
                self.emit(item, hits, &norm.text, findings);
            }
            return;
        }

        let allowed = kind_mask(item.kind);
        let mask = if allowed == 0 {
            0
        } else {
            self.triggers(lower) & allowed
        };

        if norm.had_nul && matches!(item.kind, Kind::Value | Kind::Key) {
            hits.push(Hit {
                rule: Rule::ProtoNulValue,
                start: 0,
                end: lower.len().min(40),
            });
        }
        if item.kind == Kind::UserAgent {
            self.scanner.user_agent(lower, hits);
        }
        if mask & SQLI != 0 {
            sqli::scan(lower, pl, hits);
        }
        if mask & XSS != 0 {
            self.xss.scan(lower, pl, hits);
        }
        if mask & RCE != 0 {
            let shell = !matches!(item.kind, Kind::Xml | Kind::OtherHeader);
            self.rce.scan(&norm.text, lower, &item.name, shell, hits);
        }
        if mask & LFI != 0 {
            lfi::scan(lower, hits);
        }
        if mask & SSRF != 0 {
            ssrf::scan(lower, pl, hits);
        }
        if mask & SSTI != 0 {
            self.misc.ssti(lower, hits);
        }
        if mask & JNDI != 0 {
            self.misc.jndi(lower, hits);
        }
        if mask & XXE != 0 {
            self.misc.xxe(lower, hits);
        }
        if mask & NOSQLI != 0 || item.kind == Kind::Key && lower.contains('$') {
            self.misc.nosqli(lower, item.kind == Kind::Key, hits);
        }
        if mask & CRLF != 0 {
            protocol::crlf(lower, item.source == Source::Body, hits);
        }
        if mask & OAST != 0 {
            self.scanner.oast(lower, hits);
        }
        if llm && matches!(item.kind, Kind::Value) {
            self.prompt.scan(lower, norm.invisible, hits);
        }
        for h in hits.iter_mut() {
            h.start = h.start.min(lower.len());
            h.end = h.end.clamp(h.start, lower.len());
        }
        if !hits.is_empty() {
            self.emit(item, hits, &norm.text, findings);
        }
    }

    fn emit(&self, item: &Item, hits: &[Hit], text: &str, findings: &mut Vec<Finding>) {
        // Strongest enabled hit per category; prompt-injection signals add up (each is only a warning).
        let mut best: Vec<(Category, Hit)> = Vec::new();
        for h in hits {
            if !self.on(h.rule) {
                continue;
            }
            let d = h.rule.def();
            if d.category == Category::PromptInjection {
                if !best.iter().any(|(_, b)| b.rule == h.rule) {
                    best.push((d.category, *h));
                }
                continue;
            }
            match best.iter_mut().find(|(c, _)| *c == d.category) {
                Some((_, b)) => {
                    if d.score > b.rule.def().score {
                        *b = *h;
                    }
                }
                None => best.push((d.category, *h)),
            }
        }
        for (_, h) in best {
            let evidence = normalize::excerpt(text, h.start, h.end);
            findings.push(make_finding(h.rule, item.location(), evidence));
        }
    }

    pub fn catalog(&self) -> Vec<RuleInfo> {
        Rule::ALL
            .iter()
            .map(|r| {
                let d = r.def();
                RuleInfo {
                    id: d.id.to_string(),
                    category: d.category,
                    score: d.score,
                    paranoia: d.paranoia,
                    description: d.description.to_string(),
                    enabled: self.on(*r),
                }
            })
            .collect()
    }
}

fn make_finding(rule: Rule, location: Location, evidence: String) -> Finding {
    let d = rule.def();
    Finding {
        rule_id: d.id.to_string(),
        category: d.category,
        score: d.score,
        location,
        evidence: crate::core::truncate(&evidence, 120),
        message: d.description.to_string(),
    }
}
