//! Attack detection engine (SQLi, XSS, RCE, LFI, SSRF, SSTI, JNDI, XXE, NoSQLi, protocol
//! anomalies, scanners, prompt injection).
//!
//! Pipeline per request: extract values (`extract`) -> normalize each (`normalize`) -> cheap
//! prefilter (byte classes + Aho-Corasick) picks which analyzers may fire -> analyzers emit `Hit`s
//! -> rule gating (paranoia, disabled_rules) -> one finding per (value, category), strongest wins.

mod b64;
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
    (":=", RCE),
    ("objectclass", RCE),
    ("<!--", RCE),
    ("__proto__", RCE),
    ("prototype", RCE),
    ("scripttimeout", RCE),
    ("wscript", RCE),
    ("request", RCE),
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
    ("$\\", LFI),
    ("$/", LFI),
    ("ntuser", LFI),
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
    ("schemalocation", XXE),
    (":include", XXE),
    (":import", XXE),
    ("<include", XXE),
    ("<import", XXE),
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
    t[b';' as usize] = SQLI | RCE | NOSQLI;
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
        Kind::Path => ALL & !SSRF & !XXE,
        Kind::Segment => SQLI | XSS | RCE | SSTI | JNDI | NOSQLI | CRLF | OAST,
        Kind::Xml => XXE | JNDI | OAST | RCE,
        Kind::File => 0,
        Kind::UserAgent | Kind::Referer => SQLI | XSS | RCE | LFI | SSTI | JNDI | OAST,
        Kind::Forward => SQLI | XSS | RCE | LFI | SSTI | JNDI | OAST | CRLF,
        Kind::Custom => SQLI | XSS | RCE | LFI | SSTI | JNDI | NOSQLI | CRLF | OAST,
        Kind::OtherHeader => JNDI | RCE | OAST,
    }
}

/// Kinds whose whole value may be a base64-encoded payload worth decoding.
fn base64_candidate(item: &Item) -> bool {
    matches!(
        item.kind,
        Kind::Value | Kind::Path | Kind::Segment | Kind::Custom | Kind::Forward
    ) && item.source != Source::Cookie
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
        if item.kind == Kind::File {
            self.rce.scan_file(&norm.text, &norm.lower, hits);
            if norm.lower.contains("<!") {
                self.misc.xxe(&norm.lower, hits);
            }
            if !hits.is_empty() {
                let tagged: Vec<(Hit, &str)> = hits.iter().map(|h| (*h, &*norm.text)).collect();
                self.emit(item, &tagged, findings);
            }
            return;
        }
        self.scan_text(item, &norm, llm, hits);
        let mut tagged: Vec<(Hit, &str)> = hits.iter().map(|h| (*h, &*norm.text)).collect();

        // Second pass over an encoded form of the whole value: base64, or UTF-7 XML.
        let decoded: Option<String> = if base64_candidate(item) {
            b64::decode_text(&item.value)
        } else if item.kind == Kind::Xml
            && (norm.lower.contains("utf-7") || norm.lower.contains("+adw"))
        {
            Some(b64::decode_utf7(&norm.text))
        } else {
            None
        };
        let norm2 = decoded.as_deref().map(normalize::normalize);
        let mut hits2 = Vec::new();
        if let Some(n2) = &norm2 {
            self.scan_text(item, n2, llm, &mut hits2);
            tagged.extend(hits2.iter().map(|h| (*h, &*n2.text)));
        }
        if !tagged.is_empty() {
            self.emit(item, &tagged, findings);
        }
    }

    fn scan_text(&self, item: &Item, norm: &normalize::Normalized, llm: bool, hits: &mut Vec<Hit>) {
        let lower: &str = &norm.lower;
        let pl = self.cfg.paranoia;
        let allowed = kind_mask(item.kind);
        let mask = if allowed == 0 {
            0
        } else {
            // Best-fit line breaks (U+560D ...) only exist outside ASCII.
            (self.triggers(lower) | if lower.is_ascii() { 0 } else { CRLF }) & allowed
        };

        if norm.had_nul
            && matches!(
                item.kind,
                Kind::Value | Kind::Key | Kind::Custom | Kind::Segment
            )
        {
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
            ssrf::scan(lower, pl, norm.invisible.mapped > 0, hits);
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
    }

    fn emit(&self, item: &Item, hits: &[(Hit, &str)], findings: &mut Vec<Finding>) {
        // Strongest enabled hit per category; prompt-injection signals add up (each is only a warning).
        let mut best: Vec<(Category, Hit, &str)> = Vec::new();
        for &(h, text) in hits {
            if !self.on(h.rule) {
                continue;
            }
            let d = h.rule.def();
            if d.category == Category::PromptInjection {
                if !best.iter().any(|(_, b, _)| b.rule == h.rule) {
                    best.push((d.category, h, text));
                }
                continue;
            }
            match best.iter_mut().find(|(c, _, _)| *c == d.category) {
                Some((_, b, t)) => {
                    if d.score > b.rule.def().score {
                        *b = h;
                        *t = text;
                    }
                }
                None => best.push((d.category, h, text)),
            }
        }
        for (_, h, text) in best {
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

/// Build a detector regex. Word boundaries are made ASCII-only (`(?-u:\b)`): a Unicode `\b` stops
/// the regex engine from using its DFA on non-ASCII text, which made long bodies ~100x slower.
pub(crate) fn re(pattern: &str) -> regex::Regex {
    let p = pattern.replace(r"\b", r"(?-u:\b)");
    regex::Regex::new(&p).unwrap_or_else(|e| panic!("bad regex {pattern}: {e}"))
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
