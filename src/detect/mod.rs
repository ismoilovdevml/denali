//! Attack detection engine (SQLi, XSS, RCE, LFI, SSRF, SSTI, JNDI, XXE, NoSQLi, protocol
//! anomalies, scanners, prompt injection).
//!
//! Pipeline per request: extract values (`extract`) -> normalize each (`normalize`) -> cheap
//! prefilter (byte classes + Aho-Corasick) picks which analyzers may fire -> analyzers emit `Hit`s
//! -> rule gating (paranoia, disabled_rules) -> one finding per (value, category), strongest wins.

mod b64;
mod body;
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
mod upload;
mod xss;

use crate::core::{Category, Finding, Location, ReqView};
use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use extract::{Item, Kind, Source};
use rules::Rule;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct DetectConfig {
    pub enabled: bool,
    /// 1 (fewest false positives) .. 4 (most aggressive).
    pub paranoia: u8,
    /// Rule ids to switch off.
    pub disabled_rules: Vec<String>,
    /// Path prefixes that front an LLM; prompt-injection checks run only there. Matched on the
    /// normalized path ignoring ASCII case, so `/API/Chat` cannot dodge them on a backend that
    /// routes case-insensitively.
    pub llm_paths: Vec<String>,
    /// Upper bound on findings returned per request.
    pub max_findings: usize,
    /// What an inspection-limit finding (too many parameters, JSON too deep, CPU budget spent)
    /// does: `block` (scores like a critical rule) or `log` (recorded with score 0).
    pub overflow: Overflow,
    /// Wall-clock budget for inspecting one request, in milliseconds; 0 disables it. When it runs
    /// out, inspection stops with a `proto-011` finding whose action follows `overflow`. The
    /// default (100 ms) leaves headroom for a 1 MiB (default inspect limit) body of dense text,
    /// measured at 38-55 ms on one Xeon Silver 4316 core; typical requests take 5-50 µs. It is
    /// wall-clock, so keep 2x headroom for a loaded host.
    pub cpu_budget_ms: f64,
    /// Largest decompressed body inspected (`Content-Encoding` gzip/deflate/br/zstd). Unset = the
    /// largest `server.inspect_body_bytes` (including `[[server.body_override]]` values), so a
    /// compressed body gets the same room as the same body sent plain. A body that inflates past
    /// it is flagged (`proto-009`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_decompressed_bytes: Option<usize>,
    /// Largest decompression ratio accepted once the output passes 64 KiB (zip-bomb guard).
    pub max_decompress_ratio: u32,
    /// Per-path false-positive tuning: `[[detect.exclusion]]` tables. Paths match exactly
    /// (case-sensitive): an exclusion switches checks off, so it must not widen to other spellings.
    pub exclusion: Vec<Exclusion>,
    /// Multipart file names with any of these extensions are blocked (`upload-001`); double
    /// extensions (`x.php.jpg`) and NUL / `;` / `::$DATA` / trailing-dot tricks are unwrapped.
    pub upload_block_extensions: Vec<String>,
    /// Directories that hold user files: requesting a server-side script there is blocked
    /// (`upload-002`).
    pub upload_dirs: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Overflow {
    #[default]
    Block,
    Log,
}

/// Drop findings of `rules` (ids, `*` globs allowed) on requests whose normalized path matches one
/// of `paths` (`*` globs, case-sensitive: `/Admin` is not `/admin`). `locations` (optional) narrows it to parameters: `body:content`,
/// `query:q`, `header:x-note`, `cookie:theme`, `path`; a bare `body` means every body parameter.
/// `hosts` (optional) narrows it to Host headers: exact names or `*.example.com`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Exclusion {
    pub paths: Vec<String>,
    pub rules: Vec<String>,
    pub locations: Vec<String>,
    /// Only on these Host headers (exact or `*.example.com`, case-insensitive, port ignored);
    /// empty = every host.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// Free text shown in the console (why the exception exists).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
}

impl Default for DetectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            paranoia: 1,
            disabled_rules: vec![],
            llm_paths: vec![],
            max_findings: 32,
            overflow: Overflow::Block,
            cpu_budget_ms: 100.0,
            max_decompressed_bytes: None,
            max_decompress_ratio: 100,
            exclusion: vec![],
            upload_block_extensions: upload::DEFAULT_BLOCK_EXTENSIONS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            upload_dirs: upload::DEFAULT_UPLOAD_DIRS
                .iter()
                .map(|s| s.to_string())
                .collect(),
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
    ("/*", SQLI | RCE),
    (":if(", RCE),
    ("runphp", RCE),
    ("invokefunction", RCE),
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
        Kind::UserAgent => SQLI | XSS | RCE | LFI | SSTI | JNDI | OAST,
        Kind::Referer => SQLI | XSS | RCE | LFI | SSTI | JNDI | OAST | SSRF,
        Kind::Forward => SQLI | XSS | RCE | LFI | SSTI | JNDI | OAST | CRLF,
        Kind::Custom => SQLI | XSS | RCE | LFI | SSTI | JNDI | NOSQLI | CRLF | OAST,
        Kind::UrlHeader => SQLI | XSS | RCE | LFI | SSTI | JNDI | NOSQLI | CRLF | OAST | SSRF,
        Kind::Host => SQLI | XSS | RCE | SSTI | JNDI | CRLF | OAST,
        Kind::PathUrl => SSRF,
        // Structured headers (Accept, Content-Type, Authorization ...): no free text, but
        // OGNL/JNDI expressions and traversal sequences have no business there either.
        Kind::OtherHeader => JNDI | RCE | OAST | LFI,
    }
}

/// Kinds whose whole value may be a base64-encoded payload worth decoding.
fn base64_candidate(item: &Item) -> bool {
    matches!(
        item.kind,
        Kind::Value | Kind::Path | Kind::Segment | Kind::Custom | Kind::Forward | Kind::UrlHeader
    ) && item.source != Source::Cookie
}

/// More than 10% of the characters are control characters, U+FFFD or Latin-1 supplement: binary
/// data rendered as text, not something a shell or interpreter will be handed.
fn binaryish(s: &str) -> bool {
    if s.len() < 32 {
        return false;
    }
    let b = s.as_bytes();
    let ctrl = b
        .iter()
        .filter(|&&c| c < 0x20 && !matches!(c, b'\t' | b'\n' | b'\r'))
        .count();
    if s.is_ascii() {
        return ctrl * 10 > b.len();
    }
    let (mut total, mut odd) = (0usize, ctrl);
    for c in s.chars() {
        total += 1;
        if c == '\u{FFFD}' || ('\u{80}'..='\u{FF}').contains(&c) {
            odd += 1;
        }
    }
    odd * 10 > total
}

/// Values at least this long check the CPU budget between analyzers, not only between values.
const LONG_VALUE: usize = 8 * 1024;

/// `*` / `?` glob over bytes (iterative, linear in practice: one backtrack point).
pub(crate) fn glob(pat: &str, s: &str) -> bool {
    let (p, s) = (pat.as_bytes(), s.as_bytes());
    let (mut pi, mut si) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, si));
            pi += 1;
        } else if let Some((sp, ss)) = star {
            pi = sp + 1;
            si = ss + 1;
            star = Some((sp, ss + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LocKind {
    Path,
    Query,
    Body,
    Header,
    Cookie,
}

/// An `[[detect.exclusion]]` compiled once at engine build: path globs, a per-rule bitmap and
/// location matchers.
struct CompiledExclusion {
    paths: Vec<String>,
    /// Normalized host patterns; empty = every host.
    hosts: Vec<String>,
    /// Indexed by `Rule as usize`.
    rules: Vec<bool>,
    locations: Vec<(LocKind, Option<String>)>,
}

impl CompiledExclusion {
    fn new(x: &Exclusion) -> Self {
        let pats: Vec<String> = x
            .rules
            .iter()
            .map(|r| r.trim().to_ascii_lowercase())
            .collect();
        let rules = Rule::ALL
            .iter()
            .map(|r| pats.iter().any(|p| glob(p, r.def().id)))
            .collect();
        let locations = x
            .locations
            .iter()
            .filter_map(|l| {
                let l = l.trim();
                let (k, name) = match l.split_once(':') {
                    Some((k, n)) => (k, Some(n.to_string())),
                    None => (l, None),
                };
                let kind = match k.to_ascii_lowercase().as_str() {
                    "path" => LocKind::Path,
                    "query" | "args" => LocKind::Query,
                    "body" => LocKind::Body,
                    "header" => LocKind::Header,
                    "cookie" => LocKind::Cookie,
                    other => {
                        tracing::warn!(
                            "detect.exclusion: unknown location kind {other:?}, ignored"
                        );
                        return None;
                    }
                };
                let name = name.map(|n| {
                    if kind == LocKind::Header {
                        n.to_ascii_lowercase()
                    } else {
                        n
                    }
                });
                Some((kind, name))
            })
            .collect();
        Self {
            paths: x.paths.iter().map(|p| p.trim().to_string()).collect(),
            hosts: x
                .hosts
                .iter()
                .map(|h| crate::net::host::normalized_host(h.trim()))
                .filter(|h| !h.is_empty())
                .collect(),
            rules,
            locations,
        }
    }

    fn applies(&self, path: &str, host: &str) -> bool {
        self.paths.iter().any(|p| glob(p, path))
            && (self.hosts.is_empty()
                || self
                    .hosts
                    .iter()
                    .any(|p| crate::config::host_matches(p, host)))
    }

    fn covers(&self, rule: Rule, loc: &Location) -> bool {
        if !self.rules[rule as usize] {
            return false;
        }
        if self.locations.is_empty() {
            return true;
        }
        let (kind, name) = match loc {
            Location::Path => (LocKind::Path, None),
            Location::Query(n) => (LocKind::Query, Some(n.as_str())),
            Location::Body(n) => (LocKind::Body, Some(n.as_str())),
            Location::Header(n) => (LocKind::Header, Some(n.as_str())),
            Location::Cookie(n) => (LocKind::Cookie, Some(n.as_str())),
            Location::Connection => return false,
        };
        self.locations.iter().any(|(k, n)| {
            *k == kind
                && match (n, name) {
                    (None, _) => true,
                    (Some(p), Some(v)) => glob(p, v),
                    (Some(_), None) => false,
                }
        })
    }
}

/// One `[[detect.exclusion]]` checked against stored findings (console dry runs): the engine's
/// own matching, without a request body.
pub struct ExclusionMatcher(CompiledExclusion);

impl ExclusionMatcher {
    pub fn new(x: &Exclusion) -> Self {
        Self(CompiledExclusion::new(x))
    }

    /// Detection rule ids (of the catalog) this exclusion names.
    pub fn rule_ids(&self) -> Vec<&'static str> {
        Rule::ALL
            .iter()
            .filter(|r| self.0.rules[**r as usize])
            .map(|r| r.id())
            .collect()
    }

    /// True if the exclusion drops a finding of `rule_id` at `loc` on a request to `host` with
    /// this raw path. Ids outside the detection catalog (custom rules, bot checks) never match.
    pub fn drops(&self, host: &str, raw_path: &str, rule_id: &str, loc: &Location) -> bool {
        let Some(r) = Rule::ALL.iter().find(|r| r.id() == rule_id) else {
            return false;
        };
        self.0.applies(
            &body::normalize_path(raw_path),
            &crate::net::host::normalized_host(host),
        ) && self.0.covers(*r, loc)
    }
}

/// Per-request state shared by the analysis steps.
struct Ctx<'e> {
    llm: bool,
    deadline: Option<Instant>,
    excl: Vec<&'e CompiledExclusion>,
    budget_hit: bool,
}

impl Ctx<'_> {
    fn out_of_time(&mut self) -> bool {
        if !self.budget_hit
            && let Some(d) = self.deadline
            && Instant::now() >= d
        {
            self.budget_hit = true;
        }
        self.budget_hit
    }
}

pub struct Engine {
    cfg: DetectConfig,
    /// Indexed by `Rule as usize`.
    enabled: Vec<bool>,
    exclusions: Vec<CompiledExclusion>,
    llm_paths: Vec<String>,
    uploads: upload::Uploads,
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
            exclusions: cfg.exclusion.iter().map(CompiledExclusion::new).collect(),
            uploads: upload::Uploads::new(&cfg.upload_block_extensions, &cfg.upload_dirs),
            llm_paths: cfg
                .llm_paths
                .iter()
                .filter(|p| !p.is_empty())
                .map(|p| {
                    let n = body::normalize_path(p).to_ascii_lowercase();
                    // Keep a configured trailing slash out of the prefix test.
                    if n.len() > 1 {
                        n.trim_end_matches('/').to_string()
                    } else {
                        n
                    }
                })
                .collect(),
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
        let deadline = (self.cfg.cpu_budget_ms > 0.0)
            .then(|| Instant::now() + Duration::from_secs_f64(self.cfg.cpu_budget_ms / 1000.0));
        let path = body::normalize_path(req.path);
        let mut ctx = Ctx {
            llm: self.llm_paths.iter().any(|p| {
                path.len() >= p.len()
                    && path.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes())
            }),
            deadline,
            excl: if self.exclusions.is_empty() {
                Vec::new()
            } else {
                let host = crate::net::host::normalized_host(
                    req.headers
                        .get(http::header::HOST)
                        .and_then(|h| h.to_str().ok())
                        .or_else(|| req.uri.host())
                        .unwrap_or(""),
                );
                self.exclusions
                    .iter()
                    .filter(|x| x.applies(&path, &host))
                    .collect()
            },
            budget_hit: false,
        };
        let mut proto = Vec::new();
        protocol::check_request(req, &mut proto);
        for (rule, header, evidence) in proto {
            let location = if header.is_empty() {
                Location::Path
            } else {
                Location::Header(header.to_string())
            };
            self.push(&ctx, rule, location, evidence, &mut findings);
        }
        for (name, _) in req.headers.iter() {
            if scanner::SCANNER_HEADERS.contains(&name.as_str()) {
                self.push(
                    &ctx,
                    Rule::ScanHeader,
                    Location::Header(name.as_str().to_string()),
                    name.as_str().to_string(),
                    &mut findings,
                );
                break;
            }
        }
        let decoded = body::decode(
            req,
            self.cfg
                .max_decompressed_bytes
                .unwrap_or(crate::config::DEFAULT_INSPECT_BODY_BYTES),
            self.cfg.max_decompress_ratio,
        );
        if let Some((rule, evidence)) = &decoded.issue {
            self.push(
                &ctx,
                *rule,
                Location::Header("content-encoding".into()),
                evidence.clone(),
                &mut findings,
            );
        }
        let collected = extract::collect(req, &decoded.bytes, decoded.truncated);
        if let Some(what) = &collected.overflow {
            self.push(
                &ctx,
                Rule::ProtoLimits,
                Location::Connection,
                what.clone(),
                &mut findings,
            );
        }
        self.upload_checks(&ctx, &path, &collected, &mut findings);
        let mut hits: Vec<Hit> = Vec::new();
        for item in &collected.items {
            if ctx.out_of_time() {
                break;
            }
            hits.clear();
            self.analyze(item, &mut ctx, &mut hits, &mut findings);
            if findings.len() >= self.cfg.max_findings {
                findings.truncate(self.cfg.max_findings);
                break;
            }
        }
        if ctx.budget_hit {
            let evidence = format!(
                "inspection stopped after {:.1} ms (budget {} ms)",
                deadline
                    .map(|d| {
                        let start = d - Duration::from_secs_f64(self.cfg.cpu_budget_ms / 1000.0);
                        start.elapsed().as_secs_f64() * 1000.0
                    })
                    .unwrap_or(0.0),
                self.cfg.cpu_budget_ms
            );
            findings.truncate(self.cfg.max_findings.saturating_sub(1));
            self.push(
                &ctx,
                Rule::ProtoBudget,
                Location::Connection,
                evidence,
                &mut findings,
            );
        }
        findings
    }

    /// Dangerous upload names, scripts requested from upload directories, `shell.php?cmd=id`.
    fn upload_checks(
        &self,
        ctx: &Ctx,
        path: &str,
        collected: &extract::Collected,
        findings: &mut Vec<Finding>,
    ) {
        for (field, name) in &collected.filenames {
            if let Some(ext) = self.uploads.blocked_filename(name) {
                self.push(
                    ctx,
                    Rule::UploadExtension,
                    Location::Body(format!("{field}:filename")),
                    format!("{name} (.{ext})"),
                    findings,
                );
            }
        }
        if self.uploads.script_in_upload_dir(path) {
            self.push(
                ctx,
                Rule::UploadDirScript,
                Location::Path,
                path.to_string(),
                findings,
            );
        }
        if upload::script_path(path)
            && let Some(item) = collected.items.iter().find(|i| {
                i.kind == Kind::Value
                    && matches!(
                        i.source,
                        Source::Query | Source::Body | Source::Form | Source::Json
                    )
                    && upload::cmd_param(&i.name)
                    && rce::looks_like_command(&normalize::normalize(&i.value).lower)
            })
        {
            self.push(
                ctx,
                Rule::UploadShellParam,
                item.location(),
                format!("{}={}", item.name, item.value),
                findings,
            );
        }
    }

    /// Gate (enabled, exclusions) and record one finding.
    fn push(
        &self,
        ctx: &Ctx,
        rule: Rule,
        location: Location,
        evidence: String,
        out: &mut Vec<Finding>,
    ) {
        if !self.on(rule) || ctx.excl.iter().any(|x| x.covers(rule, &location)) {
            return;
        }
        let mut f = make_finding(rule, location, evidence);
        if matches!(rule, Rule::ProtoLimits | Rule::ProtoBudget)
            && self.cfg.overflow == Overflow::Log
        {
            f.score = 0;
        }
        out.push(f);
    }

    fn analyze(
        &self,
        item: &Item,
        ctx: &mut Ctx,
        hits: &mut Vec<Hit>,
        findings: &mut Vec<Finding>,
    ) {
        let norm = normalize::normalize(&item.value);
        if item.kind == Kind::File {
            self.rce.scan_file(&norm.text, &norm.lower, hits);
            upload::shell_content(&norm.lower, hits);
            if norm.lower.contains("<!") {
                self.misc.xxe(&norm.lower, hits);
            }
            if !hits.is_empty() {
                let tagged: Vec<(Hit, &str)> = hits.iter().map(|h| (*h, &*norm.text)).collect();
                self.emit(ctx, item, &tagged, findings);
            }
            return;
        }
        self.scan_text(item, &norm, false, ctx, hits);

        // Further passes over encoded forms: base64 (whole value, nested, or embedded in JSON /
        // serialized data), or UTF-7 XML.
        let layers: Vec<String> = if ctx.budget_hit {
            Vec::new()
        } else if base64_candidate(item) {
            // Only form/query decoding turned a literal '+' into a space.
            b64::nested_layers(
                &item.value,
                &norm.text,
                matches!(item.source, Source::Query | Source::Form),
                &|s| normalize::normalize(s).text.into_owned(),
            )
        } else if item.kind == Kind::Xml
            && (norm.lower.contains("utf-7") || norm.lower.contains("+adw"))
        {
            vec![b64::decode_utf7(&norm.text)]
        } else {
            Vec::new()
        };
        let norms: Vec<normalize::Normalized> =
            layers.iter().map(|l| normalize::normalize(l)).collect();
        let mut tagged: Vec<(Hit, &str)> = hits.iter().map(|h| (*h, &*norm.text)).collect();
        let mut hits2 = Vec::new();
        for n2 in &norms {
            hits2.clear();
            self.scan_text(item, n2, true, ctx, &mut hits2);
            tagged.extend(hits2.iter().map(|h| (*h, &*n2.text)));
        }
        if !tagged.is_empty() {
            self.emit(ctx, item, &tagged, findings);
        }
    }

    /// `layer`: `norm` is a decoded (base64) layer of the value, not the value itself.
    fn scan_text(
        &self,
        item: &Item,
        norm: &normalize::Normalized,
        layer: bool,
        ctx: &mut Ctx,
        hits: &mut Vec<Hit>,
    ) {
        let lower: &str = &norm.lower;
        let pl = self.cfg.paranoia;
        let allowed = kind_mask(item.kind);
        let mask = if allowed == 0 {
            0
        } else {
            // Best-fit line breaks (U+560D ...) only exist outside ASCII.
            (self.triggers(lower) | if lower.is_ascii() { 0 } else { CRLF }) & allowed
        };
        // Long values check the budget between analyzers.
        let long = lower.len() >= LONG_VALUE;
        macro_rules! budget {
            () => {
                if long && ctx.out_of_time() {
                    return;
                }
            };
        }

        // A NUL that decoding produced inside binary-looking data (`\u0000` in a JSON-escaped
        // compressed blob) is data, not a string terminator aimed at a parser.
        if norm.had_nul
            && !binaryish(lower)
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
        if item.kind == Kind::Value && rce::php_callable_param(&item.name, lower) {
            hits.push(Hit {
                rule: Rule::RcePhpCode,
                start: 0,
                end: lower.len(),
            });
        }
        if mask & SQLI != 0 {
            sqli::scan(
                lower,
                pl,
                layer,
                &|w: &str| self.triggers(w) & SQLI != 0,
                hits,
            );
            budget!();
        }
        if mask & XSS != 0 {
            self.xss.scan(lower, pl, hits);
            budget!();
        }
        if mask & RCE != 0 {
            // Shell syntax is not judged inside binary-looking data (compressed or encrypted blobs
            // decoded as text), where `;`, `|` and short words occur at random.
            let shell = !matches!(item.kind, Kind::Xml | Kind::OtherHeader) && !binaryish(lower);
            self.rce.scan(&norm.text, lower, &item.name, shell, hits);
            budget!();
        }
        if mask & LFI != 0 {
            lfi::scan(lower, hits);
            budget!();
        }
        if mask & SSRF != 0 {
            // Routing/URL headers: intranet referers and dev hosts are normal there.
            let header = matches!(item.kind, Kind::Referer | Kind::UrlHeader);
            ssrf::scan(lower, pl, norm.invisible.mapped > 0, header, hits);
        }
        if mask & SSTI != 0 {
            self.misc.ssti(lower, hits);
        }
        if mask & JNDI != 0 {
            self.misc.jndi(lower, hits);
            budget!();
        }
        if mask & XXE != 0 {
            self.misc.xxe(lower, hits);
        }
        if mask & NOSQLI != 0 || item.kind == Kind::Key && lower.contains('$') {
            self.misc.nosqli(lower, item.kind == Kind::Key, hits);
            budget!();
        }
        if mask & CRLF != 0 {
            // Header-injection lines only count where the line break came through a decoding
            // layer (query, path, form, headers, cookies); raw text, JSON and multipart bodies are
            // multi-line by nature (logs, telemetry, stack traces).
            let raw_body = matches!(item.source, Source::Body | Source::Json);
            protocol::crlf(
                lower,
                matches!(item.source, Source::Body | Source::Form | Source::Json),
                !raw_body,
                hits,
            );
        }
        if mask & OAST != 0 {
            self.scanner.oast(lower, hits);
        }
        if matches!(item.kind, Kind::Value | Kind::Xml)
            && matches!(item.source, Source::Body | Source::Form | Source::Json)
        {
            upload::shell_content(lower, hits);
        }
        if ctx.llm && matches!(item.kind, Kind::Value) {
            self.prompt.scan(lower, norm.invisible, hits);
        }
        for h in hits.iter_mut() {
            h.start = h.start.min(lower.len());
            h.end = h.end.clamp(h.start, lower.len());
        }
    }

    fn emit(&self, ctx: &Ctx, item: &Item, hits: &[(Hit, &str)], findings: &mut Vec<Finding>) {
        // Strongest enabled hit per category; prompt-injection signals add up (each is only a warning).
        let location = item.location();
        let mut best: Vec<(Category, Hit, &str)> = Vec::new();
        for &(h, text) in hits {
            if !self.on(h.rule) || ctx.excl.iter().any(|x| x.covers(h.rule, &location)) {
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
            findings.push(make_finding(h.rule, location.clone(), evidence));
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
