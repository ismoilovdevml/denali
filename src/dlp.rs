//! Response data-loss prevention (`[dlp]`, off by default): sensitive data an upstream sends back
//! by mistake (card numbers, private keys, cloud and API keys, `.env` lines, database errors and
//! stack traces) is masked, the response withheld, or the event logged.
//!
//! Text responses (`text/*`, JSON, XML, JavaScript) up to `max_bytes` are buffered and scanned
//! (gzip, deflate, br and zstd are decoded; a masked response is sent decoded). Larger responses
//! and other types pass through untouched. In monitor mode nothing is changed, only logged. An
//! event never contains the data itself: its evidence is a masked sample.

use crate::core::{Category, Finding, Location};
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Off,
    #[default]
    Log,
    /// Replace the match (keeps the last 4 digits of a card).
    Mask,
    /// Withhold the whole response (502 with the event reference).
    Block,
}

/// `[[dlp.pattern]]`: your own sensitive data.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PatternConfig {
    /// Rule id suffix: `dlp-<name>`.
    pub name: String,
    pub regex: String,
    pub mode: Mode,
}

/// Response bytes buffered for scanning right now, across all requests.
static INFLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Responses passed on unscanned because the budget was used up.
static OVER_BUDGET: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A share of the buffering budget, returned when dropped.
pub struct Reservation(usize);

impl Reservation {
    pub fn new() -> Self {
        Self(0)
    }

    /// Take `n` more bytes; false (nothing taken) when the budget would be exceeded.
    pub fn take(&mut self, n: usize, budget_bytes: usize) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let prev = INFLIGHT.fetch_add(n, Relaxed);
        if prev + n > budget_bytes {
            INFLIGHT.fetch_sub(n, Relaxed);
            OVER_BUDGET.fetch_add(1, Relaxed);
            return false;
        }
        self.0 += n;
        true
    }
}

impl Default for Reservation {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        INFLIGHT.fetch_sub(self.0, std::sync::atomic::Ordering::Relaxed);
    }
}

/// (bytes buffered now, responses passed on over budget since start).
pub fn inflight() -> (usize, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (INFLIGHT.load(Relaxed), OVER_BUDGET.load(Relaxed))
}

/// Media types that are streams: passed on without buffering.
const STREAMING: &[&str] = &[
    "text/event-stream",
    "application/x-ndjson",
    "application/ndjson",
    "application/jsonl",
    "application/json-seq",
    "application/stream+json",
    "application/x-json-stream",
    "multipart/x-mixed-replace",
];

/// `[dlp]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DlpConfig {
    pub enabled: bool,
    /// Only these hosts (exact or `*.example.com`); empty = every host.
    pub hosts: Vec<String>,
    /// Only these path globs; empty = every path.
    pub paths: Vec<String>,
    /// Largest response scanned (decoded size); larger ones pass unscanned.
    pub max_bytes: usize,
    /// A response that pauses longer than this between two chunks is streaming (server-sent
    /// events, long polling, chunked progress): it is passed on unscanned from that point.
    pub stream_idle_ms: u64,
    /// Response bytes buffered for scanning at once, all requests together (MiB). Past it a
    /// response is passed on unscanned rather than held in memory.
    pub max_inflight_mb: usize,
    /// Payment card numbers (13-19 digits passing the Luhn check).
    pub cards: Mode,
    /// PEM private keys.
    pub private_keys: Mode,
    /// Cloud and API keys (AWS, GitHub, Slack, Google, Stripe) and secret `.env` lines.
    pub secrets: Mode,
    /// Database errors and stack traces (SQL syntax errors, Java / Python / .NET / PHP traces).
    pub errors: Mode,
    #[serde(rename = "pattern")]
    pub patterns: Vec<PatternConfig>,
}

impl Default for DlpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hosts: Vec::new(),
            paths: Vec::new(),
            max_bytes: 256 * 1024,
            stream_idle_ms: 1000,
            max_inflight_mb: 64,
            cards: Mode::Mask,
            private_keys: Mode::Block,
            secrets: Mode::Mask,
            errors: Mode::Log,
            patterns: Vec::new(),
        }
    }
}

struct Detector {
    id: String,
    re: Regex,
    mode: Mode,
    kind: Kind,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Card,
    /// Mask the value of `NAME=value` (group 1 is the name part kept).
    EnvLine,
    Whole,
}

/// Compiled `[dlp]`.
pub struct Dlp {
    pub cfg: DlpConfig,
    paths: Vec<regex::Regex>,
    detectors: Vec<Detector>,
}

/// What a scan found and what to send.
#[derive(Debug, Default)]
pub struct Outcome {
    pub findings: Vec<Finding>,
    /// The body to send instead (masked); None = unchanged.
    pub body: Option<Vec<u8>>,
    /// Withhold the response.
    pub block: bool,
}

fn luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = (d - b'0') as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

const ERRORS: &[&str] = &[
    r"You have an error in your SQL syntax",
    r"ORA-\d{5}:",
    r"SQLSTATE\[[0-9A-Z]{5}\]",
    r"PG::[A-Za-z]+Error",
    r"pq: [a-z ]+ at or near",
    r"Microsoft OLE DB Provider for SQL Server",
    r"Unclosed quotation mark after the character string",
    r"Traceback \(most recent call last\):",
    r"\n\s+at [a-zA-Z_$][\w$.]*\([A-Za-z_]\w*\.java:\d+\)",
    r"\n\s+at System\.[\w.]+\(",
    r"(?:Fatal error|Parse error|Warning): .{1,200} in /[^\s]+ on line \d+",
    r"(?:Error|TypeError|ReferenceError): .{1,200}\n\s+at .{1,200}\(/[^\s)]+:\d+:\d+\)",
    r"django\.core\.exceptions|werkzeug\.exceptions",
];

impl Dlp {
    pub fn compile(cfg: &DlpConfig) -> anyhow::Result<Self> {
        let mut d = Vec::new();
        let add = |d: &mut Vec<Detector>,
                   id: &str,
                   re: &str,
                   mode: Mode,
                   kind: Kind|
         -> anyhow::Result<()> {
            if mode != Mode::Off {
                d.push(Detector {
                    id: id.into(),
                    re: Regex::new(re).map_err(|e| anyhow::anyhow!("dlp {id}: {e}"))?,
                    mode,
                    kind,
                });
            }
            Ok(())
        };
        add(
            &mut d,
            "dlp-card",
            r"(?:^|[^\d])((?:\d[ -]?){12,18}\d)(?:[^\d]|$)",
            cfg.cards,
            Kind::Card,
        )?;
        add(
            &mut d,
            "dlp-private-key",
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----",
            cfg.private_keys,
            Kind::Whole,
        )?;
        add(
            &mut d,
            "dlp-aws-key",
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            cfg.secrets,
            Kind::Whole,
        )?;
        add(
            &mut d,
            "dlp-github-token",
            r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
            cfg.secrets,
            Kind::Whole,
        )?;
        add(
            &mut d,
            "dlp-slack-token",
            r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
            cfg.secrets,
            Kind::Whole,
        )?;
        add(
            &mut d,
            "dlp-google-key",
            r"\bAIza[0-9A-Za-z_-]{35}\b",
            cfg.secrets,
            Kind::Whole,
        )?;
        add(
            &mut d,
            "dlp-stripe-key",
            r"\b[sr]k_live_[0-9A-Za-z]{20,}\b",
            cfg.secrets,
            Kind::Whole,
        )?;
        add(
            &mut d,
            "dlp-env-secret",
            r"(?m)^((?:export\s+)?[A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|ACCESS_KEY|PRIVATE_KEY|DATABASE_URL|APP_KEY)\s*=\s*)\S+",
            cfg.secrets,
            Kind::EnvLine,
        )?;
        for (i, e) in ERRORS.iter().enumerate() {
            add(
                &mut d,
                if i < 7 {
                    "dlp-sql-error"
                } else {
                    "dlp-stack-trace"
                },
                e,
                cfg.errors,
                Kind::Whole,
            )?;
        }
        for p in &cfg.patterns {
            if p.name.is_empty()
                || !p
                    .name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
            {
                anyhow::bail!("dlp.pattern {:?}: name: letters, digits, - _", p.name);
            }
            add(
                &mut d,
                &format!("dlp-{}", p.name),
                &p.regex,
                p.mode,
                Kind::Whole,
            )?;
        }
        let paths = cfg
            .paths
            .iter()
            .map(|g| regex::Regex::new(&format!("^{}$", regex::escape(g).replace(r"\*", ".*"))))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            cfg: cfg.clone(),
            paths,
            detectors: d,
        })
    }

    /// Whether this response should be scanned at all.
    pub fn wants(&self, host: &str, path: &str, content_type: &str) -> bool {
        if !self.cfg.enabled || self.detectors.is_empty() {
            return false;
        }
        if !self.cfg.hosts.is_empty()
            && !self
                .cfg
                .hosts
                .iter()
                .any(|h| crate::audit::host_stats::host_matches(h, host))
        {
            return false;
        }
        if !self.paths.is_empty() && !self.paths.iter().any(|r| r.is_match(path)) {
            return false;
        }
        let ct = content_type.to_ascii_lowercase();
        let media = ct.split(';').next().unwrap_or("").trim();
        // Streams are never buffered: holding them back until max_bytes would stall them.
        if media.is_empty() || STREAMING.contains(&media) {
            return false;
        }
        media.starts_with("text/")
            || media.contains("json")
            || media.contains("xml")
            || media.contains("javascript")
            || media.contains("x-www-form-urlencoded")
    }

    /// Scan a (decoded) body. `apply` = false (monitor mode): find, change nothing.
    pub fn scan(&self, body: &[u8], apply: bool) -> Outcome {
        let mut out = Outcome::default();
        let mut cur: Option<Vec<u8>> = None;
        for d in &self.detectors {
            let text: &[u8] = cur.as_deref().unwrap_or(body);
            let mut hits: Vec<(usize, usize, String)> = Vec::new();
            match d.kind {
                Kind::Card => {
                    for c in d.re.captures_iter(text) {
                        let m = c.get(1).expect("group");
                        let digits: Vec<u8> = m
                            .as_bytes()
                            .iter()
                            .copied()
                            .filter(u8::is_ascii_digit)
                            .collect();
                        if (13..=19).contains(&digits.len())
                            && luhn(&digits)
                            && digits.iter().any(|x| *x != digits[0])
                        {
                            let last4 =
                                String::from_utf8_lossy(&digits[digits.len() - 4..]).into_owned();
                            hits.push((m.start(), m.end(), format!("**** **** **** {last4}")));
                        }
                    }
                }
                Kind::EnvLine => {
                    for c in d.re.captures_iter(text) {
                        let (all, name) = (c.get(0).expect("match"), c.get(1).expect("name"));
                        hits.push((
                            name.end(),
                            all.end(),
                            format!(
                                "{}[REDACTED]",
                                String::from_utf8_lossy(name.as_bytes()).trim()
                            ),
                        ));
                    }
                }
                Kind::Whole => {
                    for m in d.re.find_iter(text).take(1000) {
                        let s = String::from_utf8_lossy(m.as_bytes());
                        let sample: String = if d.id == "dlp-sql-error" || d.id == "dlp-stack-trace"
                        {
                            crate::core::truncate(s.trim(), 80)
                        } else {
                            format!("{}…", s.chars().take(4).collect::<String>())
                        };
                        hits.push((m.start(), m.end(), sample));
                    }
                }
            }
            if hits.is_empty() {
                continue;
            }
            out.findings.push(Finding {
                rule_id: d.id.clone(),
                category: Category::DataLeak,
                score: 0,
                location: Location::Body("response".into()),
                evidence: crate::core::truncate(&hits[0].2, 120),
                message: format!(
                    "{} in the response ({} match{}); {}",
                    d.id.trim_start_matches("dlp-").replace('-', " "),
                    hits.len(),
                    if hits.len() == 1 { "" } else { "es" },
                    match (d.mode, apply) {
                        (_, false) => "monitor mode: sent unchanged",
                        (Mode::Block, _) => "response withheld",
                        (Mode::Mask, _) => "masked",
                        _ => "logged",
                    }
                ),
            });
            if !apply {
                continue;
            }
            match d.mode {
                Mode::Block => out.block = true,
                Mode::Mask => {
                    let mut v = Vec::with_capacity(text.len());
                    let mut last = 0;
                    for (s, e, repl) in &hits {
                        v.extend_from_slice(&text[last..*s]);
                        // A card keeps its last 4 digits; anything else becomes the mark.
                        let r = if d.kind == Kind::Card {
                            repl.clone()
                        } else {
                            "[REDACTED]".to_string()
                        };
                        v.extend_from_slice(r.as_bytes());
                        last = *e;
                    }
                    v.extend_from_slice(&text[last..]);
                    cur = Some(v);
                }
                _ => {}
            }
        }
        out.body = cur;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_masks_and_blocks() {
        let d = Dlp::compile(&DlpConfig {
            enabled: true,
            ..Default::default()
        })
        .unwrap();
        let body = b"{\"card\":\"4111 1111 1111 1111\",\"order\":\"1234567890123\",\"aws\":\"AKIAIOSFODNN7EXAMPLE\"}";
        let o = d.scan(body, true);
        let ids: Vec<&str> = o.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            ids,
            ["dlp-card", "dlp-aws-key"],
            "1234567890123 fails the Luhn check"
        );
        let b = String::from_utf8(o.body.unwrap()).unwrap();
        assert!(
            b.contains("**** **** **** 1111")
                && !b.contains("4111 1111")
                && b.contains("[REDACTED]")
                && !b.contains("AKIAIOSFODNN7"),
            "{b}"
        );
        assert!(!o.block);
        assert!(
            o.findings
                .iter()
                .all(|f| !f.evidence.contains("4111 1111") && !f.evidence.contains("IOSFODNN")),
            "no secrets in events"
        );
        let o = d.scan(b"oops\n-----BEGIN RSA PRIVATE KEY-----\nMIIE...", true);
        assert!(o.block);
        let o = d.scan(b"DB_PASSWORD=hunter2\nAPP_NAME=shop\n", true);
        assert_eq!(
            String::from_utf8(o.body.unwrap()).unwrap(),
            "DB_PASSWORD=[REDACTED]\nAPP_NAME=shop\n"
        );
        let o = d.scan(
            b"Error: You have an error in your SQL syntax near ''1''",
            true,
        );
        assert_eq!(o.findings[0].rule_id, "dlp-sql-error");
        assert!(o.body.is_none() && !o.block, "errors are logged by default");
        let trace = b"java.lang.NullPointerException\n\tat com.shop.OrderService.place(OrderService.java:42)\n";
        assert_eq!(d.scan(trace, true).findings[0].rule_id, "dlp-stack-trace");
        // Monitor mode: found, nothing changed.
        let o = d.scan(body, false);
        assert_eq!(o.findings.len(), 2);
        assert!(o.body.is_none() && !o.block);
        assert!(
            d.scan(b"plain page, nothing here 0000 0000 0000 0000", true)
                .findings
                .is_empty(),
            "all-same digits are not a card"
        );
    }

    #[test]
    fn scope_and_custom_patterns() {
        let d = Dlp::compile(&DlpConfig {
            enabled: true,
            hosts: vec!["api.example.com".into()],
            paths: vec!["/api/*".into()],
            patterns: vec![PatternConfig {
                name: "passport-uz".into(),
                regex: r"\b[A-Z]{2}\d{7}\b".into(),
                mode: Mode::Mask,
            }],
            ..Default::default()
        })
        .unwrap();
        assert!(d.wants(
            "api.example.com",
            "/api/users",
            "application/json; charset=utf-8"
        ));
        assert!(!d.wants("www.example.com", "/api/users", "application/json"));
        assert!(!d.wants("api.example.com", "/static/x", "text/html"));
        assert!(!d.wants("api.example.com", "/api/img", "image/png"));
        let o = d.scan(b"{\"passport\":\"AA1234567\"}", true);
        assert_eq!(o.findings[0].rule_id, "dlp-passport-uz");
        assert_eq!(o.body.unwrap(), b"{\"passport\":\"[REDACTED]\"}");
        assert!(
            Dlp::compile(&DlpConfig {
                patterns: vec![PatternConfig {
                    name: "bad name".into(),
                    regex: "x".into(),
                    mode: Mode::Log
                }],
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            !Dlp::compile(&DlpConfig::default())
                .unwrap()
                .wants("a", "/", "text/html"),
            "off by default"
        );
    }

    #[test]
    fn the_buffer_budget_is_shared_and_returned() {
        let (base, _) = inflight();
        let budget = base + 15;
        let mut a = Reservation::new();
        assert!(a.take(10, budget));
        let mut b = Reservation::new();
        assert!(!b.take(10, budget), "over the shared budget");
        assert!(b.take(5, budget));
        drop(a);
        assert!(
            b.take(10, budget),
            "returned when the first response is done"
        );
    }
}
