//! Shared types used by every module. Keep this file small and stable:
//! the detection engine, bot guard, audit log and admin API all agree on these.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

/// What the WAF does with a request. Ordered by severity, so `max()` picks the strongest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Log,
    Challenge,
    Block,
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Log => "log",
            Action::Challenge => "challenge",
            Action::Block => "block",
        }
    }
}

/// Global enforcement mode. `Monitor` records everything but never blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Block,
    Monitor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Sqli,
    Xss,
    Rce,
    Lfi,
    Ssrf,
    Ssti,
    Jndi,
    Xxe,
    Nosqli,
    Protocol,
    Scanner,
    Bot,
    AiCrawler,
    PromptInjection,
    RateLimit,
    Trap,
    IpReputation,
    Custom,
    /// Sensitive data in a response (card numbers, keys, error traces): see `dlp`.
    DataLeak,
}

impl Category {
    pub fn as_str(&self) -> &'static str {
        match self {
            Category::Sqli => "sqli",
            Category::Xss => "xss",
            Category::Rce => "rce",
            Category::Lfi => "lfi",
            Category::Ssrf => "ssrf",
            Category::Ssti => "ssti",
            Category::Jndi => "jndi",
            Category::Xxe => "xxe",
            Category::Nosqli => "nosqli",
            Category::Protocol => "protocol",
            Category::Scanner => "scanner",
            Category::Bot => "bot",
            Category::AiCrawler => "ai_crawler",
            Category::PromptInjection => "prompt_injection",
            Category::RateLimit => "rate_limit",
            Category::Trap => "trap",
            Category::IpReputation => "ip_reputation",
            Category::Custom => "custom",
            Category::DataLeak => "data_leak",
        }
    }
}

/// Where in the request a finding was made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum Location {
    Path,
    Query(String),
    Body(String),
    Header(String),
    Cookie(String),
    Connection,
}

/// One detection. `score` feeds the anomaly total; `evidence` is a short, truncated excerpt.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub category: Category,
    pub score: u32,
    pub location: Location,
    pub evidence: String,
    pub message: String,
}

/// TLS facts captured before the handshake completes.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TlsInfo {
    pub ja4: Option<String>,
    pub sni: Option<String>,
    pub alpn: Option<String>,
}

/// The request body for the checks after detection (API protection, account takeover):
/// `Content-Encoding` undone once and parsed as JSON at most once, shared by all of them.
pub struct DecodedBody<'a> {
    pub bytes: std::borrow::Cow<'a, [u8]>,
    /// Cut at the inspection limit (or its decoded form at the decompression limit).
    pub truncated: bool,
    /// Encoded in a way that could not be undone (unknown, corrupt or too large to inflate).
    pub undecodable: bool,
    json: std::sync::OnceLock<Option<serde_json::Value>>,
}

impl<'a> DecodedBody<'a> {
    pub fn new(bytes: std::borrow::Cow<'a, [u8]>, truncated: bool, undecodable: bool) -> Self {
        Self {
            bytes,
            truncated,
            undecodable,
            json: std::sync::OnceLock::new(),
        }
    }

    /// The body as sent (no `Content-Encoding`), e.g. in tests.
    pub fn plain(bytes: &'a [u8], truncated: bool) -> Self {
        Self::new(std::borrow::Cow::Borrowed(bytes), truncated, false)
    }

    /// The body parsed as JSON (once); None when it is not JSON or could not be read whole.
    pub fn json(&self) -> Option<&serde_json::Value> {
        self.json
            .get_or_init(|| {
                if self.bytes.is_empty() || self.truncated || self.undecodable {
                    None
                } else {
                    serde_json::from_slice(&self.bytes).ok()
                }
            })
            .as_ref()
    }

    /// Whole and readable.
    pub fn complete(&self) -> bool {
        !self.truncated && !self.undecodable
    }
}

/// Read-only view of a request handed to every inspector.
pub struct ReqView<'a> {
    pub client_ip: IpAddr,
    pub method: &'a http::Method,
    pub uri: &'a http::Uri,
    /// Raw (still percent-encoded) path.
    pub path: &'a str,
    /// Raw query string without the leading `?` ("" when absent).
    pub query: &'a str,
    pub headers: &'a http::HeaderMap,
    /// Buffered body (at most the inspect limit).
    pub body: &'a [u8],
    pub body_truncated: bool,
    pub tls: Option<&'a TlsInfo>,
}

impl<'a> ReqView<'a> {
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
    pub fn user_agent(&self) -> &'a str {
        self.header("user-agent").unwrap_or("")
    }
    pub fn host(&self) -> &'a str {
        self.header("host")
            .or_else(|| self.uri.host())
            .unwrap_or("")
    }
    pub fn content_type(&self) -> &'a str {
        self.header("content-type").unwrap_or("")
    }
    pub fn ja4(&self) -> Option<&'a str> {
        self.tls.and_then(|t| t.ja4.as_deref())
    }
}

/// Approximate position of a client address from a City database (city level at best: the
/// database's own accuracy radius is often tens of kilometres).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GeoLoc {
    pub lat: f32,
    pub lon: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
}

/// One audit record per inspected request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub ts_ms: u64,
    pub client_ip: IpAddr,
    pub method: String,
    pub host: String,
    pub path: String,
    pub query: String,
    pub user_agent: String,
    pub ja4: Option<String>,
    /// Final action taken (after mode is applied).
    pub action: Action,
    /// True when the WAF would have blocked but mode=monitor let it through.
    pub monitored: bool,
    pub status: u16,
    pub score: u32,
    pub findings: Vec<Finding>,
    /// Time spent inside the WAF (inspection only), microseconds.
    pub waf_us: u64,
    /// Upstream round trip, milliseconds (None if not forwarded).
    pub upstream_ms: Option<f64>,
    pub bytes_in: u64,
    /// ISO country code of the client (needs [geoip]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_org: Option<String>,
    /// Approximate client location, when `[geoip] country_db` is a City database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loc: Option<GeoLoc>,
    /// Name of the `[[bot.service_clients]]` entry the request matched ("internal service" class).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Request details for investigation (HTTP version, TLS, node, route, response, headers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forensics: Option<Box<Forensics>>,
}

/// Details of a request kept for investigation. Headers are captured for logged (non-allowed)
/// requests only, with credentials replaced (see `audit::redact`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Forensics {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_version: Option<String>,
    /// TLS server name the client asked for (when Denali terminates TLS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    /// Cluster node that handled the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// The `[[route]]` that served it (its host patterns).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// Response size from `Content-Length` and its type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resp_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resp_type: Option<String>,
    /// Threat feeds that list the client IP (`[[intel.feed]]` names).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub intel: Vec<String>,
    /// Request headers in arrival order, as `[name, value]`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<(String, String)>,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Truncate to at most `max` bytes on a char boundary.
pub fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Short unique id: 48-bit ms timestamp + 64 random bits, hex.
pub fn new_event_id() -> String {
    let r: u64 = rand::random();
    format!("{:012x}{:016x}", now_ms() & 0xffff_ffff_ffff, r)
}
