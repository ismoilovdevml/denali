//! `[alert]`, `[[alert.channel]]` and `[[alert.rule]]`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `[alert]`: rules evaluated on this node's traffic and the channels they notify.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertConfig {
    /// Console address for the links in messages, e.g. `https://waf.example.com:9090`. Without it
    /// messages carry the filter but no link.
    pub console_url: Option<String>,
    /// Name of this node in messages. Default: the cluster node name, else the host name.
    pub node_name: Option<String>,
    /// Events waiting for evaluation; beyond it they are dropped and counted.
    pub queue_size: usize,
    /// Alerts kept for the console's history.
    pub history: usize,
    #[serde(rename = "channel")]
    pub channels: Vec<ChannelConfig>,
    #[serde(rename = "rule")]
    pub rules: Vec<AlertRule>,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            console_url: None,
            node_name: None,
            queue_size: 65_536,
            history: 500,
            channels: Vec::new(),
            rules: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// Telegram bot: `bot_token` (or `bot_token_file`) and `chat_id`.
    #[default]
    Telegram,
    /// Slack incoming webhook: `url` (or `url_file`).
    Slack,
    /// JSON POST of the alert to `url`, optionally signed with `hmac_secret`.
    Webhook,
}

impl ChannelKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChannelKind::Telegram => "telegram",
            ChannelKind::Slack => "slack",
            ChannelKind::Webhook => "webhook",
        }
    }
}

/// `[[alert.channel]]`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ChannelConfig {
    /// Name rules refer to (`channels = ["ops"]`).
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ChannelKind,
    /// slack / webhook: target URL.
    pub url: Option<String>,
    /// File holding the URL (Slack webhook URLs are secrets).
    pub url_file: Option<String>,
    /// telegram: bot token.
    pub bot_token: Option<String>,
    pub bot_token_file: Option<String>,
    /// telegram: chat, group or channel id (`-100…`) or `@channelname`.
    pub chat_id: Option<String>,
    /// telegram: API base URL (a proxy or a test server).
    pub api_url: String,
    /// webhook: HMAC-SHA256 key; the signature goes in `X-Denali-Signature: sha256=<hex>`.
    pub hmac_secret: Option<String>,
    pub hmac_secret_file: Option<String>,
    /// Extra HTTP headers.
    pub headers: BTreeMap<String, String>,
    /// PEM file with extra CA certificates.
    pub ca_file: Option<String>,
    pub timeout_secs: u64,
    /// Attempts per message (with 1 s, 2 s, 4 s ... between them).
    pub max_attempts: u32,
    /// Only alerts of at least this severity go to this channel.
    pub min_severity: Severity,
}

impl Default for ChannelConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: ChannelKind::Telegram,
            url: None,
            url_file: None,
            bot_token: None,
            bot_token_file: None,
            chat_id: None,
            api_url: "https://api.telegram.org".into(),
            hmac_secret: None,
            hmac_secret_file: None,
            headers: BTreeMap::new(),
            ca_file: None,
            timeout_secs: 10,
            max_attempts: 4,
            min_severity: Severity::Info,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    #[default]
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// Events matching `filter` within `window_secs` reach `threshold`.
    #[default]
    Threshold,
    /// One event matching `filter`; at most one message per `group_by` value per cooldown.
    Event,
    /// `filter` matches at least `threshold` percent of the events matching `of` in the window.
    Ratio,
    /// An operational check (`check`).
    Ops,
}

impl RuleKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleKind::Threshold => "threshold",
            RuleKind::Event => "event",
            RuleKind::Ratio => "ratio",
            RuleKind::Ops => "ops",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    /// One message per cooldown for the whole rule.
    None,
    #[default]
    Ip,
    Rule,
    Host,
    Path,
    Asn,
    Country,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpsCheck {
    /// Audit-log records dropped (queue full) within the window.
    AuditDropped,
    /// Audit-log write errors within the window.
    AuditWriteErrors,
    /// Event-index records dropped or write errors within the window.
    IndexDropped,
    /// SIEM sink records that failed after all retries, or were dropped, within the window.
    SinkFailed,
    /// Cluster peers that are not up (the value is how many).
    PeerDown,
    /// Events the alert engine itself dropped (queue full) within the window.
    AlertDropped,
}

impl OpsCheck {
    pub fn as_str(&self) -> &'static str {
        match self {
            OpsCheck::AuditDropped => "audit_dropped",
            OpsCheck::AuditWriteErrors => "audit_write_errors",
            OpsCheck::IndexDropped => "index_dropped",
            OpsCheck::SinkFailed => "sink_failed",
            OpsCheck::PeerDown => "peer_down",
            OpsCheck::AlertDropped => "alert_dropped",
        }
    }
}

/// `[[alert.rule]]`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertRule {
    pub name: String,
    pub kind: RuleKind,
    /// Event filter in the API's query syntax: `action=block&host=api.example.com`,
    /// `rule=sqli-*&not_ip=10.0.0.0/8`, `status=5xx`. Empty = every event (threshold, ratio `of`).
    pub filter: String,
    /// ratio: the events the share is taken of (default: every inspected request).
    pub of: String,
    /// threshold: events in the window; ratio: percent; ops: count (default 1).
    pub threshold: f64,
    pub window_secs: u64,
    /// ratio: no alert while fewer `of` events than this are in the window.
    pub min_events: u64,
    /// event: one message per value of this field per cooldown.
    pub group_by: GroupBy,
    /// ops: what to check.
    pub check: Option<OpsCheck>,
    pub severity: Severity,
    /// threshold, ratio, ops: repeat a firing alert after this long; event: per group value.
    pub cooldown_secs: u64,
    /// Channel names; empty = every channel.
    pub channels: Vec<String>,
    /// event: at most this many messages per `cooldown_secs` for the whole rule (one attack from
    /// many IPs is one burst, not a message per IP); further matches are counted and reported in
    /// the next message. 0 = no limit.
    pub max_messages: u32,
    /// Send a "resolved" message when a threshold, ratio or ops alert clears.
    pub notify_resolved: bool,
    pub enabled: bool,
}

impl Default for AlertRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: RuleKind::Threshold,
            filter: String::new(),
            of: String::new(),
            threshold: 0.0,
            window_secs: 60,
            min_events: 20,
            group_by: GroupBy::Ip,
            check: None,
            severity: Severity::Warning,
            cooldown_secs: 900,
            channels: Vec::new(),
            max_messages: 10,
            notify_resolved: true,
            enabled: true,
        }
    }
}

impl AlertConfig {
    /// Checked at load and reload; secrets files are read when a message is sent.
    pub fn validate(&self) -> anyhow::Result<()> {
        let mut names = std::collections::HashSet::new();
        for c in &self.channels {
            if c.name.trim().is_empty() {
                anyhow::bail!("[[alert.channel]] needs a name");
            }
            if !names.insert(c.name.as_str()) {
                anyhow::bail!("alert.channel {:?} is defined twice", c.name);
            }
            match c.kind {
                ChannelKind::Telegram => {
                    if c.bot_token.is_none() && c.bot_token_file.is_none() {
                        anyhow::bail!(
                            "alert.channel {:?}: telegram needs bot_token or bot_token_file",
                            c.name
                        );
                    }
                    if c.chat_id.as_deref().is_none_or(|s| s.trim().is_empty()) {
                        anyhow::bail!("alert.channel {:?}: telegram needs chat_id", c.name);
                    }
                }
                ChannelKind::Slack | ChannelKind::Webhook => {
                    if c.url.is_none() && c.url_file.is_none() {
                        anyhow::bail!(
                            "alert.channel {:?}: {} needs url or url_file",
                            c.name,
                            c.kind.as_str()
                        );
                    }
                    if let Some(u) = &c.url
                        && !(u.starts_with("https://") || u.starts_with("http://"))
                    {
                        anyhow::bail!("alert.channel {:?}: url must be http(s)", c.name);
                    }
                }
            }
        }
        let mut rules = std::collections::HashSet::new();
        for r in &self.rules {
            if r.name.trim().is_empty() {
                anyhow::bail!("[[alert.rule]] needs a name");
            }
            if !rules.insert(r.name.as_str()) {
                anyhow::bail!("alert.rule {:?} is defined twice", r.name);
            }
            for c in &r.channels {
                if !names.contains(c.as_str()) {
                    anyhow::bail!("alert.rule {:?}: no alert.channel named {c:?}", r.name);
                }
            }
            if !(10..=86_400).contains(&r.window_secs) {
                anyhow::bail!("alert.rule {:?}: window_secs must be 10 to 86400", r.name);
            }
            match r.kind {
                RuleKind::Threshold if r.threshold < 1.0 => {
                    anyhow::bail!(
                        "alert.rule {:?}: threshold needs a count of at least 1",
                        r.name
                    )
                }
                RuleKind::Ratio if !(r.threshold > 0.0 && r.threshold <= 100.0) => {
                    anyhow::bail!(
                        "alert.rule {:?}: ratio threshold is a percent (0 to 100)",
                        r.name
                    )
                }
                RuleKind::Ratio | RuleKind::Event if r.filter.trim().is_empty() => {
                    anyhow::bail!(
                        "alert.rule {:?}: {} needs a filter",
                        r.name,
                        r.kind.as_str()
                    )
                }
                RuleKind::Ops if r.check.is_none() => {
                    anyhow::bail!("alert.rule {:?}: ops needs check", r.name)
                }
                _ => {}
            }
            for q in [&r.filter, &r.of] {
                if q.contains("since_ms") || q.contains("until_ms") || q.contains("limit=") {
                    anyhow::bail!(
                        "alert.rule {:?}: the filter takes conditions only (the window is window_secs)",
                        r.name
                    );
                }
            }
        }
        if let Some(u) = &self.console_url
            && !(u.starts_with("https://") || u.starts_with("http://"))
        {
            anyhow::bail!("alert.console_url must start with http:// or https://");
        }
        Ok(())
    }
}
