//! TOML configuration. Each module owns its own section struct; this file only stitches them together.

use crate::core::Mode;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub tls: Option<TlsConfig>,
    pub waf: WafConfig,
    pub access: crate::rules::AccessConfig,
    pub detect: crate::detect::DetectConfig,
    pub bot: crate::bot::BotConfig,
    pub audit: crate::audit::AuditConfig,
    pub admin: crate::admin::AdminConfig,
    pub auth: crate::auth::AuthConfig,
    pub geoip: crate::geo::GeoConfig,
    pub cluster: crate::cluster::ClusterConfig,
    #[serde(rename = "route")]
    pub routes: Vec<RouteConfig>,
    #[serde(rename = "rule")]
    pub rules: Vec<crate::rules::RuleConfig>,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let cfg: Config = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> anyhow::Result<()> {
        if self.server.upstream.is_empty() && self.routes.is_empty() {
            anyhow::bail!("set server.upstream or at least one [[route]]");
        }
        for r in &self.routes {
            if r.upstream.is_empty() {
                anyhow::bail!("route {:?} has no upstream", r.hosts);
            }
        }
        Ok(())
    }

    /// Upstream base URL for a Host header (port stripped, case-insensitive).
    pub fn upstream_for(&self, host: &str) -> &str {
        let h = host.split(':').next().unwrap_or("").to_ascii_lowercase();
        for r in &self.routes {
            if r.hosts.iter().any(|x| host_matches(x, &h)) {
                return &r.upstream;
            }
        }
        &self.server.upstream
    }
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("*.") {
        host.ends_with(&format!(".{suffix}"))
    } else {
        p == host
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Plain HTTP listener.
    pub listen: Option<String>,
    /// Default upstream, e.g. "http://127.0.0.1:3000".
    pub upstream: String,
    /// Hard cap on request body size (bytes); larger requests get 413.
    pub max_body_bytes: usize,
    /// Bytes of body handed to inspectors.
    pub inspect_body_bytes: usize,
    /// CIDRs whose X-Forwarded-For / X-Real-IP we trust for the client address.
    pub trusted_proxies: Vec<String>,
    pub upstream_timeout_secs: u64,
    /// Set the Server header on WAF-generated pages to this value.
    pub server_header: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: Some("0.0.0.0:8080".into()),
            upstream: String::new(),
            max_body_bytes: 16 * 1024 * 1024,
            inspect_body_bytes: 512 * 1024,
            trusted_proxies: vec![],
            upstream_timeout_secs: 60,
            server_header: "denali".into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TlsConfig {
    pub listen: String,
    pub cert: String,
    pub key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct WafConfig {
    pub mode: Mode,
    /// Anomaly score at or above which a request is blocked.
    pub block_threshold: u32,
    /// Score at or above which a request is logged (but allowed).
    pub log_threshold: u32,
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Block,
            block_threshold: 5,
            log_threshold: 1,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteConfig {
    /// Exact hosts or "*.example.com" wildcards.
    pub hosts: Vec<String>,
    pub upstream: String,
}
