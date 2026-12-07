//! Attack detection engine (SQLi, XSS, RCE, LFI, SSRF, SSTI, JNDI, XXE, NoSQLi, prompt injection).
//! STUB: owned by the detection workstream; the public API below is the contract.

use crate::core::{Category, Finding, ReqView};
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
}

impl Default for DetectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            paranoia: 1,
            disabled_rules: vec![],
            llm_paths: vec![],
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
}

pub struct Engine {
    cfg: DetectConfig,
}

impl Engine {
    pub fn new(cfg: &DetectConfig) -> Self {
        Self { cfg: cfg.clone() }
    }

    /// Inspect path, query, headers, cookies and body. Must be fast (target: < 50 µs for a typical request).
    pub fn inspect(&self, _req: &ReqView) -> Vec<Finding> {
        let _ = &self.cfg;
        Vec::new()
    }

    pub fn catalog(&self) -> Vec<RuleInfo> {
        Vec::new()
    }
}
