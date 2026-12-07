//! Audit log (hash-chained JSONL), in-memory event ring, live stream and statistics.
//! STUB: owned by the audit/dashboard workstream; the public API below is the contract.

use crate::core::Event;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::broadcast;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    /// JSONL file; None disables the on-disk log.
    pub path: Option<String>,
    /// Also write allowed requests (verbose).
    pub log_allowed: bool,
    /// Events kept in memory for the dashboard.
    pub ring_size: usize,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            path: Some("denali-audit.jsonl".into()),
            log_allowed: false,
            ring_size: 5000,
        }
    }
}

/// Filter for `Auditor::recent`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct EventFilter {
    pub action: Option<String>,
    pub ip: Option<String>,
    pub category: Option<String>,
    pub q: Option<String>,
    pub limit: Option<usize>,
}

pub struct Auditor {
    tx: broadcast::Sender<Arc<Event>>,
}

impl Auditor {
    /// Must be called inside a tokio runtime (spawns the writer task).
    pub fn new(_cfg: &AuditConfig) -> anyhow::Result<Self> {
        let (tx, _) = broadcast::channel(1024);
        Ok(Self { tx })
    }

    /// Hot path: must never block on disk I/O.
    pub fn record(&self, ev: Event) {
        let _ = self.tx.send(Arc::new(ev));
    }

    pub fn recent(&self, _f: &EventFilter) -> Vec<Arc<Event>> {
        Vec::new()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Event>> {
        self.tx.subscribe()
    }

    /// Aggregates for the dashboard (totals, per-action, per-category, top IPs/paths, latency, time series).
    pub fn stats(&self) -> serde_json::Value {
        serde_json::json!({})
    }

    /// Append Prometheus text-format metrics.
    pub fn prometheus(&self, _out: &mut String) {}

    /// Flush pending writes (called on shutdown).
    pub async fn flush(&self) {}
}

#[derive(Debug, Serialize)]
pub struct VerifyReport {
    pub records: u64,
    pub ok: bool,
    pub first_bad_line: Option<u64>,
    pub message: String,
}

/// Verify the hash chain of an audit file.
pub fn verify_file(_path: &std::path::Path) -> anyhow::Result<VerifyReport> {
    anyhow::bail!("not implemented")
}
