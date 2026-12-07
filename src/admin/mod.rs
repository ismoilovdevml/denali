//! Admin API, embedded dashboard and Prometheus /metrics on a separate listener.
//! STUB: owned by the audit/dashboard workstream; the public API below is the contract.

use crate::state::AppState;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminConfig {
    pub enabled: bool,
    pub listen: String,
    /// Bearer token for the API and dashboard login. Required when listen is not loopback.
    pub token: Option<String>,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "127.0.0.1:9090".into(),
            token: None,
        }
    }
}

pub async fn serve(_state: Arc<AppState>) -> anyhow::Result<()> {
    Ok(())
}
