//! Bot and AI-agent defense: rate limits, AI crawler policy, JA4 fingerprint checks,
//! proof-of-work challenge, trap paths and scanner behaviour.
//! STUB: owned by the bot workstream; the public API below is the contract.

pub mod ja4;

use crate::core::{Action, Finding, ReqView};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BotConfig {
    pub enabled: bool,
}

/// Result of a bot check. `action` forces an outcome regardless of the anomaly score
/// (e.g. Challenge for an unverified client, Block for a trap hit). `ban_secs` asks the caller to ban the IP.
#[derive(Debug, Default)]
pub struct BotVerdict {
    pub findings: Vec<Finding>,
    pub action: Option<Action>,
    pub ban_secs: Option<u64>,
}

pub struct BotGuard {}

impl BotGuard {
    pub fn new(_cfg: &BotConfig) -> Self {
        Self {}
    }
    pub fn reconfigure(&self, _cfg: &BotConfig) {}

    /// Runs before the detection engine on every request.
    pub fn check(&self, _req: &ReqView, _now_ms: u64) -> BotVerdict {
        BotVerdict::default()
    }

    /// Called after the response status is known (feeds 404-ratio / scanner behaviour).
    pub fn observe(&self, _ip: IpAddr, _path: &str, _status: u16, _now_ms: u64) {}

    /// Serves internal endpoints under `/.denali/` (challenge verify, assets). None = not ours.
    pub fn handle_internal(&self, _req: &ReqView, _now_ms: u64) -> Option<http::Response<Bytes>> {
        None
    }

    /// The interstitial page sent when the action is Challenge.
    pub fn challenge_response(&self, _req: &ReqView, _now_ms: u64) -> http::Response<Bytes> {
        http::Response::builder()
            .status(403)
            .body(Bytes::from_static(b"challenge"))
            .unwrap()
    }

    pub fn stats(&self) -> serde_json::Value {
        serde_json::json!({})
    }
}
