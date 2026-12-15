//! Network-facing building blocks shared by the listeners and the proxy: path and host
//! normalisation, connection limits, guarded body reading, TLS certificate handling,
//! the blocking inspection pool and upstream pools.

pub mod body;
pub mod conn;
pub mod host;
pub mod inspect;
pub mod path;
pub mod proxy_proto;
pub mod tls;
pub mod upstream;

use std::sync::{Mutex, Weak};

static PROXY: Mutex<Option<Weak<crate::proxy::Proxy>>> = Mutex::new(None);

/// Called by `Proxy::new`: the most recent proxy is the one whose counters [`stats_json`] reports.
pub(crate) fn register_stats(p: Weak<crate::proxy::Proxy>) {
    if let Ok(mut g) = PROXY.lock() {
        *g = Some(p);
    }
}

/// Connection, body, inspection-pool and upstream-health counters of the running proxy
/// (`null` before it starts). For the admin API and metrics, which only hold `AppState`.
pub fn stats_json() -> serde_json::Value {
    let p = PROXY
        .lock()
        .ok()
        .and_then(|g| g.as_ref().and_then(Weak::upgrade));
    p.map(|p| p.stats()).unwrap_or(serde_json::Value::Null)
}
