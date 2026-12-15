//! Multi-node Denali: replicated bans and console overrides, a shared challenge secret check,
//! live-node heartbeat for rate-limit scaling, and a status view for the console.
//!
//! Model
//! * Every replicated item is a key with a last-writer-wins value stamped by a hybrid logical clock
//!   (`hlc`). Keys: `ban/<ip>`, `ov/<field>`, `bot/<field>`, `ai/<name>`, `rule/<id>` (`keys`).
//! * A local change is stamped, merged into the local store and queued for every peer. Each peer
//!   has a bounded outbox drained by its own task with exponential backoff, so the request path
//!   never waits on the network; a full queue drops the oldest change and anti-entropy repairs it.
//! * Anti-entropy: every `sync_interval_secs` each node fetches every peer's digest (64 bucket
//!   hashes) and pulls the buckets that differ. This is also the heartbeat: a peer is live while
//!   its digest answered within `peer_timeout_secs`.
//! * The store is saved to `state_file` so tombstones and automatic bans survive restarts.
//!
//! Integration (done by the integrator, see `docs/book/src/cluster.md`):
//! * start-up: `cluster::start(&state).await?` after `AppState::new`;
//! * automatic ban in the proxy: `cluster::on_ban(ip, secs, &reason)`;
//! * unban from the API: `cluster::on_unban(ip)`;
//! * `AppState::update_overrides`, after the save succeeded and before `*guard = next`:
//!   `cluster::on_overrides_saved(&guard, &next)`;
//! * every `bot.reconfigure(&cfg.bot)` / `BotGuard::new(&cfg.bot)`: pass `&cluster::effective_bot(&cfg.bot)`;
//! * admin listener, before its auth check: `if cluster::is_cluster_path(path) { return cluster::handle(req).await }`;
//! * console "Nodes" view: `cluster::status()`.

pub mod hlc;
mod http;
pub mod keys;
pub mod rate;
pub mod store;
mod transport;

#[cfg(test)]
mod tests;

pub use http::{handle, is_cluster_path};
pub use rate::{RateScale, scale_bot};

use crate::admin::overrides::Overrides;
use crate::bot::BotConfig;
use crate::config::Config;
use crate::core::now_ms;
use crate::net::tls::TlsReloader;
use crate::state::AppState;
use hlc::{Clock, Hlc};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use store::{Change, Store};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use transport::PeerUrl;

pub const PROTOCOL: u32 = 1;
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_ERRORS: usize = 32;
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const SAVE_EVERY_MS: u64 = 10_000;
const GC_EVERY_MS: u64 = 60_000;
const BAN_GRACE_MS: u64 = 60_000;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClusterConfig {
    /// Unique name of this node. Empty = the host name (the pod name in Kubernetes).
    pub node_name: String,
    /// Base URLs of the other nodes' cluster endpoint, e.g. "https://10.0.0.2:9444". Listing this
    /// node too is fine (it recognises itself). Empty peers and no `peers_dns` = cluster off.
    pub peers: Vec<String>,
    /// "host:port" resolved every sync round; every address becomes a peer (Kubernetes headless Service).
    pub peers_dns: Option<String>,
    /// Scheme for peers found through `peers_dns`.
    pub peers_dns_scheme: String,
    /// File holding the shared cluster token (16+ characters, same on every node).
    pub token_file: Option<String>,
    /// The token inline (prefer `token_file`).
    pub token: Option<String>,
    /// Own listener for cluster traffic, e.g. "0.0.0.0:9444". Unset = the endpoints are only
    /// served on the admin listener.
    pub listen: Option<String>,
    /// Open connections accepted on `listen` at once; more are closed right after accept.
    pub max_connections: usize,
    /// Certificate and key: server identity on `listen`, client identity towards peers.
    /// Re-read on SIGHUP.
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    /// CA that signs peer certificates. Unset = public web roots.
    pub tls_ca: Option<String>,
    /// Name to verify in peer certificates instead of the host in the peer URL.
    pub tls_server_name: Option<String>,
    /// On `listen`, accept only peers presenting a certificate signed by `tls_ca` (mTLS).
    pub require_client_cert: bool,
    /// Do not verify peer certificates (the token still authenticates). Testing only.
    pub insecure_skip_verify: bool,
    /// Anti-entropy and heartbeat period.
    pub sync_interval_secs: f64,
    /// A peer is counted live while its last successful sync is younger than this.
    pub peer_timeout_secs: f64,
    pub request_timeout_secs: f64,
    /// Bound on queued changes (outgoing queue and each peer's outbox).
    pub queue_size: usize,
    /// Changes per push request.
    pub batch_size: usize,
    /// How long deletes are remembered. A node partitioned for longer can bring a deleted item back.
    pub tombstone_ttl_secs: u64,
    /// Changes stamped further than this in the future are rejected.
    pub max_clock_skew_secs: u64,
    /// Replicated state. Default: `denali-cluster.json` next to the console state file.
    pub state_file: Option<String>,
    /// "none" or "divide" (each node enforces limit / live nodes). See `rate`.
    pub rate_scale: RateScale,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            node_name: String::new(),
            peers: Vec::new(),
            peers_dns: None,
            peers_dns_scheme: "https".into(),
            token_file: None,
            token: None,
            listen: None,
            max_connections: 128,
            tls_cert: None,
            tls_key: None,
            tls_ca: None,
            tls_server_name: None,
            require_client_cert: false,
            insecure_skip_verify: false,
            sync_interval_secs: 5.0,
            peer_timeout_secs: 15.0,
            request_timeout_secs: 5.0,
            queue_size: 10_000,
            batch_size: 500,
            tombstone_ttl_secs: 7 * 86_400,
            max_clock_skew_secs: 60,
            state_file: None,
            rate_scale: RateScale::None,
        }
    }
}

impl ClusterConfig {
    pub fn enabled(&self) -> bool {
        !self.peers.is_empty() || transport::non_empty(&self.peers_dns).is_some()
    }

    fn resolve_token(&self) -> anyhow::Result<String> {
        let t = match transport::non_empty(&self.token_file) {
            Some(p) => std::fs::read_to_string(p)
                .map_err(|e| anyhow::anyhow!("cluster.token_file {p}: {e}"))?
                .trim()
                .to_string(),
            None => self.token.clone().unwrap_or_default().trim().to_string(),
        };
        if t.len() < 16 {
            anyhow::bail!(
                "cluster: the cluster token is {} (set cluster.token_file to a file with 16+ random characters, the same on every node)",
                if t.is_empty() {
                    "missing"
                } else {
                    "shorter than 16 characters"
                }
            );
        }
        Ok(t)
    }

    fn node_name(&self) -> String {
        let n = self.node_name.trim();
        if !n.is_empty() {
            return n.to_string();
        }
        let host = std::env::var("HOSTNAME")
            .ok()
            .or_else(|| std::fs::read_to_string("/proc/sys/kernel/hostname").ok())
            .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        host.unwrap_or_else(|| format!("denali-{:08x}", rand::random::<u32>()))
    }
}

/// Startup checks for `[cluster]` (also used by `denali check`). Ok when the cluster is off.
pub fn validate(cfg: &Config) -> anyhow::Result<()> {
    let c = &cfg.cluster;
    if !c.enabled() {
        return Ok(());
    }
    if cfg.bot.challenge_secret.trim().is_empty() {
        anyhow::bail!(
            "cluster: bot.challenge_secret is empty. With [cluster] peers configured every node must use the same \
             challenge secret: otherwise a challenge pass issued by one node is rejected by the next node behind the \
             load balancer and visitors loop on the challenge page. Set bot.challenge_secret to the same random \
             string (32+ characters) on every node, e.g. `openssl rand -hex 32`."
        );
    }
    if transport::non_empty(&c.token_file).is_none()
        && c.token.as_deref().unwrap_or("").trim().is_empty()
    {
        anyhow::bail!(
            "cluster: set cluster.token_file (a file with the shared cluster token, the same on every node)"
        );
    }
    for p in &c.peers {
        PeerUrl::parse(p)?;
    }
    if !["http", "https"].contains(&c.peers_dns_scheme.as_str()) {
        anyhow::bail!("cluster.peers_dns_scheme must be http or https");
    }
    let name = c.node_name.trim();
    if name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        anyhow::bail!("cluster.node_name: at most 64 characters, letters, digits, - _ .");
    }
    if c.sync_interval_secs <= 0.0 || c.request_timeout_secs <= 0.0 {
        anyhow::bail!("cluster.sync_interval_secs and request_timeout_secs must be > 0");
    }
    if c.peer_timeout_secs < 2.0 * c.sync_interval_secs {
        anyhow::bail!("cluster.peer_timeout_secs must be at least 2 x sync_interval_secs");
    }
    if c.queue_size == 0 || c.batch_size == 0 || c.max_connections == 0 {
        anyhow::bail!("cluster.queue_size, batch_size and max_connections must be > 0");
    }
    if c.require_client_cert
        && (transport::non_empty(&c.listen).is_none()
            || transport::non_empty(&c.tls_cert).is_none()
            || transport::non_empty(&c.tls_key).is_none()
            || transport::non_empty(&c.tls_ca).is_none())
    {
        anyhow::bail!(
            "cluster.require_client_cert needs cluster.listen, tls_cert, tls_key and tls_ca \
             (mutual TLS is only possible on the cluster's own listener)"
        );
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------
// Status (console "Nodes" view)

#[derive(Clone, Debug, Default, Serialize)]
pub struct ClusterStatus {
    pub enabled: bool,
    pub node: String,
    pub version: String,
    pub protocol: u32,
    /// This node plus peers that answered within `peer_timeout_secs`.
    pub live_nodes: usize,
    pub rate_scale: Option<RateScale>,
    /// Replicated keys held here, of which tombstones (remembered deletes).
    pub entries: usize,
    pub tombstones: usize,
    pub counters: Counters,
    /// Most recent replication errors, newest last.
    pub errors: Vec<ReplError>,
    /// This node first, then the peers.
    pub nodes: Vec<NodeStatus>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Counters {
    /// Changes made on this node.
    pub local: u64,
    /// Changes delivered to peers (counted per peer).
    pub pushed: u64,
    /// Changes received (push or pull) and changes that won and were applied.
    pub received: u64,
    pub applied: u64,
    /// Received changes refused (malformed or stamped too far in the future).
    pub rejected: u64,
    /// Changes dropped from a full queue (anti-entropy re-sends them).
    pub dropped: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReplError {
    pub ts_ms: u64,
    pub peer: String,
    pub error: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct NodeStatus {
    pub name: String,
    pub url: String,
    #[serde(rename = "self")]
    pub is_self: bool,
    /// "self", "up", "down" or "unknown" (never reached).
    pub state: &'static str,
    pub version: String,
    /// Last successful exchange (ms since the epoch, 0 = never).
    pub last_seen_ms: u64,
    /// 0 when the last digests matched; otherwise ms since they last matched (or since first contact).
    pub lag_ms: u64,
    pub in_sync: bool,
    /// Changes waiting to be pushed to this peer, and age of the oldest one.
    pub outbox: usize,
    pub outbox_age_ms: u64,
    /// Peer clock minus ours, measured at the last sync (includes network delay).
    pub clock_skew_ms: i64,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
}

// ------------------------------------------------------------------------------------------
// Runtime

#[derive(Default)]
struct PeerInfo {
    name: String,
    instance: String,
    version: String,
    last_ok_ms: u64,
    first_contact_ms: u64,
    in_sync: bool,
    last_in_sync_ms: u64,
    clock_skew_ms: i64,
    failures: u32,
    last_error: Option<String>,
    is_self: bool,
}

struct Peer {
    url: String,
    addr: PeerUrl,
    from_dns: bool,
    outbox: Mutex<VecDeque<(u64, Change, u64)>>,
    next_seq: AtomicU64,
    notify: Notify,
    info: Mutex<PeerInfo>,
    removed: AtomicBool,
}

impl Peer {
    fn identified(&self) -> Option<bool> {
        let i = self.info.lock();
        (!i.instance.is_empty()).then_some(i.is_self)
    }
}

#[derive(Default)]
struct Stats {
    local: AtomicU64,
    pushed: AtomicU64,
    received: AtomicU64,
    applied: AtomicU64,
    rejected: AtomicU64,
    dropped: AtomicU64,
}

pub struct Cluster {
    state: Arc<AppState>,
    cfg: ClusterConfig,
    node: String,
    instance: String,
    token: String,
    clock: Clock,
    store: Mutex<Store>,
    /// Serialises remote application so ban effects are applied in store order.
    apply_lock: Mutex<()>,
    outbound: mpsc::Sender<Change>,
    outbound_rx: Mutex<Option<mpsc::Receiver<Change>>>,
    peers: RwLock<BTreeMap<String, Arc<Peer>>>,
    client: transport::Client,
    /// TLS on `cluster.listen` (None = plain HTTP); swapped by `reload_tls`.
    server_tls: Option<Arc<TlsReloader>>,
    /// Cancelled by `shutdown`: the listener stops accepting, the loops stop after their round.
    stop: CancellationToken,
    /// The listener, the sync loop, the fan-out and every peer sender.
    tasks: TaskTracker,
    stats: Stats,
    errors: Mutex<VecDeque<ReplError>>,
    live_nodes: AtomicUsize,
    applied_bot: Mutex<Option<(Arc<Config>, usize)>>,
    state_file: Option<PathBuf>,
    dirty: AtomicBool,
}

static GLOBAL: OnceLock<Arc<Cluster>> = OnceLock::new();

/// The running cluster of this process (None when `[cluster]` is off).
pub fn get() -> Option<&'static Arc<Cluster>> {
    GLOBAL.get()
}

/// Start replication when `[cluster]` is configured; a no-op otherwise. Call once after
/// `AppState::new`, inside the Tokio runtime. Errors are fatal configuration problems and are
/// also logged.
pub async fn start(state: &Arc<AppState>) -> anyhow::Result<()> {
    match Cluster::start(state.clone()).await {
        Ok(Some(c)) => {
            // The state's own handle drives the hooks (several nodes can share a process in tests);
            // the process-wide one serves `get()` / `handle()` / `status()`.
            let _ = state.cluster.set(c.clone());
            let _ = GLOBAL.set(c);
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(e) => {
            tracing::error!(error = %e, "cluster start-up failed");
            Err(e)
        }
    }
}

/// SIGHUP: re-read the cluster certificate files (listener and peer client). Logs the outcome;
/// a failure keeps the old certificates. A no-op when the cluster is off or uses no TLS.
pub fn reload_tls() {
    let Some(c) = get() else { return };
    match c.reload_tls() {
        Ok(true) => tracing::info!("cluster TLS certificates reloaded"),
        Ok(false) => {}
        Err(e) => tracing::error!(
            error = %e,
            "cluster TLS reload failed; keeping the old certificates"
        ),
    }
}

/// Graceful shutdown of the process-wide cluster (see [`Cluster::shutdown`]); a no-op when off.
pub async fn shutdown(deadline: tokio::time::Instant) {
    if let Some(c) = get() {
        c.shutdown(deadline).await;
    }
}

/// Hook: the proxy banned `ip` automatically (trap, scanner, rate limit). Never blocks.
pub fn on_ban(ip: IpAddr, secs: u64, reason: &str) {
    if let Some(c) = get() {
        c.record_ban(ip, secs, reason);
    }
}

/// Hook: an operator lifted the ban on `ip` (console or API). Never blocks.
pub fn on_unban(ip: IpAddr) {
    if let Some(c) = get() {
        c.record_unban(ip);
    }
}

/// Hook: a login endpoint blocked an account, IP or JA4 here (`crate::ato`). Never blocks.
pub fn on_ato_block(endpoint: &str, kind: &str, value: &str, until_ms: u64, count: u32) {
    if let Some(c) = get() {
        c.record_ato(
            endpoint,
            kind,
            value,
            json!({ "until_ms": until_ms, "count": count }),
        );
    }
}

/// Hook: an operator lifted a login-attack block. Never blocks.
pub fn on_ato_unblock(endpoint: &str, kind: &str, value: &str) {
    if let Some(c) = get() {
        c.record_ato(endpoint, kind, value, Value::Null);
    }
}

/// Hook: the console overrides were saved (mode, bot policy, rules, console bans). Call it inside
/// `AppState::update_overrides` while still holding the overrides lock, with the old and new value.
pub fn on_overrides_saved(prev: &Overrides, next: &Overrides) {
    if let Some(c) = get() {
        c.record_overrides(prev, next);
    }
}

/// The bot config to run: the configured one, divided by the live node count with
/// `rate_scale = "divide"`.
pub fn effective_bot(cfg: &BotConfig) -> BotConfig {
    match get() {
        Some(c) => scale_bot(cfg, c.cfg.rate_scale, c.live_nodes()),
        None => cfg.clone(),
    }
}

/// [`effective_bot`] for a given cluster handle (`AppState::cluster()`).
pub fn effective_bot_for(c: Option<&Arc<Cluster>>, cfg: &BotConfig) -> BotConfig {
    match c {
        Some(c) => scale_bot(cfg, c.cfg.rate_scale, c.live_nodes()),
        None => cfg.clone(),
    }
}

/// Status of a given cluster handle, or the "off" status.
pub fn status_for(c: Option<&Arc<Cluster>>) -> ClusterStatus {
    match c {
        Some(c) => c.status(),
        None => status(),
    }
}

/// Nodes, last seen, version, lag and replication errors.
pub fn status() -> ClusterStatus {
    match get() {
        Some(c) => c.status(),
        None => ClusterStatus {
            enabled: false,
            version: VERSION.into(),
            protocol: PROTOCOL,
            live_nodes: 1,
            ..Default::default()
        },
    }
}

impl Cluster {
    /// Build, seed from the local state and spawn the background tasks; None when the cluster is off.
    /// Does not register the process-wide instance (tests run several in one process).
    pub async fn start(state: Arc<AppState>) -> anyhow::Result<Option<Arc<Self>>> {
        let full = state.cfg.load_full();
        let cfg = full.cluster.clone();
        if !cfg.enabled() {
            return Ok(None);
        }
        validate(&full)?;
        let token = cfg.resolve_token()?;
        let peer_urls: Vec<PeerUrl> = cfg
            .peers
            .iter()
            .map(|p| PeerUrl::parse(p))
            .collect::<anyhow::Result<_>>()?;
        let needs_tls = peer_urls.iter().any(|p| p.https)
            || (cfg.peers_dns.is_some() && cfg.peers_dns_scheme == "https");
        for p in peer_urls.iter().filter(|p| !p.https && !p.is_loopback()) {
            tracing::warn!(peer = %p.host, "cluster peer uses http://: the cluster token and replicated state cross the network unencrypted");
        }
        if cfg.insecure_skip_verify {
            tracing::warn!(
                "cluster.insecure_skip_verify = true: peer certificates are not verified"
            );
        }
        let client = transport::Client::new(&cfg, token.clone(), needs_tls)?;
        let node = cfg.node_name();
        let state_file = match transport::non_empty(&cfg.state_file) {
            Some(p) => Some(PathBuf::from(p)),
            None => state
                .overrides_path
                .as_ref()
                .map(|p| p.with_file_name("denali-cluster.json")),
        };
        let (tx, rx) = mpsc::channel(cfg.queue_size);
        let listen = transport::non_empty(&cfg.listen).map(String::from);
        let server_tls = transport::server_tls(&cfg)?.map(TlsReloader::from_config);
        let c = Arc::new(Self {
            clock: Clock::new(&node),
            node,
            instance: format!("{:016x}", rand::random::<u64>()),
            token,
            store: Mutex::new(Store::default()),
            apply_lock: Mutex::new(()),
            outbound: tx,
            outbound_rx: Mutex::new(Some(rx)),
            peers: RwLock::new(BTreeMap::new()),
            client,
            server_tls,
            stop: CancellationToken::new(),
            tasks: TaskTracker::new(),
            stats: Stats::default(),
            errors: Mutex::new(VecDeque::new()),
            live_nodes: AtomicUsize::new(1),
            applied_bot: Mutex::new(None),
            state_file,
            dirty: AtomicBool::new(false),
            state,
            cfg,
        });
        c.load_state()?;
        c.seed()?;
        for (url, addr) in c.cfg.peers.clone().into_iter().zip(peer_urls) {
            c.add_peer(url, addr, false);
        }
        if let Some(addr) = listen {
            let l = tokio::net::TcpListener::bind(&addr)
                .await
                .map_err(|e| anyhow::anyhow!("cluster.listen {addr}: {e}"))?;
            let local = l.local_addr()?;
            if c.server_tls.is_none() && !local.ip().is_loopback() {
                tracing::warn!(%local, "cluster.listen without tls_cert/tls_key: cluster traffic is not encrypted");
            }
            c.tasks.spawn(c.clone().serve(l));
        }
        let rx = c.outbound_rx.lock().take();
        if let Some(rx) = rx {
            c.tasks.spawn(c.clone().fan_out(rx));
        }
        c.tasks.spawn(c.clone().sync_loop());
        tracing::info!(
            node = %c.node,
            peers = c.cfg.peers.len(),
            peers_dns = ?c.cfg.peers_dns,
            listen = ?c.cfg.listen,
            state_file = ?c.state_file,
            rate_scale = ?c.cfg.rate_scale,
            "cluster replication started"
        );
        Ok(Some(c))
    }

    /// Re-read `tls_cert`, `tls_key` and `tls_ca` (paths from start-up) for the listener and the
    /// peer client. Both are built first and swapped together, so an error changes nothing.
    /// New connections use the new files; established ones finish on the old. Ok(false) when this
    /// node uses no TLS at all.
    pub fn reload_tls(&self) -> anyhow::Result<bool> {
        let server = match &self.server_tls {
            Some(_) => transport::server_tls(&self.cfg)?,
            None => None,
        };
        let client = self.client.rebuild(&self.cfg)?;
        let changed = server.is_some() || client.is_some();
        if let (Some(r), Some(sc)) = (&self.server_tls, server) {
            r.replace(sc);
        }
        if let Some(pool) = client {
            self.client.install(pool);
        }
        Ok(changed)
    }

    /// Graceful stop: close `cluster.listen` and let the requests on it finish, finish the sync
    /// round in progress, push what the outboxes still hold, then save the state file. Waits until
    /// `deadline` at most (the main server's shutdown grace period).
    pub async fn shutdown(&self, deadline: tokio::time::Instant) {
        self.stop.cancel();
        self.tasks.close();
        if tokio::time::timeout_at(deadline, self.tasks.wait())
            .await
            .is_err()
        {
            tracing::warn!("cluster: shutdown grace period over with replication still in flight");
        }
        if let Err(e) = self.save_state() {
            tracing::error!(error = %e, "cluster: saving state at shutdown failed");
        }
    }

    pub fn node(&self) -> &str {
        &self.node
    }

    /// Ask every peer (not this node) the same console query; `path` is
    /// `/cluster/v1/query?what=...&...`. Answers in peer order: (node name, JSON or error).
    pub async fn query_peers(
        self: &Arc<Self>,
        path: &str,
    ) -> Vec<(String, Result<serde_json::Value, String>)> {
        let peers: Vec<Arc<Peer>> = self
            .peers
            .read()
            .values()
            .filter(|p| !p.removed.load(Ordering::Relaxed) && p.identified() != Some(true))
            .cloned()
            .collect();
        let mut set = tokio::task::JoinSet::new();
        for (i, p) in peers.into_iter().enumerate() {
            let me = self.clone();
            let path = path.to_string();
            set.spawn(async move {
                let name = {
                    let info = p.info.lock();
                    if info.name.is_empty() {
                        p.url.clone()
                    } else {
                        info.name.clone()
                    }
                };
                let r = me
                    .client
                    .call(&p.addr, ::http::Method::GET, &path, None)
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|b| {
                        serde_json::from_slice::<serde_json::Value>(&b)
                            .map_err(|e| format!("bad answer: {e}"))
                    });
                (i, name, r)
            });
        }
        let mut out = Vec::new();
        while let Some(Ok(x)) = set.join_next().await {
            out.push(x);
        }
        out.sort_by_key(|x| x.0);
        out.into_iter().map(|(_, n, r)| (n, r)).collect()
    }

    pub fn live_nodes(&self) -> usize {
        self.live_nodes.load(Ordering::Relaxed).max(1)
    }

    fn record_error(&self, peer: &str, error: String) {
        tracing::debug!(%peer, %error, "cluster replication error");
        let mut e = self.errors.lock();
        if e.len() >= MAX_ERRORS {
            e.pop_front();
        }
        e.push_back(ReplError {
            ts_ms: now_ms(),
            peer: peer.to_string(),
            error,
        });
    }

    // ---- local changes ------------------------------------------------------------------

    fn emit(&self, changes: Vec<Change>) {
        if changes.is_empty() {
            return;
        }
        self.dirty.store(true, Ordering::Relaxed);
        for c in changes {
            self.stats.local.fetch_add(1, Ordering::Relaxed);
            if self.outbound.try_send(c).is_err() {
                self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_ban(&self, ip: IpAddr, secs: u64, reason: &str) {
        let now = now_ms();
        let key = keys::ban_key(ip);
        let until = if secs == 0 { 0 } else { now + secs * 1000 };
        let mut s = self.store.lock();
        if let Some(e) = s.get(&key)
            && let Some((b, true)) = keys::parse_ban(&key, &e.value)
            && (b.until_ms == 0 || b.until_ms > now)
        {
            return; // a console ban stays a console ban
        }
        let c = Change {
            key,
            value: keys::ban_value(now, until, reason, false),
            hlc: self.clock.tick(now),
        };
        s.merge(c.clone());
        drop(s);
        self.emit(vec![c]);
    }

    pub fn record_ato(&self, endpoint: &str, kind: &str, value: &str, v: Value) {
        let key = keys::ato_key(endpoint, kind, value);
        if key.len() > 256 {
            return; // an account name too long to replicate: the block stays on this node
        }
        let c = Change {
            key,
            value: v,
            hlc: self.clock.tick(now_ms()),
        };
        self.store.lock().merge(c.clone());
        self.emit(vec![c]);
    }

    /// Apply `ato/` entries of the store to the login-attack tracker (`only` = these keys).
    fn apply_ato_from_store(&self, only: Option<&[String]>) {
        let now = now_ms();
        let entries: Vec<(String, Value)> = {
            let s = self.store.lock();
            s.iter()
                .filter(|(k, _)| {
                    k.starts_with(keys::ATO) && only.is_none_or(|o| o.iter().any(|x| x == *k))
                })
                .map(|(k, e)| (k.clone(), e.value.clone()))
                .collect()
        };
        let ato = self.state.ato.load();
        for (k, v) in entries {
            let Some((ep, kind, value)) = keys::parse_ato_key(&k) else {
                continue;
            };
            let (until, count) = keys::parse_ato_value(&v).unwrap_or((0, 0));
            ato.restore(ep, kind, value, until, count, now);
        }
    }

    pub fn record_unban(&self, ip: IpAddr) {
        let c = Change {
            key: keys::ban_key(ip),
            value: Value::Null,
            hlc: self.clock.tick(now_ms()),
        };
        self.store.lock().merge(c.clone());
        self.emit(vec![c]);
    }

    /// An API token was created, revoked (`value` = record) or purged (`Value::Null`) here.
    pub fn record_token(&self, id: &str, value: Value) {
        let c = Change {
            key: format!("{}{id}", keys::TOK),
            value,
            hlc: self.clock.tick(now_ms()),
        };
        self.store.lock().merge(c.clone());
        self.emit(vec![c]);
    }

    /// A local console user was created or changed (`value` = record) or deleted (`Value::Null`).
    pub fn record_user(&self, name: &str, value: Value) {
        let c = Change {
            key: format!("{}{name}", keys::USR),
            value,
            hlc: self.clock.tick(now_ms()),
        };
        self.store.lock().merge(c.clone());
        self.emit(vec![c]);
    }

    pub fn record_overrides(&self, prev: &Overrides, next: &Overrides) {
        let mut s = self.store.lock();
        let changes = keys::diff_edit(prev, next, &s, || self.clock.tick(now_ms()));
        for c in &changes {
            s.merge(c.clone());
        }
        drop(s);
        self.emit(changes);
    }

    /// Fold the local overrides file into the store as a write made when it was last saved, so a
    /// node that was down does not overwrite newer cluster state; then bring the local state in
    /// line with the merged store.
    fn seed(&self) -> anyhow::Result<()> {
        let ov = self.state.overrides.lock().clone();
        {
            let mut s = self.store.lock();
            let seed = Hlc::new(ov.updated_ms, 0, &self.node);
            for c in keys::diff(&ov, &s, || seed.clone()) {
                s.merge(c);
            }
        }
        self.apply_overrides_from_store("seed");
        // API tokens: fold the local file in as writes made when each record last changed, then
        // take the merged store as the truth (revocations made while this node was down win).
        {
            let mut s = self.store.lock();
            for r in self.state.auth.tokens.list() {
                s.merge(Change {
                    key: format!("{}{}", keys::TOK, r.id),
                    value: r.replicated_json(),
                    hlc: Hlc::new(r.updated_ms, 0, &self.node),
                });
            }
        }
        self.apply_tokens_from_store(None);
        // Local users: the same, keyed by name.
        {
            let mut s = self.store.lock();
            for u in self.state.auth.users.list() {
                s.merge(Change {
                    key: format!("{}{}", keys::USR, u.username),
                    value: serde_json::to_value(&u).unwrap_or(Value::Null),
                    hlc: Hlc::new(u.updated_ms, 0, &self.node),
                });
            }
        }
        self.apply_users_from_store(None);
        self.apply_ato_from_store(None);
        // The ban table was filled from the overrides file by AppState::new; the store decides.
        let now = now_ms();
        let bans: Vec<(IpAddr, Option<crate::admin::overrides::SavedBan>)> = self
            .store
            .lock()
            .iter()
            .filter_map(|(k, e)| {
                let ip = k.strip_prefix(keys::BAN)?.parse().ok()?;
                let live = keys::parse_ban(k, &e.value)
                    .map(|(b, _)| b)
                    .filter(|b| b.until_ms == 0 || b.until_ms > now);
                Some((ip, live))
            })
            .collect();
        for (ip, b) in &bans {
            match b {
                Some(b) => self.state.bans.restore(b),
                None => {
                    self.state.bans.unban(ip);
                }
            }
        }
        Ok(())
    }

    /// Apply `usr/` entries of the store to the local users (`only` = these keys, else all).
    fn apply_users_from_store(&self, only: Option<&[String]>) {
        let entries: Vec<(String, Value)> = {
            let s = self.store.lock();
            match only {
                Some(keys) => keys
                    .iter()
                    .filter_map(|k| s.get(k).map(|e| (k.clone(), e.value.clone())))
                    .collect(),
                None => s
                    .iter()
                    .filter(|(k, _)| k.starts_with(keys::USR))
                    .map(|(k, e)| (k.clone(), e.value.clone()))
                    .collect(),
            }
        };
        for (k, v) in entries {
            if let Some(name) = k.strip_prefix(keys::USR)
                && self.state.auth.users.apply_replicated(name, &v)
            {
                // Changed on another node (role, hosts, password, disabled, deleted): sessions
                // here carry the old values, so they end.
                self.state
                    .auth
                    .sessions
                    .remove_subject(&format!("{}:{name}", crate::auth::local::LOCAL_ID));
            }
        }
    }

    /// Apply `tok/` entries of the store to the local token list (`only` = these keys, else all).
    fn apply_tokens_from_store(&self, only: Option<&[String]>) {
        let entries: Vec<(String, Value)> = {
            let s = self.store.lock();
            match only {
                Some(keys) => keys
                    .iter()
                    .filter_map(|k| s.get(k).map(|e| (k.clone(), e.value.clone())))
                    .collect(),
                None => s
                    .iter()
                    .filter(|(k, _)| k.starts_with(keys::TOK))
                    .map(|(k, e)| (k.clone(), e.value.clone()))
                    .collect(),
            }
        };
        for (k, v) in entries {
            if let Some(id) = k.strip_prefix(keys::TOK) {
                self.state.auth.tokens.apply_replicated(id, &v);
            }
        }
    }

    /// Rewrite the console overrides from the store when they differ. Returns true when changed.
    fn apply_overrides_from_store(&self, origin: &str) -> bool {
        let now = now_ms();
        let cur = self.state.overrides.lock().clone();
        let mut next = cur.clone();
        if let Err(e) = keys::rebuild(&self.store.lock(), &mut next, now) {
            self.record_error(origin, format!("rebuilding console overrides: {e}"));
            return false;
        }
        if keys::desired(&next) == keys::desired(&cur) {
            return false;
        }
        let mut failed = None;
        let r = self
            .state
            .update_overrides_by(&format!("cluster:{origin}"), "replicated", |o| {
                if let Err(e) = keys::rebuild(&self.store.lock(), o, now) {
                    failed = Some(e);
                }
            });
        if let Some(e) = failed {
            self.record_error(origin, format!("rebuilding console overrides: {e}"));
            return false;
        }
        if let Err(e) = r {
            self.record_error(origin, format!("applying console overrides: {e}"));
            return false;
        }
        true
    }

    // ---- remote changes -----------------------------------------------------------------

    /// Merge changes from a peer and apply the winners to bans and overrides.
    /// Returns (applied, ignored, rejected, override keys changed).
    pub fn apply_remote(
        &self,
        origin: &str,
        changes: Vec<Change>,
    ) -> (usize, usize, usize, Vec<String>) {
        let _g = self.apply_lock.lock();
        let now = now_ms();
        let max_wall = now + self.cfg.max_clock_skew_secs * 1000;
        let (mut applied, mut ignored, mut rejected) = (0, 0, 0);
        let mut ov_keys = Vec::new();
        let mut ban_ips = BTreeSet::new();
        let mut tok_keys = Vec::new();
        let mut usr_keys = Vec::new();
        let mut ato_keys = Vec::new();
        self.stats
            .received
            .fetch_add(changes.len() as u64, Ordering::Relaxed);
        {
            let mut s = self.store.lock();
            for c in changes {
                if let Err(e) = keys::validate(&c) {
                    rejected += 1;
                    self.record_error(origin, format!("rejected change: {e}"));
                    continue;
                }
                if c.hlc.wall > max_wall {
                    rejected += 1;
                    self.record_error(
                        origin,
                        format!(
                            "rejected {}: stamped {} ms in the future (clock skew > {} s; check NTP on {})",
                            c.key,
                            c.hlc.wall - now,
                            self.cfg.max_clock_skew_secs,
                            c.hlc.node
                        ),
                    );
                    continue;
                }
                let was_ov = s
                    .get(&c.key)
                    .is_some_and(|e| keys::in_override_space(&c.key, &e.value));
                let is_ov = keys::in_override_space(&c.key, &c.value);
                let key = c.key.clone();
                self.clock.observe(&c.hlc);
                if s.merge(c) {
                    applied += 1;
                    if was_ov || is_ov {
                        ov_keys.push(key.clone());
                    }
                    if key.starts_with(keys::TOK) {
                        tok_keys.push(key.clone());
                    }
                    if key.starts_with(keys::USR) {
                        usr_keys.push(key.clone());
                    }
                    if key.starts_with(keys::ATO) {
                        ato_keys.push(key.clone());
                    }
                    if let Some(ip) = key.strip_prefix(keys::BAN).and_then(|s| s.parse().ok()) {
                        ban_ips.insert(ip);
                    }
                } else {
                    ignored += 1;
                }
            }
        }
        self.stats
            .applied
            .fetch_add(applied as u64, Ordering::Relaxed);
        self.stats
            .rejected
            .fetch_add(rejected as u64, Ordering::Relaxed);
        if applied > 0 {
            self.dirty.store(true, Ordering::Relaxed);
        }
        for ip in ban_ips {
            let key = keys::ban_key(ip);
            let cur = self
                .store
                .lock()
                .get(&key)
                .and_then(|e| keys::parse_ban(&key, &e.value));
            match cur {
                Some((b, _)) if b.until_ms == 0 || b.until_ms > now => self.state.bans.restore(&b),
                _ => {
                    self.state.bans.unban(&ip);
                    self.state.bot.forget(ip);
                }
            }
        }
        if !tok_keys.is_empty() {
            self.apply_tokens_from_store(Some(&tok_keys));
        }
        if !usr_keys.is_empty() {
            self.apply_users_from_store(Some(&usr_keys));
        }
        if !ato_keys.is_empty() {
            self.apply_ato_from_store(Some(&ato_keys));
        }
        if !ov_keys.is_empty() && !self.apply_overrides_from_store(origin) {
            ov_keys.clear();
        }
        (applied, ignored, rejected, ov_keys)
    }

    async fn apply_remote_async(self: &Arc<Self>, origin: String, changes: Vec<Change>) -> Value {
        if changes.is_empty() {
            return json!({ "applied": 0, "ignored": 0, "rejected": 0 });
        }
        let me = self.clone();
        let o = origin.clone();
        let r = tokio::task::spawn_blocking(move || me.apply_remote(&o, changes)).await;
        match r {
            Ok((applied, ignored, rejected, ov_keys)) => {
                if !ov_keys.is_empty() {
                    self.state
                        .audit
                        .record_admin(
                            &format!("cluster:{origin}"),
                            "cluster_sync",
                            json!({ "keys": ov_keys }),
                        )
                        .await;
                }
                json!({ "applied": applied, "ignored": ignored, "rejected": rejected })
            }
            Err(e) => {
                self.record_error(&origin, format!("apply task failed: {e}"));
                json!({ "error": e.to_string() })
            }
        }
    }

    // ---- peers --------------------------------------------------------------------------

    fn add_peer(self: &Arc<Self>, url: String, addr: PeerUrl, from_dns: bool) {
        let mut peers = self.peers.write();
        if peers.contains_key(&url) {
            return;
        }
        let p = Arc::new(Peer {
            url: url.clone(),
            addr,
            from_dns,
            outbox: Mutex::new(VecDeque::new()),
            next_seq: AtomicU64::new(1),
            notify: Notify::new(),
            info: Mutex::new(PeerInfo::default()),
            removed: AtomicBool::new(false),
        });
        peers.insert(url, p.clone());
        self.tasks.spawn(self.clone().sender(p));
    }

    fn peer_list(&self) -> Vec<Arc<Peer>> {
        self.peers.read().values().cloned().collect()
    }

    async fn discover(self: &Arc<Self>) {
        let Some(target) = transport::non_empty(&self.cfg.peers_dns).map(String::from) else {
            return;
        };
        let addrs: BTreeSet<String> = match tokio::net::lookup_host(&target).await {
            Ok(it) => it
                .map(|a| format!("{}://{}", self.cfg.peers_dns_scheme, a))
                .collect(),
            Err(e) => {
                self.record_error(&target, format!("peers_dns lookup: {e}"));
                return;
            }
        };
        for a in &addrs {
            if let Ok(u) = PeerUrl::parse(a) {
                self.add_peer(a.clone(), u, true);
            }
        }
        let mut peers = self.peers.write();
        let gone: Vec<String> = peers
            .values()
            .filter(|p| p.from_dns && !addrs.contains(&p.url))
            .map(|p| p.url.clone())
            .collect();
        for g in gone {
            if let Some(p) = peers.remove(&g) {
                p.removed.store(true, Ordering::Relaxed);
                p.notify.notify_one();
            }
        }
    }

    /// Copy every local change into each peer's bounded outbox. On shutdown the changes already
    /// queued are handed to the senders once more, then it stops.
    async fn fan_out(self: Arc<Self>, mut rx: mpsc::Receiver<Change>) {
        let cap = self.cfg.queue_size;
        loop {
            let (first, last_round) = tokio::select! {
                c = rx.recv() => match c {
                    Some(c) => (Some(c), false),
                    None => return,
                },
                _ = self.stop.cancelled() => (None, true),
            };
            let mut batch: Vec<Change> = first.into_iter().collect();
            while batch.len() < cap {
                match rx.try_recv() {
                    Ok(c) => batch.push(c),
                    Err(_) => break,
                }
            }
            if !batch.is_empty() {
                self.distribute(batch);
            }
            if last_round {
                return;
            }
        }
    }

    fn distribute(&self, batch: Vec<Change>) {
        let cap = self.cfg.queue_size;
        let now = now_ms();
        for p in self.peer_list() {
            if p.identified() == Some(true) {
                continue;
            }
            let mut q = p.outbox.lock();
            for c in &batch {
                let seq = p.next_seq.fetch_add(1, Ordering::Relaxed);
                q.push_back((seq, c.clone(), now));
            }
            let mut dropped = 0;
            while q.len() > cap {
                q.pop_front();
                dropped += 1;
            }
            drop(q);
            if dropped > 0 {
                self.stats.dropped.fetch_add(dropped, Ordering::Relaxed);
            }
            p.notify.notify_one();
        }
    }

    /// Push one peer's outbox, oldest first, with exponential backoff on failure. After shutdown
    /// it keeps pushing while the outbox has changes and the pushes succeed, and stops at the
    /// first wait (empty outbox, backoff); `shutdown` bounds this by the grace period.
    async fn sender(self: Arc<Self>, p: Arc<Peer>) {
        let interval = Duration::from_secs_f64(self.cfg.sync_interval_secs);
        let mut backoff = Duration::from_millis(250);
        loop {
            if p.removed.load(Ordering::Relaxed) {
                return;
            }
            match p.identified() {
                None => {
                    // Wait for the first digest exchange to learn whether this URL is us.
                    tokio::select! {
                        biased;
                        _ = self.stop.cancelled() => return,
                        _ = tokio::time::sleep(interval) => {}
                        _ = p.notify.notified() => {}
                    }
                    continue;
                }
                Some(true) => {
                    p.outbox.lock().clear();
                    tokio::select! {
                        biased;
                        _ = self.stop.cancelled() => return,
                        _ = p.notify.notified() => {}
                    }
                    continue;
                }
                Some(false) => {}
            }
            let batch: Vec<(u64, Change)> = p
                .outbox
                .lock()
                .iter()
                .take(self.cfg.batch_size)
                .map(|(s, c, _)| (*s, c.clone()))
                .collect();
            let Some(last) = batch.last().map(|b| b.0) else {
                tokio::select! {
                    biased;
                    _ = self.stop.cancelled() => return,
                    _ = p.notify.notified() => {}
                }
                continue;
            };
            let body = json!({
                "from": self.node,
                "instance": self.instance,
                "changes": batch.iter().map(|b| &b.1).collect::<Vec<_>>(),
            });
            let r = self
                .client
                .call(
                    &p.addr,
                    ::http::Method::POST,
                    "/cluster/v1/changes",
                    Some(serde_json::to_vec(&body).unwrap_or_default()),
                )
                .await;
            match r {
                Ok(_) => {
                    p.outbox.lock().retain(|(s, _, _)| *s > last);
                    self.stats
                        .pushed
                        .fetch_add(batch.len() as u64, Ordering::Relaxed);
                    backoff = Duration::from_millis(250);
                }
                Err(e) => {
                    self.peer_failed(&p, format!("push: {e}"));
                    tokio::select! {
                        biased;
                        _ = self.stop.cancelled() => return,
                        _ = tokio::time::sleep(backoff) => {}
                        _ = p.notify.notified() => {}
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
    }

    fn peer_failed(&self, p: &Peer, e: String) {
        {
            let mut i = p.info.lock();
            i.failures = i.failures.saturating_add(1);
            i.last_error = Some(e.clone());
        }
        self.record_error(&p.url, e);
    }

    /// Heartbeat + anti-entropy with one peer: compare digests, pull the buckets that differ.
    async fn sync_peer(self: Arc<Self>, p: Arc<Peer>) {
        let t0 = now_ms();
        let d = match self
            .client
            .call(&p.addr, ::http::Method::GET, "/cluster/v1/digest", None)
            .await
            .and_then(|b| Ok(serde_json::from_slice::<DigestResponse>(&b)?))
        {
            Ok(d) => d,
            Err(e) => {
                self.peer_failed(&p, format!("digest: {e}"));
                return;
            }
        };
        let now = now_ms();
        let was_unidentified;
        {
            let mut i = p.info.lock();
            was_unidentified = i.instance.is_empty();
            i.instance = d.instance.clone();
            i.is_self = d.instance == self.instance;
            i.name = d.node.clone();
            i.version = d.version.clone();
            i.last_ok_ms = now;
            if i.first_contact_ms == 0 {
                i.first_contact_ms = now;
            }
            i.failures = 0;
            i.last_error = None;
            i.clock_skew_ms = d.time_ms as i64 - ((t0 + now) / 2) as i64;
        }
        if was_unidentified || !p.outbox.lock().is_empty() {
            p.notify.notify_one();
        }
        if d.instance == self.instance {
            return;
        }
        if d.node == self.node {
            self.record_error(
                &p.url,
                format!(
                    "peer uses the same node_name {:?} as this node; names must be unique",
                    d.node
                ),
            );
        }
        if d.protocol != PROTOCOL {
            self.peer_failed(
                &p,
                format!(
                    "protocol {} (this node speaks {PROTOCOL}); upgrade the older node",
                    d.protocol
                ),
            );
            return;
        }
        let ours = self.store.lock().digest();
        let differ: Vec<usize> = ours
            .iter()
            .enumerate()
            .filter(|(i, h)| d.buckets.get(*i) != Some(*h))
            .map(|(i, _)| i)
            .collect();
        {
            let mut i = p.info.lock();
            i.in_sync = differ.is_empty();
            if i.in_sync {
                i.last_in_sync_ms = now;
            }
        }
        if differ.is_empty() {
            return;
        }
        let list = differ
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let snap = match self
            .client
            .call(
                &p.addr,
                ::http::Method::GET,
                &format!("/cluster/v1/snapshot?buckets={list}"),
                None,
            )
            .await
            .and_then(|b| Ok(serde_json::from_slice::<SnapshotResponse>(&b)?))
        {
            Ok(s) => s,
            Err(e) => {
                self.peer_failed(&p, format!("snapshot: {e}"));
                return;
            }
        };
        self.apply_remote_async(d.node, snap.changes).await;
    }

    async fn sync_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs_f64(self.cfg.sync_interval_secs));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let (mut last_save, mut last_gc) = (0u64, now_ms());
        loop {
            // A round in progress finishes; shutdown only prevents the next one.
            tokio::select! {
                biased;
                _ = self.stop.cancelled() => return,
                _ = tick.tick() => {}
            }
            self.discover().await;
            let mut set = tokio::task::JoinSet::new();
            for p in self.peer_list() {
                set.spawn(self.clone().sync_peer(p));
            }
            while set.join_next().await.is_some() {}
            self.update_liveness();
            let now = now_ms();
            if now.saturating_sub(last_gc) >= GC_EVERY_MS {
                last_gc = now;
                let n = self
                    .store
                    .lock()
                    .gc(now, self.cfg.tombstone_ttl_secs * 1000, BAN_GRACE_MS);
                if n > 0 {
                    self.dirty.store(true, Ordering::Relaxed);
                }
            }
            if now.saturating_sub(last_save) >= SAVE_EVERY_MS && self.dirty.load(Ordering::Relaxed)
            {
                last_save = now;
                let me = self.clone();
                if let Ok(Err(e)) = tokio::task::spawn_blocking(move || me.save_state()).await {
                    self.record_error("local", format!("saving cluster state: {e}"));
                }
            }
        }
    }

    fn update_liveness(&self) {
        let now = now_ms();
        let timeout = (self.cfg.peer_timeout_secs * 1000.0) as u64;
        let live = 1 + self
            .peer_list()
            .iter()
            .filter(|p| {
                let i = p.info.lock();
                !i.is_self && i.last_ok_ms > 0 && now.saturating_sub(i.last_ok_ms) <= timeout
            })
            .map(|p| p.info.lock().instance.clone())
            .collect::<BTreeSet<_>>()
            .len();
        let old = self.live_nodes.swap(live, Ordering::Relaxed);
        if old != live {
            tracing::info!(node = %self.node, from = old, to = live, "cluster live nodes changed");
        }
        if self.cfg.rate_scale == RateScale::Divide {
            let cfg = self.state.cfg.load_full();
            let mut applied = self.applied_bot.lock();
            let same = applied
                .as_ref()
                .is_some_and(|(c, n)| Arc::ptr_eq(c, &cfg) && *n == live);
            if !same {
                self.state
                    .bot
                    .reconfigure(&scale_bot(&cfg.bot, RateScale::Divide, live));
                *applied = Some((cfg, live));
            }
        }
    }

    // ---- persistence --------------------------------------------------------------------

    fn load_state(&self) -> anyhow::Result<()> {
        let Some(p) = &self.state_file else {
            return Ok(());
        };
        let data = match std::fs::read(p) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => anyhow::bail!("cluster state {}: {e}", p.display()),
        };
        let f: StateFile = serde_json::from_slice(&data).map_err(|e| {
            anyhow::anyhow!(
                "cluster state {}: {e} (fix or move the file away)",
                p.display()
            )
        })?;
        let mut s = self.store.lock();
        for c in f.changes {
            if keys::validate(&c).is_ok() {
                self.clock.observe(&c.hlc);
                s.merge(c);
            }
        }
        tracing::info!(path = %p.display(), entries = s.len(), "cluster state loaded");
        Ok(())
    }

    fn save_state(&self) -> anyhow::Result<()> {
        let Some(p) = &self.state_file else {
            return Ok(());
        };
        self.dirty.store(false, Ordering::Relaxed);
        let f = StateFile {
            node: self.node.clone(),
            changes: self.store.lock().all_changes(),
        };
        write_atomic(p, &serde_json::to_vec(&f)?)
    }

    // ---- views --------------------------------------------------------------------------

    fn digest(&self) -> DigestResponse {
        let s = self.store.lock();
        DigestResponse {
            protocol: PROTOCOL,
            node: self.node.clone(),
            instance: self.instance.clone(),
            version: VERSION.into(),
            entries: s.len(),
            buckets: s.digest(),
            time_ms: now_ms(),
            live_nodes: self.live_nodes(),
        }
    }

    fn snapshot(&self, buckets: Option<Vec<usize>>) -> SnapshotResponse {
        let s = self.store.lock();
        let changes = match buckets {
            Some(b) => b.into_iter().flat_map(|i| s.bucket_changes(i)).collect(),
            None => s.all_changes(),
        };
        SnapshotResponse {
            node: self.node.clone(),
            changes,
        }
    }

    pub fn status(&self) -> ClusterStatus {
        let now = now_ms();
        let timeout = (self.cfg.peer_timeout_secs * 1000.0) as u64;
        let (entries, tombstones) = {
            let s = self.store.lock();
            (s.len(), s.tombstones())
        };
        let mut nodes = vec![NodeStatus {
            name: self.node.clone(),
            url: self.cfg.listen.clone().unwrap_or_default(),
            is_self: true,
            state: "self",
            version: VERSION.into(),
            last_seen_ms: now,
            in_sync: true,
            ..Default::default()
        }];
        for p in self.peer_list() {
            let i = p.info.lock();
            if i.is_self {
                continue;
            }
            let (outbox, oldest) = {
                let q = p.outbox.lock();
                (q.len(), q.front().map(|x| x.2))
            };
            let state = if i.last_ok_ms == 0 {
                if i.failures > 0 { "down" } else { "unknown" }
            } else if now.saturating_sub(i.last_ok_ms) <= timeout {
                "up"
            } else {
                "down"
            };
            let since = if i.last_in_sync_ms > 0 {
                i.last_in_sync_ms
            } else {
                i.first_contact_ms
            };
            nodes.push(NodeStatus {
                name: i.name.clone(),
                url: p.url.clone(),
                is_self: false,
                state,
                version: i.version.clone(),
                last_seen_ms: i.last_ok_ms,
                lag_ms: if i.in_sync || since == 0 {
                    0
                } else {
                    now.saturating_sub(since)
                },
                in_sync: i.in_sync,
                outbox,
                outbox_age_ms: oldest.map_or(0, |t| now.saturating_sub(t)),
                clock_skew_ms: i.clock_skew_ms,
                consecutive_failures: i.failures,
                last_error: i.last_error.clone(),
            });
        }
        let st = &self.stats;
        let ld = |a: &AtomicU64| a.load(Ordering::Relaxed);
        ClusterStatus {
            enabled: true,
            node: self.node.clone(),
            version: VERSION.into(),
            protocol: PROTOCOL,
            live_nodes: self.live_nodes(),
            rate_scale: Some(self.cfg.rate_scale),
            entries,
            tombstones,
            counters: Counters {
                local: ld(&st.local),
                pushed: ld(&st.pushed),
                received: ld(&st.received),
                applied: ld(&st.applied),
                rejected: ld(&st.rejected),
                dropped: ld(&st.dropped),
            },
            errors: self.errors.lock().iter().cloned().collect(),
            nodes,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DigestResponse {
    pub protocol: u32,
    pub node: String,
    pub instance: String,
    pub version: String,
    pub entries: usize,
    pub buckets: Vec<String>,
    pub time_ms: u64,
    pub live_nodes: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SnapshotResponse {
    pub node: String,
    pub changes: Vec<Change>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PushRequest {
    pub from: String,
    #[serde(default)]
    pub instance: String,
    pub changes: Vec<Change>,
}

#[derive(Serialize, Deserialize)]
struct StateFile {
    node: String,
    changes: Vec<Change>,
}

/// Temp file in the same directory, fsync, rename, fsync the directory; mode 0600.
fn write_atomic(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".tmp-{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(data)?;
        f.sync_all()?;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}
