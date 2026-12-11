//! Cluster-wide rate limits through Valkey / Redis (`[rate_store]`).
//!
//! Every node keeps deciding on its own, in memory, with no network call on the request path. A
//! client's requests are counted in fixed windows (`window_secs`) and the limit is checked
//! against a sliding estimate: the previous window's count weighted by how much of it still
//! overlaps, plus the current window's. While a client stays below `local_share` of its limit on
//! this node, nothing leaves the node. Once it passes that ("hot"), every `sync_ms` the node adds
//! its new requests to the client's shared counter in the store (one pipelined round trip for all
//! hot clients) and gets back the total of every node, so the limit holds for the cluster within
//! one sync interval.
//!
//! A limit of `rps` with `burst` becomes `max(rps * window_secs, burst)` requests per sliding
//! window, so the sustained rate across the cluster is `rps`. The node's own token buckets keep
//! working underneath (they shape the bursts), so a single node never lets more through than
//! before. When the store cannot be reached the shared check is skipped (the local limits still
//! apply) and the console shows why.
//!
//! Keys are `<key_prefix>{<hash>}:<window>`: the hash (SHA-256 of the limit and the client) keeps
//! IP addresses, API keys and session ids out of the store, and the braces keep both windows of a
//! client in one Redis Cluster slot. A single Valkey / Redis (or one behind Sentinel or a proxy)
//! is supported; cluster redirects are not followed.

pub mod resp;

use dashmap::DashMap;
use parking_lot::Mutex;
use resp::{Conn, Reply, Target};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// `[rate_store]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct RateStoreConfig {
    /// `redis://host:6379/0`, `rediss://` for TLS (`valkey://` works too). Unset = off.
    pub url: Option<String>,
    /// Username for ACL auth (Redis 6+ / Valkey).
    pub username: Option<String>,
    /// File holding the password (preferred over a password in the URL).
    pub password_file: Option<String>,
    /// PEM file with extra CA certificates for `rediss://`.
    pub ca_file: Option<String>,
    pub key_prefix: String,
    /// Counting window; a limit becomes `max(rps * window_secs, burst)` per window.
    pub window_secs: u64,
    /// How often hot counters are pushed and the totals read.
    pub sync_ms: u64,
    /// Round-trip budget (connect or one pipeline).
    pub timeout_ms: u64,
    /// A client is synced once it reaches this share of its limit on one node.
    pub local_share: f64,
    /// Clients tracked per node; beyond it new ones are decided by the local limits only.
    pub max_keys: usize,
}

impl Default for RateStoreConfig {
    fn default() -> Self {
        Self {
            url: None,
            username: None,
            password_file: None,
            ca_file: None,
            key_prefix: "denali:rl:".into(),
            window_secs: 10,
            sync_ms: 250,
            timeout_ms: 500,
            local_share: 0.1,
            max_keys: 200_000,
        }
    }
}

impl RateStoreConfig {
    pub fn enabled(&self) -> bool {
        self.url.as_deref().is_some_and(|u| !u.trim().is_empty())
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled() {
            return Ok(());
        }
        Target::parse(self.url.as_deref().unwrap_or(""))
            .map_err(|e| anyhow::anyhow!("rate_store.url: {e}"))?;
        if !(1..=3600).contains(&self.window_secs) {
            anyhow::bail!("rate_store.window_secs must be 1 to 3600");
        }
        if !(20..=10_000).contains(&self.sync_ms) {
            anyhow::bail!("rate_store.sync_ms must be 20 to 10000");
        }
        if !(10..=10_000).contains(&self.timeout_ms) {
            anyhow::bail!("rate_store.timeout_ms must be 10 to 10000");
        }
        if !(self.local_share > 0.0 && self.local_share <= 1.0) {
            anyhow::bail!("rate_store.local_share must be above 0 and at most 1");
        }
        Ok(())
    }
}

/// Counts and the store's view of one client under one limit.
#[derive(Default)]
struct Entry {
    window: u64,
    /// This node's requests in `window`.
    local: u64,
    /// Not yet sent to the store.
    pending: u64,
    /// Sent, answer not yet applied.
    inflight: u64,
    /// The store's totals (every node) for `window` and the one before.
    known_cur: u64,
    known_prev: u64,
    hot: bool,
    last_ms: u64,
}

impl Entry {
    /// Move to `w`: the current window becomes the previous one.
    fn roll(&mut self, w: u64) {
        if self.window == w {
            return;
        }
        if w == self.window + 1 {
            self.known_prev = self.known_cur.max(self.local);
        } else {
            self.known_prev = 0;
        }
        self.known_cur = 0;
        self.local = 0;
        self.pending = 0;
        self.inflight = 0;
        self.hot = false;
        self.window = w;
    }
}

/// One counter update in a sync: the store key, the window, how many to add.
pub struct Push {
    pub key: String,
    redis_key: String,
    window: u64,
    delta: u64,
}

/// Totals per push: (this window, the window before).
pub type SyncFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Vec<(u64, u64)>, String>> + Send + 'a>,
>;

/// Where the counters live (the store, or a fake in tests).
pub trait Backend: Send + Sync {
    /// For each push: add `delta` to `<redis_key>:<window>` and return (that total, the total of
    /// window - 1).
    fn sync<'a>(&'a self, pushes: &'a [Push], ttl_ms: u64) -> SyncFuture<'a>;
}

pub struct Dist {
    cfg: RateStoreConfig,
    map: DashMap<String, Entry>,
    /// Entries in `map` (kept here: `DashMap::len` locks every shard).
    count: std::sync::atomic::AtomicUsize,
    /// Keys of the hot entries: a sync visits these, not the whole table.
    hot: DashMap<String, ()>,
    /// Window of the last sweep of idle entries (once per window).
    swept: AtomicU64,
    window_ms: u64,
    target: String,
    healthy: AtomicBool,
    last_ok_ms: AtomicU64,
    last_error: Mutex<Option<(u64, String)>>,
    rtt_us: AtomicU64,
    syncs: AtomicU64,
    limited: AtomicU64,
    local_only: AtomicU64,
}

fn hash_key(prefix: &str, key: &str) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(key.as_bytes());
    let mut h = String::with_capacity(32);
    for b in &d[..16] {
        h.push_str(&format!("{b:02x}"));
    }
    format!("{prefix}{{{h}}}")
}

impl Dist {
    pub fn new(cfg: &RateStoreConfig) -> Self {
        let target = cfg
            .url
            .as_deref()
            .and_then(|u| Target::parse(u).ok())
            .map(|t| t.display())
            .unwrap_or_default();
        Self {
            cfg: cfg.clone(),
            map: DashMap::new(),
            count: std::sync::atomic::AtomicUsize::new(0),
            hot: DashMap::new(),
            swept: AtomicU64::new(0),
            window_ms: cfg.window_secs.max(1) * 1000,
            target,
            healthy: AtomicBool::new(true),
            last_ok_ms: AtomicU64::new(0),
            last_error: Mutex::new(None),
            rtt_us: AtomicU64::new(0),
            syncs: AtomicU64::new(0),
            limited: AtomicU64::new(0),
            local_only: AtomicU64::new(0),
        }
    }

    pub fn config(&self) -> &RateStoreConfig {
        &self.cfg
    }

    /// Requests per window that `rps` with `burst` allows: the sustained rate, at least a burst.
    pub fn window_limit(&self, rps: f64, burst: f64) -> f64 {
        (rps * self.cfg.window_secs as f64).max(burst)
    }

    /// Whether one more request of `key` fits its cluster-wide `limit` (requests per window).
    /// Counts it when it does. Never blocks; false only on a known excess.
    pub fn check(&self, key: &str, limit: f64, now_ms: u64) -> bool {
        if !self.healthy.load(Relaxed) {
            self.local_only.fetch_add(1, Relaxed);
            return true;
        }
        let w = now_ms / self.window_ms;
        let into = (now_ms % self.window_ms) as f64 / self.window_ms as f64;
        // Known clients: no allocation, one shard lock.
        let mut e = match self.map.get_mut(key) {
            Some(e) => e,
            None => {
                if self.count.load(Relaxed) >= self.cfg.max_keys {
                    self.local_only.fetch_add(1, Relaxed);
                    return true;
                }
                match self.map.entry(key.to_string()) {
                    dashmap::Entry::Occupied(o) => o.into_ref(),
                    dashmap::Entry::Vacant(v) => {
                        self.count.fetch_add(1, Relaxed);
                        v.insert(Entry::default())
                    }
                }
            }
        };
        e.roll(w);
        e.last_ms = now_ms;
        let cur = e.known_cur + e.inflight + e.pending;
        let cur = cur.max(e.local);
        let est = e.known_prev as f64 * (1.0 - into) + cur as f64;
        if est + 1.0 > limit {
            self.limited.fetch_add(1, Relaxed);
            return false;
        }
        e.local += 1;
        e.pending += 1;
        if !e.hot && e.local as f64 >= (limit * self.cfg.local_share).max(1.0) {
            e.hot = true;
            drop(e);
            self.hot.insert(key.to_string(), ());
        }
        true
    }

    /// Hot clients with something to send (moved from pending to in flight), and the idle ones
    /// dropped.
    fn collect(&self, now_ms: u64) -> Vec<Push> {
        let w = now_ms / self.window_ms;
        // Idle clients go once per window, not on every sync.
        if self.swept.swap(w, Relaxed) != w {
            self.map
                .retain(|_, e| now_ms.saturating_sub(e.last_ms) < 2 * self.window_ms);
            self.count.store(self.map.len(), Relaxed);
        }
        // Snapshot the hot keys first: `check` locks `map` then `hot`, so never hold both here.
        let keys: Vec<String> = self.hot.iter().map(|k| k.key().clone()).collect();
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            let push = match self.map.get_mut(&k) {
                None => None,
                Some(mut e) => {
                    e.roll(w);
                    // A hot client is read every round even without new requests: other nodes
                    // may add.
                    e.hot.then(|| {
                        let delta = e.pending;
                        e.inflight += delta;
                        e.pending = 0;
                        delta
                    })
                }
            };
            match push {
                Some(delta) => out.push(Push {
                    redis_key: hash_key(&self.cfg.key_prefix, &k),
                    key: k,
                    window: w,
                    delta,
                }),
                None => {
                    self.hot.remove(&k);
                }
            }
        }
        out
    }

    /// Store answers for `pushes` (same order).
    fn apply(&self, pushes: &[Push], totals: &[(u64, u64)]) {
        for (p, (cur, prev)) in pushes.iter().zip(totals) {
            if let Some(mut e) = self.map.get_mut(&p.key)
                && e.window == p.window
            {
                e.inflight = e.inflight.saturating_sub(p.delta);
                e.known_cur = *cur;
                e.known_prev = e.known_prev.max(*prev);
            }
        }
    }

    /// The sync failed: count the in-flight requests as pending again.
    fn restore(&self, pushes: &[Push]) {
        for p in pushes {
            if let Some(mut e) = self.map.get_mut(&p.key)
                && e.window == p.window
            {
                e.inflight = e.inflight.saturating_sub(p.delta);
                e.pending += p.delta;
            }
        }
    }

    fn fail(&self, now_ms: u64, e: String) {
        if self.healthy.swap(false, Relaxed) {
            tracing::warn!(store = %self.target, error = %e, "rate_store unreachable: cluster-wide limits paused, local limits still apply");
        }
        *self.last_error.lock() = Some((now_ms, e));
    }

    fn ok(&self, now_ms: u64, rtt: Duration) {
        if !self.healthy.swap(true, Relaxed) {
            tracing::info!(store = %self.target, "rate_store reachable again");
        }
        self.last_ok_ms.store(now_ms, Relaxed);
        self.rtt_us.store(rtt.as_micros() as u64, Relaxed);
        self.syncs.fetch_add(1, Relaxed);
    }

    /// One sync round against `backend`.
    pub async fn sync_once(&self, backend: &dyn Backend, now_ms: u64) {
        let pushes = self.collect(now_ms);
        // Nothing to send: done, unless the store is down (then the empty round is the probe that
        // brings the shared limits back).
        if pushes.is_empty() && self.healthy.load(Relaxed) {
            return;
        }
        let t0 = std::time::Instant::now();
        // One budget per pipeline round trip.
        let rounds = pushes.len().div_ceil(PIPELINE).max(1) as u64;
        let r = tokio::time::timeout(
            Duration::from_millis(self.cfg.timeout_ms.saturating_mul(rounds)),
            backend.sync(&pushes, 2 * self.window_ms + 1000),
        )
        .await;
        match r {
            Ok(Ok(totals)) if totals.len() == pushes.len() => {
                self.apply(&pushes, &totals);
                self.ok(now_ms, t0.elapsed());
            }
            Ok(Ok(_)) => {
                self.restore(&pushes);
                self.fail(
                    now_ms,
                    "the store answered a different number of replies".into(),
                );
            }
            Ok(Err(e)) => {
                self.restore(&pushes);
                self.fail(now_ms, e);
            }
            Err(_) => {
                self.restore(&pushes);
                self.fail(
                    now_ms,
                    format!("no answer within {} ms", self.cfg.timeout_ms),
                );
            }
        }
    }

    pub fn status(&self) -> Value {
        let hot = self.hot.len();
        let err = self.last_error.lock().clone();
        json!({
            "enabled": true,
            "store": self.target,
            "healthy": self.healthy.load(Relaxed),
            "window_secs": self.cfg.window_secs,
            "sync_ms": self.cfg.sync_ms,
            "clients": self.count.load(Relaxed),
            "hot_clients": hot,
            "syncs": self.syncs.load(Relaxed),
            "rtt_ms": self.rtt_us.load(Relaxed) as f64 / 1000.0,
            "last_ok_ms": (self.last_ok_ms.load(Relaxed) > 0).then(|| self.last_ok_ms.load(Relaxed)),
            "limited": self.limited.load(Relaxed),
            "decided_locally": self.local_only.load(Relaxed),
            "last_error": err.map(|(ms, e)| json!({ "ms": ms, "error": e })),
        })
    }
}

/// The Valkey / Redis backend: one connection, reconnected on error, one pipeline per sync.
pub struct Redis {
    target: Target,
    tls: Option<Arc<rustls::ClientConfig>>,
    conn: tokio::sync::Mutex<Option<Conn>>,
    sha: Mutex<Option<String>>,
}

/// Add to this window, read the previous one; both expire.
const SCRIPT: &str = "local c = redis.call('INCRBY', KEYS[1], ARGV[1]) \
redis.call('PEXPIRE', KEYS[1], ARGV[2]) \
local p = redis.call('GET', KEYS[2]) \
return {c, tonumber(p) or 0}";

impl Redis {
    pub fn new(cfg: &RateStoreConfig) -> anyhow::Result<Self> {
        let mut target =
            Target::parse(cfg.url.as_deref().unwrap_or("")).map_err(anyhow::Error::msg)?;
        if let Some(p) = crate::audit::sink::read_secret(&None, &cfg.password_file, "password")? {
            target.password = Some(p);
        }
        if cfg.username.is_some() {
            target.username = cfg.username.clone();
        }
        let tls = if target.tls {
            Some(crate::audit::sink::client_tls(cfg.ca_file.as_deref())?)
        } else {
            None
        };
        Ok(Self {
            target,
            tls,
            conn: tokio::sync::Mutex::new(None),
            sha: Mutex::new(None),
        })
    }

    async fn run(&self, pushes: &[Push], ttl_ms: u64) -> Result<Vec<(u64, u64)>, String> {
        let mut guard = self.conn.lock().await;
        // The connection is taken out for the exchange and put back only after a complete one.
        // If this future is dropped mid-way (the caller's timeout), the half-read connection is
        // dropped with it and the next round connects afresh: a late reply can never be read as
        // the answer to a later request.
        let mut c = match guard.take() {
            Some(c) => c,
            None => {
                *self.sha.lock() = None;
                Conn::connect(&self.target, self.tls.clone()).await?
            }
        };
        let r = self.exchange(&mut c, pushes, ttl_ms).await;
        if r.is_ok() {
            *guard = Some(c);
        }
        r
    }

    async fn exchange(
        &self,
        c: &mut Conn,
        pushes: &[Push],
        ttl_ms: u64,
    ) -> Result<Vec<(u64, u64)>, String> {
        // Nothing to count (the probe while the store is down): make sure the server answers.
        if pushes.is_empty() {
            return match c.call(&[b"PING"]).await? {
                Reply::Simple(s) if s == "PONG" => Ok(Vec::new()),
                Reply::Error(e) => Err(format!("PING: {e}")),
                _ => Err("PING: unexpected reply".into()),
            };
        }
        let cached = self.sha.lock().clone();
        let sha = match cached {
            Some(s) => s,
            None => {
                let r = c.call(&[b"SCRIPT", b"LOAD", SCRIPT.as_bytes()]).await?;
                let s = match r {
                    Reply::Bulk(Some(b)) => String::from_utf8_lossy(&b).into_owned(),
                    Reply::Error(e) => return Err(format!("SCRIPT LOAD: {e}")),
                    _ => return Err("SCRIPT LOAD: unexpected reply".into()),
                };
                *self.sha.lock() = Some(s.clone());
                s
            }
        };
        let ttl = ttl_ms.to_string();
        let mut out = Vec::with_capacity(pushes.len());
        let mut noscript = false;
        let mut first_err = None;
        // Pipelines of a bounded size: a flood of clients is several round trips, not one huge
        // write the server needs long to answer.
        for chunk in pushes.chunks(PIPELINE) {
            let mut buf = Vec::with_capacity(chunk.len() * 160);
            for p in chunk {
                let cur = format!("{}:{}", p.redis_key, p.window);
                let prev = format!("{}:{}", p.redis_key, p.window.saturating_sub(1));
                let d = p.delta.to_string();
                resp::encode(
                    &[
                        b"EVALSHA",
                        sha.as_bytes(),
                        b"2",
                        cur.as_bytes(),
                        prev.as_bytes(),
                        d.as_bytes(),
                        ttl.as_bytes(),
                    ],
                    &mut buf,
                );
            }
            c.send(&buf).await?;
            for _ in chunk {
                match c.read().await? {
                    Reply::Array(Some(v)) if v.len() == 2 => {
                        let n = |r: &Reply| r.as_i64().unwrap_or(0).max(0) as u64;
                        out.push((n(&v[0]), n(&v[1])));
                    }
                    Reply::Error(e) => {
                        noscript |= e.starts_with("NOSCRIPT");
                        first_err.get_or_insert(e);
                        out.push((0, 0));
                    }
                    _ => {
                        first_err.get_or_insert("unexpected reply".to_string());
                        out.push((0, 0));
                    }
                }
            }
        }
        if noscript {
            // The store was restarted or flushed: load the script again next round.
            *self.sha.lock() = None;
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(out),
        }
    }
}

/// Commands per pipeline (round trip) in one sync.
const PIPELINE: usize = 1000;

impl Backend for Redis {
    fn sync<'a>(&'a self, pushes: &'a [Push], ttl_ms: u64) -> SyncFuture<'a> {
        Box::pin(self.run(pushes, ttl_ms))
    }
}

/// Sync loop of `d` (ends when the `Dist` is dropped, e.g. replaced on a reload).
pub fn start(d: &Arc<Dist>) -> anyhow::Result<()> {
    let backend = Redis::new(&d.cfg)?;
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        anyhow::bail!("rate_store needs the async runtime");
    };
    let weak: Weak<Dist> = Arc::downgrade(d);
    let every = Duration::from_millis(d.cfg.sync_ms);
    rt.spawn(async move {
        let mut t = tokio::time::interval(every);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            let Some(d) = weak.upgrade() else { return };
            d.sync_once(&backend, crate::core::now_ms()).await;
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// The store as a map, shared by several `Dist`s (nodes).
    #[derive(Default)]
    struct Fake {
        m: Mutex<HashMap<String, u64>>,
        down: AtomicBool,
    }

    impl Backend for Fake {
        fn sync<'a>(&'a self, pushes: &'a [Push], _ttl: u64) -> SyncFuture<'a> {
            Box::pin(async move {
                if self.down.load(Relaxed) {
                    return Err("connection refused".into());
                }
                let mut m = self.m.lock();
                Ok(pushes
                    .iter()
                    .map(|p| {
                        let c = m
                            .entry(format!("{}:{}", p.redis_key, p.window))
                            .or_default();
                        *c += p.delta;
                        let c = *c;
                        let prev = m
                            .get(&format!("{}:{}", p.redis_key, p.window.saturating_sub(1)))
                            .copied()
                            .unwrap_or(0);
                        (c, prev)
                    })
                    .collect())
            })
        }
    }

    fn cfg() -> RateStoreConfig {
        RateStoreConfig {
            url: Some("redis://127.0.0.1:6379".into()),
            window_secs: 10,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn three_nodes_share_one_limit() {
        let store = Fake::default();
        let nodes: Vec<Dist> = (0..3).map(|_| Dist::new(&cfg())).collect();
        // 12 rps -> 120 per 10 s window. Round-robin, 100 requests per node per second.
        let limit = nodes[0].window_limit(12.0, 20.0);
        assert_eq!(limit, 120.0);
        assert_eq!(nodes[0].window_limit(1.0, 20.0), 20.0, "at least a burst");
        let t0 = 1_800_000_000_000u64; // start of a window
        let mut allowed = 0;
        for i in 0..300u64 {
            let now = t0 + i * 10; // 3 s of traffic... compressed into the first 3 s
            if nodes[(i % 3) as usize].check("g:203.0.113.7", limit, now) {
                allowed += 1;
            }
            if i % 15 == 14 {
                // A sync every 50 requests overall.
                for n in &nodes {
                    n.sync_once(&store, now).await;
                }
            }
        }
        // Without the store each node would allow 120 (360 in all).
        assert!((120..=140).contains(&allowed), "allowed {allowed}");
        // Another client is not affected.
        assert!(nodes[0].check("g:198.51.100.1", limit, t0 + 3000));
        // The keys in the store are hashed.
        let keys: Vec<String> = store.m.lock().keys().cloned().collect();
        assert!(
            keys.iter()
                .all(|k| k.starts_with("denali:rl:{") && !k.contains("203.0.113.7"))
        );
    }

    #[tokio::test]
    async fn quiet_clients_stay_local_and_windows_slide() {
        let store = Fake::default();
        let d = Dist::new(&cfg());
        let t0 = 1_800_000_000_000u64;
        // 5 requests of a limit of 120: below local_share (12), nothing is sent.
        for i in 0..5 {
            assert!(d.check("g:a", 120.0, t0 + i));
        }
        d.sync_once(&store, t0 + 10).await;
        assert!(store.m.lock().is_empty());
        // A client that used its whole limit in one window is limited at the start of the next,
        // then freed as the previous window slides out.
        for i in 0..120 {
            assert!(d.check("g:b", 120.0, t0 + 100 + i));
        }
        assert!(!d.check("g:b", 120.0, t0 + 300));
        d.sync_once(&store, t0 + 400).await;
        // 1 % into the next window, 99 % of the previous one still counts: one more fits.
        assert!(d.check("g:b", 120.0, t0 + 10_000 + 100));
        assert!(
            !d.check("g:b", 120.0, t0 + 10_000 + 100),
            "previous window still counts"
        );
        // 60 % in, 40 % of it is left (48 + 1): room again.
        assert!(d.check("g:b", 120.0, t0 + 10_000 + 6_000));
    }

    #[tokio::test]
    async fn an_unreachable_store_falls_back_to_local_limits() {
        let store = Fake::default();
        store.down.store(true, Relaxed);
        let d = Dist::new(&cfg());
        let t0 = 1_800_000_000_000u64;
        for i in 0..20 {
            d.check("g:c", 120.0, t0 + i);
        }
        d.sync_once(&store, t0 + 100).await;
        let s = d.status();
        assert_eq!(s["healthy"], false);
        assert_eq!(s["last_error"]["error"], "connection refused");
        // While unhealthy every request passes the shared check (local buckets still apply).
        for i in 0..500 {
            assert!(d.check("g:c", 120.0, t0 + 200 + i));
        }
        assert!(d.status()["decided_locally"].as_u64().unwrap() >= 500);
        // Back up: the next sync pushes what was kept and turns the shared limit back on.
        store.down.store(false, Relaxed);
        d.sync_once(&store, t0 + 800).await;
        assert_eq!(d.status()["healthy"], true);
        assert!(
            store.m.lock().values().any(|v| *v == 20),
            "the 20 requests counted before the outage"
        );
    }

    #[test]
    fn config_is_validated() {
        assert!(RateStoreConfig::default().validate().is_ok());
        assert!(cfg().validate().is_ok());
        let bad = |c: RateStoreConfig| c.validate().unwrap_err().to_string();
        assert!(
            bad(RateStoreConfig {
                url: Some("http://x".into()),
                ..cfg()
            })
            .contains("redis://")
        );
        assert!(
            bad(RateStoreConfig {
                window_secs: 0,
                ..cfg()
            })
            .contains("window_secs")
        );
        assert!(
            bad(RateStoreConfig {
                local_share: 0.0,
                ..cfg()
            })
            .contains("local_share")
        );
    }

    /// A RESP server: SCRIPT LOAD, PING and EVALSHA (answers `[delta, 0]`). On its first
    /// connection the first EVALSHA pipeline is answered late (`late`).
    async fn mock_redis(
        late: Duration,
    ) -> (u16, Arc<std::sync::atomic::AtomicUsize>, Arc<AtomicU64>) {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pings = Arc::new(AtomicU64::new(0));
        let (c2, p2) = (conns.clone(), pings.clone());
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                let n = c2.fetch_add(1, Relaxed);
                let pings = p2.clone();
                tokio::spawn(async move {
                    let mut r = BufReader::new(s);
                    let mut delayed = n == 0;
                    loop {
                        let mut line = String::new();
                        if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let argc: usize = line.trim()[1..].parse().unwrap_or(0);
                        let mut args = Vec::new();
                        for _ in 0..argc {
                            let mut l2 = String::new();
                            r.read_line(&mut l2).await.unwrap();
                            let len: usize = l2.trim()[1..].parse().unwrap();
                            let mut b = vec![0u8; len + 2];
                            r.read_exact(&mut b).await.unwrap();
                            args.push(String::from_utf8_lossy(&b[..len]).into_owned());
                        }
                        let reply = match args[0].as_str() {
                            "SCRIPT" => "$3\r\nsha\r\n".to_string(),
                            "PING" => {
                                pings.fetch_add(1, Relaxed);
                                "+PONG\r\n".to_string()
                            }
                            "EVALSHA" => {
                                if delayed {
                                    delayed = false;
                                    tokio::time::sleep(late).await;
                                }
                                // The connection number in the thousands: a reply read off
                                // the wrong connection shows.
                                let d: u64 = args[5].parse().unwrap_or(0);
                                format!("*2\r\n:{}\r\n:0\r\n", n as u64 * 1000 + d)
                            }
                            _ => "-ERR unknown\r\n".to_string(),
                        };
                        if r.get_mut().write_all(reply.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, conns, pings)
    }

    #[tokio::test]
    async fn a_late_reply_is_never_read_as_the_answer_to_a_later_round() {
        let (port, conns, pings) = mock_redis(Duration::from_millis(600)).await;
        let cfg = RateStoreConfig {
            url: Some(format!("redis://127.0.0.1:{port}")),
            timeout_ms: 200,
            ..Default::default()
        };
        let backend = Redis::new(&cfg).unwrap();
        let d = Dist::new(&cfg);
        let t0 = 1_800_000_000_000u64;
        for i in 0..30 {
            assert!(d.check("g:x", 120.0, t0 + i));
        }
        // Round 1: the answer comes after the timeout.
        d.sync_once(&backend, t0 + 100).await;
        assert_eq!(d.status()["healthy"], false);
        // Round 2: 5 more requests; the 30 are sent again with them.
        tokio::time::sleep(Duration::from_millis(500)).await;
        for i in 0..5 {
            d.check("g:x", 120.0, t0 + 200 + i);
        }
        // While unhealthy check() does not count: push what was restored (30).
        d.sync_once(&backend, t0 + 300).await;
        assert_eq!(d.status()["healthy"], true, "{}", d.status());
        // The total is this round's answer from the second connection (1030), not the late
        // reply of round 1 (30) read off the reused first connection.
        assert_eq!(d.map.get("g:x").unwrap().known_cur, 1030);
        assert_eq!(
            conns.load(Relaxed),
            2,
            "a fresh connection after the timeout"
        );
        // A round with nothing to send while down is a PING.
        let (port, _, pings2) = mock_redis(Duration::ZERO).await;
        let cfg2 = RateStoreConfig {
            url: Some(format!("redis://127.0.0.1:{port}")),
            ..Default::default()
        };
        let d2 = Dist::new(&cfg2);
        d2.healthy.store(false, Relaxed);
        d2.sync_once(&Redis::new(&cfg2).unwrap(), t0).await;
        assert_eq!(pings2.load(Relaxed), 1);
        assert_eq!(d2.status()["healthy"], true);
        let _ = pings;
    }
}
