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
        if !self.map.contains_key(key) && self.map.len() >= self.cfg.max_keys {
            self.local_only.fetch_add(1, Relaxed);
            return true;
        }
        let mut e = self.map.entry(key.to_string()).or_default();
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
        }
        true
    }

    /// Hot clients with something to send (moved from pending to in flight), and the idle ones
    /// dropped.
    fn collect(&self, now_ms: u64) -> Vec<Push> {
        let w = now_ms / self.window_ms;
        self.map
            .retain(|_, e| now_ms.saturating_sub(e.last_ms) < 2 * self.window_ms);
        let mut out = Vec::new();
        for mut r in self.map.iter_mut() {
            let e = r.value_mut();
            e.roll(w);
            // A hot client is read every round even without new requests: other nodes may add.
            if !e.hot {
                continue;
            }
            let delta = e.pending;
            e.inflight += delta;
            e.pending = 0;
            out.push(Push {
                redis_key: hash_key(&self.cfg.key_prefix, r.key()),
                key: r.key().clone(),
                window: w,
                delta,
            });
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
        let r = tokio::time::timeout(
            Duration::from_millis(self.cfg.timeout_ms),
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
        let hot = self.map.iter().filter(|e| e.hot).count();
        let err = self.last_error.lock().clone();
        json!({
            "enabled": true,
            "store": self.target,
            "healthy": self.healthy.load(Relaxed),
            "window_secs": self.cfg.window_secs,
            "sync_ms": self.cfg.sync_ms,
            "clients": self.map.len(),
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
        if guard.is_none() {
            *guard = Some(Conn::connect(&self.target, self.tls.clone()).await?);
            *self.sha.lock() = None;
        }
        let c = guard.as_mut().ok_or("not connected")?;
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
        let mut buf = Vec::with_capacity(pushes.len() * 128);
        for p in pushes {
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
        let mut out = Vec::with_capacity(pushes.len());
        let mut noscript = false;
        let mut first_err = None;
        for _ in pushes {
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

impl Backend for Redis {
    fn sync<'a>(&'a self, pushes: &'a [Push], ttl_ms: u64) -> SyncFuture<'a> {
        Box::pin(async move {
            let r = self.run(pushes, ttl_ms).await;
            if r.is_err() {
                // Start from a fresh connection next round.
                *self.conn.lock().await = None;
            }
            r
        })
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
}
