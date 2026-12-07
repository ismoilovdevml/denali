//! Per-client state: token buckets, scanner error window. Memory-bounded under floods of
//! spoofed source addresses: a hard cap on tracked clients, idle expiry, and oldest-first
//! eviction. All maintenance runs inline (amortised) from `check`/`observe`; no threads.

use dashmap::DashMap;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Classic token bucket. `tokens` refill at `rps` per second up to `burst`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Bucket {
    tokens: f64,
    last_ms: u64,
    init: bool,
}

impl Bucket {
    /// Take one token. Returns false (and leaves the bucket untouched) when empty.
    pub fn take(&mut self, now_ms: u64, rps: f64, burst: f64) -> bool {
        let burst = burst.max(1.0);
        if !self.init {
            self.init = true;
            self.tokens = burst;
            self.last_ms = now_ms;
        } else if now_ms > self.last_ms {
            let add = (now_ms - self.last_ms) as f64 * rps.max(0.0) / 1000.0;
            self.tokens = (self.tokens + add).min(burst);
            self.last_ms = now_ms;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Seconds until one token is available (at least 1).
    pub fn retry_after_secs(&self, rps: f64) -> u64 {
        if rps <= 0.0 {
            return 60;
        }
        (((1.0 - self.tokens).max(0.0) / rps).ceil() as u64).max(1)
    }

    #[cfg(test)]
    pub fn tokens(&self) -> f64 {
        self.tokens
    }
}

/// Everything we remember about one client key (IPv4 address or IPv6 prefix).
#[derive(Debug, Default)]
pub struct IpState {
    pub last_seen: u64,
    pub global: Bucket,
    /// Per path-limit buckets, indexed like `Compiled::path_limits`; reset when the config generation changes.
    pub path: Vec<Bucket>,
    pub path_gen: u64,
    pub verify: Bucket,
    /// Consecutive rate-limit denials (reset on an allowed request).
    pub denied: u32,
    /// Recent error responses: (unix seconds, path hash). Allocated lazily, bounded by the scanner thresholds.
    pub errors: Option<Box<VecDeque<(u32, u32)>>>,
    /// Set by `observe` when the scanner threshold trips; consumed by the next `check`.
    pub scanner_flag: bool,
    /// Challenge pages handed out (403) whose status `observe` should not count as errors.
    pub pending_challenges: u8,
}

impl IpState {
    /// Record an error response; returns true when the scanner thresholds are met.
    pub fn record_error(
        &mut self,
        now_ms: u64,
        path_hash: u32,
        window_secs: u64,
        min_errors: u32,
        min_paths: u32,
    ) -> bool {
        let cap = (min_errors.max(min_paths).max(1) as usize).min(512);
        let now_s = (now_ms / 1000) as u32;
        let q = self
            .errors
            .get_or_insert_with(|| Box::new(VecDeque::with_capacity(cap.min(32))));
        let horizon = now_s.saturating_sub(window_secs.min(u32::MAX as u64) as u32);
        while q.front().is_some_and(|(t, _)| *t < horizon) {
            q.pop_front();
        }
        while q.len() >= cap {
            q.pop_front();
        }
        q.push_back((now_s, path_hash));
        if (q.len() as u32) < min_errors.max(1) {
            return false;
        }
        let mut hashes: Vec<u32> = q.iter().map(|(_, h)| *h).collect();
        hashes.sort_unstable();
        hashes.dedup();
        hashes.len() as u32 >= min_paths
    }
}

/// FNV-1a, enough for counting distinct paths.
pub fn path_hash(p: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in p.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Collapse an address to the key we track: full IPv4, IPv6 truncated to `v6_prefix` bits.
pub fn client_key(ip: IpAddr, v6_prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let bits = v6_prefix.min(128) as u32;
            let mask: u128 = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            IpAddr::V6((u128::from(v6) & mask).into())
        }
    }
}

/// Bounded concurrent map of client state.
pub struct IpTable {
    map: DashMap<IpAddr, IpState>,
    count: AtomicUsize,
    sweep_lock: Mutex<()>,
    next_sweep: AtomicU64,
    pub evicted: AtomicU64,
}

/// Idle entries are dropped after this long (buckets would be full again, windows expired).
pub const IDLE_MS: u64 = 10 * 60 * 1000;
const SWEEP_EVERY_MS: u64 = 30 * 1000;

impl Default for IpTable {
    fn default() -> Self {
        Self::new()
    }
}

impl IpTable {
    pub fn new() -> Self {
        Self {
            map: DashMap::new(),
            count: AtomicUsize::new(0),
            sweep_lock: Mutex::new(()),
            next_sweep: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
        }
    }

    pub fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Run `f` on the state for `key`, creating it if needed. When the table is full and cannot
    /// be trimmed right now, `f` runs on a throw-away state so memory stays bounded.
    pub fn with<R>(
        &self,
        key: IpAddr,
        now_ms: u64,
        cap: usize,
        f: impl FnOnce(&mut IpState) -> R,
    ) -> R {
        if let Some(mut e) = self.map.get_mut(&key) {
            e.last_seen = now_ms;
            return f(&mut e);
        }
        let cap = cap.max(16);
        if self.len() >= cap {
            self.evict(now_ms, cap);
            // Hard bound: concurrent inserters may overshoot a little, never by more than 1/8.
            if self.len() >= cap + cap / 8 {
                let mut tmp = IpState {
                    last_seen: now_ms,
                    ..Default::default()
                };
                return f(&mut tmp);
            }
        }
        let mut e = self.map.entry(key).or_insert_with(|| {
            self.count.fetch_add(1, Ordering::Relaxed);
            IpState::default()
        });
        e.last_seen = now_ms;
        f(&mut e)
    }

    /// Existing state only (no insert).
    pub fn with_existing<R>(&self, key: IpAddr, f: impl FnOnce(&mut IpState) -> R) -> Option<R> {
        self.map.get_mut(&key).map(|mut e| f(&mut e))
    }

    /// Periodic idle sweep; cheap check, real work at most every 30 s by one caller.
    pub fn maybe_sweep(&self, now_ms: u64) {
        if now_ms < self.next_sweep.load(Ordering::Relaxed) {
            return;
        }
        let Some(_g) = self.sweep_lock.try_lock() else {
            return;
        };
        self.next_sweep
            .store(now_ms + SWEEP_EVERY_MS, Ordering::Relaxed);
        self.remove_older_than(now_ms.saturating_sub(IDLE_MS));
    }

    /// Bring the table down to 3/4 of `cap`: first idle entries, then the least recently seen.
    fn evict(&self, now_ms: u64, cap: usize) {
        let Some(_g) = self.sweep_lock.try_lock() else {
            return;
        };
        if self.len() < cap {
            return;
        }
        self.remove_older_than(now_ms.saturating_sub(IDLE_MS));
        let target = cap * 3 / 4;
        let len = self.map.len();
        if len > target {
            let mut seen: Vec<u64> = self.map.iter().map(|e| e.last_seen).collect();
            let k = len - target;
            if k > 0 && k <= seen.len() {
                let (_, cutoff, _) = seen.select_nth_unstable(k - 1);
                let cutoff = *cutoff;
                self.remove_where(|s| s.last_seen <= cutoff);
            }
        }
    }

    fn remove_older_than(&self, cutoff: u64) {
        self.remove_where(|s| s.last_seen < cutoff);
    }

    fn remove_where(&self, pred: impl Fn(&IpState) -> bool) {
        let mut removed = 0usize;
        self.map.retain(|_, s| {
            let drop = pred(s);
            removed += drop as usize;
            !drop
        });
        if removed > 0 {
            self.count.fetch_sub(
                removed.min(self.count.load(Ordering::Relaxed)),
                Ordering::Relaxed,
            );
            self.evicted.fetch_add(removed as u64, Ordering::Relaxed);
        }
    }

    /// Drop all state for one client (rate buckets, error windows, pending scanner flag).
    pub fn remove(&self, key: &IpAddr) -> bool {
        if self.map.remove(key).is_some() {
            self.count.fetch_sub(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub fn real_len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn bucket_math() {
        let mut b = Bucket::default();
        let t0 = 1_000_000;
        // burst 5: five immediate takes, then empty.
        for _ in 0..5 {
            assert!(b.take(t0, 2.0, 5.0));
        }
        assert!(!b.take(t0, 2.0, 5.0));
        assert_eq!(b.retry_after_secs(2.0), 1);
        // 2 rps: after 499 ms still < 1 token, after 500 ms exactly one.
        assert!(!b.take(t0 + 499, 2.0, 5.0));
        assert!(b.take(t0 + 500, 2.0, 5.0));
        assert!(!b.take(t0 + 500, 2.0, 5.0));
        // Long idle refills only up to burst.
        let t1 = t0 + 3_600_000;
        for _ in 0..5 {
            assert!(b.take(t1, 2.0, 5.0));
        }
        assert!(!b.take(t1, 2.0, 5.0));
        // Clock going backwards never adds tokens.
        assert!(!b.take(t1 - 10_000, 2.0, 5.0));
        assert!(b.tokens() < 1.0);
    }

    #[test]
    fn eviction_is_bounded() {
        let t = IpTable::new();
        let cap = 1000;
        for i in 0..50_000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            t.with(ip, 1_000 + i as u64, cap, |s| {
                s.global.take(1_000 + i as u64, 1.0, 1.0);
            });
            assert!(t.real_len() <= cap + cap / 8, "len {} at {i}", t.real_len());
        }
        assert!(t.len() <= cap);
        assert_eq!(t.len(), t.real_len());
        assert!(t.evicted.load(Ordering::Relaxed) >= 49_000);
        // The most recent client survived eviction.
        let last = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + 49_999));
        assert!(t.with_existing(last, |_| ()).is_some());
        // Idle sweep empties it once everything is older than IDLE_MS.
        t.maybe_sweep(1_000 + 50_000 + IDLE_MS + 1);
        assert_eq!(t.real_len(), 0);
        assert_eq!(t.len(), 0);
    }

    #[test]
    fn v6_keys_collapse_to_prefix() {
        let a: Ipv6Addr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: Ipv6Addr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        assert_eq!(client_key(a.into(), 64), client_key(b.into(), 64));
        assert_ne!(client_key(a.into(), 128), client_key(b.into(), 128));
        let m: Ipv6Addr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(
            client_key(m.into(), 64),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))
        );
    }

    #[test]
    fn scanner_window() {
        let mut s = IpState::default();
        let t0 = 10_000_000u64;
        // 25 errors on the same 3 paths: not a scanner.
        let mut hit = false;
        for i in 0..25u64 {
            hit |= s.record_error(t0 + i * 100, (i % 3) as u32, 60, 25, 15);
        }
        assert!(!hit);
        // 25 errors on 25 distinct paths within 60 s: scanner.
        let mut s = IpState::default();
        for i in 0..25u64 {
            hit = s.record_error(t0 + i * 1000, path_hash(&format!("/p{i}")), 60, 25, 15);
        }
        assert!(hit);
        // Same volume spread over 25 minutes: never trips.
        let mut s = IpState::default();
        let mut any = false;
        for i in 0..25u64 {
            any |= s.record_error(t0 + i * 60_000, path_hash(&format!("/p{i}")), 60, 25, 15);
        }
        assert!(!any);
        assert!(s.errors.as_ref().unwrap().len() <= 2);
    }
}
