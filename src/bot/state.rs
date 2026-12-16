//! Per-client state: token buckets, scanner error window. Memory-bounded under floods of
//! distinct source addresses: a hard cap on tracked clients split over 64 shards, idle expiry,
//! and sampled-LRU eviction with bounded work per call. When the table is full of clients that
//! are still active, new clients share one strict overflow state instead of evicting history
//! (fail closed), unless the operator chooses `overflow = "evict"`. No threads.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Classic token bucket. `tokens` refill at `rps` per second up to `burst`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Bucket {
    tokens: f64,
    last_ms: u64,
    pub(crate) init: bool,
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

    /// Tokens available at `now_ms` without taking one (a fresh bucket is full).
    pub fn peek(&self, now_ms: u64, rps: f64, burst: f64) -> f64 {
        let burst = burst.max(1.0);
        if !self.init {
            return burst;
        }
        let add = now_ms.saturating_sub(self.last_ms) as f64 * rps.max(0.0) / 1000.0;
        (self.tokens + add).min(burst)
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
    /// Static files (scripts, styles, images, fonts): their own, more generous bucket.
    pub assets: Bucket,
    /// Per path-limit buckets, indexed like `Compiled::path_limits`; reset when the config generation changes.
    pub path: Vec<Bucket>,
    pub path_gen: u64,
    pub verify: Bucket,
    /// Consecutive rate-limit denials (reset on an allowed request).
    pub denied: u32,
    /// Recent error responses: (unix seconds, path hash). Allocated lazily, bounded by the scanner thresholds.
    pub errors: Option<Box<VecDeque<(u32, u32)>>>,
    /// Set by `observe` when the scanner threshold trips; consumed by the next `check` of the
    /// same client.
    pub scanner_flag: bool,
    /// The client (ban-scope fingerprint: user agent or JA4) whose error crossed the threshold;
    /// 0 = the whole address (`ban_scope = "ip"`). Under a narrow ban scope the flag is consumed
    /// only by that client, so another browser on a shared address is not banned in its place.
    pub scanner_client: u64,
    /// Challenge pages handed out (403) whose status `observe` should not count as errors.
    pub pending_challenges: u8,
    /// Last automation suspicion score (capped), used to raise the challenge difficulty.
    pub suspicion: u8,
    /// Recent attack findings: (unix seconds, rule hash), distinct rules only. Allocated on the
    /// first attack; see [`IpState::record_attack`].
    pub attacks: Option<Box<VecDeque<(u32, u32)>>>,
}

impl IpState {
    /// Record attack rules this client tripped; returns how many distinct rules it tripped within
    /// `window_secs` (bounded by `cap`).
    pub fn record_attack(
        &mut self,
        now_ms: u64,
        rules: &[u32],
        window_secs: u64,
        cap: usize,
    ) -> usize {
        let now_s = (now_ms / 1000) as u32;
        let q = self
            .attacks
            .get_or_insert_with(|| Box::new(VecDeque::with_capacity(cap.min(16))));
        let horizon = now_s.saturating_sub(window_secs.min(u32::MAX as u64) as u32);
        while q.front().is_some_and(|(t, _)| *t < horizon) {
            q.pop_front();
        }
        for r in rules {
            if let Some(p) = q.iter().position(|(_, h)| h == r) {
                q.remove(p);
            }
            q.push_back((now_s, *r));
        }
        while q.len() > cap {
            q.pop_front();
        }
        q.len()
    }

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

/// What a full table does with a client it has never seen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverflowPolicy {
    /// Fail closed: unknown clients share one strict "overflow" state (one token bucket for all of
    /// them) until entries age out. Known clients keep their own state. Nothing is evicted early.
    #[default]
    Shared,
    /// Fail open: always make room by evicting the least recently seen of a small sample, even if
    /// that entry is still active (its rate-limit history is lost).
    Evict,
}

/// Eviction limits for one access, derived from the bot config.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub cap: usize,
    pub policy: OverflowPolicy,
    /// A plain entry (only the global bucket in use) is safe to drop after this idle time:
    /// its bucket would have refilled to the burst by then.
    pub short_idle_ms: u64,
    /// Entries with path buckets, error windows, denial counters or pending challenges need this.
    pub long_idle_ms: u64,
}

impl Limits {
    /// Always evict (used by tests and callers that do not care about history).
    pub fn evict(cap: usize) -> Self {
        Self {
            cap,
            policy: OverflowPolicy::Evict,
            short_idle_ms: 0,
            long_idle_ms: 0,
        }
    }
}

impl IpState {
    /// True when dropping this entry loses nothing a rate limit or scanner window still needs.
    fn evictable(&self, now_ms: u64, lim: &Limits) -> bool {
        let idle = now_ms.saturating_sub(self.last_seen);
        if idle >= IDLE_MS {
            return true;
        }
        let busy = self.denied > 0
            || self.scanner_flag
            || self.pending_challenges > 0
            || self.suspicion > 0
            || !self.path.is_empty()
            || self.verify.init
            || self.errors.as_ref().is_some_and(|q| !q.is_empty());
        idle >= if busy {
            lim.long_idle_ms
        } else {
            lim.short_idle_ms
        }
    }
}

struct Slot {
    state: IpState,
    /// Position of the key in `Shard::ring`.
    idx: usize,
}

#[derive(Default)]
struct Shard {
    map: HashMap<IpAddr, Slot>,
    /// Keys in insertion order (perturbed by swap_remove); sampled by the eviction hand.
    ring: Vec<IpAddr>,
    hand: usize,
    sweep: usize,
}

impl Shard {
    fn remove(&mut self, key: &IpAddr) -> bool {
        let Some(slot) = self.map.remove(key) else {
            return false;
        };
        let i = slot.idx;
        self.ring.swap_remove(i);
        if let Some(moved) = self.ring.get(i).copied()
            && let Some(m) = self.map.get_mut(&moved)
        {
            m.idx = i;
        }
        true
    }

    /// Sampled LRU: look at up to `EVICT_SAMPLE` entries from the hand and drop the least recently
    /// seen one, if the policy allows. Bounded work per call, no allocation.
    fn make_room(&mut self, now_ms: u64, lim: &Limits) -> bool {
        let n = self.ring.len();
        if n == 0 {
            return true;
        }
        let mut victim: Option<(u64, IpAddr, bool)> = None;
        for k in 0..EVICT_SAMPLE.min(n) {
            let key = self.ring[(self.hand + k) % n];
            let Some(slot) = self.map.get(&key) else {
                continue;
            };
            let ok = slot.state.evictable(now_ms, lim);
            if ok {
                // Good enough: the first droppable entry wins, the scan stops.
                victim = Some((slot.state.last_seen, key, true));
                self.hand = (self.hand + k + 1) % n;
                break;
            }
            if victim.is_none_or(|(seen, _, _)| slot.state.last_seen < seen) {
                victim = Some((slot.state.last_seen, key, false));
            }
        }
        if !victim.is_some_and(|v| v.2) {
            self.hand = (self.hand + EVICT_SAMPLE) % n.max(1);
        }
        match victim {
            Some((_, key, ok)) if ok || lim.policy == OverflowPolicy::Evict => self.remove(&key),
            _ => false,
        }
    }
}

/// Bounded concurrent map of client state: 64 mutex-protected shards, each with its own share of
/// the cap. Inserting into a full shard evicts with bounded work (sampled LRU, [`EVICT_SAMPLE`]
/// entries); idle entries are swept a few at a time from the request path. No call ever scans the
/// whole table, allocates in proportion to it, or waits for another thread's sweep.
pub struct IpTable {
    shards: Box<[Mutex<Shard>]>,
    hasher: RandomState,
    count: AtomicUsize,
    /// Shared by every client the table could not admit (see [`OverflowPolicy::Shared`]).
    overflow: Mutex<IpState>,
    tick: AtomicUsize,
    pub evicted: AtomicU64,
    /// Requests served from the shared overflow state.
    pub overflowed: AtomicU64,
}

/// Idle entries are dropped after this long (buckets would be full again, windows expired).
pub const IDLE_MS: u64 = 10 * 60 * 1000;
const SHARDS: usize = 64;
/// Entries sampled per eviction.
pub const EVICT_SAMPLE: usize = 16;
/// Entries examined per idle-sweep step.
const SWEEP_STEP: usize = 8;

impl Default for IpTable {
    fn default() -> Self {
        Self::new()
    }
}

impl IpTable {
    pub fn new() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(),
            hasher: RandomState::new(),
            count: AtomicUsize::new(0),
            overflow: Mutex::new(IpState::default()),
            tick: AtomicUsize::new(0),
            evicted: AtomicU64::new(0),
            overflowed: AtomicU64::new(0),
        }
    }

    fn shard(&self, key: &IpAddr) -> &Mutex<Shard> {
        let h = self.hasher.hash_one(key);
        &self.shards[(h >> 58) as usize % SHARDS]
    }

    pub fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Effective capacity: the cap is split evenly over the shards (rounded down, at least one each).
    pub fn per_shard(cap: usize) -> usize {
        (cap / SHARDS).max(1)
    }

    /// Run `f` on the state for `key`, creating it if needed. The flag is true when the table is
    /// full and the client was not admitted: `f` then runs on the shared overflow state.
    pub fn access<R>(
        &self,
        key: IpAddr,
        now_ms: u64,
        lim: &Limits,
        f: impl FnOnce(&mut IpState, bool) -> R,
    ) -> R {
        let per = Self::per_shard(lim.cap);
        {
            let mut sh = self.shard(&key).lock();
            if let Some(slot) = sh.map.get_mut(&key) {
                slot.state.last_seen = now_ms;
                return f(&mut slot.state, false);
            }
            // A shrunk cap (reload) may need more than one eviction; each insert removes at most two.
            for _ in 0..2 {
                if sh.map.len() < per || !sh.make_room(now_ms, lim) {
                    break;
                }
                self.count.fetch_sub(1, Ordering::Relaxed);
                self.evicted.fetch_add(1, Ordering::Relaxed);
            }
            if sh.map.len() < per {
                let idx = sh.ring.len();
                sh.ring.push(key);
                let slot = sh.map.entry(key).or_insert(Slot {
                    state: IpState::default(),
                    idx,
                });
                self.count.fetch_add(1, Ordering::Relaxed);
                slot.state.last_seen = now_ms;
                return f(&mut slot.state, false);
            }
        }
        self.overflowed.fetch_add(1, Ordering::Relaxed);
        let mut o = self.overflow.lock();
        o.last_seen = now_ms;
        f(&mut o, true)
    }

    /// Existing state only (no insert).
    pub fn with_existing<R>(&self, key: IpAddr, f: impl FnOnce(&mut IpState) -> R) -> Option<R> {
        self.shard(&key)
            .lock()
            .map
            .get_mut(&key)
            .map(|s| f(&mut s.state))
    }

    /// Incremental idle sweep: every 4th call examines [`SWEEP_STEP`] entries of one shard
    /// (skipped if that shard is busy). Bounded work, never blocks.
    pub fn maybe_sweep(&self, now_ms: u64) {
        let t = self.tick.fetch_add(1, Ordering::Relaxed);
        if !t.is_multiple_of(4) {
            return;
        }
        let Some(mut sh) = self.shards[(t / 4) % SHARDS].try_lock() else {
            return;
        };
        let cutoff = now_ms.saturating_sub(IDLE_MS);
        for _ in 0..SWEEP_STEP {
            let n = sh.ring.len();
            if n == 0 {
                break;
            }
            let i = sh.sweep % n;
            let key = sh.ring[i];
            if sh.map.get(&key).is_some_and(|s| s.state.last_seen < cutoff) {
                sh.remove(&key);
                self.count.fetch_sub(1, Ordering::Relaxed);
                self.evicted.fetch_add(1, Ordering::Relaxed);
                // swap_remove moved another key into `i`; look at it next.
            } else {
                sh.sweep = i + 1;
            }
        }
    }

    /// Drop all state for one client (rate buckets, error windows, pending scanner flag).
    pub fn remove(&self, key: &IpAddr) -> bool {
        if self.shard(key).lock().remove(key) {
            self.count.fetch_sub(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub fn real_len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().map.len()).sum()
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

    fn hot(cap: usize) -> Limits {
        Limits {
            cap,
            policy: OverflowPolicy::Shared,
            short_idle_ms: 4_000,
            long_idle_ms: 60_000,
        }
    }

    #[test]
    fn eviction_is_bounded() {
        let t = IpTable::new();
        let cap = 1000;
        let lim = Limits::evict(cap);
        for i in 0..50_000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            t.access(ip, 1_000 + i as u64, &lim, |s, _| {
                s.global.take(1_000 + i as u64, 1.0, 1.0);
            });
            assert!(t.real_len() <= cap, "len {} at {i}", t.real_len());
        }
        assert!(t.len() <= cap);
        assert_eq!(t.len(), t.real_len());
        assert!(t.evicted.load(Ordering::Relaxed) >= 49_000);
        assert_eq!(t.overflowed.load(Ordering::Relaxed), 0);
        // The most recent client survived eviction.
        let last = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + 49_999));
        assert!(t.with_existing(last, |_| ()).is_some());
        // The incremental idle sweep empties it once everything is older than IDLE_MS.
        for _ in 0..4 * 64 * 64 {
            t.maybe_sweep(1_000 + 50_000 + IDLE_MS + 1);
        }
        assert_eq!(t.real_len(), 0);
        assert_eq!(t.len(), 0);
    }

    /// Audit item 1: with the old table, a client arriving while the table was past cap + 1/8 and
    /// another thread held the eviction lock got a throw-away state on every request (unlimited:
    /// "100 of 100 requests allowed with burst 5"). Now a full table of active clients puts new
    /// clients on one shared, strict state.
    #[test]
    fn full_table_does_not_fail_open() {
        let t = IpTable::new();
        let cap = 1024;
        let lim = hot(cap);
        let mut i = 0u32;
        // Fill every shard with clients that are still active.
        while t.len() < cap {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            t.access(ip, 1_000, &lim, |s, _| {
                s.global.take(1_000, 1.0, 5.0);
            });
            i += 1;
        }
        let evicted = t.evicted.load(Ordering::Relaxed);
        let overflowed = t.overflowed.load(Ordering::Relaxed);
        let mut allowed = 0;
        for k in 0..100u32 {
            // A hundred brand-new addresses (one flood), each a few times.
            let ip = IpAddr::V4(Ipv4Addr::from(0xc633_6400 + k));
            if t.access(ip, 1_500, &lim, |s, overflow| {
                assert!(overflow);
                s.global.take(1_500, 1.0, 5.0)
            }) {
                allowed += 1;
            }
        }
        assert!(
            allowed <= 5,
            "{allowed} of 100 requests allowed with burst 5"
        );
        // Active clients kept their state.
        assert_eq!(t.evicted.load(Ordering::Relaxed), evicted);
        assert_eq!(t.overflowed.load(Ordering::Relaxed), overflowed + 100);
        // Once the old entries are idle past the short horizon, newcomers are admitted again.
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        assert!(!t.access(ip, 1_000 + 4_000, &lim, |_, overflow| overflow));
    }

    /// Eviction work per insert is bounded by EVICT_SAMPLE, independent of the table size.
    #[test]
    fn eviction_work_is_bounded_per_call() {
        let t = IpTable::new();
        let lim = Limits::evict(64 * 4096);
        for i in 0..(64 * 4096 + 50_000u32) {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            t.access(ip, i as u64, &lim, |_, _| ());
        }
        assert!(t.len() <= 64 * 4096);
        assert!(t.evicted.load(Ordering::Relaxed) >= 50_000);
        // Entries removed by eviction are always among the oldest sampled, never the newest.
        let newest = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + 64 * 4096 + 49_999));
        assert!(t.with_existing(newest, |_| ()).is_some());
    }

    #[test]
    fn remove_keeps_ring_consistent() {
        let t = IpTable::new();
        let lim = Limits::evict(64 * 8);
        let ips: Vec<IpAddr> = (0..2000u32)
            .map(|i| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)))
            .collect();
        for (i, ip) in ips.iter().enumerate() {
            t.access(*ip, i as u64, &lim, |_, _| ());
            if i % 3 == 0 {
                t.remove(ip);
            }
        }
        assert_eq!(t.len(), t.real_len());
        for sh in t.shards.iter() {
            let sh = sh.lock();
            assert_eq!(sh.map.len(), sh.ring.len());
            for (i, k) in sh.ring.iter().enumerate() {
                assert_eq!(sh.map[k].idx, i);
            }
        }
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
