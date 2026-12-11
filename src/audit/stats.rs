//! Lock-free request statistics: totals, time series, heavy hitters and latency histograms.
//!
//! Everything on the record path is a relaxed atomic add. Time-series slots and the recent latency
//! window are recycled with a compare-and-swap on their epoch; an increment racing with a recycle
//! can be lost, which is acceptable for a dashboard (Prometheus counters are exact).

use crate::core::{Action, Event};
use dashmap::DashMap;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

const MAX_CATEGORIES: usize = 32;

// ---------------------------------------------------------------------------------------------
// Time series

struct Slot {
    epoch: AtomicU64,
    requests: AtomicU64,
    blocked: AtomicU64,
    challenged: AtomicU64,
    logged: AtomicU64,
    /// Would have been blocked or challenged; let through by monitor mode (also in `logged`).
    monitored: AtomicU64,
}

impl Slot {
    fn new() -> Self {
        Self {
            epoch: AtomicU64::new(u64::MAX),
            requests: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            challenged: AtomicU64::new(0),
            logged: AtomicU64::new(0),
            monitored: AtomicU64::new(0),
        }
    }
}

pub struct Series {
    step_ms: u64,
    slots: Box<[Slot]>,
}

impl Series {
    pub fn new(step_ms: u64, n: usize) -> Self {
        Self {
            step_ms,
            slots: (0..n).map(|_| Slot::new()).collect(),
        }
    }

    fn slot(&self, ts_ms: u64) -> &Slot {
        let epoch = ts_ms / self.step_ms;
        let s = &self.slots[(epoch % self.slots.len() as u64) as usize];
        let cur = s.epoch.load(Relaxed);
        if cur != epoch
            && (cur == u64::MAX || cur < epoch)
            && s.epoch
                .compare_exchange(cur, epoch, Relaxed, Relaxed)
                .is_ok()
        {
            s.requests.store(0, Relaxed);
            s.blocked.store(0, Relaxed);
            s.challenged.store(0, Relaxed);
            s.logged.store(0, Relaxed);
            s.monitored.store(0, Relaxed);
        }
        s
    }

    pub fn add(&self, ts_ms: u64, action: Action) {
        self.add_event(ts_ms, action, false);
    }

    /// One request; `monitored` = monitor mode let through what block mode would have stopped.
    pub fn add_event(&self, ts_ms: u64, action: Action, monitored: bool) {
        let s = self.slot(ts_ms);
        if s.epoch.load(Relaxed) != ts_ms / self.step_ms {
            return; // event older than the window
        }
        s.requests.fetch_add(1, Relaxed);
        match action {
            Action::Block => s.blocked.fetch_add(1, Relaxed),
            Action::Challenge => s.challenged.fetch_add(1, Relaxed),
            Action::Log => s.logged.fetch_add(1, Relaxed),
            Action::Allow => 0,
        };
        if monitored {
            s.monitored.fetch_add(1, Relaxed);
        }
    }

    pub fn step_ms(&self) -> u64 {
        self.step_ms
    }

    /// Slots inside the window ending at `now_ms`: (epoch, [requests, blocked, challenged, logged]).
    pub fn export(&self, now_ms: u64) -> Vec<(u64, [u64; 4])> {
        let n = self.slots.len() as u64;
        let last = now_ms / self.step_ms;
        let first = last + 1 - n.min(last + 1);
        (first..=last)
            .filter_map(|e| {
                let s = &self.slots[(e % n) as usize];
                (s.epoch.load(Relaxed) == e).then(|| {
                    (
                        e,
                        [
                            s.requests.load(Relaxed),
                            s.blocked.load(Relaxed),
                            s.challenged.load(Relaxed),
                            s.logged.load(Relaxed),
                        ],
                    )
                })
            })
            .filter(|(_, v)| v.iter().any(|x| *x > 0))
            .collect()
    }

    /// Monitored counts per slot inside the window ending at `now_ms`: (epoch, monitored), non-zero
    /// only. Kept apart from [`Series::export`] so snapshots written before it still load.
    pub fn export_monitored(&self, now_ms: u64) -> Vec<(u64, u64)> {
        let n = self.slots.len() as u64;
        let last = now_ms / self.step_ms;
        let first = last + 1 - n.min(last + 1);
        (first..=last)
            .filter_map(|e| {
                let s = &self.slots[(e % n) as usize];
                let m = s.monitored.load(Relaxed);
                (s.epoch.load(Relaxed) == e && m > 0).then_some((e, m))
            })
            .collect()
    }

    /// Put exported monitored counts back (call after [`Series::import`] of the same snapshot).
    pub fn import_monitored(&self, slots: &[(u64, u64)], now_ms: u64) {
        let n = self.slots.len() as u64;
        let last = now_ms / self.step_ms;
        let first = last + 1 - n.min(last + 1);
        for (e, m) in slots {
            if *e < first || *e > last {
                continue;
            }
            let s = self.slot(*e * self.step_ms);
            if s.epoch.load(Relaxed) == *e {
                s.monitored.fetch_add(*m, Relaxed);
            }
        }
    }

    /// Put back slots exported from a series with another step (`from_step` ms): each old slot is
    /// added to the slot its start falls in. Used when a series' resolution changes across versions.
    pub fn import_from_step(&self, slots: &[(u64, [u64; 4])], from_step: u64, now_ms: u64) {
        if from_step == self.step_ms || from_step == 0 {
            return self.import(slots, now_ms);
        }
        let mut merged: std::collections::BTreeMap<u64, [u64; 4]> = Default::default();
        for (e, v) in slots {
            let m = merged.entry(e * from_step / self.step_ms).or_default();
            for i in 0..4 {
                m[i] += v[i];
            }
        }
        self.import(&merged.into_iter().collect::<Vec<_>>(), now_ms);
    }

    /// Like [`Self::import_from_step`] for the monitored counts.
    pub fn import_monitored_from_step(&self, slots: &[(u64, u64)], from_step: u64, now_ms: u64) {
        if from_step == self.step_ms || from_step == 0 {
            return self.import_monitored(slots, now_ms);
        }
        let mut merged: std::collections::BTreeMap<u64, u64> = Default::default();
        for (e, m) in slots {
            *merged.entry(e * from_step / self.step_ms).or_default() += m;
        }
        self.import_monitored(&merged.into_iter().collect::<Vec<_>>(), now_ms);
    }

    /// Put exported slots back (only those still inside the window ending at `now_ms`).
    pub fn import(&self, slots: &[(u64, [u64; 4])], now_ms: u64) {
        let n = self.slots.len() as u64;
        let last = now_ms / self.step_ms;
        let first = last + 1 - n.min(last + 1);
        for (e, v) in slots {
            if *e < first || *e > last {
                continue;
            }
            let s = self.slot(*e * self.step_ms);
            if s.epoch.load(Relaxed) != *e {
                continue;
            }
            s.requests.fetch_add(v[0], Relaxed);
            s.blocked.fetch_add(v[1], Relaxed);
            s.challenged.fetch_add(v[2], Relaxed);
            s.logged.fetch_add(v[3], Relaxed);
        }
    }

    /// Oldest-first counts ending at the slot containing `now_ms`: (start_ms of the first slot,
    /// [requests, blocked, challenged, logged, monitored] per slot).
    pub fn columns(&self, now_ms: u64) -> (u64, Vec<[u64; 5]>) {
        let n = self.slots.len() as u64;
        let last = now_ms / self.step_ms;
        let first = last + 1 - n.min(last + 1);
        let out = (first..=last)
            .map(|e| {
                let s = &self.slots[(e % n) as usize];
                if s.epoch.load(Relaxed) == e {
                    [
                        s.requests.load(Relaxed),
                        s.blocked.load(Relaxed),
                        s.challenged.load(Relaxed),
                        s.logged.load(Relaxed),
                        s.monitored.load(Relaxed),
                    ]
                } else {
                    [0; 5]
                }
            })
            .collect();
        (first * self.step_ms, out)
    }

    /// Oldest-first arrays ending at the slot containing `now_ms`.
    pub fn snapshot(&self, now_ms: u64) -> Value {
        let n = self.slots.len() as u64;
        let last = now_ms / self.step_ms;
        let first = last + 1 - n.min(last + 1);
        let len = (last - first + 1) as usize;
        let (mut req, mut blk, mut chl, mut lg) = (
            Vec::with_capacity(len),
            Vec::with_capacity(len),
            Vec::with_capacity(len),
            Vec::with_capacity(len),
        );
        let mut mon = Vec::with_capacity(len);
        for e in first..=last {
            let s = &self.slots[(e % n) as usize];
            if s.epoch.load(Relaxed) == e {
                req.push(s.requests.load(Relaxed));
                blk.push(s.blocked.load(Relaxed));
                chl.push(s.challenged.load(Relaxed));
                lg.push(s.logged.load(Relaxed));
                mon.push(s.monitored.load(Relaxed));
            } else {
                req.push(0);
                blk.push(0);
                chl.push(0);
                lg.push(0);
                mon.push(0);
            }
        }
        json!({
            "step_ms": self.step_ms,
            "start_ms": first * self.step_ms,
            "requests": req, "blocked": blk, "challenged": chl, "logged": lg,
            // Would have been blocked or challenged (monitor mode); a subset of `logged`.
            "monitored": mon,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Latency histograms

/// Log-linear histogram: 16 linear sub-buckets per power of two (about 6% relative error).
const SUB: u64 = 16;
const FINE_BUCKETS: usize = 16 + 40 * 16;

fn fine_index(v: u64) -> usize {
    if v < SUB {
        return v as usize;
    }
    let e = 63 - v.leading_zeros() as u64; // >= 4
    let m = (v >> (e - 4)) & (SUB - 1);
    ((16 + (e - 4) * SUB + m) as usize).min(FINE_BUCKETS - 1)
}

fn fine_bounds(i: usize) -> (f64, f64) {
    if (i as u64) < SUB {
        return (i as f64, i as f64 + 1.0);
    }
    let j = i as u64 - 16;
    let e = j / SUB + 4;
    let m = j % SUB;
    let lo = ((SUB + m) << (e - 4)) as f64;
    let hi = ((SUB + m + 1) << (e - 4)) as f64;
    (lo, hi)
}

struct Fine {
    epoch: AtomicU64,
    buckets: Box<[AtomicU64]>,
}

impl Fine {
    fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            buckets: (0..FINE_BUCKETS).map(|_| AtomicU64::new(0)).collect(),
        }
    }
}

/// Recent window: two 5-minute generations, so percentiles cover the last 5-10 minutes.
const WINDOW_MS: u64 = 5 * 60 * 1000;

pub struct Histogram {
    /// Prometheus `le` bounds in the exported unit.
    bounds: &'static [f64],
    /// Internal value = exported value * scale (e.g. ms -> µs).
    scale: f64,
    coarse: Box<[AtomicU64]>,
    count: AtomicU64,
    /// Sum in internal units.
    sum: AtomicU64,
    max: AtomicU64,
    life: Fine,
    /// Two 5-minute generations for recent percentiles; None in a light histogram (per host),
    /// which then reports its lifetime percentiles as recent ones.
    window: Option<Box<[Fine; 2]>>,
}

pub struct Quantiles {
    pub count: u64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
}

impl Histogram {
    pub fn new(bounds: &'static [f64], scale: f64) -> Self {
        Self {
            bounds,
            scale,
            coarse: (0..=bounds.len()).map(|_| AtomicU64::new(0)).collect(),
            count: AtomicU64::new(0),
            sum: AtomicU64::new(0),
            max: AtomicU64::new(0),
            life: Fine::new(),
            window: Some(Box::new([Fine::new(), Fine::new()])),
        }
    }

    /// Without the recent window: a third of the memory, for per-host aggregates.
    pub fn light(bounds: &'static [f64], scale: f64) -> Self {
        Self {
            window: None,
            ..Self::new(bounds, scale)
        }
    }

    /// `v` in the exported unit.
    pub fn observe(&self, v: f64, now_ms: u64) {
        let v = if v.is_finite() && v > 0.0 { v } else { 0.0 };
        let internal = (v * self.scale).round() as u64;
        let ci = self
            .bounds
            .iter()
            .position(|b| v <= *b)
            .unwrap_or(self.bounds.len());
        self.coarse[ci].fetch_add(1, Relaxed);
        self.count.fetch_add(1, Relaxed);
        self.sum.fetch_add(internal, Relaxed);
        self.max.fetch_max(internal, Relaxed);
        let fi = fine_index(internal);
        self.life.buckets[fi].fetch_add(1, Relaxed);
        let Some(window) = &self.window else {
            return;
        };
        let gen_ = now_ms / WINDOW_MS + 1; // +1 so epoch 0 means "never used"
        let w = &window[(gen_ % 2) as usize];
        let cur = w.epoch.load(Relaxed);
        if cur != gen_
            && cur < gen_
            && w.epoch
                .compare_exchange(cur, gen_, Relaxed, Relaxed)
                .is_ok()
        {
            for b in w.buckets.iter() {
                b.store(0, Relaxed);
            }
        }
        w.buckets[fi].fetch_add(1, Relaxed);
    }

    fn quantiles_of(&self, counts: &[u64]) -> Quantiles {
        let total: u64 = counts.iter().sum();
        let q = |p: f64| -> f64 {
            if total == 0 {
                return 0.0;
            }
            let rank = (p * total as f64).ceil().max(1.0);
            let mut cum = 0u64;
            for (i, &c) in counts.iter().enumerate() {
                if c == 0 {
                    continue;
                }
                if (cum + c) as f64 >= rank {
                    let (lo, hi) = fine_bounds(i);
                    let frac = (rank - cum as f64) / c as f64;
                    return (lo + (hi - lo) * frac) / self.scale;
                }
                cum += c;
            }
            0.0
        };
        Quantiles {
            count: total,
            p50: q(0.50),
            p95: q(0.95),
            p99: q(0.99),
        }
    }

    pub fn lifetime(&self) -> Quantiles {
        let c: Vec<u64> = self.life.buckets.iter().map(|b| b.load(Relaxed)).collect();
        self.quantiles_of(&c)
    }

    pub fn recent(&self, now_ms: u64) -> Quantiles {
        let Some(window) = &self.window else {
            return self.lifetime();
        };
        let g = now_ms / WINDOW_MS + 1;
        let mut c = vec![0u64; FINE_BUCKETS];
        for w in window.iter() {
            let e = w.epoch.load(Relaxed);
            if e == g || e + 1 == g {
                for (i, b) in w.buckets.iter().enumerate() {
                    c[i] += b.load(Relaxed);
                }
            }
        }
        self.quantiles_of(&c)
    }

    pub fn json(&self, now_ms: u64) -> Value {
        let l = self.lifetime();
        let r = self.recent(now_ms);
        let count = self.count.load(Relaxed);
        let sum = self.sum.load(Relaxed) as f64 / self.scale;
        json!({
            "count": count,
            "sum": round3(sum),
            "mean": if count > 0 { round3(sum / count as f64) } else { 0.0 },
            "max": round3(self.max.load(Relaxed) as f64 / self.scale),
            "p50": round3(l.p50), "p95": round3(l.p95), "p99": round3(l.p99),
            "recent": { "window_s": WINDOW_MS / 1000 * 2, "count": r.count,
                        "p50": round3(r.p50), "p95": round3(r.p95), "p99": round3(r.p99) },
            "buckets": self.bounds.iter().map(|b| json!(b)).chain(std::iter::once(Value::Null))
                .zip(self.coarse.iter())
                .map(|(le, c)| json!({ "le": le, "count": c.load(Relaxed) }))
                .collect::<Vec<_>>(),
        })
    }

    pub fn export(&self) -> HistSnap {
        HistSnap {
            coarse: self.coarse.iter().map(|c| c.load(Relaxed)).collect(),
            count: self.count.load(Relaxed),
            sum: self.sum.load(Relaxed),
            max: self.max.load(Relaxed),
            fine: self
                .life
                .buckets
                .iter()
                .enumerate()
                .filter_map(|(i, b)| {
                    let v = b.load(Relaxed);
                    (v > 0).then_some((i as u32, v))
                })
                .collect(),
        }
    }

    /// Add a snapshot (ignored when its bucket layout does not match).
    pub fn import(&self, h: &HistSnap) {
        if h.coarse.len() != self.coarse.len() {
            return;
        }
        for (c, v) in self.coarse.iter().zip(&h.coarse) {
            c.fetch_add(*v, Relaxed);
        }
        self.count.fetch_add(h.count, Relaxed);
        self.sum.fetch_add(h.sum, Relaxed);
        self.max.fetch_max(h.max, Relaxed);
        for (i, v) in &h.fine {
            if let Some(b) = self.life.buckets.get(*i as usize) {
                b.fetch_add(*v, Relaxed);
            }
        }
    }

    pub fn prometheus(&self, out: &mut String, name: &str, help: &str) {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} histogram");
        let mut cum = 0u64;
        for (i, b) in self.bounds.iter().enumerate() {
            cum += self.coarse[i].load(Relaxed);
            let _ = writeln!(out, "{name}_bucket{{le=\"{}\"}} {cum}", fmt_f(*b));
        }
        cum += self.coarse[self.bounds.len()].load(Relaxed);
        let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {cum}");
        let _ = writeln!(
            out,
            "{name}_sum {}",
            fmt_f(self.sum.load(Relaxed) as f64 / self.scale)
        );
        let _ = writeln!(out, "{name}_count {cum}");
    }
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct HistSnap {
    pub coarse: Vec<u64>,
    pub count: u64,
    pub sum: u64,
    pub max: u64,
    /// (fine bucket index, count), non-zero only.
    pub fine: Vec<(u32, u64)>,
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

pub fn fmt_f(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

// ---------------------------------------------------------------------------------------------
// Heavy hitters

struct Hit {
    count: AtomicU64,
    last_ms: AtomicU64,
}

/// Longest key kept by [`TopK`]; longer keys are stored cut on a char boundary with a trailing `…`
/// (the same form as [`crate::core::truncate`]).
pub const MAX_KEY_BYTES: usize = 300;

/// Run `f` with the stored form of `key`. Long keys are cut into a reused per-thread buffer, so the
/// common case (the key is already in the map) neither allocates nor takes a write lock.
fn with_stored_key<R>(key: &str, f: impl FnOnce(&str) -> R) -> R {
    if key.len() <= MAX_KEY_BYTES {
        return f(key);
    }
    thread_local! {
        static BUF: std::cell::RefCell<String> = std::cell::RefCell::new(String::with_capacity(MAX_KEY_BYTES + 4));
    }
    let mut end = MAX_KEY_BYTES;
    while end > 0 && !key.is_char_boundary(end) {
        end -= 1;
    }
    BUF.with(|b| match b.try_borrow_mut() {
        Ok(mut b) => {
            b.clear();
            b.push_str(&key[..end]);
            b.push('…');
            f(&b)
        }
        // Re-entered from inside `f` (not done today): fall back to an allocation.
        Err(_) => f(&format!("{}…", &key[..end])),
    })
}

/// Bounded counter map. When it grows past `cap`, all counts are halved and zeros dropped
/// (exponential decay), which keeps persistent offenders and forgets one-off noise.
pub struct TopK {
    cap: usize,
    map: DashMap<String, Hit>,
    decaying: AtomicBool,
    /// Times a key was not found and had to be inserted (write lock + allocation).
    inserts: AtomicU64,
}

impl TopK {
    pub fn new(cap: usize) -> Self {
        Self::from_map(cap, DashMap::new())
    }

    /// A table with few shards (a power of two >= 2), for the many small per-host and per-network
    /// tables: a default `DashMap` has 4 shards per CPU, each cache-line padded.
    pub fn with_shards(cap: usize, shards: usize) -> Self {
        Self::from_map(cap, DashMap::with_shard_amount(shards))
    }

    fn from_map(cap: usize, map: DashMap<String, Hit>) -> Self {
        Self {
            cap,
            map,
            decaying: AtomicBool::new(false),
            inserts: AtomicU64::new(0),
        }
    }

    pub fn add(&self, key: &str, now_ms: u64) {
        if key.is_empty() {
            return;
        }
        let inserted = with_stored_key(key, |k| {
            if let Some(h) = self.map.get(k) {
                h.count.fetch_add(1, Relaxed);
                h.last_ms.store(now_ms, Relaxed);
                return false;
            }
            let h = self.map.entry(k.to_string()).or_insert_with(|| Hit {
                count: AtomicU64::new(0),
                last_ms: AtomicU64::new(0),
            });
            h.count.fetch_add(1, Relaxed);
            h.last_ms.store(now_ms, Relaxed);
            true
        });
        if !inserted {
            return;
        }
        self.inserts.fetch_add(1, Relaxed);
        if self.map.len() > self.cap && !self.decaying.swap(true, Relaxed) {
            for _ in 0..16 {
                if self.map.len() <= self.cap * 3 / 4 {
                    break;
                }
                self.map.retain(|_, h| {
                    let c = h.count.load(Relaxed) / 2;
                    h.count.store(c, Relaxed);
                    c > 0
                });
            }
            self.decaying.store(false, Relaxed);
        }
    }

    /// Put a saved entry back (count added, newest last-seen kept).
    pub fn restore(&self, key: &str, count: u64, last_ms: u64) {
        if key.is_empty() || count == 0 {
            return;
        }
        with_stored_key(key, |k| {
            let h = self.map.entry(k.to_string()).or_insert_with(|| Hit {
                count: AtomicU64::new(0),
                last_ms: AtomicU64::new(0),
            });
            h.count.fetch_add(count, Relaxed);
            h.last_ms.fetch_max(last_ms, Relaxed);
        });
    }

    /// How many times a key had to be inserted (a miss on the read path).
    pub fn inserts(&self) -> u64 {
        self.inserts.load(Relaxed)
    }

    /// Current (decayed) count for one key.
    pub fn count(&self, key: &str) -> u64 {
        with_stored_key(key, |k| {
            self.map.get(k).map(|h| h.count.load(Relaxed)).unwrap_or(0)
        })
    }

    pub fn top(&self, n: usize) -> Vec<(String, u64, u64)> {
        let mut v: Vec<(String, u64, u64)> = self
            .map
            .iter()
            .map(|e| {
                (
                    e.key().clone(),
                    e.count.load(Relaxed),
                    e.last_ms.load(Relaxed),
                )
            })
            .filter(|e| e.1 > 0)
            .collect();
        v.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
        v.truncate(n);
        v
    }

    pub fn json(&self, n: usize) -> Value {
        Value::Array(
            self.top(n)
                .into_iter()
                .map(|(k, c, l)| json!({"key": k, "count": c, "last_ms": l}))
                .collect(),
        )
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

// ---------------------------------------------------------------------------------------------
// Aggregate

/// Every finding on the event is a low-signal `bot-suspicion` notice.
fn hints_only(ev: &Event) -> bool {
    ev.findings.iter().all(crate::proxy::is_low_signal)
}

/// A low-signal bot hint: a `bot-suspicion` notice (missing or library user agent, header or TLS
/// mismatch) that did not decide the outcome. It is a real bot finding only when it was the only
/// signal on a request that was blocked, challenged or would have been (monitor mode); next to
/// an attack finding, or on a request that went through, it is a hint.
pub fn is_hint(ev: &Event, f: &crate::core::Finding, hint_only: bool) -> bool {
    if !crate::proxy::is_low_signal(f) {
        return false;
    }
    let stopped = ev.monitored || matches!(ev.action, Action::Block | Action::Challenge);
    !(stopped && hint_only)
}

pub const WAF_BOUNDS: &[f64] = &[
    10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 50000.0,
];
pub const UPSTREAM_BOUNDS: &[f64] = &[
    1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0,
];

/// Step of a saved series by name, for snapshots that predate `series_steps`.
fn default_step(name: &str) -> u64 {
    match name {
        "10s" => 10_000,
        "1m" => 60_000,
        "1h" => 3_600_000,
        "1d" => 86_400_000,
        _ => 0,
    }
}

/// Bucket of the 24-hour series inside a per-host aggregate.
pub const HOST_DAY_STEP_MS: u64 = 300_000;

pub struct Stats {
    /// Start of the data: process start, or the first start recorded in a loaded snapshot.
    started_ms: AtomicU64,
    /// Allowed requests whose only signal was a low bot-suspicion score (counted by the proxy
    /// through `Auditor::count_low_signal`, usually without an event).
    low_signal: AtomicU64,
    /// Low-signal bot hints (see [`is_hint`]). Kept out of `findings` and `categories`: they are
    /// not attacks.
    hints: AtomicU64,
    /// Requests from configured service clients (`[[bot.service_clients]]`).
    service: AtomicU64,
    /// Service-client requests by entry name.
    pub services: TopK,
    actions: [AtomicU64; 4],
    monitored: AtomicU64,
    findings: AtomicU64,
    categories: [AtomicU64; MAX_CATEGORIES],
    category_names: [OnceLock<&'static str>; MAX_CATEGORIES],
    status: [AtomicU64; 6],
    bytes_in: AtomicU64,
    pub s10: Series,
    pub m1: Series,
    /// Hourly buckets for 7 days (week heatmap, 7-day range).
    pub h1: Series,
    /// Daily buckets for 30 days (30-day range).
    pub d1: Series,
    pub ips: TopK,
    pub paths: TopK,
    pub rules: TopK,
    pub uas: TopK,
    pub ja4: TopK,
    pub hosts: TopK,
    pub countries: TopK,
    /// Keyed by AS number; names are kept in `geo`.
    pub asns: TopK,
    pub geo: super::geo_stats::GeoStats,
    pub waf: Histogram,
    pub upstream: Histogram,
    /// Per-host aggregates (None inside a per-host aggregate and when `audit.host_capacity = 0`).
    pub per_host: Option<super::host_stats::HostStats>,
    /// Flagged requests by host and route template (None inside a per-host aggregate).
    pub routes: Option<super::host_stats::RouteStats>,
    /// Internal and named networks (None inside a per-host aggregate).
    pub networks: Option<super::net_stats::NetStats>,
}

/// Headline counters of one aggregate (the "Top hosts" table).
pub struct SummaryCounts {
    pub requests: u64,
    pub allow: u64,
    pub log: u64,
    pub challenge: u64,
    pub block: u64,
    pub monitored: u64,
    pub findings: u64,
}

impl Stats {
    pub fn new(top_cap: usize) -> Self {
        Self::with_hosts(top_cap, super::host_stats::DEFAULT_HOST_CAPACITY)
    }

    /// Global statistics with per-host aggregates for up to `host_cap` hosts (0 = none).
    pub fn with_hosts(top_cap: usize, host_cap: usize) -> Self {
        let mut s = Self::base(top_cap, false);
        s.per_host = (host_cap > 0).then(|| super::host_stats::HostStats::new(host_cap));
        s.routes = Some(super::host_stats::RouteStats::new(top_cap));
        s.networks = Some(Default::default());
        s
    }

    /// One host's aggregate: no nested scopes, no per-country geo, small top-N tables.
    pub fn scoped(top_cap: usize) -> Self {
        Self::base(top_cap, true)
    }

    fn base(top_cap: usize, scoped: bool) -> Self {
        let topk = |cap: usize| {
            if scoped {
                TopK::with_shards(cap, 8)
            } else {
                TopK::new(cap)
            }
        };
        Self {
            started_ms: AtomicU64::new(crate::core::now_ms()),
            low_signal: AtomicU64::new(0),
            hints: AtomicU64::new(0),
            service: AtomicU64::new(0),
            services: topk(256),
            actions: Default::default(),
            monitored: AtomicU64::new(0),
            findings: AtomicU64::new(0),
            categories: std::array::from_fn(|_| AtomicU64::new(0)),
            category_names: std::array::from_fn(|_| OnceLock::new()),
            status: Default::default(),
            bytes_in: AtomicU64::new(0),
            // One host's last hour is kept in 30-second buckets (120 instead of 360).
            s10: if scoped {
                Series::new(30_000, 120)
            } else {
                Series::new(10_000, 360)
            },
            // One host's day is kept in 5-minute buckets (288 instead of 1,440): a tracked host then
            // costs about half the memory, so many more hosts fit.
            m1: if scoped {
                Series::new(HOST_DAY_STEP_MS, (86_400_000 / HOST_DAY_STEP_MS) as usize)
            } else {
                Series::new(60_000, 1440)
            },
            h1: Series::new(3_600_000, 168),
            d1: Series::new(86_400_000, 30),
            ips: topk(top_cap),
            paths: topk(top_cap),
            rules: topk(top_cap),
            uas: topk(top_cap),
            ja4: topk(top_cap),
            hosts: topk(top_cap),
            countries: topk(top_cap.min(512)),
            asns: topk(top_cap),
            geo: Default::default(),
            waf: if scoped {
                Histogram::light(WAF_BOUNDS, 1.0)
            } else {
                Histogram::new(WAF_BOUNDS, 1.0)
            },
            upstream: if scoped {
                Histogram::light(UPSTREAM_BOUNDS, 1000.0)
            } else {
                Histogram::new(UPSTREAM_BOUNDS, 1000.0)
            },
            per_host: None,
            routes: None,
            networks: None,
        }
    }

    /// Responses of one status class (index 1..=5 for 1xx..5xx, 0 = other).
    pub fn status_count(&self, class: usize) -> u64 {
        self.status.get(class).map_or(0, |c| c.load(Relaxed))
    }

    pub fn summary_counts(&self) -> SummaryCounts {
        SummaryCounts {
            requests: self.total(),
            allow: self.action(Action::Allow),
            log: self.action(Action::Log),
            challenge: self.action(Action::Challenge),
            block: self.action(Action::Block),
            monitored: self.monitored.load(Relaxed),
            findings: self.findings.load(Relaxed),
        }
    }

    pub fn observe(&self, ev: &Event) {
        let now = ev.ts_ms;
        self.actions[ev.action as usize].fetch_add(1, Relaxed);
        if ev.monitored {
            self.monitored.fetch_add(1, Relaxed);
        }
        self.status[(ev.status as usize / 100).min(5)].fetch_add(1, Relaxed);
        self.bytes_in.fetch_add(ev.bytes_in, Relaxed);
        self.s10.add_event(now, ev.action, ev.monitored);
        self.m1.add_event(now, ev.action, ev.monitored);
        self.h1.add_event(now, ev.action, ev.monitored);
        self.d1.add_event(now, ev.action, ev.monitored);
        if let Some(name) = &ev.service {
            self.service.fetch_add(1, Relaxed);
            self.services.add(name, now);
        }
        self.waf.observe(ev.waf_us as f64, now);
        if let Some(ms) = ev.upstream_ms {
            self.upstream.observe(ms, now);
        }
        if !ev.findings.is_empty() {
            let hint_only = hints_only(ev);
            for f in &ev.findings {
                if is_hint(ev, f, hint_only) {
                    self.hints.fetch_add(1, Relaxed);
                    continue;
                }
                self.findings.fetch_add(1, Relaxed);
                let i = f.category as usize;
                if let Some(c) = self.categories.get(i) {
                    c.fetch_add(1, Relaxed);
                    self.category_names[i].get_or_init(|| f.category.as_str());
                }
                self.rules.add(&f.rule_id, now);
            }
        }
        if ev.action != Action::Allow || ev.monitored {
            self.ips.add(&ev.client_ip.to_string(), now);
            self.paths.add(&ev.path, now);
            self.uas.add(&ev.user_agent, now);
            self.hosts.add(&ev.host, now);
            if let Some(j) = &ev.ja4 {
                self.ja4.add(j, now);
            }
            if let Some(cc) = &ev.country {
                self.countries.add(cc, now);
            }
            if let Some(asn) = ev.asn {
                self.asns.add(&asn.to_string(), now);
            }
            // Per-country aggregates are global only (each country costs ~30 KB).
            if self.routes.is_some() {
                self.geo.observe(ev);
            }
        }
        if let Some(n) = &self.networks {
            n.observe(ev);
        }
        super::host_stats::observe(self.per_host.as_ref(), self.routes.as_ref(), ev);
    }

    pub fn asns_json(&self, n: usize) -> Value {
        Value::Array(
            self.asns
                .top(n)
                .into_iter()
                .map(|(k, c, l)| {
                    let asn: u32 = k.parse().unwrap_or(0);
                    json!({"key": k, "asn": asn, "org": self.geo.asn_name(asn), "count": c, "last_ms": l})
                })
                .collect(),
        )
    }

    pub fn count_low_signal(&self) {
        self.low_signal.fetch_add(1, Relaxed);
    }

    pub fn low_signal(&self) -> u64 {
        self.low_signal.load(Relaxed)
    }

    /// Low-signal bot hints (not counted as findings).
    pub fn hints(&self) -> u64 {
        self.hints.load(Relaxed)
    }

    /// Requests from configured service clients.
    pub fn service_requests(&self) -> u64 {
        self.service.load(Relaxed)
    }

    pub fn since_ms(&self) -> u64 {
        self.started_ms.load(Relaxed)
    }

    pub fn total(&self) -> u64 {
        self.actions.iter().map(|a| a.load(Relaxed)).sum()
    }

    pub fn action(&self, a: Action) -> u64 {
        self.actions[a as usize].load(Relaxed)
    }

    pub fn categories(&self) -> Vec<(&'static str, u64)> {
        let mut v: Vec<(&'static str, u64)> = self
            .categories
            .iter()
            .enumerate()
            .filter_map(|(i, c)| self.category_names[i].get().map(|n| (*n, c.load(Relaxed))))
            .collect();
        v.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        v
    }

    pub fn json(&self, now_ms: u64, top_n: usize) -> Value {
        let total = self.total();
        let blocked = self.action(Action::Block);
        let challenged = self.action(Action::Challenge);
        let status: serde_json::Map<String, Value> = ["other", "1xx", "2xx", "3xx", "4xx", "5xx"]
            .iter()
            .enumerate()
            .map(|(i, k)| (k.to_string(), json!(self.status[i].load(Relaxed))))
            .collect();
        let cats: serde_json::Map<String, Value> = self
            .categories()
            .into_iter()
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect();
        json!({
            "now_ms": now_ms,
            "since_ms": self.since_ms(),
            "totals": {
                "requests": total,
                "allow": self.action(Action::Allow),
                "log": self.action(Action::Log),
                "challenge": challenged,
                "block": blocked,
                "monitored": self.monitored.load(Relaxed),
                "findings": self.findings.load(Relaxed),
                "bytes_in": self.bytes_in.load(Relaxed),
                "low_signal_allowed": self.low_signal(),
                // Low-signal bot hints, kept out of `findings` and `categories`.
                "hints": self.hints(),
                "service_requests": self.service_requests(),
                "block_rate": if total > 0 { blocked as f64 / total as f64 } else { 0.0 },
            },
            "categories": cats,
            "service_clients": { "requests": self.service_requests(), "top": self.services.json(top_n) },
            "status": status,
            "series": {
                "10s": self.s10.snapshot(now_ms),
                "1m": self.m1.snapshot(now_ms),
                "1h": self.h1.snapshot(now_ms),
                "1d": self.d1.snapshot(now_ms),
            },
            "top": {
                "ips": self.ips.json(top_n),
                "paths": self.paths.json(top_n),
                "rules": self.rules.json(top_n),
                "user_agents": self.uas.json(top_n),
                "ja4": self.ja4.json(top_n),
                "hosts": self.hosts.json(top_n),
                "countries": self.countries.json(top_n),
                "asns": self.asns_json(top_n),
            },
            "latency": { "waf_us": self.waf.json(now_ms), "upstream_ms": self.upstream.json(now_ms) },
        })
    }

    pub fn prometheus(&self, out: &mut String) {
        out.push_str("# HELP denali_requests_total Requests inspected, by final action.\n");
        out.push_str("# TYPE denali_requests_total counter\n");
        for a in [Action::Allow, Action::Log, Action::Challenge, Action::Block] {
            let _ = writeln!(
                out,
                "denali_requests_total{{action=\"{}\"}} {}",
                a.as_str(),
                self.action(a)
            );
        }
        out.push_str("# HELP denali_monitored_total Requests that would have been blocked or challenged but monitor mode let through.\n");
        out.push_str("# TYPE denali_monitored_total counter\n");
        let _ = writeln!(
            out,
            "denali_monitored_total {}",
            self.monitored.load(Relaxed)
        );
        out.push_str("# HELP denali_low_signal_allowed_total Allowed requests whose only signal was a low bot-suspicion score.\n");
        out.push_str("# TYPE denali_low_signal_allowed_total counter\n");
        let _ = writeln!(out, "denali_low_signal_allowed_total {}", self.low_signal());
        out.push_str("# HELP denali_bot_hints_total Low-signal bot-suspicion notices that did not decide the outcome (not counted in denali_findings_total).\n");
        out.push_str("# TYPE denali_bot_hints_total counter\n");
        let _ = writeln!(out, "denali_bot_hints_total {}", self.hints());
        out.push_str("# HELP denali_service_client_requests_total Requests from configured service clients ([[bot.service_clients]]).\n");
        out.push_str("# TYPE denali_service_client_requests_total counter\n");
        let _ = writeln!(
            out,
            "denali_service_client_requests_total {}",
            self.service_requests()
        );
        out.push_str("# HELP denali_findings_total Detection findings, by category.\n");
        out.push_str("# TYPE denali_findings_total counter\n");
        for (k, v) in self.categories() {
            let _ = writeln!(out, "denali_findings_total{{category=\"{k}\"}} {v}");
        }
        out.push_str("# HELP denali_responses_total Responses by HTTP status class.\n");
        out.push_str("# TYPE denali_responses_total counter\n");
        for (i, k) in ["other", "1xx", "2xx", "3xx", "4xx", "5xx"]
            .iter()
            .enumerate()
        {
            let _ = writeln!(
                out,
                "denali_responses_total{{class=\"{k}\"}} {}",
                self.status[i].load(Relaxed)
            );
        }
        self.waf.prometheus(
            out,
            "denali_waf_latency_microseconds",
            "Time spent inside the WAF per request.",
        );
        self.upstream.prometheus(
            out,
            "denali_upstream_latency_milliseconds",
            "Upstream round trip per forwarded request.",
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Persistence

/// Entries saved per top-N table.
const SNAP_TOP: usize = 512;

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct StatsSnap {
    pub since_ms: u64,
    pub actions: [u64; 4],
    pub monitored: u64,
    pub findings: u64,
    pub low_signal: u64,
    pub hints: u64,
    pub service: u64,
    /// Service-client requests by name -> (name, count, last_ms).
    pub services: Vec<(String, u64, u64)>,
    /// Monitored counts by series step -> (epoch, monitored).
    pub series_monitored: std::collections::BTreeMap<String, Vec<(u64, u64)>>,
    pub categories: std::collections::BTreeMap<String, u64>,
    pub status: [u64; 6],
    pub bytes_in: u64,
    /// Series by step: "10s", "1m", "1h", "1d" -> (epoch, [requests, blocked, challenged, logged]).
    pub series: std::collections::BTreeMap<String, Vec<(u64, [u64; 4])>>,
    /// Bucket length (ms) of each saved series; missing in older snapshots (then the name's step).
    pub series_steps: std::collections::BTreeMap<String, u64>,
    /// Top-N tables by name -> (key, count, last_ms).
    pub top: std::collections::BTreeMap<String, Vec<(String, u64, u64)>>,
    pub waf: HistSnap,
    pub upstream: HistSnap,
    pub geo: super::geo_stats::GeoSnap,
    /// Per-host aggregates (`(other)` included).
    pub hosts: Vec<super::host_stats::HostSnap>,
    pub routes: super::host_stats::RoutesSnap,
    pub networks: Vec<super::net_stats::NetAggSnap>,
}

impl Stats {
    fn tables(&self) -> [(&'static str, &TopK); 8] {
        [
            ("ips", &self.ips),
            ("paths", &self.paths),
            ("rules", &self.rules),
            ("user_agents", &self.uas),
            ("ja4", &self.ja4),
            ("hosts", &self.hosts),
            ("countries", &self.countries),
            ("asns", &self.asns),
        ]
    }

    fn series_all(&self) -> [(&'static str, &Series); 4] {
        [
            ("10s", &self.s10),
            ("1m", &self.m1),
            ("1h", &self.h1),
            ("1d", &self.d1),
        ]
    }

    pub fn snapshot(&self, now_ms: u64) -> StatsSnap {
        StatsSnap {
            since_ms: self.since_ms(),
            actions: std::array::from_fn(|i| self.actions[i].load(Relaxed)),
            monitored: self.monitored.load(Relaxed),
            findings: self.findings.load(Relaxed),
            low_signal: self.low_signal(),
            hints: self.hints(),
            service: self.service_requests(),
            services: self.services.top(SNAP_TOP),
            series_monitored: self
                .series_all()
                .iter()
                .map(|(k, s)| (k.to_string(), s.export_monitored(now_ms)))
                .filter(|(_, v)| !v.is_empty())
                .collect(),
            categories: self
                .categories()
                .into_iter()
                .filter(|(_, v)| *v > 0)
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
            status: std::array::from_fn(|i| self.status[i].load(Relaxed)),
            bytes_in: self.bytes_in.load(Relaxed),
            series: self
                .series_all()
                .iter()
                .map(|(k, s)| (k.to_string(), s.export(now_ms)))
                .collect(),
            series_steps: self
                .series_all()
                .iter()
                .map(|(k, s)| (k.to_string(), s.step_ms()))
                .collect(),
            top: self
                .tables()
                .iter()
                .map(|(k, t)| (k.to_string(), t.top(SNAP_TOP)))
                .collect(),
            waf: self.waf.export(),
            upstream: self.upstream.export(),
            geo: self.geo.snapshot(now_ms),
            hosts: self
                .per_host
                .as_ref()
                .map(|h| h.snapshot(now_ms))
                .unwrap_or_default(),
            routes: self
                .routes
                .as_ref()
                .map(|r| r.snapshot())
                .unwrap_or_default(),
            networks: self
                .networks
                .as_ref()
                .map(|n| n.snapshot())
                .unwrap_or_default(),
        }
    }

    /// Add a snapshot's counts (call once, at startup, on fresh stats).
    pub fn restore(&self, s: &StatsSnap, now_ms: u64) {
        if s.since_ms > 0 {
            self.started_ms.fetch_min(s.since_ms, Relaxed);
        }
        for (i, v) in s.actions.iter().enumerate() {
            self.actions[i].fetch_add(*v, Relaxed);
        }
        self.monitored.fetch_add(s.monitored, Relaxed);
        self.findings.fetch_add(s.findings, Relaxed);
        self.low_signal.fetch_add(s.low_signal, Relaxed);
        self.hints.fetch_add(s.hints, Relaxed);
        self.service.fetch_add(s.service, Relaxed);
        for (k, c, l) in &s.services {
            self.services.restore(k, *c, *l);
        }
        for (name, v) in &s.categories {
            let Ok(cat) = serde_json::from_value::<crate::core::Category>(json!(name)) else {
                continue;
            };
            let i = cat as usize;
            if let Some(c) = self.categories.get(i) {
                c.fetch_add(*v, Relaxed);
                let _ = self.category_names[i].set(cat.as_str());
            }
        }
        for (i, v) in s.status.iter().enumerate() {
            self.status[i].fetch_add(*v, Relaxed);
        }
        self.bytes_in.fetch_add(s.bytes_in, Relaxed);
        for (k, series) in self.series_all() {
            let from_step = s
                .series_steps
                .get(k)
                .copied()
                .unwrap_or_else(|| default_step(k));
            if let Some(v) = s.series.get(k) {
                series.import_from_step(v, from_step, now_ms);
            }
            if let Some(v) = s.series_monitored.get(k) {
                series.import_monitored_from_step(v, from_step, now_ms);
            }
        }
        for (k, t) in self.tables() {
            if let Some(v) = s.top.get(k) {
                for (key, c, l) in v {
                    t.restore(key, *c, *l);
                }
            }
        }
        self.waf.import(&s.waf);
        self.upstream.import(&s.upstream);
        self.geo.restore(&s.geo, now_ms);
        if let Some(h) = &self.per_host {
            h.restore(&s.hosts, now_ms);
        }
        if let Some(r) = &self.routes {
            r.restore(&s.routes);
        }
        if let Some(n) = &self.networks {
            n.restore(&s.networks);
        }
    }
}
