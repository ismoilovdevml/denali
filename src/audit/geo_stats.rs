//! Where hostile traffic comes from: per-country aggregates and 30-minute country buckets for the
//! threat-map replay. Only non-allowed events with a GeoIP country are counted.
//!
//! The record path takes no lock: countries live in a fixed table indexed by the two-letter code, and
//! every counter is striped per thread ([`STRIPES`] cache-line-padded copies, summed on read), so
//! traffic from one country does not serialize the cores that log it. Unique client IPs (as 64-bit
//! fingerprints) and per-country ASNs live in fixed open-addressing tables of atomics: a repeat is a
//! plain load, a new value one compare-and-swap. The current 30-minute
//! bucket is counted per stripe as well and folded into the shared timeline when the bucket rolls
//! over; an increment racing with that fold may land in the neighbouring bucket, which is acceptable
//! for a dashboard (the Prometheus counters are exact).

use crate::core::{Category, Event};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};

/// Attack groups used by the map filters: exploit, AI crawler, automation, scanner, other.
pub const GROUPS: [&str; 5] = ["exploit", "ai", "automation", "scanner", "other"];

pub fn category_group(c: Category) -> usize {
    match c {
        Category::Sqli
        | Category::Xss
        | Category::Rce
        | Category::Lfi
        | Category::Ssrf
        | Category::Ssti
        | Category::Jndi
        | Category::Xxe
        | Category::Nosqli
        | Category::Protocol
        | Category::PromptInjection => 0,
        Category::AiCrawler => 1,
        Category::Bot | Category::RateLimit => 2,
        Category::Scanner | Category::Trap => 3,
        Category::IpReputation | Category::Custom | Category::DataLeak => 4,
    }
}

/// Group of the strongest finding of an event (4 = other when there is none).
pub fn event_group(ev: &Event) -> usize {
    ev.findings
        .iter()
        .max_by_key(|f| f.score)
        .map(|f| category_group(f.category))
        .unwrap_or(4)
}

/// Number of per-thread counter copies. Threads are assigned round-robin on first use.
pub const STRIPES: usize = 16;
const MAX_CATEGORIES: usize = 32;
const CC_SLOTS: usize = 26 * 26;
const MAX_IPS_PER_COUNTRY: usize = 1000;
/// Open-addressing table size for IP fingerprints (load factor stays below 0.5).
const IP_SLOTS: usize = 2048;
const MAX_ASNS_PER_COUNTRY: usize = 64;
const MAX_ASN_NAMES: usize = 10_000;
/// Located sources kept for the map (cells of [`POINT_GRID`] degrees). New cells beyond this are
/// counted in their country only.
const MAX_POINTS: usize = 5_000;
/// Cells per degree: 4 = a quarter of a degree (about 28 km north to south), finer than what the
/// free City databases resolve.
const POINT_GRID: f32 = 4.0;
pub const BUCKET_MS: u64 = 30 * 60 * 1000;
pub const BUCKETS: usize = 48;
const NO_EPOCH: u64 = u64::MAX;

/// Stripe of the calling thread (stable for the thread's life).
pub fn stripe_index() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static IDX: usize = NEXT.fetch_add(1, Relaxed) % STRIPES;
    }
    IDX.with(|i| *i)
}

/// Grid cell of a position (see [`POINT_GRID`]).
fn point_key(lat: f32, lon: f32) -> u32 {
    let la = ((lat.clamp(-90.0, 90.0) + 90.0) * POINT_GRID).floor() as u32;
    let lo = ((lon.clamp(-180.0, 180.0) + 180.0) * POINT_GRID).floor() as u32;
    (la << 16) | lo
}

/// Centre of a grid cell, as (lat, lon).
fn point_centre(key: u32) -> (f32, f32) {
    let la = (key >> 16) as f32;
    let lo = (key & 0xffff) as f32;
    (
        (la + 0.5) / POINT_GRID - 90.0,
        (lo + 0.5) / POINT_GRID - 180.0,
    )
}

/// Table slot of an ISO 3166 alpha-2 code (`DE`, `de`); None for anything else.
fn cc_index(cc: &str) -> Option<usize> {
    let b = cc.as_bytes();
    if b.len() != 2 || !b[0].is_ascii_alphabetic() || !b[1].is_ascii_alphabetic() {
        return None;
    }
    let u = |c: u8| (c.to_ascii_uppercase() - b'A') as usize;
    Some(u(b[0]) * 26 + u(b[1]))
}

fn cc_name(i: usize) -> String {
    let mut s = String::with_capacity(2);
    s.push((b'A' + (i / 26) as u8) as char);
    s.push((b'A' + (i % 26) as u8) as char);
    s
}

/// One thread's share of a country's counters, padded so stripes never share a cache line.
#[repr(align(128))]
struct Stripe {
    hits: AtomicU64,
    groups: [AtomicU64; 5],
    categories: [AtomicU64; MAX_CATEGORIES],
    /// 30-minute bucket the `cur` counts belong to (NO_EPOCH = unused).
    tl_epoch: AtomicU64,
    tl_cur: [AtomicU64; 5],
    /// Per-ASN counts, indexed like `CountryAgg::asn_keys`.
    asn_counts: [AtomicU64; MAX_ASNS_PER_COUNTRY],
}

impl Stripe {
    fn new() -> Self {
        Self {
            hits: AtomicU64::new(0),
            groups: Default::default(),
            categories: std::array::from_fn(|_| AtomicU64::new(0)),
            tl_epoch: AtomicU64::new(NO_EPOCH),
            tl_cur: Default::default(),
            asn_counts: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

/// Folded timeline bucket of one country.
struct Slot {
    epoch: AtomicU64,
    groups: [AtomicU64; 5],
}

/// Stable 64-bit fingerprint of an IP address (FNV-1a + a SplitMix64 finaliser), never 0. Stable
/// across versions so persisted fingerprints stay comparable.
pub fn ip_fingerprint(ip: &IpAddr) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |b: &[u8]| {
        for x in b {
            h ^= *x as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    match ip {
        IpAddr::V4(v) => eat(&v.octets()),
        IpAddr::V6(v) => eat(&v.octets()),
    }
    let mut z = h.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    z.max(1)
}

struct CountryAgg {
    stripes: Box<[Stripe]>,
    timeline: Box<[Slot]>,
    /// IP fingerprints (0 = empty slot).
    ips: Box<[AtomicU64]>,
    ip_count: AtomicUsize,
    ips_capped: AtomicBool,
    /// AS numbers (0 = empty slot); counts are in the stripes.
    asn_keys: [AtomicU32; MAX_ASNS_PER_COUNTRY],
    asn_orgs: [OnceLock<String>; MAX_ASNS_PER_COUNTRY],
}

impl CountryAgg {
    fn new() -> Self {
        Self {
            stripes: (0..STRIPES).map(|_| Stripe::new()).collect(),
            timeline: (0..BUCKETS)
                .map(|_| Slot {
                    epoch: AtomicU64::new(NO_EPOCH),
                    groups: Default::default(),
                })
                .collect(),
            ips: (0..IP_SLOTS).map(|_| AtomicU64::new(0)).collect(),
            ip_count: AtomicUsize::new(0),
            ips_capped: AtomicBool::new(false),
            asn_keys: std::array::from_fn(|_| AtomicU32::new(0)),
            asn_orgs: std::array::from_fn(|_| OnceLock::new()),
        }
    }

    fn hits(&self) -> u64 {
        self.stripes.iter().map(|s| s.hits.load(Relaxed)).sum()
    }

    fn groups(&self) -> [u64; 5] {
        let mut g = [0u64; 5];
        for s in self.stripes.iter() {
            for (i, x) in s.groups.iter().enumerate() {
                g[i] += x.load(Relaxed);
            }
        }
        g
    }

    fn categories(&self) -> [u64; MAX_CATEGORIES] {
        let mut c = [0u64; MAX_CATEGORIES];
        for s in self.stripes.iter() {
            for (i, x) in s.categories.iter().enumerate() {
                c[i] += x.load(Relaxed);
            }
        }
        c
    }

    /// Add `n` to the folded timeline (recycling the slot when its epoch is older).
    fn timeline_add(&self, epoch: u64, group: usize, n: u64) {
        let s = &self.timeline[(epoch % BUCKETS as u64) as usize];
        let cur = s.epoch.load(Relaxed);
        if cur != epoch
            && (cur == NO_EPOCH || cur < epoch)
            && s.epoch
                .compare_exchange(cur, epoch, Relaxed, Relaxed)
                .is_ok()
        {
            for g in &s.groups {
                g.store(0, Relaxed);
            }
        }
        if s.epoch.load(Relaxed) == epoch {
            s.groups[group].fetch_add(n, Relaxed);
        }
    }

    /// Count one event in the 30-minute bucket `epoch` through the caller's stripe.
    fn timeline_observe(&self, st: &Stripe, epoch: u64, group: usize) {
        let se = st.tl_epoch.load(Relaxed);
        if se != epoch {
            if se != NO_EPOCH && se > epoch {
                // Older than this stripe's bucket (clock skew between threads): count it directly.
                self.timeline_add(epoch, group, 1);
                return;
            }
            if st
                .tl_epoch
                .compare_exchange(se, epoch, Relaxed, Relaxed)
                .is_ok()
                && se != NO_EPOCH
            {
                for (g, c) in st.tl_cur.iter().enumerate() {
                    let v = c.swap(0, Relaxed);
                    if v > 0 {
                        self.timeline_add(se, g, v);
                    }
                }
            }
        }
        if st.tl_epoch.load(Relaxed) == epoch {
            st.tl_cur[group].fetch_add(1, Relaxed);
        } else {
            self.timeline_add(epoch, group, 1);
        }
    }

    /// Counts of bucket `epoch` (folded slot plus the stripes still on it).
    fn bucket(&self, epoch: u64) -> [u64; 5] {
        let mut g = [0u64; 5];
        let s = &self.timeline[(epoch % BUCKETS as u64) as usize];
        if s.epoch.load(Relaxed) == epoch {
            for (i, x) in s.groups.iter().enumerate() {
                g[i] += x.load(Relaxed);
            }
        }
        for st in self.stripes.iter() {
            if st.tl_epoch.load(Relaxed) == epoch {
                for (i, x) in st.tl_cur.iter().enumerate() {
                    g[i] += x.load(Relaxed);
                }
            }
        }
        g
    }

    fn add_ip(&self, fp: u64) {
        let mask = IP_SLOTS - 1;
        let mut i = fp as usize & mask;
        for _ in 0..IP_SLOTS {
            let cur = self.ips[i].load(Relaxed);
            if cur == fp {
                return;
            }
            if cur == 0 {
                if self.ip_count.load(Relaxed) >= MAX_IPS_PER_COUNTRY {
                    if !self.ips_capped.load(Relaxed) {
                        self.ips_capped.store(true, Relaxed);
                    }
                    return;
                }
                match self.ips[i].compare_exchange(0, fp, Relaxed, Relaxed) {
                    Ok(_) => {
                        self.ip_count.fetch_add(1, Relaxed);
                        return;
                    }
                    Err(v) if v == fp => return,
                    Err(_) => {}
                }
            }
            i = (i + 1) & mask;
        }
    }

    fn ip_fingerprints(&self) -> Vec<u64> {
        self.ips
            .iter()
            .map(|x| x.load(Relaxed))
            .filter(|x| *x != 0)
            .collect()
    }

    /// Slot of `asn` in the table, inserting it when there is room. The bool is true when new.
    fn asn_slot(&self, asn: u32) -> Option<(usize, bool)> {
        if asn == 0 {
            return None;
        }
        let mut i = (asn as usize).wrapping_mul(0x9e37_79b9) % MAX_ASNS_PER_COUNTRY;
        for _ in 0..MAX_ASNS_PER_COUNTRY {
            let cur = self.asn_keys[i].load(Relaxed);
            if cur == asn {
                return Some((i, false));
            }
            if cur == 0 {
                match self.asn_keys[i].compare_exchange(0, asn, Relaxed, Relaxed) {
                    Ok(_) => return Some((i, true)),
                    Err(v) if v == asn => return Some((i, false)),
                    Err(_) => {}
                }
            }
            i = (i + 1) % MAX_ASNS_PER_COUNTRY;
        }
        None
    }

    /// Count `n` hits for `asn` on stripe `st`. Returns true when the ASN was new for this country.
    fn add_asn(&self, st: &Stripe, asn: u32, org: Option<&str>, n: u64) -> bool {
        let Some((i, new)) = self.asn_slot(asn) else {
            return false;
        };
        if self.asn_orgs[i].get().is_none() {
            let _ = self.asn_orgs[i].set(org.unwrap_or_default().to_string());
        }
        st.asn_counts[i].fetch_add(n, Relaxed);
        new
    }

    /// (asn, org, count) for every ASN seen.
    fn asns(&self) -> Vec<(u32, String, u64)> {
        (0..MAX_ASNS_PER_COUNTRY)
            .filter_map(|i| {
                let asn = self.asn_keys[i].load(Relaxed);
                (asn != 0).then(|| {
                    let n = self
                        .stripes
                        .iter()
                        .map(|s| s.asn_counts[i].load(Relaxed))
                        .sum();
                    (asn, self.asn_orgs[i].get().cloned().unwrap_or_default(), n)
                })
            })
            .collect()
    }
}

/// Hostile requests from one map cell.
struct Point {
    cc: [u8; 2],
    city: OnceLock<String>,
    hits: AtomicU64,
    groups: [AtomicU64; 5],
    last_ms: AtomicU64,
}

pub struct GeoStats {
    countries: Box<[OnceLock<Box<CountryAgg>>]>,
    /// Located sources (City databases only), keyed by grid cell.
    points: DashMap<u32, Point>,
    category_names: [OnceLock<&'static str>; MAX_CATEGORIES],
    asn_names: DashMap<u32, String>,
    /// Events whose country code was not two letters.
    dropped: AtomicU64,
}

impl Default for GeoStats {
    fn default() -> Self {
        Self {
            countries: (0..CC_SLOTS).map(|_| OnceLock::new()).collect(),
            // Few shards: located points and ASN names are written on hostile events only, and
            // every per-host aggregate carries a GeoStats (the default shard count costs ~8 KB each).
            points: DashMap::with_shard_amount(16),
            category_names: std::array::from_fn(|_| OnceLock::new()),
            asn_names: DashMap::with_shard_amount(16),
            dropped: AtomicU64::new(0),
        }
    }
}

impl GeoStats {
    fn agg(&self, i: usize) -> &CountryAgg {
        self.countries[i].get_or_init(|| Box::new(CountryAgg::new()))
    }

    fn present(&self) -> impl Iterator<Item = (usize, &CountryAgg)> {
        self.countries
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.get().map(|a| (i, &**a)))
    }

    pub fn observe(&self, ev: &Event) {
        let Some(cc) = ev.country.as_deref() else {
            return;
        };
        let Some(ci) = cc_index(cc) else {
            self.dropped.fetch_add(1, Relaxed);
            return;
        };
        let group = event_group(ev);
        let a = self.agg(ci);
        let st = &a.stripes[stripe_index()];
        st.hits.fetch_add(1, Relaxed);
        st.groups[group].fetch_add(1, Relaxed);
        for f in &ev.findings {
            let i = f.category as usize;
            if let Some(c) = st.categories.get(i) {
                c.fetch_add(1, Relaxed);
                if self.category_names[i].get().is_none() {
                    let _ = self.category_names[i].set(f.category.as_str());
                }
            }
        }
        a.add_ip(ip_fingerprint(&ev.client_ip));
        if let Some(asn) = ev.asn
            && a.add_asn(st, asn, ev.as_org.as_deref(), 1)
        {
            self.remember_asn(asn, ev.as_org.as_deref());
        }
        a.timeline_observe(st, ev.ts_ms / BUCKET_MS, group);
        if let Some(loc) = &ev.loc {
            self.observe_point(ci, loc, group, ev.ts_ms);
        }
    }

    /// Count a located event in its grid cell: a plain read-lock lookup for a known cell, an
    /// insert (while under [`MAX_POINTS`]) for a new one.
    fn observe_point(&self, ci: usize, loc: &crate::core::GeoLoc, group: usize, ts_ms: u64) {
        let key = point_key(loc.lat, loc.lon);
        let bump = |p: &Point| {
            p.hits.fetch_add(1, Relaxed);
            p.groups[group].fetch_add(1, Relaxed);
            p.last_ms.fetch_max(ts_ms, Relaxed);
            if let Some(c) = &loc.city {
                let _ = p.city.get_or_init(|| c.clone());
            }
        };
        if let Some(p) = self.points.get(&key) {
            bump(&p);
            return;
        }
        if self.points.len() >= MAX_POINTS {
            return;
        }
        let cc = cc_name(ci).into_bytes();
        let p = self.points.entry(key).or_insert_with(|| Point {
            cc: [cc[0], cc[1]],
            city: OnceLock::new(),
            hits: AtomicU64::new(0),
            groups: Default::default(),
            last_ms: AtomicU64::new(0),
        });
        bump(&p);
    }

    /// Located sources, busiest first: `[{lat, lon, cc, city, hits, groups, last_ms}]`. The
    /// position is the centre of the grid cell.
    pub fn points_json(&self, limit: usize) -> Value {
        let mut v: Vec<(u64, Value)> = self
            .points
            .iter()
            .map(|e| {
                let (lat, lon) = point_centre(*e.key());
                let p = e.value();
                let hits = p.hits.load(Relaxed);
                let groups: serde_json::Map<String, Value> = GROUPS
                    .iter()
                    .zip(&p.groups)
                    .map(|(k, n)| (k.to_string(), json!(n.load(Relaxed))))
                    .collect();
                (
                    hits,
                    json!({
                        "lat": (lat * 100.0).round() / 100.0,
                        "lon": (lon * 100.0).round() / 100.0,
                        "cc": String::from_utf8_lossy(&p.cc),
                        "city": p.city.get(),
                        "hits": hits,
                        "groups": groups,
                        "last_ms": p.last_ms.load(Relaxed),
                    }),
                )
            })
            .collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.0));
        Value::Array(v.into_iter().take(limit).map(|x| x.1).collect())
    }

    pub fn point_count(&self) -> usize {
        self.points.len()
    }

    fn remember_asn(&self, asn: u32, org: Option<&str>) {
        if let Some(org) = org
            && !self.asn_names.contains_key(&asn)
            && self.asn_names.len() < MAX_ASN_NAMES
        {
            self.asn_names.insert(asn, org.to_string());
        }
    }

    pub fn asn_name(&self, asn: u32) -> Option<String> {
        self.asn_names.get(&asn).map(|s| s.clone())
    }

    /// Countries with their aggregates, busiest first.
    pub fn countries_json(&self, limit: usize) -> Value {
        let mut v: Vec<(String, Value, u64)> = self
            .present()
            .filter_map(|(i, a)| {
                let hits = a.hits();
                if hits == 0 {
                    return None;
                }
                let cc = cc_name(i);
                let mut asns = a.asns();
                let asn_count = asns.len();
                asns.sort_by(|x, y| y.2.cmp(&x.2).then(x.0.cmp(&y.0)));
                let mut cats: Vec<(&str, u64)> = a
                    .categories()
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| **n > 0)
                    .filter_map(|(k, n)| self.category_names[k].get().map(|name| (*name, *n)))
                    .collect();
                cats.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(y.0)));
                let groups: serde_json::Map<String, Value> = GROUPS
                    .iter()
                    .zip(a.groups())
                    .map(|(k, n)| (k.to_string(), json!(n)))
                    .collect();
                let ips = a.ip_count.load(Relaxed).min(MAX_IPS_PER_COUNTRY);
                Some((
                    cc.clone(),
                    json!({
                        "cc": cc,
                        "hits": hits,
                        "unique_ips": ips,
                        "unique_ips_capped": a.ips_capped.load(Relaxed),
                        "asn_count": asn_count,
                        "groups": groups,
                        "categories": cats.into_iter().map(|(k, n)| json!({"category": k, "count": n})).collect::<Vec<_>>(),
                        "top_asns": asns.into_iter().take(5).map(|(n, org, c)| json!({"asn": n, "org": org, "count": c})).collect::<Vec<_>>(),
                    }),
                    hits,
                ))
            })
            .collect();
        v.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
        Value::Array(v.into_iter().take(limit).map(|x| x.1).collect())
    }

    /// The last 24 h in 30-minute buckets, oldest first: `[{start_ms, countries: {CC: [groups..]}}]`.
    pub fn buckets_json(&self, now_ms: u64) -> Value {
        let last = now_ms / BUCKET_MS;
        let first = last + 1 - (BUCKETS as u64).min(last + 1);
        let present: Vec<(usize, &CountryAgg)> = self.present().collect();
        let mut out = Vec::with_capacity(BUCKETS);
        for e in first..=last {
            let countries: serde_json::Map<String, Value> = present
                .iter()
                .filter_map(|(i, a)| {
                    let g = a.bucket(e);
                    (g.iter().any(|x| *x > 0)).then(|| (cc_name(*i), json!(g)))
                })
                .collect();
            out.push(json!({ "start_ms": e * BUCKET_MS, "countries": countries }));
        }
        json!({ "step_ms": BUCKET_MS, "groups": GROUPS, "buckets": out })
    }

    pub fn country_count(&self) -> usize {
        self.present().filter(|(_, a)| a.hits() > 0).count()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Relaxed)
    }

    // -----------------------------------------------------------------------------------------
    // Persistence

    pub fn snapshot(&self, now_ms: u64) -> GeoSnap {
        let last = now_ms / BUCKET_MS;
        let first = last + 1 - (BUCKETS as u64).min(last + 1);
        let countries = self
            .present()
            .filter_map(|(i, a)| {
                let hits = a.hits();
                (hits > 0).then(|| CountrySnap {
                    cc: cc_name(i),
                    hits,
                    groups: a.groups(),
                    categories: a
                        .categories()
                        .iter()
                        .enumerate()
                        .filter(|(_, n)| **n > 0)
                        .filter_map(|(k, n)| {
                            self.category_names[k].get().map(|s| (s.to_string(), *n))
                        })
                        .collect(),
                    ip_fingerprints: a.ip_fingerprints(),
                    ips_capped: a.ips_capped.load(Relaxed),
                    asns: a.asns(),
                    timeline: (first..=last)
                        .filter_map(|e| {
                            let g = a.bucket(e);
                            g.iter().any(|x| *x > 0).then_some((e, g))
                        })
                        .collect(),
                })
            })
            .collect();
        GeoSnap {
            countries,
            asn_names: self
                .asn_names
                .iter()
                .map(|e| (*e.key(), e.value().clone()))
                .collect(),
            dropped: self.dropped(),
        }
    }

    /// Add a snapshot's counts (call on an empty instance at startup).
    pub fn restore(&self, s: &GeoSnap, now_ms: u64) {
        let oldest = (now_ms / BUCKET_MS).saturating_sub(BUCKETS as u64 - 1);
        for c in &s.countries {
            let Some(ci) = cc_index(&c.cc) else { continue };
            let a = self.agg(ci);
            let st = &a.stripes[0];
            st.hits.fetch_add(c.hits, Relaxed);
            for (i, n) in c.groups.iter().enumerate() {
                st.groups[i].fetch_add(*n, Relaxed);
            }
            for (name, n) in &c.categories {
                let Ok(cat) = serde_json::from_value::<Category>(json!(name)) else {
                    continue;
                };
                let i = cat as usize;
                if let Some(x) = st.categories.get(i) {
                    x.fetch_add(*n, Relaxed);
                    let _ = self.category_names[i].set(cat.as_str());
                }
            }
            for fp in c.ip_fingerprints.iter().filter(|x| **x != 0) {
                a.add_ip(*fp);
            }
            if c.ips_capped {
                a.ips_capped.store(true, Relaxed);
            }
            for (asn, org, n) in &c.asns {
                a.add_asn(st, *asn, Some(org), *n);
            }
            for (e, g) in &c.timeline {
                if *e >= oldest {
                    for (i, n) in g.iter().enumerate() {
                        if *n > 0 {
                            a.timeline_add(*e, i, *n);
                        }
                    }
                }
            }
        }
        for (asn, org) in &s.asn_names {
            self.remember_asn(*asn, Some(org));
        }
        self.dropped.fetch_add(s.dropped, Relaxed);
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoSnap {
    pub countries: Vec<CountrySnap>,
    pub asn_names: Vec<(u32, String)>,
    pub dropped: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CountrySnap {
    pub cc: String,
    pub hits: u64,
    pub groups: [u64; 5],
    pub categories: BTreeMap<String, u64>,
    /// [`ip_fingerprint`]s of the unique client IPs (the addresses themselves are not stored).
    pub ip_fingerprints: Vec<u64>,
    pub ips_capped: bool,
    pub asns: Vec<(u32, String, u64)>,
    /// (30-minute epoch, counts per group)
    pub timeline: Vec<(u64, [u64; 5])>,
}
