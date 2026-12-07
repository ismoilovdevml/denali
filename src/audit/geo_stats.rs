//! Where hostile traffic comes from: per-country aggregates and 30-minute country buckets for the
//! threat-map replay. Only non-allowed events with a GeoIP country are counted, so the normal
//! request path never touches these locks.

use crate::core::{Category, Event};
use dashmap::DashMap;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;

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
        Category::IpReputation | Category::Custom => 4,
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

const MAX_COUNTRIES: usize = 300;
const MAX_IPS_PER_COUNTRY: usize = 1000;
const MAX_ASNS_PER_COUNTRY: usize = 64;
const BUCKET_MS: u64 = 30 * 60 * 1000;
const BUCKETS: usize = 48;
const MAX_COUNTRIES_PER_BUCKET: usize = 200;

#[derive(Default)]
struct CountryAgg {
    hits: u64,
    groups: [u64; 5],
    categories: HashMap<&'static str, u64>,
    ips: HashSet<IpAddr>,
    ips_capped: bool,
    asns: HashMap<u32, (String, u64)>,
}

struct Bucket {
    epoch: u64,
    countries: HashMap<String, [u32; 5]>,
}

pub struct GeoStats {
    countries: DashMap<String, Mutex<CountryAgg>>,
    buckets: Box<[Mutex<Bucket>]>,
    asn_names: DashMap<u32, String>,
    dropped: std::sync::atomic::AtomicU64,
}

impl Default for GeoStats {
    fn default() -> Self {
        Self {
            countries: DashMap::new(),
            buckets: (0..BUCKETS)
                .map(|_| {
                    Mutex::new(Bucket {
                        epoch: u64::MAX,
                        countries: HashMap::new(),
                    })
                })
                .collect(),
            asn_names: DashMap::new(),
            dropped: Default::default(),
        }
    }
}

impl GeoStats {
    pub fn observe(&self, ev: &Event) {
        let Some(cc) = ev.country.as_deref() else {
            return;
        };
        let group = event_group(ev);
        if !self.countries.contains_key(cc) && self.countries.len() >= MAX_COUNTRIES {
            self.dropped.fetch_add(1, Relaxed);
        } else {
            let entry = self.countries.entry(cc.to_string()).or_default();
            let mut a = entry.lock();
            a.hits += 1;
            a.groups[group] += 1;
            for f in &ev.findings {
                *a.categories.entry(f.category.as_str()).or_insert(0) += 1;
            }
            if a.ips.len() < MAX_IPS_PER_COUNTRY {
                a.ips.insert(ev.client_ip);
            } else if !a.ips.contains(&ev.client_ip) {
                a.ips_capped = true;
            }
            if let Some(asn) = ev.asn {
                let org = ev.as_org.clone().unwrap_or_default();
                if let Some(x) = a.asns.get_mut(&asn) {
                    x.1 += 1;
                } else if a.asns.len() < MAX_ASNS_PER_COUNTRY {
                    a.asns.insert(asn, (org, 1));
                }
            }
        }
        if let (Some(asn), Some(org)) = (ev.asn, ev.as_org.as_deref())
            && !self.asn_names.contains_key(&asn)
            && self.asn_names.len() < 10_000
        {
            self.asn_names.insert(asn, org.to_string());
        }
        let epoch = ev.ts_ms / BUCKET_MS;
        let mut b = self.buckets[(epoch % BUCKETS as u64) as usize].lock();
        if b.epoch != epoch {
            if b.epoch != u64::MAX && b.epoch > epoch {
                return; // older than the window
            }
            b.epoch = epoch;
            b.countries.clear();
        }
        let n = b.countries.len();
        if let Some(c) = b.countries.get_mut(cc) {
            c[group] += 1;
        } else if n < MAX_COUNTRIES_PER_BUCKET {
            let mut c = [0u32; 5];
            c[group] = 1;
            b.countries.insert(cc.to_string(), c);
        }
    }

    pub fn asn_name(&self, asn: u32) -> Option<String> {
        self.asn_names.get(&asn).map(|s| s.clone())
    }

    /// Countries with their aggregates, busiest first.
    pub fn countries_json(&self, limit: usize) -> Value {
        let mut v: Vec<(String, Value, u64)> = self
            .countries
            .iter()
            .map(|e| {
                let a = e.value().lock();
                let mut asns: Vec<(&u32, &(String, u64))> = a.asns.iter().collect();
                asns.sort_by(|x, y| y.1.1.cmp(&x.1.1).then(x.0.cmp(y.0)));
                let mut cats: Vec<(&&str, &u64)> = a.categories.iter().collect();
                cats.sort_by(|x, y| y.1.cmp(x.1).then(x.0.cmp(y.0)));
                let groups: serde_json::Map<String, Value> = GROUPS
                    .iter()
                    .zip(a.groups.iter())
                    .map(|(k, n)| (k.to_string(), json!(n)))
                    .collect();
                (
                    e.key().clone(),
                    json!({
                        "cc": e.key(),
                        "hits": a.hits,
                        "unique_ips": a.ips.len(),
                        "unique_ips_capped": a.ips_capped,
                        "asn_count": a.asns.len(),
                        "groups": groups,
                        "categories": cats.into_iter().map(|(k, n)| json!({"category": k, "count": n})).collect::<Vec<_>>(),
                        "top_asns": asns.into_iter().take(5).map(|(n, (org, c))| json!({"asn": n, "org": org, "count": c})).collect::<Vec<_>>(),
                    }),
                    a.hits,
                )
            })
            .collect();
        v.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
        Value::Array(v.into_iter().take(limit).map(|x| x.1).collect())
    }

    /// The last 24 h in 30-minute buckets, oldest first: `[{start_ms, countries: {CC: [groups..]}}]`.
    pub fn buckets_json(&self, now_ms: u64) -> Value {
        let last = now_ms / BUCKET_MS;
        let first = last + 1 - (BUCKETS as u64).min(last + 1);
        let mut out = Vec::with_capacity(BUCKETS);
        for e in first..=last {
            let b = self.buckets[(e % BUCKETS as u64) as usize].lock();
            let countries: serde_json::Map<String, Value> = if b.epoch == e {
                b.countries
                    .iter()
                    .map(|(k, v)| (k.clone(), json!(v)))
                    .collect()
            } else {
                Default::default()
            };
            out.push(json!({ "start_ms": e * BUCKET_MS, "countries": countries }));
        }
        json!({ "step_ms": BUCKET_MS, "groups": GROUPS, "buckets": out })
    }

    pub fn country_count(&self) -> usize {
        self.countries.len()
    }
}
