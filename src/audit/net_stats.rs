//! Internal networks: where traffic comes from when the clients have no public location.
//!
//! GeoIP knows nothing about RFC 1918, CGNAT (100.64/10), loopback, link-local or IPv6 ULA
//! addresses, so on an internal deployment the threat map would stay empty. Requests from such
//! addresses are counted here instead: by named network when `[[geoip.network]]` lists one that
//! contains the client (checked first, any address range), otherwise by IPv4 /24 or IPv6 /64.
//!
//! Every request counts (`requests`); flagged ones (not allowed, or monitored) also count per
//! attack group like the per-country aggregates. Memory is bounded: at most [`MAX_SUBNETS`] subnets
//! are tracked (named networks always are); further subnets are counted together as "other
//! internal". Unique clients are kept as 64-bit fingerprints, at most [`MAX_IPS`] per network.

use super::geo_stats::{GROUPS, event_group, ip_fingerprint};
use super::stats::TopK;
use crate::core::{Action, Event};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};

/// Subnets (/24, /64) tracked one by one.
pub const MAX_SUBNETS: usize = 512;
/// Unique client fingerprints kept per network.
pub const MAX_IPS: usize = 256;
const IP_SLOTS: usize = 512;
/// Top client IPs kept per network (flagged requests).
const TOP_IPS: usize = 64;

/// True for addresses that never have a public location: RFC 1918, CGNAT 100.64/10, loopback,
/// link-local, IPv6 ULA (fc00::/7) and link-local (fe80::/10). IPv4-mapped IPv6 is unwrapped.
pub fn is_internal(ip: &IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v) => {
            let s = v.segments()[0];
            v.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum NetKey {
    /// A `[[geoip.network]]` by name.
    Named(Arc<str>),
    /// IPv4 /24 network address.
    V4(u32),
    /// IPv6 /64 prefix.
    V6(u64),
    /// Subnets beyond [`MAX_SUBNETS`].
    Other,
}

impl NetKey {
    fn kind(&self) -> &'static str {
        match self {
            NetKey::Named(_) => "named",
            NetKey::V4(_) | NetKey::V6(_) => "subnet",
            NetKey::Other => "other",
        }
    }

    /// Display key: the name, `10.0.3.0/24`, `fd00:1:2:3::/64` or `other`.
    fn label(&self) -> String {
        match self {
            NetKey::Named(n) => n.to_string(),
            NetKey::V4(a) => format!("{}/24", Ipv4Addr::from(*a)),
            NetKey::V6(p) => format!("{}/64", Ipv6Addr::from((*p as u128) << 64)),
            NetKey::Other => "other".into(),
        }
    }

    fn parse(kind: &str, label: &str) -> Option<Self> {
        match kind {
            "named" if !label.is_empty() => Some(NetKey::Named(Arc::from(label))),
            "other" => Some(NetKey::Other),
            "subnet" => match label.parse::<IpNet>().ok()? {
                IpNet::V4(n) if n.prefix_len() == 24 => Some(NetKey::V4(u32::from(n.network()))),
                IpNet::V6(n) if n.prefix_len() == 64 => {
                    Some(NetKey::V6((u128::from(n.network()) >> 64) as u64))
                }
                _ => None,
            },
            _ => None,
        }
    }
}

struct NetAgg {
    requests: AtomicU64,
    flagged: AtomicU64,
    actions: [AtomicU64; 4],
    monitored: AtomicU64,
    groups: [AtomicU64; 5],
    last_ms: AtomicU64,
    ips: Box<[AtomicU64]>,
    ip_count: AtomicUsize,
    ips_capped: AtomicBool,
    top_ips: TopK,
}

impl NetAgg {
    fn new() -> Self {
        Self {
            requests: AtomicU64::new(0),
            flagged: AtomicU64::new(0),
            actions: Default::default(),
            monitored: AtomicU64::new(0),
            groups: Default::default(),
            last_ms: AtomicU64::new(0),
            ips: (0..IP_SLOTS).map(|_| AtomicU64::new(0)).collect(),
            ip_count: AtomicUsize::new(0),
            ips_capped: AtomicBool::new(false),
            top_ips: TopK::with_shards(TOP_IPS, 4),
        }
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
                if self.ip_count.load(Relaxed) >= MAX_IPS {
                    self.ips_capped.store(true, Relaxed);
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

    fn json(&self, key: &NetKey, cidrs: Option<&[IpNet]>, top: usize) -> Value {
        let groups: serde_json::Map<String, Value> = GROUPS
            .iter()
            .zip(&self.groups)
            .map(|(k, n)| (k.to_string(), json!(n.load(Relaxed))))
            .collect();
        json!({
            "key": key.label(),
            "kind": key.kind(),
            "cidrs": cidrs.map(|c| c.iter().map(|n| n.to_string()).collect::<Vec<_>>()),
            "requests": self.requests.load(Relaxed),
            "flagged": self.flagged.load(Relaxed),
            "allow": self.actions[Action::Allow as usize].load(Relaxed),
            "log": self.actions[Action::Log as usize].load(Relaxed),
            "challenge": self.actions[Action::Challenge as usize].load(Relaxed),
            "block": self.actions[Action::Block as usize].load(Relaxed),
            "monitored": self.monitored.load(Relaxed),
            "groups": groups,
            "unique_ips": self.ip_count.load(Relaxed).min(MAX_IPS),
            "unique_ips_capped": self.ips_capped.load(Relaxed),
            "last_ms": self.last_ms.load(Relaxed),
            "top_ips": self.top_ips.json(top),
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetAggSnap {
    pub kind: String,
    pub key: String,
    pub requests: u64,
    pub flagged: u64,
    pub actions: [u64; 4],
    pub monitored: u64,
    pub groups: [u64; 5],
    pub last_ms: u64,
    pub ip_fingerprints: Vec<u64>,
    pub ips_capped: bool,
    pub top_ips: Vec<(String, u64, u64)>,
}

/// Named networks from `[[geoip.network]]`, parsed.
type Named = Vec<(Arc<str>, Vec<IpNet>)>;

pub struct NetStats {
    named: ArcSwap<Named>,
    map: DashMap<NetKey, Arc<NetAgg>>,
    other: OnceLock<Arc<NetAgg>>,
    capped: AtomicBool,
}

impl Default for NetStats {
    fn default() -> Self {
        Self {
            named: ArcSwap::from_pointee(Vec::new()),
            map: DashMap::new(),
            other: OnceLock::new(),
            capped: AtomicBool::new(false),
        }
    }
}

impl NetStats {
    /// Replace the named networks (config load and reload). Invalid CIDRs are skipped (the config
    /// validation rejects them earlier).
    pub fn configure(&self, nets: &[crate::geo::NamedNetwork]) {
        let v: Named = nets
            .iter()
            .filter(|n| !n.name.trim().is_empty())
            .map(|n| {
                (
                    Arc::from(n.name.trim()),
                    crate::rules::parse_nets(&n.cidrs).unwrap_or_default(),
                )
            })
            .collect();
        self.named.store(Arc::new(v));
    }

    /// The network `ip` is counted under (None for public addresses outside named networks).
    pub fn key_of(&self, ip: &IpAddr) -> Option<NetKey> {
        let ip = ip.to_canonical();
        let named = self.named.load();
        for (name, nets) in named.iter() {
            if nets.iter().any(|n| n.contains(&ip)) {
                return Some(NetKey::Named(name.clone()));
            }
        }
        if !is_internal(&ip) {
            return None;
        }
        Some(match ip {
            IpAddr::V4(v) => NetKey::V4(u32::from(v) & 0xffff_ff00),
            IpAddr::V6(v) => NetKey::V6((u128::from(v) >> 64) as u64),
        })
    }

    fn other(&self) -> &Arc<NetAgg> {
        self.other.get_or_init(|| Arc::new(NetAgg::new()))
    }

    fn agg(&self, key: NetKey) -> Arc<NetAgg> {
        if key == NetKey::Other {
            return self.other().clone();
        }
        if let Some(a) = self.map.get(&key) {
            return a.clone();
        }
        let named = matches!(key, NetKey::Named(_));
        if !named && self.subnet_count() >= MAX_SUBNETS {
            self.capped.store(true, Relaxed);
            return self.other().clone();
        }
        self.map
            .entry(key)
            .or_insert_with(|| Arc::new(NetAgg::new()))
            .clone()
    }

    fn subnet_count(&self) -> usize {
        // Named networks are few (config); counting them too keeps this a plain len().
        self.map.len().saturating_sub(self.named.load().len())
    }

    pub fn observe(&self, ev: &Event) {
        let Some(key) = self.key_of(&ev.client_ip) else {
            return;
        };
        let a = self.agg(key);
        a.requests.fetch_add(1, Relaxed);
        a.last_ms.fetch_max(ev.ts_ms, Relaxed);
        a.add_ip(ip_fingerprint(&ev.client_ip.to_canonical()));
        if ev.action != Action::Allow || ev.monitored {
            a.flagged.fetch_add(1, Relaxed);
            a.actions[ev.action as usize].fetch_add(1, Relaxed);
            if ev.monitored {
                a.monitored.fetch_add(1, Relaxed);
            }
            a.groups[event_group(ev)].fetch_add(1, Relaxed);
            a.top_ips
                .add(&ev.client_ip.to_canonical().to_string(), ev.ts_ms);
        } else {
            a.actions[Action::Allow as usize].fetch_add(1, Relaxed);
        }
    }

    fn all(&self) -> Vec<(NetKey, Arc<NetAgg>)> {
        let mut v: Vec<(NetKey, Arc<NetAgg>)> = self
            .map
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect();
        if let Some(o) = self.other.get() {
            v.push((NetKey::Other, o.clone()));
        }
        v
    }

    /// Internal and named networks, the most flagged first, then the busiest.
    pub fn json(&self, limit: usize) -> Value {
        let named = self.named.load();
        let mut v: Vec<(u64, u64, String, Value)> = self
            .all()
            .into_iter()
            .filter(|(_, a)| a.requests.load(Relaxed) > 0)
            .map(|(k, a)| {
                let cidrs = match &k {
                    NetKey::Named(n) => named
                        .iter()
                        .find(|(x, _)| x == n)
                        .map(|(_, c)| c.as_slice()),
                    _ => None,
                };
                (
                    a.flagged.load(Relaxed),
                    a.requests.load(Relaxed),
                    k.label(),
                    a.json(&k, cidrs, 5),
                )
            })
            .collect();
        let tracked = v.len();
        let (requests, flagged) = v.iter().fold((0, 0), |(r, f), x| (r + x.1, f + x.0));
        v.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
        json!({
            "networks": v.into_iter().take(limit).map(|x| x.3).collect::<Vec<_>>(),
            "tracked": tracked,
            "requests": requests,
            "flagged": flagged,
            "named_configured": named.len(),
            "subnet_capacity": MAX_SUBNETS,
            "capped": self.capped.load(Relaxed),
        })
    }

    pub fn snapshot(&self) -> Vec<NetAggSnap> {
        self.all()
            .into_iter()
            .filter(|(_, a)| a.requests.load(Relaxed) > 0)
            .map(|(k, a)| NetAggSnap {
                kind: k.kind().into(),
                key: k.label(),
                requests: a.requests.load(Relaxed),
                flagged: a.flagged.load(Relaxed),
                actions: std::array::from_fn(|i| a.actions[i].load(Relaxed)),
                monitored: a.monitored.load(Relaxed),
                groups: std::array::from_fn(|i| a.groups[i].load(Relaxed)),
                last_ms: a.last_ms.load(Relaxed),
                ip_fingerprints: a
                    .ips
                    .iter()
                    .map(|x| x.load(Relaxed))
                    .filter(|x| *x != 0)
                    .collect(),
                ips_capped: a.ips_capped.load(Relaxed),
                top_ips: a.top_ips.top(TOP_IPS),
            })
            .collect()
    }

    /// Add saved networks (call on an empty instance at startup).
    pub fn restore(&self, snaps: &[NetAggSnap]) {
        for s in snaps {
            let Some(key) = NetKey::parse(&s.kind, &s.key) else {
                continue;
            };
            let a = self.agg(key);
            a.requests.fetch_add(s.requests, Relaxed);
            a.flagged.fetch_add(s.flagged, Relaxed);
            for (x, n) in a.actions.iter().zip(&s.actions) {
                x.fetch_add(*n, Relaxed);
            }
            a.monitored.fetch_add(s.monitored, Relaxed);
            for (x, n) in a.groups.iter().zip(&s.groups) {
                x.fetch_add(*n, Relaxed);
            }
            a.last_ms.fetch_max(s.last_ms, Relaxed);
            for fp in s.ip_fingerprints.iter().filter(|x| **x != 0) {
                a.add_ip(*fp);
            }
            if s.ips_capped {
                a.ips_capped.store(true, Relaxed);
            }
            for (k, c, l) in &s.top_ips {
                a.top_ips.restore(k, *c, *l);
            }
        }
    }
}

/// Group a top-IP list (`[{key, count, last_ms}]`) by internal network, for views that only have
/// those counts (one host's aggregate). Public addresses are left out.
pub fn group_top_ips(nets: &NetStats, ips: &Value, limit: usize) -> Value {
    let mut acc: Vec<(NetKey, u64, u64, u64)> = Vec::new();
    for r in ips.as_array().into_iter().flatten() {
        let Some(ip) = r["key"].as_str().and_then(|s| s.parse::<IpAddr>().ok()) else {
            continue;
        };
        let Some(k) = nets.key_of(&ip) else { continue };
        let (c, l) = (
            r["count"].as_u64().unwrap_or(0),
            r["last_ms"].as_u64().unwrap_or(0),
        );
        match acc.iter_mut().find(|x| x.0 == k) {
            Some(x) => {
                x.1 += c;
                x.2 = x.2.max(l);
                x.3 += 1;
            }
            None => acc.push((k, c, l, 1)),
        }
    }
    acc.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.label().cmp(&b.0.label())));
    Value::Array(
        acc.into_iter()
            .take(limit)
            .map(|(k, c, l, n)| json!({ "key": k.label(), "kind": k.kind(), "flagged": c, "last_ms": l, "ips": n }))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ip: &str, action: Action) -> Event {
        crate::audit::host_stats::test_event(ip, "app.example.com", "/", action)
    }

    #[test]
    fn internal_ranges() {
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "::1",
            "fd00::1",
            "fc00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_internal(&ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "192.0.2.1",
            "2001:db8::1",
        ] {
            assert!(!is_internal(&ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn subnets_named_and_caps() {
        let n = NetStats::default();
        n.configure(&[crate::geo::NamedNetwork {
            name: "office".into(),
            cidrs: vec!["192.168.10.0/24".into(), "198.51.100.7".into()],
        }]);
        n.observe(&ev("10.0.3.7", Action::Allow));
        n.observe(&ev("10.0.3.8", Action::Block));
        n.observe(&ev("10.0.3.8", Action::Allow));
        n.observe(&ev("192.168.10.5", Action::Log));
        // Named networks may cover public addresses too.
        n.observe(&ev("198.51.100.7", Action::Allow));
        n.observe(&ev("8.8.8.8", Action::Block));
        n.observe(&ev("fd00:1:2:3::9", Action::Allow));
        let j = n.json(10);
        let nets = j["networks"].as_array().unwrap();
        assert_eq!(nets.len(), 3);
        let find = |k: &str| nets.iter().find(|x| x["key"] == k).unwrap().clone();
        let s = find("10.0.3.0/24");
        assert_eq!(s["kind"], "subnet");
        assert_eq!(s["requests"], 3);
        assert_eq!(s["flagged"], 1);
        assert_eq!(s["block"], 1);
        assert_eq!(s["unique_ips"], 2);
        assert_eq!(s["top_ips"][0]["key"], "10.0.3.8");
        let o = find("office");
        assert_eq!(o["kind"], "named");
        assert_eq!(o["requests"], 2);
        assert_eq!(o["cidrs"][0], "192.168.10.0/24");
        assert_eq!(find("fd00:1:2:3::/64")["requests"], 1);
        assert_eq!(j["requests"], 6, "public 8.8.8.8 is not counted");

        // Subnets beyond the cap go to "other"; named networks are always tracked.
        let n = NetStats::default();
        for i in 0..(MAX_SUBNETS as u32 + 10) {
            let ip = Ipv4Addr::from(0x0a00_0001 + (i << 8));
            n.observe(&ev(&ip.to_string(), Action::Allow));
        }
        let j = n.json(usize::MAX);
        assert_eq!(j["capped"], true);
        assert_eq!(j["tracked"], MAX_SUBNETS + 1);
        let other = j["networks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["kind"] == "other")
            .unwrap()
            .clone();
        assert_eq!(other["requests"], 10);

        // Unique IPs are capped per network.
        let n = NetStats::default();
        n.configure(&[crate::geo::NamedNetwork {
            name: "servers".into(),
            cidrs: vec!["10.0.0.0/16".into()],
        }]);
        for i in 0..(MAX_IPS as u32 + 50) {
            let ip = Ipv4Addr::from(0x0a00_0000 + i);
            n.observe(&ev(&ip.to_string(), Action::Allow));
        }
        let j = n.json(usize::MAX);
        assert_eq!(j["networks"][0]["key"], "servers");
        assert_eq!(j["networks"][0]["requests"], MAX_IPS as u64 + 50);
        assert_eq!(j["networks"][0]["unique_ips"], MAX_IPS);
        assert_eq!(j["networks"][0]["unique_ips_capped"], true);
    }

    #[test]
    fn snapshot_roundtrip() {
        let n = NetStats::default();
        n.observe(&ev("10.0.3.7", Action::Block));
        n.observe(&ev("fd00:1:2:3::9", Action::Allow));
        let s = n.snapshot();
        let json = serde_json::to_string(&s).unwrap();
        let back: Vec<NetAggSnap> = serde_json::from_str(&json).unwrap();
        let m = NetStats::default();
        m.restore(&back);
        assert_eq!(m.json(10)["networks"], n.json(10)["networks"]);
    }
}
