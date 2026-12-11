//! Per-host aggregates and route templates.
//!
//! **Hosts.** One Denali often fronts many virtual hosts, and the first question on any page is
//! "which site?". Every request is also counted in a per-host [`Stats`] (totals, categories, status
//! classes, series, top-N tables, latency) so the console can show a "Top hosts" table and filter
//! every page by host. Memory is bounded: at most `audit.host_capacity` hosts are tracked one by
//! one (exact `[[route]]` host names are admitted past the cap). When the table is full, a new host
//! takes the place of the quietest host idle for [`IDLE_EVICT_MS`] (at most one swap a second, so
//! random Host headers cannot turn every request into a table scan); when none is idle, the new
//! host and Host headers that are not host names are counted in one `(other)` aggregate. Each
//! tracked host costs roughly 80 KB (mostly the time series), allocated when it is first seen.
//!
//! **Route templates.** REST paths carry ids (`/api/v1/items/796`, `/api/v1/items/877`, ...). For
//! "Most targeted paths" they are grouped by [`route_template`] (`/api/v1/items/{id}`) per host, and
//! the raw paths are kept in a second bounded table so a template can be expanded.

use super::stats::{Stats, StatsSnap, TopK};
use crate::core::{Action, Event};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};

/// Aggregate for hosts beyond the cap and Host headers that are not host names.
pub const OTHER_HOST: &str = "(other)";
/// Requests without a Host header (HTTP/1.0).
pub const NO_HOST: &str = "(none)";
/// Default `audit.host_capacity`: about 80 MB when every slot is used.
pub const DEFAULT_HOST_CAPACITY: usize = 1024;
/// A tracked host idle this long can make room for a new one when the table is full.
pub const IDLE_EVICT_MS: u64 = 15 * 60 * 1000;
/// At most one eviction per this interval.
const EVICT_EVERY_MS: u64 = 1000;
/// Top-N table capacity inside one host's aggregate.
pub const HOST_TOP_CAP: usize = 128;
/// Hosts not seen for this long are dropped when statistics are reloaded.
const HOST_RETENTION_MS: u64 = 30 * 86_400_000;
/// Separator between host and path in the route tables (cannot appear in a host key).
const SEP: char = '\u{1f}';
/// Raw paths returned per template.
const PATHS_PER_TEMPLATE: usize = 5;
/// Entries saved per route table.
const SNAP_ROUTES: usize = 1024;

/// The key a Host header is counted under: lower case, without port and trailing dot. An empty
/// header is [`NO_HOST`]; anything that is not a plausible host name (other characters, longer
/// than 253 bytes) is [`OTHER_HOST`], so junk Host headers cannot take tracking slots.
pub fn host_key(raw: &str) -> Cow<'_, str> {
    let h = crate::net::host::host_without_port(raw).trim_end_matches('.');
    if h.is_empty() {
        return Cow::Borrowed(NO_HOST);
    }
    if h.len() > 253
        || !h
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return Cow::Borrowed(OTHER_HOST);
    }
    if h.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(h.to_ascii_lowercase())
    } else {
        Cow::Borrowed(h)
    }
}

/// The key a filter value names: like [`host_key`], but the aggregate names [`NO_HOST`] and
/// [`OTHER_HOST`] (as listed by the API) are taken literally.
pub fn filter_key(want: &str) -> Cow<'_, str> {
    let w = want.trim();
    if w == NO_HOST || w == OTHER_HOST {
        Cow::Borrowed(w)
    } else {
        host_key(w)
    }
}

/// True when `host` (a raw Host header or an event's host) matches the filter `want`: an exact
/// host (compared as [`host_key`]) or `*.example.com` for every subdomain.
pub fn host_matches(want: &str, host: &str) -> bool {
    let want = want.trim();
    if want.is_empty() {
        return true;
    }
    let got = host_key(host);
    if let Some(suffix) = want.strip_prefix("*.") {
        let suffix = suffix.to_ascii_lowercase();
        return got.len() > suffix.len()
            && got.ends_with(suffix.as_str())
            && got.as_bytes()[got.len() - suffix.len() - 1] == b'.';
    }
    got == filter_key(want)
}

// ---------------------------------------------------------------------------------------------
// Route templates

/// Group a path by its route: segments that look like ids become `{id}`, everything else stays.
///
/// An id segment is: all digits (`796`), digits joined by `-` or `_` (`123-456`, `2024-01`), a UUID,
/// 12+ hex characters with at least one digit (object ids, hashes), a date (`2024-01-15`,
/// `2024-01-15T10:00:00Z`), or a 20+ character token mixing upper case, lower case and digits. A
/// file extension is kept (`12345.json` -> `{id}.json`). Words, versions and short codes (`v2`,
/// `2fa`, `cafe`, `john-doe`) are left alone. The query string is not part of the path.
pub fn route_template(path: &str) -> Cow<'_, str> {
    if !path.split('/').any(|s| id_segment(s).is_some()) {
        return Cow::Borrowed(path);
    }
    let mut out = String::with_capacity(path.len());
    for (i, seg) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        match id_segment(seg) {
            Some(ext) => {
                out.push_str("{id}");
                out.push_str(ext);
            }
            None => out.push_str(seg),
        }
    }
    Cow::Owned(out)
}

/// When `seg` is an id, the suffix to keep after `{id}` (a file extension or "").
fn id_segment(seg: &str) -> Option<&str> {
    if is_id(seg) {
        return Some("");
    }
    let dot = seg.rfind('.')?;
    let (stem, ext) = (&seg[..dot], &seg[dot..]);
    (ext.len() >= 2 && ext.len() <= 6 && ext[1..].bytes().all(|b| b.is_ascii_alphanumeric()))
        .then_some(())
        .filter(|_| is_id(stem))
        .map(|_| ext)
}

fn is_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 200 {
        return false;
    }
    // Numbers, alone or joined by - or _ (order numbers, 2024-01).
    if b[0].is_ascii_digit()
        && b[b.len() - 1].is_ascii_digit()
        && b.iter()
            .all(|c| c.is_ascii_digit() || *c == b'-' || *c == b'_')
    {
        return true;
    }
    // UUID 8-4-4-4-12.
    if b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
    {
        return true;
    }
    // Long hex (object ids, hashes).
    if b.len() >= 12 && b.iter().all(u8::is_ascii_hexdigit) && b.iter().any(u8::is_ascii_digit) {
        return true;
    }
    // Dates and timestamps: YYYY-MM-DD...
    if b.len() >= 10
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    // Random tokens (base64url / base62): long, mixed case and digits.
    if b.len() >= 20
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
        && b.iter().any(u8::is_ascii_uppercase)
        && b.iter().any(u8::is_ascii_lowercase)
        && b.iter().any(u8::is_ascii_digit)
    {
        return true;
    }
    // Single-case tokens without separators: base32 ids (Mattermost's 26 characters), ULIDs,
    // lower-case base36 keys. Letters and at least two digits, 20 characters or more: words and
    // slugs (which carry hyphens) are not caught.
    b.len() >= 20
        && b.iter().all(u8::is_ascii_alphanumeric)
        && (b.iter().all(|c| !c.is_ascii_uppercase()) || b.iter().all(|c| !c.is_ascii_lowercase()))
        && b.iter().filter(|c| c.is_ascii_digit()).count() >= 2
        && b.iter().any(u8::is_ascii_alphabetic)
}

/// "Most targeted paths": flagged requests (not allowed, or monitored) per host and route template,
/// with the raw paths behind each template. Both tables are bounded [`TopK`]s.
pub struct RouteStats {
    templates: TopK,
    paths: TopK,
}

thread_local! {
    static KEY_BUF: RefCell<String> = RefCell::new(String::with_capacity(256));
}

fn with_key<R>(host: &str, rest: &str, f: impl FnOnce(&str) -> R) -> R {
    KEY_BUF.with(|b| match b.try_borrow_mut() {
        Ok(mut b) => {
            b.clear();
            b.push_str(host);
            b.push(SEP);
            b.push_str(rest);
            f(&b)
        }
        Err(_) => f(&format!("{host}{SEP}{rest}")),
    })
}

fn split_key(k: &str) -> (&str, &str) {
    k.split_once(SEP).unwrap_or(("", k))
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutesSnap {
    /// ("host\x1ftemplate", count, last_ms)
    pub templates: Vec<(String, u64, u64)>,
    /// ("host\x1fpath", count, last_ms)
    pub paths: Vec<(String, u64, u64)>,
}

impl RouteStats {
    pub fn new(cap: usize) -> Self {
        Self {
            templates: TopK::new(cap),
            paths: TopK::new(cap),
        }
    }

    pub fn observe(&self, host: &str, ev: &Event) {
        let t = route_template(&ev.path);
        with_key(host, &t, |k| self.templates.add(k, ev.ts_ms));
        with_key(host, &ev.path, |k| self.paths.add(k, ev.ts_ms));
    }

    /// The busiest templates (of one host when `host` is set) with up to five raw paths each.
    pub fn json(&self, host: Option<&str>, n: usize) -> Value {
        let keep = |h: &str| host.is_none_or(|want| host_matches(want, h));
        let rows: Vec<(String, u64, u64)> = sorted(self.templates.top(usize::MAX))
            .into_iter()
            .filter(|(k, _, _)| keep(split_key(k).0))
            .take(n)
            .collect();
        let mut index: HashMap<&str, usize> = HashMap::with_capacity(rows.len());
        for (i, (k, _, _)) in rows.iter().enumerate() {
            index.insert(k.as_str(), i);
        }
        let mut raw: Vec<Vec<Value>> = vec![Vec::new(); rows.len()];
        let mut distinct = vec![0u64; rows.len()];
        for (k, c, l) in sorted(self.paths.top(usize::MAX)) {
            let (h, p) = split_key(&k);
            if !keep(h) {
                continue;
            }
            let t = route_template(p);
            let Some(i) = with_key(h, &t, |tk| index.get(tk).copied()) else {
                continue;
            };
            distinct[i] += 1;
            if raw[i].len() < PATHS_PER_TEMPLATE {
                raw[i].push(json!({ "path": p, "count": c, "last_ms": l }));
            }
        }
        Value::Array(
            rows.iter()
                .enumerate()
                .map(|(i, (k, c, l))| {
                    let (h, t) = split_key(k);
                    json!({
                        "host": h, "template": t, "count": c, "last_ms": l,
                        "distinct_paths": distinct[i],
                        "paths": std::mem::take(&mut raw[i]),
                    })
                })
                .collect(),
        )
    }

    pub fn snapshot(&self) -> RoutesSnap {
        RoutesSnap {
            templates: self.templates.top(SNAP_ROUTES),
            paths: self.paths.top(SNAP_ROUTES),
        }
    }

    pub fn restore(&self, s: &RoutesSnap) {
        for (k, c, l) in &s.templates {
            self.templates.restore(k, *c, *l);
        }
        for (k, c, l) in &s.paths {
            self.paths.restore(k, *c, *l);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Hosts

/// Busiest first, then the newest, then by key (stable output for equal counts).
fn sorted(mut v: Vec<(String, u64, u64)>) -> Vec<(String, u64, u64)> {
    v.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)).then(a.0.cmp(&b.0)));
    v
}

pub struct HostEntry {
    pub stats: Stats,
    last_ms: AtomicU64,
}

impl HostEntry {
    /// `now_ms` counts as the last sighting, so a host that was just added is never the idle one
    /// evicted before its first request is counted.
    fn new(now_ms: u64) -> Self {
        Self {
            stats: Stats::scoped(HOST_TOP_CAP),
            last_ms: AtomicU64::new(now_ms),
        }
    }

    pub fn last_ms(&self) -> u64 {
        self.last_ms.load(Relaxed)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HostSnap {
    pub host: String,
    pub last_ms: u64,
    pub stats: StatsSnap,
}

/// Bounded per-host aggregates.
pub struct HostStats {
    cap: AtomicUsize,
    map: DashMap<String, Arc<HostEntry>>,
    other: OnceLock<Arc<HostEntry>>,
    /// Exact host names from `[[route]] hosts`: tracked even when the table is full.
    reserved: ArcSwap<Vec<String>>,
    /// A host had to be counted in `(other)` because the table was full.
    capped: AtomicBool,
    /// Hosts counted in `(other)` because the table was full (requests).
    overflow: AtomicU64,
    /// Hosts that gave their place to a new one.
    evicted: AtomicU64,
    last_evict_ms: AtomicU64,
}

impl HostStats {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: AtomicUsize::new(cap),
            map: DashMap::new(),
            other: OnceLock::new(),
            reserved: ArcSwap::from_pointee(Vec::new()),
            capped: AtomicBool::new(false),
            overflow: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
            last_evict_ms: AtomicU64::new(0),
        }
    }

    pub fn capacity(&self) -> usize {
        self.cap.load(Relaxed)
    }

    /// New limit (reload). A lower one is reached by evicting idle hosts as new ones arrive.
    pub fn set_capacity(&self, cap: usize) {
        if self.cap.swap(cap, Relaxed) != cap {
            self.capped.store(false, Relaxed);
        }
    }

    /// Drop the quietest host idle for [`IDLE_EVICT_MS`] (not a `[[route]]` host) to make room.
    /// At most once per [`EVICT_EVERY_MS`]; false when nothing was dropped.
    fn evict_idle(&self, now_ms: u64) -> bool {
        let last = self.last_evict_ms.load(Relaxed);
        if now_ms < last + EVICT_EVERY_MS
            || self
                .last_evict_ms
                .compare_exchange(last, now_ms, Relaxed, Relaxed)
                .is_err()
        {
            return false;
        }
        let reserved = self.reserved.load();
        let victim = self
            .map
            .iter()
            .filter(|e| e.value().last_ms() + IDLE_EVICT_MS <= now_ms)
            .filter(|e| {
                reserved
                    .binary_search_by(|h| h.as_str().cmp(e.key()))
                    .is_err()
            })
            .min_by_key(|e| (e.value().stats.total(), e.value().last_ms()))
            .map(|e| e.key().clone());
        match victim {
            Some(k) => {
                self.map.remove(&k);
                self.evicted.fetch_add(1, Relaxed);
                true
            }
            None => false,
        }
    }

    pub fn tracked(&self) -> usize {
        self.map.len()
    }

    /// Host names always tracked one by one (exact `[[route]]` hosts; wildcards are ignored).
    pub fn set_reserved(&self, hosts: &[String]) {
        let mut v: Vec<String> = hosts
            .iter()
            .filter(|h| !h.contains('*'))
            .map(|h| host_key(h).into_owned())
            .filter(|h| h != OTHER_HOST && h != NO_HOST)
            .collect();
        v.sort();
        v.dedup();
        self.reserved.store(Arc::new(v));
    }

    fn other(&self) -> &Arc<HostEntry> {
        self.other.get_or_init(|| Arc::new(HostEntry::new(0)))
    }

    /// The aggregate `key` is counted in (inserting it when there is room).
    fn entry(&self, key: &str) -> Arc<HostEntry> {
        self.entry_at(key, crate::core::now_ms(), true)
    }

    fn entry_at(&self, key: &str, now_ms: u64, may_evict: bool) -> Arc<HostEntry> {
        if key == OTHER_HOST {
            return self.other().clone();
        }
        if let Some(e) = self.map.get(key) {
            return e.clone();
        }
        if self.map.len() >= self.capacity()
            && self
                .reserved
                .load()
                .binary_search_by(|h| h.as_str().cmp(key))
                .is_err()
            && !(may_evict && self.evict_idle(now_ms))
        {
            self.capped.store(true, Relaxed);
            self.overflow.fetch_add(1, Relaxed);
            return self.other().clone();
        }
        self.map
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(HostEntry::new(now_ms)))
            .clone()
    }

    pub fn observe(&self, key: &str, ev: &Event) {
        let e = self.entry(key);
        e.stats.observe(ev);
        e.last_ms.fetch_max(ev.ts_ms, Relaxed);
    }

    /// The aggregate of one host (`(other)` included), if it has been seen.
    pub fn get(&self, host: &str) -> Option<Arc<HostEntry>> {
        let k = filter_key(host);
        if k == OTHER_HOST {
            return self.other.get().cloned();
        }
        self.map.get(k.as_ref()).map(|e| e.clone())
    }

    fn row(host: &str, e: &HostEntry) -> Value {
        let c = e.stats.summary_counts();
        json!({
            "host": host,
            "requests": c.requests,
            "allow": c.allow,
            "log": c.log,
            "challenge": c.challenge,
            "block": c.block,
            "monitored": c.monitored,
            "findings": c.findings,
            "since_ms": e.stats.since_ms(),
            "last_ms": e.last_ms(),
        })
    }

    /// Prometheus series for the busiest `n` hosts: requests by action, monitored, 4xx/5xx
    /// responses, and findings of their ten most frequent rules. A host that leaves the table (or the
    /// top `n`) stops being exported; Prometheus treats its counters as gone.
    pub fn prometheus(&self, out: &mut String, n: usize) {
        use std::fmt::Write as _;
        if n == 0 {
            return;
        }
        let mut rows: Vec<(String, Arc<HostEntry>, u64)> = self
            .map
            .iter()
            .map(|e| (e.key().clone(), e.value().clone(), e.value().stats.total()))
            .collect();
        rows.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
        rows.truncate(n);
        if let Some(o) = self.other.get().filter(|o| o.stats.total() > 0) {
            rows.push((OTHER_HOST.to_string(), o.clone(), o.stats.total()));
        }
        let esc = |s: &str| {
            s.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
        };
        out.push_str("# HELP denali_host_requests_total Requests by host (the busiest audit.metrics_hosts hosts) and final action.\n# TYPE denali_host_requests_total counter\n");
        for (h, e, _) in &rows {
            let c = e.stats.summary_counts();
            for (a, v) in [
                ("allow", c.allow),
                ("log", c.log),
                ("challenge", c.challenge),
                ("block", c.block),
            ] {
                let _ = writeln!(
                    out,
                    "denali_host_requests_total{{host=\"{}\",action=\"{a}\"}} {v}",
                    esc(h)
                );
            }
        }
        out.push_str("# HELP denali_host_monitored_total Requests monitor mode let through that block mode would have stopped, by host.\n# TYPE denali_host_monitored_total counter\n");
        for (h, e, _) in &rows {
            let _ = writeln!(
                out,
                "denali_host_monitored_total{{host=\"{}\"}} {}",
                esc(h),
                e.stats.summary_counts().monitored
            );
        }
        out.push_str("# HELP denali_host_responses_total Responses by host and status class (4xx, 5xx).\n# TYPE denali_host_responses_total counter\n");
        for (h, e, _) in &rows {
            for (i, k) in [(4, "4xx"), (5, "5xx")] {
                let _ = writeln!(
                    out,
                    "denali_host_responses_total{{host=\"{}\",class=\"{k}\"}} {}",
                    esc(h),
                    e.stats.status_count(i)
                );
            }
        }
        out.push_str("# HELP denali_host_rule_hits_total Findings by host and rule (each host's ten most frequent rules).\n# TYPE denali_host_rule_hits_total counter\n");
        for (h, e, _) in &rows {
            for (rule, count, _) in e.stats.rules.top(10) {
                let _ = writeln!(
                    out,
                    "denali_host_rule_hits_total{{host=\"{}\",rule=\"{}\"}} {count}",
                    esc(h),
                    esc(&rule)
                );
            }
        }
    }

    /// Every tracked host with its aggregate (no particular order).
    pub fn entries(&self) -> Vec<(String, Arc<HostEntry>)> {
        self.map
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect()
    }

    /// (tracked, capacity, a host went to `(other)` because the table was full).
    pub fn fill(&self) -> (usize, usize, bool) {
        (self.map.len(), self.capacity(), self.capped.load(Relaxed))
    }

    /// [`Self::json`] with per-host health for the host matrix: 4xx/5xx counts, WAF and upstream
    /// latency percentiles (since start), requests in the last hour against the hour before, and
    /// the anomaly state of requests and hostile traffic.
    pub fn json_detail(&self, n: usize, now_ms: u64, global_since: u64) -> Value {
        let mut v = self.json(n);
        if let Some(rows) = v["hosts"].as_array_mut() {
            for r in rows {
                let Some(e) = r["host"]
                    .as_str()
                    .and_then(|h| self.map.get(h).map(|e| e.clone()))
                else {
                    continue;
                };
                let s = &e.stats;
                let up = s.upstream.lifetime();
                let waf = s.waf.lifetime();
                let (_, cols) = s.m1.columns(now_ms);
                let per = (3_600_000 / s.m1.step_ms().max(1)) as usize;
                let n = cols.len();
                let sum = |a: usize, b: usize| -> u64 {
                    cols[a.min(n)..b.min(n)].iter().map(|c| c[0]).sum()
                };
                let last_hour = sum(n.saturating_sub(per), n);
                let prev_hour = sum(n.saturating_sub(2 * per), n.saturating_sub(per));
                let (req, bad) =
                    super::anomaly::judge_series(&s.m1, now_ms, s.since_ms().max(global_since));
                r["r4xx"] = json!(s.status_count(4));
                r["r5xx"] = json!(s.status_count(5));
                r["upstream_p95_ms"] = json!((up.p95 * 100.0).round() / 100.0);
                r["waf_p95_us"] = json!(waf.p95.round());
                r["last_hour"] = json!(last_hour);
                r["prev_hour"] = json!(prev_hour);
                r["anomaly"] = json!({
                    "requests": req.state,
                    "hostile": bad.state,
                });
            }
        }
        v
    }

    /// Tracked hosts, busiest first (at most `n`), and the `(other)` aggregate.
    pub fn json(&self, n: usize) -> Value {
        let mut rows: Vec<(u64, String, Value)> = self
            .map
            .iter()
            .map(|e| {
                let v = Self::row(e.key(), e.value());
                (v["requests"].as_u64().unwrap_or(0), e.key().clone(), v)
            })
            .collect();
        rows.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let other = self
            .other
            .get()
            .filter(|o| o.stats.total() > 0)
            .map(|o| Self::row(OTHER_HOST, o));
        json!({
            "hosts": rows.into_iter().take(n).map(|r| r.2).collect::<Vec<_>>(),
            "tracked": self.map.len(),
            "capacity": self.capacity(),
            "capped": self.capped.load(Relaxed),
            "overflow_requests": self.overflow.load(Relaxed),
            "evicted": self.evicted.load(Relaxed),
            "other": other,
        })
    }

    pub fn snapshot(&self, now_ms: u64) -> Vec<HostSnap> {
        let mut v: Vec<HostSnap> = self
            .map
            .iter()
            .map(|e| HostSnap {
                host: e.key().clone(),
                last_ms: e.last_ms(),
                stats: e.stats.snapshot(now_ms),
            })
            .collect();
        if let Some(o) = self.other.get().filter(|o| o.stats.total() > 0) {
            v.push(HostSnap {
                host: OTHER_HOST.into(),
                last_ms: o.last_ms(),
                stats: o.stats.snapshot(now_ms),
            });
        }
        v
    }

    /// Put saved hosts back; hosts idle for 30 days are dropped, hosts beyond the cap are merged
    /// into `(other)`.
    pub fn restore(&self, snaps: &[HostSnap], now_ms: u64) {
        let mut v: Vec<&HostSnap> = snaps
            .iter()
            .filter(|s| s.last_ms + HOST_RETENTION_MS >= now_ms)
            .collect();
        // Busiest first, so the cap keeps the hosts that matter.
        v.sort_by_key(|s| std::cmp::Reverse(s.stats.actions.iter().sum::<u64>()));
        for s in v {
            // No evictions while restoring: the busiest hosts come first and keep their places.
            let e = self.entry_at(host_key(&s.host).as_ref(), s.last_ms, false);
            e.stats.restore(&s.stats, now_ms);
            e.last_ms.fetch_max(s.last_ms, Relaxed);
        }
    }
}

/// Count `ev` in the per-host aggregate and, when it is flagged, in the route table.
pub(super) fn observe(hosts: Option<&HostStats>, routes: Option<&RouteStats>, ev: &Event) {
    if hosts.is_none() && routes.is_none() {
        return;
    }
    let key = host_key(&ev.host);
    if let Some(h) = hosts {
        h.observe(&key, ev);
    }
    if let Some(r) = routes
        && (ev.action != Action::Allow || ev.monitored)
    {
        r.observe(&key, ev);
    }
}

/// A minimal event for tests, built through serde so new optional fields need no edits here.
#[cfg(test)]
pub(crate) fn test_event(ip: &str, host: &str, path: &str, action: Action) -> Event {
    let mut ev: Event = serde_json::from_value(json!({
        "id": "t", "ts_ms": crate::core::now_ms(), "client_ip": ip, "method": "GET",
        "host": host, "path": path, "query": "", "user_agent": "", "ja4": null,
        "action": action, "monitored": false, "status": 200, "score": 0, "findings": [],
        "waf_us": 5, "upstream_ms": null, "bytes_in": 0,
    }))
    .expect("test event");
    if action != Action::Allow {
        ev.status = if action == Action::Block { 403 } else { 200 };
        ev.findings = vec![crate::core::Finding {
            rule_id: "sqli-1".into(),
            category: crate::core::Category::Sqli,
            score: 5,
            location: crate::core::Location::Query("q".into()),
            evidence: "x".into(),
            message: "m".into(),
        }];
    }
    ev
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busiest_hosts_have_prometheus_series() {
        let h = HostStats::new(10);
        for (host, n) in [
            ("a.example.uz", 3),
            ("b.example.uz", 1),
            ("c.example.uz", 2),
        ] {
            for _ in 0..n {
                h.observe(
                    &host_key(host),
                    &test_event("10.0.0.1", host, "/", Action::Block),
                );
            }
        }
        let mut out = String::new();
        h.prometheus(&mut out, 2);
        crate::audit::tests::check_prometheus(&out);
        assert!(
            out.contains("denali_host_requests_total{host=\"a.example.uz\",action=\"block\"} 3"),
            "{out}"
        );
        assert!(out.contains("denali_host_responses_total{host=\"a.example.uz\",class=\"4xx\"} 3"));
        assert!(
            out.contains("denali_host_rule_hits_total{host=\"c.example.uz\",rule=\"sqli-1\"} 2")
        );
        assert!(!out.contains("b.example.uz"), "only the busiest 2");
        let mut none = String::new();
        h.prometheus(&mut none, 0);
        assert!(none.is_empty());
    }

    #[test]
    fn a_full_table_swaps_out_an_idle_host() {
        let h = HostStats::new(2);
        let t0 = 10_000_000u64;
        let busy = h.entry_at("busy.example.com", t0, true);
        for _ in 0..5 {
            busy.stats.observe(&test_event(
                "10.0.0.1",
                "busy.example.com",
                "/",
                Action::Allow,
            ));
        }
        let quiet = h.entry_at("quiet.example.com", t0, true);
        quiet.stats.observe(&test_event(
            "10.0.0.1",
            "quiet.example.com",
            "/",
            Action::Allow,
        ));
        // Full, nobody idle yet: the newcomer goes to (other).
        let e = h.entry_at("new1.example.com", t0 + 1000, true);
        assert!(Arc::ptr_eq(&e, h.other()));
        assert_eq!(h.json(10)["capped"], true);
        // 15 minutes later both are idle: the quieter one makes room.
        let later = t0 + IDLE_EVICT_MS + 5_000;
        let e = h.entry_at("new2.example.com", later, true);
        assert!(!Arc::ptr_eq(&e, h.other()));
        assert!(h.map.contains_key("busy.example.com"));
        assert!(!h.map.contains_key("quiet.example.com"));
        // At most one swap a second.
        let e = h.entry_at("new3.example.com", later + 10, true);
        assert!(Arc::ptr_eq(&e, h.other()));
        let j = h.json(10);
        assert_eq!(j["evicted"], 1);
        assert_eq!(j["overflow_requests"], 2);
        // A reload can raise the limit.
        h.set_capacity(3);
        let e = h.entry_at("new3.example.com", later + 20, true);
        assert!(!Arc::ptr_eq(&e, h.other()));
        assert_eq!(h.json(10)["capacity"], 3);
    }

    #[test]
    fn hosts_are_bounded_with_other() {
        let h = HostStats::new(3);
        h.set_reserved(&["Reserved.Example.com".into(), "*.wild.example.com".into()]);
        for i in 0..6 {
            let host = format!("h{i}.example.com");
            for _ in 0..=i {
                h.observe(
                    &host_key(&host),
                    &test_event("10.0.0.1", &host, "/", Action::Allow),
                );
            }
        }
        h.observe(
            &host_key("reserved.example.com"),
            &test_event("10.0.0.1", "reserved.example.com", "/", Action::Block),
        );
        h.observe(
            &host_key("<junk>"),
            &test_event("10.0.0.1", "<junk>", "/", Action::Allow),
        );
        let j = h.json(10);
        assert_eq!(j["tracked"], 4, "3 + one reserved route host");
        assert_eq!(j["capped"], true);
        let hosts: Vec<&str> = j["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["host"].as_str().unwrap())
            .collect();
        assert_eq!(
            hosts,
            [
                "h2.example.com",
                "h1.example.com",
                "h0.example.com",
                "reserved.example.com"
            ]
        );
        // h3..h5 (4 + 5 + 6 requests) and the junk Host header land in (other).
        assert_eq!(j["other"]["requests"], 16);
        assert_eq!(j["hosts"][3]["block"], 1);
        assert_eq!(j["hosts"][3]["findings"], 1);
        assert!(h.get("H2.example.com:443").is_some());
        assert!(h.get("h5.example.com").is_none());
        assert_eq!(h.get(OTHER_HOST).unwrap().stats.total(), 16);
    }

    /// Per-host aggregates, route templates and internal networks survive a restart (stats
    /// snapshot), and the restored host table still honours the cap.
    #[tokio::test]
    async fn host_routes_and_networks_survive_a_restart() {
        let d = std::env::temp_dir().join(format!(
            "denali-hosts-persist-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&d).unwrap();
        let cfg = crate::audit::AuditConfig {
            path: None,
            stats_path: Some(d.join("stats.json").display().to_string()),
            ..Default::default()
        };
        let before = {
            let a = crate::audit::Auditor::new(&cfg).unwrap();
            for i in 0..9 {
                let act = if i % 3 == 0 {
                    Action::Block
                } else {
                    Action::Allow
                };
                a.record(test_event(
                    "10.0.3.7",
                    "a.example.com",
                    &format!("/items/{i}"),
                    act,
                ));
            }
            a.record(test_event(
                "fd00::5",
                "b.example.com:8443",
                "/x",
                Action::Log,
            ));
            a.flush().await;
            (
                a.stats(),
                a.stats_for_host("a.example.com").unwrap(),
                a.geo(10),
            )
        };
        let a = crate::audit::Auditor::new(&cfg).unwrap();
        let (all, host_a, geo) = (
            a.stats(),
            a.stats_for_host("a.example.com").unwrap(),
            a.geo(10),
        );
        assert_eq!(all["host_summary"], before.0["host_summary"]);
        assert_eq!(all["routes"], before.0["routes"]);
        assert_eq!(all["routes"][0]["template"], "/items/{id}");
        assert_eq!(all["routes"][0]["count"], 3);
        assert_eq!(host_a["totals"], before.1["totals"]);
        assert_eq!(host_a["totals"]["requests"], 9);
        assert_eq!(host_a["series"]["1m"], before.1["series"]["1m"]);
        assert_eq!(host_a["top"]["ips"], before.1["top"]["ips"]);
        assert_eq!(geo["internal"], before.2["internal"]);
        assert_eq!(geo["internal"]["networks"][0]["key"], "10.0.3.0/24");
        assert_eq!(
            a.stats_for_host("b.example.com").unwrap()["totals"]["log"],
            1
        );

        // Restored with a smaller cap: the busiest host keeps its own entry, the rest is (other).
        drop(a);
        let small = crate::audit::AuditConfig {
            host_capacity: 1,
            ..cfg.clone()
        };
        let a = crate::audit::Auditor::new(&small).unwrap();
        let hs = a.hosts_json(10).unwrap();
        assert_eq!(hs["tracked"], 1);
        assert_eq!(hs["hosts"][0]["host"], "a.example.com");
        assert_eq!(hs["other"]["requests"], 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn routes_group_by_template_per_host() {
        let r = RouteStats::new(64);
        for (host, path) in [
            ("a.example.com", "/api/v1/items/796"),
            ("a.example.com", "/api/v1/items/877"),
            ("a.example.com", "/api/v1/items/877"),
            ("a.example.com", "/api/v1/items/1811"),
            ("b.example.com", "/api/v1/items/5"),
            ("a.example.com", "/login"),
        ] {
            r.observe(host, &test_event("10.0.0.1", host, path, Action::Block));
        }
        let all = r.json(None, 10);
        assert_eq!(all[0]["host"], "a.example.com");
        assert_eq!(all[0]["template"], "/api/v1/items/{id}");
        assert_eq!(all[0]["count"], 4);
        assert_eq!(all[0]["distinct_paths"], 3);
        assert_eq!(all[0]["paths"][0]["path"], "/api/v1/items/877");
        assert_eq!(all[0]["paths"][0]["count"], 2);
        assert_eq!(all.as_array().unwrap().len(), 3);
        let b = r.json(Some("b.example.com"), 10);
        assert_eq!(b.as_array().unwrap().len(), 1);
        assert_eq!(b[0]["count"], 1);
        assert_eq!(b[0]["paths"][0]["path"], "/api/v1/items/5");
        // Bounded: many distinct ids keep the table at its cap, the template keeps the count.
        let r = RouteStats::new(32);
        for i in 0..1000 {
            r.observe(
                "a.example.com",
                &test_event(
                    "10.0.0.1",
                    "a.example.com",
                    &format!("/items/{i}"),
                    Action::Block,
                ),
            );
        }
        assert!(r.paths.len() <= 32);
        assert_eq!(r.json(None, 5)[0]["count"], 1000);
        let back: RoutesSnap =
            serde_json::from_str(&serde_json::to_string(&r.snapshot()).unwrap()).unwrap();
        let r2 = RouteStats::new(32);
        r2.restore(&back);
        assert_eq!(r2.json(None, 5)[0]["count"], 1000);
    }

    #[test]
    fn template_numbers_uuids_hex_dates() {
        let t = |p: &str| route_template(p).into_owned();
        assert_eq!(t("/api/v1/items/796"), "/api/v1/items/{id}");
        assert_eq!(t("/api/v1/items/0"), "/api/v1/items/{id}");
        assert_eq!(
            t("/api/v2/users/550e8400-e29b-41d4-a716-446655440000/orders/12"),
            "/api/v2/users/{id}/orders/{id}"
        );
        assert_eq!(
            t("/api/v2/users/550E8400-E29B-41D4-A716-446655440000"),
            "/api/v2/users/{id}"
        );
        assert_eq!(t("/blobs/5f2b6c1a9e3d4b7c8a0f1e2d"), "/blobs/{id}");
        assert_eq!(
            t("/commit/3f786850e387550fdab836ed7e6dc881de23001b"),
            "/commit/{id}"
        );
        assert_eq!(t("/reports/2024-01-15"), "/reports/{id}");
        assert_eq!(t("/logs/2024-01-15T10:00:00Z/x"), "/logs/{id}/x");
        assert_eq!(t("/stats/2024-01"), "/stats/{id}");
        assert_eq!(t("/orders/123-456"), "/orders/{id}");
        assert_eq!(t("/files/12345.json"), "/files/{id}.json");
        assert_eq!(t("/t/AbCdEf1234567890XyZ_ab"), "/t/{id}");
        assert_eq!(t("/a/1/b/2/c/3"), "/a/{id}/b/{id}/c/{id}");
    }

    #[test]
    fn template_keeps_words_versions_and_short_codes() {
        for p in [
            "/",
            "",
            "/v2",
            "/api/v1/items",
            "/api/v2/users/me",
            "/2fa",
            "/cafe",
            "/deadbeefcafe",
            "/user/john-doe",
            "/static/app.min.js",
            "/api//x/",
            "/index.html",
            "/blog/how-to-deploy-a-waf-in-2024",
            "/oauth2/authorize",
            "/x/abcdefghijklmnopqrstuvwxyz",
            "/v1.2/items",
            "/-1",
        ] {
            assert_eq!(route_template(p), p, "{p} must stay");
            assert!(matches!(route_template(p), Cow::Borrowed(_)), "{p} borrows");
        }
        assert_eq!(route_template("/items/7/"), "/items/{id}/");
        // Single-case ids seen in production: Mattermost (26 lower-case base32), ULIDs.
        assert_eq!(
            route_template(
                "/api/v4/users/odcifypb9ifnpn5kg6jazd3gyw/teams/77dpxcfqtpdhtg9knjccuqewte/channels"
            ),
            "/api/v4/users/{id}/teams/{id}/channels"
        );
        assert_eq!(
            route_template("/api/v4/posts/scheduled/team/77dpxcfqtpdhtg9knjccuqewte"),
            "/api/v4/posts/scheduled/team/{id}"
        );
        assert_eq!(
            route_template("/orders/01HZX3KJ5M8Q2N4P6R7S9T0VWY"),
            "/orders/{id}"
        );
        // Long single-case words without (enough) digits stay.
        assert_eq!(
            route_template("/x/abcdefghijklmnopqrstuvwxy1"),
            "/x/abcdefghijklmnopqrstuvwxy1"
        );
        assert_eq!(
            route_template("/plugins/com.mattermost.calls/config"),
            "/plugins/com.mattermost.calls/config"
        );
    }

    #[test]
    fn host_keys() {
        assert_eq!(host_key("App.Example.COM:8443"), "app.example.com");
        assert_eq!(host_key("app.example.com."), "app.example.com");
        assert_eq!(host_key("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(host_key(""), NO_HOST);
        assert_eq!(host_key("<script>"), OTHER_HOST);
        assert_eq!(host_key(&"a".repeat(300)), OTHER_HOST);
        assert!(host_matches("app.example.com", "APP.example.com:80"));
        assert!(!host_matches("app.example.com", "api.example.com"));
        assert!(host_matches("*.example.com", "api.example.com"));
        assert!(!host_matches("*.example.com", "example.com"));
        assert!(!host_matches("*.example.com", "badexample.com"));
        assert!(host_matches("", "anything"));
        assert!(host_matches(NO_HOST, ""));
        assert!(host_matches(OTHER_HOST, "<junk>"));
        assert!(!host_matches(NO_HOST, "a.example.com"));
    }
}
