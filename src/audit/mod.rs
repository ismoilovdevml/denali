//! Audit log (hash-chained JSONL), in-memory event ring, live stream and statistics.
//!
//! Hot path (`Auditor::record`): stats are relaxed atomics, the ring is a lock-free slot array, the
//! live feed is a tokio broadcast and the disk log is fed through a bounded queue to a dedicated
//! writer thread. Nothing on that path touches the disk or waits; a full queue counts a drop.
//!
//! On-disk format and threat model: see [`chain`].

pub mod anomaly;
pub mod campaigns;
pub mod chain;
pub mod explore;
pub mod export;
pub mod geo_stats;
pub mod host_stats;
pub mod index;
pub mod net_stats;
pub mod pdf;
pub mod persist;
pub mod readiness;
pub mod redact;
pub mod report;
pub mod sink;
pub mod stats;

use crate::core::{Action, Event, now_ms};
use arc_swap::ArcSwapOption;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    /// JSONL file; None disables the on-disk log.
    pub path: Option<String>,
    /// Also write allowed requests (verbose).
    pub log_allowed: bool,
    /// Events kept in memory for the dashboard.
    pub ring_size: usize,
    /// HMAC-SHA256 key for the hash chain (>= 16 bytes). Without a key the chain uses plain SHA-256,
    /// which only detects partial edits, not a full rewrite by someone with write access.
    pub hmac_key: Option<String>,
    /// File holding the HMAC key (trailing whitespace trimmed). Preferred over `hmac_key`.
    pub hmac_key_file: Option<String>,
    /// Rotate the active file when it would grow past this size. 0 = never rotate.
    pub max_file_mb: u64,
    /// Rotated files kept (`audit.jsonl.1` is the newest).
    pub max_files: usize,
    /// fsync after every write batch (durability over throughput).
    pub fsync: bool,
    /// Also print every logged record as one JSON line on stdout (Docker / Loki shipping).
    pub stdout_json: bool,
    /// Writer queue capacity; records beyond it are dropped and counted.
    pub queue_size: usize,
    /// Seconds between chain-head log lines (anchor these externally). 0 = off.
    pub anchor_interval_secs: u64,
    /// Max distinct keys tracked per top-N table (IPs, paths, rules, user agents, JA4).
    pub top_capacity: usize,
    /// Hosts (Host headers) with their own statistics for the console's host filter and "Top
    /// hosts". When the table is full, a host idle for 15 minutes makes room for a new one; else
    /// the new host is counted in `(other)`. About 80 KB each once seen. 0 = off. Changing it
    /// takes effect on reload (raising and lowering; a lower limit evicts idle hosts over time).
    pub host_capacity: usize,
    /// Hosts with their own Prometheus series (`denali_host_*{host}`): the busiest this many, each
    /// with its ten most frequent rules. Bounds the cardinality; 0 = none.
    pub metrics_hosts: usize,
    /// Replace credentials in queries and finding evidence before events are kept anywhere
    /// (ring, live feed, disk, sinks, exports). See [`redact`].
    pub redact: bool,
    /// Extra parameter / header / cookie names to redact, on top of [`redact::DEFAULT_PARAMS`].
    pub redact_params: Vec<String>,
    /// Statistics snapshot file. Default: `denali-stats.json` next to the audit log; none without one.
    pub stats_path: Option<String>,
    /// Seconds between statistics snapshots. 0 = do not persist statistics.
    pub stats_snapshot_secs: u64,
    /// SIEM streaming sinks (`[[audit.sink]]`).
    #[serde(rename = "sink")]
    pub sinks: Vec<sink::SinkConfig>,
    /// Indexed event store for fast console searches (`[audit.index]`, off by default).
    pub index: index::IndexConfig,
    /// Keep the request headers of logged (non-allowed) requests in their events, with
    /// credentials replaced: `Authorization`, cookies (names kept), and secret-looking names.
    pub capture_headers: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            path: Some("denali-audit.jsonl".into()),
            log_allowed: false,
            ring_size: 5000,
            hmac_key: None,
            hmac_key_file: None,
            max_file_mb: 100,
            max_files: 10,
            fsync: false,
            stdout_json: false,
            queue_size: 65_536,
            anchor_interval_secs: 60,
            top_capacity: 2048,
            host_capacity: host_stats::DEFAULT_HOST_CAPACITY,
            metrics_hosts: 50,
            redact: true,
            redact_params: Vec::new(),
            stats_path: None,
            stats_snapshot_secs: 60,
            sinks: Vec::new(),
            index: index::IndexConfig::default(),
            capture_headers: true,
        }
    }
}

impl AuditConfig {
    /// Where statistics snapshots go (None = not persisted).
    pub fn stats_file(&self) -> Option<PathBuf> {
        if self.stats_snapshot_secs == 0 {
            return None;
        }
        if let Some(p) = self.stats_path.as_deref() {
            return (!p.is_empty()).then(|| PathBuf::from(p));
        }
        let a = self.path.as_deref().filter(|p| !p.is_empty())?;
        let dir = std::path::Path::new(a)
            .parent()
            .unwrap_or(std::path::Path::new(""));
        Some(dir.join(persist::FILE_NAME))
    }

    /// Resolve the configured HMAC key.
    pub fn key(&self) -> anyhow::Result<Option<Vec<u8>>> {
        let key = if let Some(p) = &self.hmac_key_file {
            let raw =
                std::fs::read(p).map_err(|e| anyhow::anyhow!("audit.hmac_key_file {p}: {e}"))?;
            let s = String::from_utf8_lossy(&raw);
            Some(s.trim_end().as_bytes().to_vec())
        } else {
            self.hmac_key.as_ref().map(|k| k.as_bytes().to_vec())
        };
        if let Some(k) = &key
            && k.len() < 16
        {
            anyhow::bail!("audit HMAC key must be at least 16 bytes (got {})", k.len());
        }
        Ok(key)
    }
}

/// A live-event subscription; dropping it ends it.
pub struct Subscription {
    rx: broadcast::Receiver<Arc<Event>>,
    listeners: Arc<std::sync::atomic::AtomicUsize>,
}

impl Subscription {
    pub async fn recv(&mut self) -> Result<Arc<Event>, broadcast::error::RecvError> {
        self.rx.recv().await
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.listeners.fetch_sub(1, Relaxed);
    }
}

/// Filter for `Auditor::recent` / `Auditor::query`, the export and the live stream.
///
/// Every set field must match (AND). List fields take a comma-separated list (any value matches).
/// `exclude` holds the negated conditions (`not_ip=`, `not_rule=` ... in a query string): an
/// event that matches any one of them is dropped.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct EventFilter {
    /// Outcome list: `block`, `challenge`, `log`, `allow`, `monitored`, `!allow`.
    pub action: Option<String>,
    /// IPs, CIDRs and `prefix*`, comma-separated.
    pub ip: Option<String>,
    /// Detection category list.
    pub category: Option<String>,
    /// Free text: path, query, user agent, host, method, id, IP, JA4, rule ids, evidence, messages.
    pub q: Option<String>,
    pub limit: Option<usize>,
    /// Matches to skip before the first one returned (pagination; newest first).
    pub offset: Option<usize>,
    /// ISO country code list (needs GeoIP).
    pub country: Option<String>,
    /// Only events at or after this time (Unix ms).
    pub since_ms: Option<u64>,
    /// Only events at or before this time (Unix ms).
    pub until_ms: Option<u64>,
    /// Host header, case-insensitive, port ignored unless given; `*.example.com` matches subdomains.
    pub host: Option<String>,
    /// Exact event id (the `Reference:` on block pages, the `x-denali-event` header).
    pub id: Option<String>,
    /// Case-insensitive substring of the path.
    pub path: Option<String>,
    /// Rule id list of any finding, case-insensitive; a trailing `*` matches a prefix.
    pub rule: Option<String>,
    /// AS number list (`14061` or `AS14061`).
    pub asn: Option<String>,
    /// JA4 fingerprint list, case-insensitive; a trailing `*` matches a prefix.
    pub ja4: Option<String>,
    /// Response status list: exact codes (`404`) or classes (`4xx`).
    pub status: Option<String>,
    /// HTTP method list, case-insensitive.
    pub method: Option<String>,
    /// Threat-feed names (any listed), case-insensitive.
    pub intel: Option<String>,
    /// Case-insensitive substring of the user agent.
    pub ua: Option<String>,
    /// Client class list: `internal` (private, CGNAT, loopback, link-local addresses), `service`
    /// (a `[[bot.service_clients]]` entry matched) or `external` (anything else).
    pub client: Option<String>,
    /// Anomaly score at least this.
    pub min_score: Option<u32>,
    /// WAF inspection time at least this (microseconds).
    pub min_waf_us: Option<u64>,
    /// WAF inspection time at most this (microseconds).
    pub max_waf_us: Option<u64>,
    /// Negated conditions: an event matching any condition set here is excluded.
    #[serde(skip)]
    pub exclude: Option<Box<EventFilter>>,
    /// Host scope of the caller (per-host console access): only events whose Host matches one of
    /// these patterns. Set by the server from the signed-in identity, never from user input.
    #[serde(skip)]
    pub allowed_hosts: Option<Vec<String>>,
}

/// Whether `host` (an event's Host header) is inside a host scope (exact names or `*.x` patterns).
pub fn host_in_scope(scope: &[String], host: &str) -> bool {
    scope.iter().any(|p| host_matches(p, host))
}

/// `host` filter: `app.example.com` matches `app.example.com` and `app.example.com:8443`;
/// `app.example.com:8443` matches only that port; `*.example.com` matches any subdomain.
fn host_matches(want: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.');
    let bare = |h: &str| -> String {
        // Strip a port, keeping bracketed IPv6 literals intact.
        let h = if h.starts_with('[') {
            h.split_once(']')
                .map_or(h, |(a, _)| a)
                .trim_start_matches('[')
        } else if h.matches(':').count() == 1 {
            h.split_once(':').map_or(h, |(a, _)| a)
        } else {
            h
        };
        h.to_ascii_lowercase()
    };
    let want = want.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = want.strip_prefix("*.") {
        let h = bare(host);
        return h.len() > suffix.len()
            && h.ends_with(suffix)
            && h[..h.len() - suffix.len()].ends_with('.');
    }
    if want.contains(':') && !want.starts_with('[') && want.matches(':').count() == 1 {
        return host.eq_ignore_ascii_case(&want);
    }
    bare(host) == bare(&want)
}

/// Non-empty trimmed items of a comma list.
fn items(s: &str) -> impl Iterator<Item = &str> {
    s.split(',').map(str::trim).filter(|x| !x.is_empty())
}

/// Case-insensitive match against a list whose items may end in `*` (prefix).
fn list_matches(want: &str, got: &str) -> bool {
    items(want).any(|w| match w.strip_suffix('*') {
        Some(p) => got.len() >= p.len() && got[..p.len()].eq_ignore_ascii_case(p),
        None => got.eq_ignore_ascii_case(w),
    })
}

fn status_matches(want: &str, status: u16) -> bool {
    items(want).any(|w| {
        let b = w.as_bytes();
        if b.len() == 3 && b[1..].eq_ignore_ascii_case(b"xx") && b[0].is_ascii_digit() {
            return status / 100 == u16::from(b[0] - b'0');
        }
        w.parse::<u16>().is_ok_and(|s| s == status)
    })
}

fn asn_matches(want: &str, asn: Option<u32>) -> bool {
    let Some(asn) = asn else { return false };
    items(want).any(|w| {
        let w = w
            .strip_prefix("AS")
            .or_else(|| w.strip_prefix("as"))
            .unwrap_or(w);
        w.parse::<u32>().is_ok_and(|a| a == asn)
    })
}

fn set(o: &Option<String>) -> Option<&str> {
    o.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

impl EventFilter {
    /// True when the event passes every set condition and none of the excluded ones.
    pub fn matches(&self, ev: &Event) -> bool {
        self.allowed_hosts
            .as_deref()
            .is_none_or(|s| host_in_scope(s, &ev.host))
            && self.eval(ev, false)
            && !self.exclude.as_ref().is_some_and(|x| x.eval(ev, true))
    }

    /// True when any condition is set (the time window, limit and offset do not count).
    pub fn has_conditions(&self) -> bool {
        [
            &self.action,
            &self.ip,
            &self.category,
            &self.q,
            &self.country,
            &self.host,
            &self.id,
            &self.path,
            &self.rule,
            &self.asn,
            &self.ja4,
            &self.status,
            &self.method,
            &self.ua,
            &self.intel,
            &self.client,
        ]
        .iter()
        .any(|o| set(o).is_some())
            || self.min_score.is_some()
            || self.min_waf_us.is_some()
            || self.max_waf_us.is_some()
            || self.allowed_hosts.is_some()
    }

    /// `any = false`: every set condition holds (an empty filter matches everything).
    /// `any = true`: at least one set condition holds (an empty filter matches nothing).
    fn eval(&self, ev: &Event, any: bool) -> bool {
        macro_rules! cond {
            ($active:expr, $ok:expr) => {
                if $active {
                    let ok: bool = $ok;
                    if any && ok {
                        return true;
                    }
                    if !any && !ok {
                        return false;
                    }
                }
            };
        }
        // The time window always applies as a plain bound, never as an exclusion.
        if !any {
            if self.since_ms.is_some_and(|s| ev.ts_ms < s) {
                return false;
            }
            if self.until_ms.is_some_and(|u| ev.ts_ms > u) {
                return false;
            }
        }
        if let Some(a) = set(&self.action) {
            cond!(
                true,
                items(a).any(|x| match x {
                    "!allow" | "non-allow" => ev.action != Action::Allow,
                    "monitored" => ev.monitored,
                    x => x == ev.action.as_str(),
                })
            );
        }
        if let Some(ip) = set(&self.ip) {
            cond!(true, ip_matches(ip, &ev.client_ip));
        }
        if let Some(h) = set(&self.host) {
            cond!(
                true,
                host_stats::host_matches(h, &ev.host) && host_matches(h, &ev.host)
            );
        }
        if let Some(c) = set(&self.category) {
            cond!(
                true,
                ev.findings
                    .iter()
                    .any(|f| items(c).any(|x| x == f.category.as_str()))
            );
        }
        if let Some(cc) = set(&self.country) {
            cond!(
                true,
                ev.country.as_deref().is_some_and(|c| list_matches(cc, c))
            );
        }
        if let Some(id) = set(&self.id) {
            cond!(true, items(id).any(|x| ev.id.eq_ignore_ascii_case(x)));
        }
        if let Some(p) = set(&self.path) {
            cond!(true, ev.path.to_lowercase().contains(&p.to_lowercase()));
        }
        if let Some(r) = set(&self.rule) {
            cond!(
                true,
                ev.findings.iter().any(|f| list_matches(r, &f.rule_id))
            );
        }
        if let Some(a) = set(&self.asn) {
            cond!(true, asn_matches(a, ev.asn));
        }
        if let Some(j) = set(&self.ja4) {
            cond!(true, ev.ja4.as_deref().is_some_and(|x| list_matches(j, x)));
        }
        if let Some(s) = set(&self.status) {
            cond!(true, status_matches(s, ev.status));
        }
        if let Some(m) = set(&self.method) {
            cond!(true, list_matches(m, &ev.method));
        }
        if let Some(t) = set(&self.intel) {
            cond!(
                true,
                ev.forensics
                    .as_ref()
                    .is_some_and(|f| f.intel.iter().any(|x| list_matches(t, x)))
            );
        }
        if let Some(c) = set(&self.client) {
            let internal = !crate::geo::is_public(&ev.client_ip);
            cond!(
                true,
                items(c).any(|x| match x.to_ascii_lowercase().as_str() {
                    "internal" => internal,
                    "service" => ev.service.is_some(),
                    "external" => !internal && ev.service.is_none(),
                    _ => false,
                })
            );
        }
        if let Some(u) = set(&self.ua) {
            cond!(
                true,
                ev.user_agent.to_lowercase().contains(&u.to_lowercase())
            );
        }
        cond!(
            self.min_score.is_some(),
            ev.score >= self.min_score.unwrap_or(0)
        );
        cond!(
            self.min_waf_us.is_some(),
            ev.waf_us >= self.min_waf_us.unwrap_or(0)
        );
        cond!(
            self.max_waf_us.is_some(),
            ev.waf_us <= self.max_waf_us.unwrap_or(u64::MAX)
        );
        if let Some(q) = set(&self.q) {
            let q = q.to_lowercase();
            let hit = |s: &str| s.to_lowercase().contains(&q);
            cond!(
                true,
                hit(&ev.path)
                    || hit(&ev.query)
                    || hit(&ev.user_agent)
                    || hit(&ev.host)
                    || hit(&ev.method)
                    || ev.id.contains(&q)
                    || ev.client_ip.to_string().contains(&q)
                    || ev.ja4.as_deref().is_some_and(hit)
                    || ev
                        .findings
                        .iter()
                        .any(|f| hit(&f.rule_id) || hit(&f.evidence) || hit(&f.message))
            );
        }
        !any
    }
}

/// `want` is a comma-separated list of IPs, CIDRs (`10.0.3.0/24`) and prefixes ending in `*`.
fn ip_matches(want: &str, ip: &std::net::IpAddr) -> bool {
    let s = ip.to_string();
    want.split(',')
        .map(str::trim)
        .filter(|w| !w.is_empty())
        .any(|w| {
            if let Some(p) = w.strip_suffix('*') {
                s.starts_with(p)
            } else if w.contains('/') {
                w.parse::<ipnet::IpNet>()
                    .is_ok_and(|n| n.contains(ip) || n.contains(&ip.to_canonical()))
            } else {
                s == w
            }
        })
}

/// Ring slot: (global index, event). The index lets readers skip slots overwritten mid-scan.
type RingSlot = ArcSwapOption<(u64, Arc<Event>)>;

/// Lock-free ring of the most recent events.
struct Ring {
    slots: Box<[RingSlot]>,
    next: AtomicU64,
}

impl Ring {
    fn new(n: usize) -> Self {
        Self {
            slots: (0..n.max(1)).map(|_| ArcSwapOption::empty()).collect(),
            next: AtomicU64::new(0),
        }
    }
    fn push(&self, ev: Arc<Event>) {
        let i = self.next.fetch_add(1, Relaxed);
        self.slots[(i % self.slots.len() as u64) as usize].store(Some(Arc::new((i, ev))));
    }
    /// Time of the oldest event still held (None when empty) and how many are held.
    fn coverage(&self) -> (Option<u64>, usize) {
        let n = self.slots.len() as u64;
        let end = self.next.load(Relaxed);
        let start = end.saturating_sub(n);
        for i in start..end {
            if let Some(s) = self.slots[(i % n) as usize].load_full()
                && s.0 == i
            {
                return (Some(s.1.ts_ms), (end - i) as usize);
            }
        }
        (None, 0)
    }
    /// Newest first; stops after `limit` matches.
    fn scan(&self, limit: usize, mut keep: impl FnMut(&Event) -> bool) -> Vec<Arc<Event>> {
        let n = self.slots.len() as u64;
        let end = self.next.load(Relaxed);
        let start = end.saturating_sub(n);
        let mut out = Vec::new();
        for i in (start..end).rev() {
            if out.len() >= limit {
                break;
            }
            if let Some(s) = self.slots[(i % n) as usize].load_full()
                && s.0 == i
                && keep(&s.1)
            {
                out.push(s.1.clone());
            }
        }
        out
    }
}

enum Msg {
    /// Serialized by the writer thread, off the request path.
    Event(Arc<Event>),
    Raw(Vec<u8>),
    Flush(SyncSender<()>),
}

/// State shared between the auditor and its writer thread.
struct Shared {
    head: Mutex<chain::Head>,
    written: AtomicU64,
    dropped: AtomicU64,
    write_errors: AtomicU64,
    alg: &'static str,
}

pub struct Auditor {
    log_allowed: bool,
    path: Option<String>,
    stdout_json: bool,
    queue_size: usize,
    tx: broadcast::Sender<Arc<Event>>,
    /// Live subscriptions open (see [`Auditor::subscribe`]).
    listeners: Arc<std::sync::atomic::AtomicUsize>,
    ring: Ring,
    stats: Arc<stats::Stats>,
    queue: Option<SyncSender<Msg>>,
    shared: Arc<Shared>,
    admin_log: Mutex<VecDeque<serde_json::Value>>,
    redactor: redact::Redactor,
    /// Events that had something redacted.
    redacted: AtomicU64,
    /// `audit.metrics_hosts` (applied on reload by [`Auditor::configure_scopes`]).
    metrics_hosts: std::sync::atomic::AtomicUsize,
    sinks: Vec<sink::SinkHandle>,
    persist: Arc<persist::PersistState>,
    persist_ctl: Option<SyncSender<persist::Ctl>>,
    /// The event index, when `[audit.index] enabled` and it opened.
    index: Option<Arc<index::Index>>,
    /// Why the index is not running although it is enabled.
    index_error: Option<String>,
    /// The alert engine, once `[alert]` has rules (set by the app state).
    alerts: ArcSwapOption<crate::alert::Engine>,
}

impl Auditor {
    /// Must be called inside a tokio runtime (spawns the writer task).
    pub fn new(cfg: &AuditConfig) -> anyhow::Result<Self> {
        let hasher = chain::Hasher::new(cfg.key()?);
        let (tx, _) = broadcast::channel(4096);
        let shared = Arc::new(Shared {
            head: Mutex::new(chain::Head::default()),
            written: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
            alg: hasher.alg(),
        });
        let mut queue = None;
        if cfg.path.is_some() || cfg.stdout_json {
            let sink = match &cfg.path {
                Some(p) => {
                    let (sink, head) = chain::FileSink::open(
                        PathBuf::from(p),
                        cfg.max_file_mb.saturating_mul(1024 * 1024),
                        cfg.max_files,
                        cfg.fsync,
                    )
                    .map_err(|e| anyhow::anyhow!("opening audit log {p}: {e}"))?;
                    tracing::info!(path = %p, seq = head.next_seq, alg = hasher.alg(), "audit log opened");
                    *shared.head.lock() = head;
                    Some(sink)
                }
                None => None,
            };
            if !hasher.has_key() && cfg.path.is_some() {
                tracing::warn!(
                    "audit.hmac_key not set: the hash chain uses plain SHA-256 and cannot resist an attacker who rewrites the whole file"
                );
            }
            let (qtx, qrx) = sync_channel::<Msg>(cfg.queue_size.max(16));
            let w = Writer {
                sink,
                stdout: cfg.stdout_json,
                hasher,
                shared: shared.clone(),
                anchor: (cfg.anchor_interval_secs > 0)
                    .then(|| Duration::from_secs(cfg.anchor_interval_secs)),
            };
            std::thread::Builder::new()
                .name("denali-audit".into())
                .spawn(move || w.run(qrx))?;
            queue = Some(qtx);
        }
        let sinks = cfg
            .sinks
            .iter()
            .enumerate()
            .map(|(i, s)| sink::start(s, i))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let stats = Arc::new(stats::Stats::with_hosts(
            cfg.top_capacity.max(16),
            cfg.host_capacity,
        ));
        let persist = Arc::new(persist::PersistState {
            path: cfg.stats_file(),
            interval_secs: cfg.stats_snapshot_secs,
            ..Default::default()
        });
        let mut persist_ctl = None;
        if persist.path.is_some() {
            persist.load(&stats);
            persist_ctl = Some(persist::spawn(persist.clone(), Arc::downgrade(&stats))?);
        }
        let redactor = redact::Redactor::new(cfg.redact, &cfg.redact_params);
        let (index, index_error) = if cfg.index.enabled {
            match index::Index::open(&cfg.index, cfg.path.as_deref(), Some(redactor.clone())) {
                Ok(i) => (Some(i), None),
                Err(e) => {
                    // The WAF runs on without it; the console says why.
                    tracing::error!(error = %e, "event index disabled");
                    (None, Some(e.to_string()))
                }
            }
        } else {
            (None, None)
        };
        Ok(Self {
            log_allowed: cfg.log_allowed,
            path: cfg.path.clone(),
            stdout_json: cfg.stdout_json,
            queue_size: cfg.queue_size,
            tx,
            listeners: Default::default(),
            ring: Ring::new(cfg.ring_size),
            stats,
            queue,
            shared,
            admin_log: Mutex::new(VecDeque::with_capacity(200)),
            redactor,
            redacted: AtomicU64::new(0),
            metrics_hosts: std::sync::atomic::AtomicUsize::new(cfg.metrics_hosts),
            sinks,
            persist,
            persist_ctl,
            index,
            index_error,
            alerts: ArcSwapOption::empty(),
        })
    }

    /// Hot path: must never block on disk I/O or the network.
    pub fn record(&self, mut ev: Event) {
        if self.redactor.event(&mut ev) {
            self.redacted.fetch_add(1, Relaxed);
        }
        self.stats.observe(&ev);
        let ev = Arc::new(ev);
        let logged = self.log_allowed || ev.action != Action::Allow || ev.monitored;
        if logged && let Some(q) = &self.queue {
            self.enqueue(q, Msg::Event(ev.clone()));
        }
        for s in &self.sinks {
            s.offer_event(&ev, logged);
        }
        // The index holds what the audit log holds, so it can be rebuilt from it.
        if logged && let Some(i) = &self.index {
            i.offer(&ev);
        }
        // Alerts see every inspected request (ratios such as the 5xx share need the allowed ones).
        if let Some(a) = &*self.alerts.load() {
            a.offer(&ev);
        }
        self.ring.push(ev.clone());
        if self.listeners.load(Relaxed) > 0 {
            let _ = self.tx.send(ev);
        }
    }

    /// Count an allowed request whose only finding was a low bot-suspicion score. The proxy calls
    /// this when it does not log such a request as an event (or logs it as a plain allow); the
    /// console shows the count separately. Lock-free, never blocks.
    pub fn count_low_signal(&self) {
        self.stats.count_low_signal();
    }

    pub fn low_signal(&self) -> u64 {
        self.stats.low_signal()
    }

    /// The redaction rules in force (exports from older audit files are redacted with them too).
    pub fn redactor(&self) -> &redact::Redactor {
        &self.redactor
    }

    /// SIEM sinks and their counters.
    pub fn sinks(&self) -> &[sink::SinkHandle] {
        &self.sinks
    }

    pub fn sinks_json(&self) -> serde_json::Value {
        serde_json::Value::Array(self.sinks.iter().map(|s| s.status()).collect())
    }

    pub fn persist_json(&self) -> serde_json::Value {
        self.persist.json()
    }

    /// Write a statistics snapshot now (blocking; no-op when persistence is off).
    pub fn save_stats_blocking(&self) {
        if let Some(c) = &self.persist_ctl {
            save_now(c);
        }
    }

    fn enqueue(&self, q: &SyncSender<Msg>, m: Msg) {
        match q.try_send(m) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.shared.dropped.fetch_add(1, Relaxed);
            }
        }
    }

    /// Append an administrative action (ban, mode change, reload, login) to the chained log.
    /// Waits for queue space instead of dropping: admin actions are rare and must not be lost.
    pub async fn record_admin(&self, actor: &str, action: &str, detail: serde_json::Value) {
        let rec = serde_json::json!({
            "kind": "admin",
            "ts_ms": now_ms(),
            "actor": actor,
            "action": action,
            "detail": detail,
        });
        tracing::info!(target: "denali::admin", %actor, %action, detail = %rec["detail"], "admin action");
        if !self.sinks.is_empty() {
            let shared = Arc::new(rec.clone());
            for s in &self.sinks {
                s.offer_admin(&shared);
            }
        }
        {
            let mut l = self.admin_log.lock();
            if l.len() >= 200 {
                l.pop_back();
            }
            l.push_front(rec.clone());
        }
        if let Some(q) = self.queue.clone() {
            let buf = serde_json::to_vec(&rec).unwrap_or_default();
            let _ = tokio::task::spawn_blocking(move || q.send(Msg::Raw(buf))).await;
        }
    }

    pub fn admin_actions(&self) -> Vec<serde_json::Value> {
        self.admin_log.lock().iter().cloned().collect()
    }

    pub fn recent(&self, f: &EventFilter) -> Vec<Arc<Event>> {
        let limit = f.limit.unwrap_or(100).clamp(1, self.ring.slots.len());
        self.ring.scan(limit, |e| f.matches(e))
    }

    /// One page of matching events in memory (newest first, `f.offset` skipped) and how many
    /// events in memory match in all.
    pub fn query(&self, f: &EventFilter) -> explore::Page {
        let mut p = explore::Pager::new(f.offset.unwrap_or(0), f.limit.unwrap_or(100), true);
        for e in self.ring.scan(usize::MAX, |e| f.matches(e)) {
            p.offer(&e);
        }
        p.finish()
    }

    /// Facets of the matching events in memory (see [`explore::Facets`]).
    pub fn facets(&self, f: &EventFilter, mut acc: explore::Facets) -> explore::Facets {
        self.ring.scan(usize::MAX, |e| {
            if f.matches(e) {
                acc.offer(e);
            }
            false
        });
        acc
    }

    /// Every event currently held in memory, newest first.
    pub fn ring_events(&self) -> Vec<Arc<Event>> {
        self.ring.scan(self.ring.slots.len(), |_| true)
    }

    pub fn ring_capacity(&self) -> usize {
        self.ring.slots.len()
    }

    /// (time of the oldest event in memory, events in memory): how far back memory reaches.
    pub fn ring_coverage(&self) -> (Option<u64>, usize) {
        self.ring.coverage()
    }

    /// Hostile traffic by country / ASN plus 30-minute country buckets for the last 24 h, and the
    /// internal / named networks (which have no country).
    pub fn geo(&self, limit: usize) -> serde_json::Value {
        let now = now_ms();
        serde_json::json!({
            "now_ms": now,
            "countries": self.stats.geo.countries_json(limit),
            "asns": self.stats.asns_json(limit),
            "country_count": self.stats.geo.country_count(),
            "asn_count": self.stats.asns.len(),
            "ip_count": self.stats.ips.len(),
            "timeline": self.stats.geo.buckets_json(now),
            "points": self.stats.geo.points_json(2000),
            "point_count": self.stats.geo.point_count(),
            "internal": self.stats.networks.as_ref().map(|n| n.json(limit)),
        })
    }

    /// Apply the parts of the config the statistics depend on: named networks
    /// (`[[geoip.network]]`) and the `[[route]]` hosts that are always tracked one by one.
    /// Called at startup and on every reload.
    pub fn configure_scopes(&self, cfg: &crate::config::Config) {
        if let Some(n) = &self.stats.networks {
            n.configure(&cfg.geoip.networks);
        }
        if let Some(h) = &self.stats.per_host {
            let hosts: Vec<String> = cfg.routes.iter().flat_map(|r| r.hosts.clone()).collect();
            h.set_reserved(&hosts);
            if cfg.audit.host_capacity > 0 {
                h.set_capacity(cfg.audit.host_capacity);
            }
        }
        self.metrics_hosts.store(
            cfg.audit.metrics_hosts,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Tracked hosts, busiest first (`GET /api/hosts`). None when per-host statistics are off.
    /// What is unusual now (`GET /api/anomalies`): requests and hostile traffic of the last ten
    /// minutes against the last 24 hours, globally (unless `hosts` limits the view) and per host,
    /// with each host's share of a global spike. `hosts` = the caller's host scope.
    pub fn anomalies(&self, hosts: Option<&[String]>) -> serde_json::Value {
        use anomaly::{judge_series, judged_json};
        let now = now_ms();
        let since = self.stats.since_ms();
        let (g_req, g_bad) = judge_series(&self.stats.m1, now, since);
        let delta = |j: &anomaly::Judged| j.now_per_min - j.baseline_per_min;
        let g_delta = delta(&g_req);
        let mut rows: Vec<(f64, serde_json::Value)> = Vec::new();
        if let Some(h) = &self.stats.per_host {
            for (host, e) in h.entries() {
                if let Some(sc) = hosts
                    && !host_in_scope(sc, &host)
                {
                    continue;
                }
                let (r, b) = judge_series(&e.stats.m1, now, e.stats.since_ms().max(since));
                let flagged = r.state != "normal" && r.state != "learning"
                    || b.state != "normal" && b.state != "learning";
                let score = if flagged { 1000.0 } else { 0.0 } + r.z.abs().max(b.z.abs());
                let share = (g_delta > 0.0 && delta(&r) > 0.0)
                    .then(|| ((delta(&r) / g_delta) * 1000.0).round() / 10.0);
                rows.push((
                    score,
                    serde_json::json!({
                        "host": host,
                        "requests": judged_json(&r),
                        "hostile": judged_json(&b),
                        "flagged": flagged,
                        "share_of_spike_pct": share,
                    }),
                ));
            }
        }
        rows.sort_by(|a, b| b.0.total_cmp(&a.0));
        serde_json::json!({
            "now_ms": now,
            "window_ms": anomaly::WINDOW_MS,
            "z_threshold": anomaly::Z_SPIKE,
            "global": hosts.is_none().then(|| serde_json::json!({
                "requests": judged_json(&g_req),
                "hostile": judged_json(&g_bad),
            })),
            "hosts": rows.into_iter().take(15).map(|r| r.1).collect::<Vec<_>>(),
        })
    }

    /// Fill of the per-host table: (tracked, capacity, full). None when per-host statistics are off.
    pub fn host_fill(&self) -> Option<(usize, usize, bool)> {
        self.stats.per_host.as_ref().map(|h| h.fill())
    }

    /// [`hosts_json`](Self::hosts_json) with health per host (the host matrix).
    pub fn hosts_detail_json(&self, limit: usize) -> Option<serde_json::Value> {
        let since = self.stats.since_ms();
        self.stats
            .per_host
            .as_ref()
            .map(|h| h.json_detail(limit, now_ms(), since))
    }

    pub fn hosts_json(&self, limit: usize) -> Option<serde_json::Value> {
        self.stats.per_host.as_ref().map(|h| h.json(limit))
    }

    /// [`stats`](Self::stats) for one host (`host` as sent or as listed by [`hosts_json`]).
    /// Totals, categories, status, series, top lists, latency and paths are the host's own; the
    /// host table, AI-crawler and low-signal counts stay global. Err when per-host statistics are
    /// off.
    pub fn stats_for_host(&self, host: &str) -> Result<serde_json::Value, &'static str> {
        let Some(hosts) = self.stats.per_host.as_ref() else {
            return Err("per-host statistics are off (audit.host_capacity = 0)");
        };
        let now = now_ms();
        let key = host_stats::filter_key(host).into_owned();
        let mut v = match hosts.get(&key) {
            Some(e) => e.stats.json(now, 15),
            None => stats::Stats::scoped(16).json(now, 15),
        };
        v["totals"]["low_signal_allowed"] = serde_json::Value::Null;
        v["host"] = serde_json::json!(key);
        v["host_known"] = serde_json::json!(hosts.get(&key).is_some());
        if let Some(r) = &self.stats.routes {
            v["routes"] = r.json(Some(&key), 15);
        }
        v["host_summary"] = hosts.json(10);
        if let Some(n) = &self.stats.networks {
            v["networks"] = serde_json::json!({
                "networks": net_stats::group_top_ips(n, &v["top"]["ips"], 8),
                "from_top_ips": true,
            });
        }
        v["audit"] = self.audit_info();
        Ok(v)
    }

    /// Findings recorded for a rule id since start (decayed when the table is full).
    pub fn rule_hits(&self, id: &str) -> u64 {
        self.stats.rules.count(id)
    }

    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    pub fn get(&self, id: &str) -> Option<Arc<Event>> {
        self.ring.scan(1, |e| e.id == id).into_iter().next()
    }

    /// Live events (the console's live stream). While nobody listens, `record` skips the
    /// broadcast channel (its send takes a lock shared by every request).
    pub fn subscribe(&self) -> Subscription {
        self.listeners.fetch_add(1, Relaxed);
        Subscription {
            rx: self.tx.subscribe(),
            listeners: self.listeners.clone(),
        }
    }

    /// Chain head: (number of records written so far, hash of the last one).
    pub fn chain_head(&self) -> (u64, String) {
        let h = self.shared.head.lock();
        (h.next_seq, h.hash.clone())
    }

    pub fn dropped(&self) -> u64 {
        self.shared.dropped.load(Relaxed)
    }

    /// Records lost anywhere: the writer queue or file, plus every SIEM sink queue.
    pub fn dropped_total(&self) -> u64 {
        self.dropped()
            + self
                .sinks
                .iter()
                .map(|s| s.stats.dropped.load(Relaxed))
                .sum::<u64>()
    }

    pub fn audit_info(&self) -> serde_json::Value {
        let (next, hash) = self.chain_head();
        serde_json::json!({
            "enabled": self.queue.is_some(),
            "path": self.path,
            "stdout_json": self.stdout_json,
            "alg": self.shared.alg,
            "chain_seq": next.checked_sub(1),
            "chain_hash": hash,
            "written": self.shared.written.load(Relaxed),
            "dropped": self.dropped(),
            "write_errors": self.shared.write_errors.load(Relaxed),
            "queue_size": self.queue_size,
            "log_allowed": self.log_allowed,
            "redaction": {
                "enabled": self.redactor.enabled(),
                "params": self.redactor.names(),
                "events_redacted": self.redacted.load(Relaxed),
                "mark": redact::MARK,
            },
            "sinks": self.sinks_json(),
            "stats_persistence": self.persist.json(),
            "index": self.index_json(),
        })
    }

    /// Attach the alert engine (it receives every recorded event from then on).
    pub fn set_alerts(&self, e: Arc<crate::alert::Engine>) {
        self.alerts.store(Some(e));
    }

    /// The alert engine, if running.
    pub fn alerts(&self) -> Option<Arc<crate::alert::Engine>> {
        self.alerts.load_full()
    }

    /// The event index, if enabled and open.
    pub fn index(&self) -> Option<&Arc<index::Index>> {
        self.index.as_ref()
    }

    /// Index status: `{enabled: false}`, the error that kept it closed, or its counters.
    pub fn index_json(&self) -> serde_json::Value {
        match (&self.index, &self.index_error) {
            (Some(i), _) => i.status(),
            (None, Some(e)) => serde_json::json!({ "enabled": true, "error": e }),
            (None, None) => serde_json::json!({ "enabled": false }),
        }
    }

    /// Aggregates for the dashboard (totals, per-action, per-category, top IPs/paths, latency, time series).
    pub fn stats(&self) -> serde_json::Value {
        let mut v = self.stats.json(now_ms(), 15);
        if let Some(r) = &self.stats.routes {
            v["routes"] = r.json(None, 15);
        }
        if let Some(h) = &self.stats.per_host {
            v["host_summary"] = h.json(10);
        }
        if let Some(n) = &self.stats.networks {
            v["networks"] = n.json(8);
        }
        v["audit"] = self.audit_info();
        v
    }

    /// Append Prometheus text-format metrics.
    pub fn prometheus(&self, out: &mut String) {
        use std::fmt::Write as _;
        self.stats.prometheus(out);
        let (next, _) = self.chain_head();
        let _ = write!(
            out,
            "# HELP denali_audit_dropped_total Audit records dropped because the writer queue was full.\n\
             # TYPE denali_audit_dropped_total counter\ndenali_audit_dropped_total {}\n\
             # HELP denali_audit_written_total Audit records written.\n\
             # TYPE denali_audit_written_total counter\ndenali_audit_written_total {}\n\
             # HELP denali_audit_write_errors_total Audit write errors.\n\
             # TYPE denali_audit_write_errors_total counter\ndenali_audit_write_errors_total {}\n\
             # HELP denali_audit_chain_seq Sequence number of the last chained audit record (-1 when empty).\n\
             # TYPE denali_audit_chain_seq gauge\ndenali_audit_chain_seq {}\n",
            self.dropped(),
            self.shared.written.load(Relaxed),
            self.shared.write_errors.load(Relaxed),
            next as i64 - 1,
        );
        let _ = write!(
            out,
            "# HELP denali_audit_redacted_total Events that had credentials redacted before being kept.\n\
             # TYPE denali_audit_redacted_total counter\ndenali_audit_redacted_total {}\n",
            self.redacted.load(Relaxed)
        );
        sink::prometheus(&self.sinks, out);
        if let Some(h) = &self.stats.per_host {
            h.prometheus(out, self.metrics_hosts.load(Relaxed));
        }
    }

    /// Flush pending writes, deliver what the sinks hold and save a statistics snapshot
    /// (called on shutdown).
    pub async fn flush(&self) {
        let q = self.queue.clone();
        let sinks: Vec<sink::Flusher> = self.sinks.iter().map(|s| s.flusher()).collect();
        let ctl = self.persist_ctl.clone();
        let index = self.index.clone();
        let _ = tokio::task::spawn_blocking(move || {
            flush_all(q.as_ref(), &sinks, ctl.as_ref());
            if let Some(i) = index {
                i.flush_blocking();
            }
        })
        .await;
    }

    /// Blocking variant of [`flush`](Self::flush) for non-async callers and tests.
    pub fn flush_blocking(&self) {
        let sinks: Vec<sink::Flusher> = self.sinks.iter().map(|s| s.flusher()).collect();
        flush_all(self.queue.as_ref(), &sinks, self.persist_ctl.as_ref());
        if let Some(i) = &self.index {
            i.flush_blocking();
        }
    }
}

fn save_now(c: &SyncSender<persist::Ctl>) {
    let (atx, arx) = sync_channel(1);
    if c.send(persist::Ctl::SaveNow(atx)).is_ok() {
        let _ = arx.recv_timeout(Duration::from_secs(10));
    }
}

fn flush_all(
    q: Option<&SyncSender<Msg>>,
    sinks: &[sink::Flusher],
    ctl: Option<&SyncSender<persist::Ctl>>,
) {
    if let Some(q) = q {
        flush_queue(q);
    }
    for s in sinks {
        s.flush_blocking(Duration::from_secs(10));
    }
    if let Some(c) = ctl {
        save_now(c);
    }
}

fn flush_queue(q: &SyncSender<Msg>) {
    let (atx, arx) = sync_channel(1);
    if q.send(Msg::Flush(atx)).is_ok() {
        let _ = arx.recv_timeout(Duration::from_secs(10));
    }
}

struct Writer {
    sink: Option<chain::FileSink>,
    stdout: bool,
    hasher: chain::Hasher,
    shared: Arc<Shared>,
    anchor: Option<Duration>,
}

impl Writer {
    fn run(mut self, rx: Receiver<Msg>) {
        let mut last_anchor = Instant::now();
        let mut anchored_seq = u64::MAX;
        let mut last_err_log: Option<Instant> = None;
        let mut out = std::io::stdout();
        loop {
            let first = match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(m) => Some(m),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => {
                    self.flush();
                    return;
                }
            };
            let mut acks = Vec::new();
            let mut batch = 0;
            let mut next = first;
            while let Some(m) = next {
                match m {
                    Msg::Event(ev) => {
                        match serde_json::to_vec(&*ev) {
                            Ok(rec) => self.write(&rec, &mut out, &mut last_err_log),
                            Err(_) => {
                                self.shared.dropped.fetch_add(1, Relaxed);
                            }
                        }
                        batch += 1;
                    }
                    Msg::Raw(rec) => {
                        self.write(&rec, &mut out, &mut last_err_log);
                        batch += 1;
                    }
                    Msg::Flush(ack) => acks.push(ack),
                }
                next = if batch < 4096 {
                    rx.try_recv().ok()
                } else {
                    None
                };
            }
            if batch > 0 || !acks.is_empty() {
                self.flush();
                if self.stdout {
                    let _ = out.flush();
                }
            }
            for a in acks {
                let _ = a.send(());
            }
            if let Some(every) = self.anchor
                && last_anchor.elapsed() >= every
            {
                last_anchor = Instant::now();
                let h = self.shared.head.lock().clone();
                if h.next_seq != anchored_seq && h.next_seq > 0 {
                    anchored_seq = h.next_seq;
                    tracing::info!(target: "denali::audit", seq = h.next_seq - 1, hash = %h.hash, alg = self.hasher.alg(), "audit chain head");
                }
            }
        }
    }

    fn write(&mut self, rec: &[u8], out: &mut std::io::Stdout, last_err_log: &mut Option<Instant>) {
        let mut head = self.shared.head.lock().clone();
        let line = chain::chain_line(&self.hasher, &mut head, rec);
        if let Some(sink) = self.sink.as_mut()
            && let Err(e) = sink.write_line(&line)
        {
            self.shared.write_errors.fetch_add(1, Relaxed);
            self.shared.dropped.fetch_add(1, Relaxed);
            if last_err_log.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
                *last_err_log = Some(Instant::now());
                tracing::error!(error = %e, "audit write failed; record dropped");
            }
            // The on-disk state is unknown now: reopen and continue from what is really there.
            match sink.reset() {
                Ok(h) => *self.shared.head.lock() = h,
                Err(e) => tracing::error!(error = %e, "audit log reopen failed"),
            }
            return;
        }
        if self.stdout {
            let _ = out.write_all(&line);
        }
        *self.shared.head.lock() = head;
        self.shared.written.fetch_add(1, Relaxed);
    }

    fn flush(&mut self) {
        if let Some(s) = self.sink.as_mut()
            && let Err(e) = s.flush()
        {
            self.shared.write_errors.fetch_add(1, Relaxed);
            tracing::error!(error = %e, "audit flush failed");
        }
    }
}

#[derive(Debug, Serialize)]
pub struct VerifyReport {
    pub records: u64,
    pub ok: bool,
    pub first_bad_line: Option<u64>,
    pub message: String,
    /// File containing the first bad line.
    pub first_bad_file: Option<String>,
    /// Files checked, oldest first (rotated files are followed automatically).
    pub files: Vec<String>,
    pub alg: Option<String>,
    pub first_seq: Option<u64>,
    /// Chain head: compare with an externally anchored value to detect tail truncation.
    pub last_seq: Option<u64>,
    pub last_hash: Option<String>,
}

/// Verify the hash chain of an audit file (and its rotated predecessors when `path` is the base name).
/// HMAC chains need the key in `DENALI_AUDIT_KEY` or a file named by `DENALI_AUDIT_KEY_FILE`.
pub fn verify_file(path: &std::path::Path) -> anyhow::Result<VerifyReport> {
    let key = if let Ok(p) = std::env::var("DENALI_AUDIT_KEY_FILE") {
        let raw =
            std::fs::read(&p).map_err(|e| anyhow::anyhow!("DENALI_AUDIT_KEY_FILE {p}: {e}"))?;
        Some(String::from_utf8_lossy(&raw).trim_end().as_bytes().to_vec())
    } else {
        std::env::var("DENALI_AUDIT_KEY")
            .ok()
            .map(|k| k.into_bytes())
    };
    verify_with_key(path, key.as_deref())
}

pub fn verify_with_key(path: &std::path::Path, key: Option<&[u8]>) -> anyhow::Result<VerifyReport> {
    if !path.exists() {
        anyhow::bail!("{}: no such file", path.display());
    }
    let files = chain::chain_files(path);
    let c = chain::verify_files(&files, key)?;
    let (ok, message, bad_file, bad_line) = match c.bad {
        Some((file, line, msg)) => (
            false,
            format!("{file}:{line}: {msg}"),
            Some(file),
            Some(line),
        ),
        None => {
            let mut m = format!("chain intact: {} records", c.records);
            if let (Some(a), Some(b)) = (c.first_seq, c.last_seq) {
                m.push_str(&format!(", seq {a}..={b}"));
            }
            if c.first_seq.is_some_and(|s| s > 0) {
                m.push_str("; earlier records are in rotated-out files");
            }
            match c.alg.as_deref() {
                Some(chain::ALG_SHA) => m.push_str(
                    "; plain SHA-256 mode detects edits, deletions and reordering, but not a full rewrite by an attacker (configure audit.hmac_key)",
                ),
                Some(_) => m.push_str("; HMAC verified"),
                None => {}
            }
            m.push_str(
                "; compare last_seq/last_hash with an anchored head to detect tail truncation",
            );
            (true, m, None, None)
        }
    };
    Ok(VerifyReport {
        records: c.records,
        ok,
        first_bad_line: bad_line,
        message,
        first_bad_file: bad_file,
        files: c.files,
        alg: c.alg,
        first_seq: c.first_seq,
        last_seq: c.last_seq,
        last_hash: c.last_hash,
    })
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod bench;
#[cfg(test)]
mod report_tests;
#[cfg(test)]
mod sink_tests;
