//! Threat-intelligence feeds (`[[intel.feed]]`): IP lists such as Spamhaus DROP, the Tor exit
//! list, FireHOL level 1 or a cloud provider's published ranges, downloaded (or read from a file)
//! and refreshed in the background.
//!
//! A client IP on a feed is tagged with the feed's name: the tag is in the event, searchable
//! (`intel=tor`), usable in custom rules (`feeds = ["tor"]`), and a feed can block, challenge or
//! log by itself (`action`). The lookup is a binary search over merged ranges per feed, so it is
//! cheap on the request path. The last good copy of every downloaded feed is cached on disk and
//! loaded at startup, so a restart without network keeps the lists; a failed refresh keeps the
//! previous list.
//!
//! Formats are detected: a JSON document contributes every string that is an IP or CIDR anywhere
//! in it (the AWS, Google Cloud, Azure, Cloudflare and Fastly range files all work); anything else
//! is read line by line, the first IP or CIDR of each line, `#` and `;` starting comments (Spamhaus
//! DROP, FireHOL `.netset`, the Tor bulk exit list, plain lists).

use crate::core::{Action, now_ms};
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// `[intel]`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct IntelConfig {
    /// Where downloaded feeds are cached. Default: `intel/` in the state directory.
    pub cache_dir: Option<String>,
    #[serde(rename = "feed")]
    pub feeds: Vec<FeedConfig>,
}

/// `[[intel.feed]]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct FeedConfig {
    /// Tag on matching events and the name rules use (`feeds = ["tor"]`): letters, digits, - _ .
    pub name: String,
    /// Download from here (http or https)...
    pub url: Option<String>,
    /// ...or read this local file (re-read every refresh).
    pub path: Option<String>,
    /// Seconds between refreshes (at least 300).
    pub refresh_secs: u64,
    /// What the feed does by itself: unset = tag only; "log", "challenge" or "block".
    pub action: Option<Action>,
    /// Anomaly score added to requests from listed IPs (0 = none).
    pub score: u32,
    /// Ranges kept at most (protects memory from a broken download).
    pub max_entries: usize,
    /// Largest download, MiB.
    pub max_mb: u64,
    pub timeout_secs: u64,
    /// PEM file with extra CA certificates for the download.
    pub ca_file: Option<String>,
    pub enabled: bool,
}

impl Default for FeedConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            url: None,
            path: None,
            refresh_secs: 86_400,
            action: None,
            score: 0,
            max_entries: 2_000_000,
            max_mb: 64,
            timeout_secs: 60,
            ca_file: None,
            enabled: true,
        }
    }
}

impl IntelConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        let mut seen = std::collections::HashSet::new();
        for f in &self.feeds {
            if f.name.is_empty()
                || f.name.len() > 40
                || !f
                    .name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
            {
                anyhow::bail!("intel.feed {:?}: name: 1-40 letters, digits, - _ .", f.name);
            }
            if !seen.insert(f.name.to_ascii_lowercase()) {
                anyhow::bail!("intel.feed {:?} is defined twice", f.name);
            }
            match (&f.url, &f.path) {
                (Some(_), Some(_)) | (None, None) => {
                    anyhow::bail!("intel.feed {:?}: set url or path (one of them)", f.name)
                }
                (Some(u), None) if !(u.starts_with("https://") || u.starts_with("http://")) => {
                    anyhow::bail!("intel.feed {:?}: url must be http(s)", f.name)
                }
                _ => {}
            }
            if f.action == Some(Action::Allow) {
                anyhow::bail!(
                    "intel.feed {:?}: action is log, challenge or block (allow lists go in [access] allow)",
                    f.name
                );
            }
        }
        Ok(())
    }
}

/// One loaded feed: merged, sorted ranges.
#[derive(Clone, Debug, Default)]
pub struct FeedData {
    pub name: Arc<str>,
    pub action: Option<Action>,
    pub score: u32,
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl FeedData {
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        fn find<T: Ord + Copy>(r: &[(T, T)], x: T) -> bool {
            let i = r.partition_point(|(s, _)| *s <= x);
            i > 0 && r[i - 1].1 >= x
        }
        match ip.to_canonical() {
            IpAddr::V4(a) => find(&self.v4, u32::from(a)),
            IpAddr::V6(a) => find(&self.v6, u128::from(a)),
        }
    }
}

/// Every loaded feed; swapped as a whole on refresh.
#[derive(Clone, Debug, Default)]
pub struct IntelSet {
    pub feeds: Vec<FeedData>,
}

impl IntelSet {
    /// Names of the feeds listing `ip` (usually none).
    pub fn lookup(&self, ip: IpAddr) -> Vec<Arc<str>> {
        self.feeds
            .iter()
            .filter(|f| f.contains(ip))
            .map(|f| f.name.clone())
            .collect()
    }
    pub fn get(&self, name: &str) -> Option<&FeedData> {
        self.feeds
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
    }
}

fn merge<T: Ord + Copy + num_succ::Succ>(mut r: Vec<(T, T)>) -> Vec<(T, T)> {
    r.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(r.len());
    for (s, e) in r {
        match out.last_mut() {
            Some(last) if s <= last.1.succ_sat() => {
                if e > last.1 {
                    last.1 = e;
                }
            }
            _ => out.push((s, e)),
        }
    }
    out
}

mod num_succ {
    pub trait Succ {
        fn succ_sat(self) -> Self;
    }
    impl Succ for u32 {
        fn succ_sat(self) -> Self {
            self.saturating_add(1)
        }
    }
    impl Succ for u128 {
        fn succ_sat(self) -> Self {
            self.saturating_add(1)
        }
    }
}

/// An IP or CIDR as an inclusive range.
fn range(s: &str) -> Option<Result<(u32, u32), (u128, u128)>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<ipnet::IpNet>() {
        return Some(match n {
            ipnet::IpNet::V4(n) => Ok((u32::from(n.network()), u32::from(n.broadcast()))),
            ipnet::IpNet::V6(n) => Err((u128::from(n.network()), u128::from(n.broadcast()))),
        });
    }
    match s.parse::<IpAddr>().ok()?.to_canonical() {
        IpAddr::V4(a) => Some(Ok((u32::from(a), u32::from(a)))),
        IpAddr::V6(a) => Some(Err((u128::from(a), u128::from(a)))),
    }
}

/// IPv4 ranges, IPv6 ranges and how many entries were read.
pub type Parsed = (Vec<(u32, u32)>, Vec<(u128, u128)>, usize);

/// Parse a feed (JSON or lines). Returns the merged ranges and how many entries were read.
pub fn parse(text: &str, max: usize) -> anyhow::Result<Parsed> {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    let mut n = 0usize;
    let mut add = |s: &str| {
        if n >= max {
            return;
        }
        if let Some(r) = range(s) {
            n += 1;
            match r {
                Ok(x) => v4.push(x),
                Err(x) => v6.push(x),
            }
        }
    };
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if (t.starts_with('{') || t.starts_with('['))
        && let Ok(v) = serde_json::from_str::<Value>(t)
    {
        fn walk(v: &Value, add: &mut dyn FnMut(&str)) {
            match v {
                Value::String(s) => add(s),
                Value::Array(a) => a.iter().for_each(|x| walk(x, add)),
                Value::Object(m) => m.values().for_each(|x| walk(x, add)),
                _ => {}
            }
        }
        walk(&v, &mut add);
    } else {
        for line in t.lines() {
            let line = line.split(['#', ';']).next().unwrap_or("");
            if let Some(tok) = line.split_whitespace().next() {
                add(tok);
            }
        }
    }
    if n == 0 {
        anyhow::bail!("no IP addresses or CIDRs found");
    }
    Ok((merge(v4), merge(v6), n))
}

#[derive(Default)]
struct Status {
    entries: usize,
    ranges: usize,
    last_ok_ms: u64,
    last_try_ms: u64,
    last_error: Option<String>,
    from_cache: bool,
}

/// Loads, refreshes and serves the feeds.
pub struct Intel {
    pub set: ArcSwap<IntelSet>,
    status: Mutex<std::collections::HashMap<String, Status>>,
    cfg: ArcSwap<IntelConfig>,
    cache_dir: Mutex<Option<PathBuf>>,
    generation: AtomicU64,
    /// Requests that matched a feed since start.
    pub hits: AtomicU64,
}

impl Default for Intel {
    fn default() -> Self {
        Self {
            set: ArcSwap::from_pointee(IntelSet::default()),
            status: Mutex::new(Default::default()),
            cfg: ArcSwap::from_pointee(IntelConfig::default()),
            cache_dir: Mutex::new(None),
            generation: AtomicU64::new(0),
            hits: AtomicU64::new(0),
        }
    }
}

fn cache_file(dir: &std::path::Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.txt"))
}

impl Intel {
    /// Apply a configuration: load cached copies at once, then (re)start the refresh tasks.
    /// Call inside a tokio runtime for the downloads; without one only cache and files load.
    pub fn configure(self: &Arc<Self>, cfg: &IntelConfig, state_dir: Option<&std::path::Path>) {
        let gen_ = self.generation.fetch_add(1, Relaxed) + 1;
        let dir = cfg
            .cache_dir
            .as_ref()
            .map(PathBuf::from)
            .or_else(|| state_dir.map(|d| d.join("intel")));
        *self.cache_dir.lock() = dir.clone();
        self.cfg.store(Arc::new(cfg.clone()));
        // Keep loaded data of feeds that still exist; load the cache of new ones.
        let old = self.set.load_full();
        let mut feeds = Vec::new();
        for f in cfg.feeds.iter().filter(|f| f.enabled) {
            let mut d = old.get(&f.name).cloned().unwrap_or_else(|| FeedData {
                name: Arc::from(f.name.as_str()),
                ..Default::default()
            });
            d.action = f.action;
            d.score = f.score;
            if d.is_empty() {
                let src = match &f.path {
                    Some(p) => Some((PathBuf::from(p), false)),
                    None => dir.as_ref().map(|d| (cache_file(d, &f.name), true)),
                };
                if let Some((p, cached)) = src
                    && let Ok(text) = std::fs::read_to_string(&p)
                    && let Ok((v4, v6, n)) = parse(&text, f.max_entries)
                {
                    d.v4 = v4;
                    d.v6 = v6;
                    let mut st = self.status.lock();
                    let s = st.entry(f.name.clone()).or_default();
                    s.entries = n;
                    s.ranges = d.len();
                    s.from_cache = cached;
                    if !cached {
                        s.last_ok_ms = now_ms();
                    }
                }
            }
            feeds.push(d);
        }
        self.set.store(Arc::new(IntelSet { feeds }));
        self.status
            .lock()
            .retain(|k, _| cfg.feeds.iter().any(|f| &f.name == k));
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        for f in cfg.feeds.iter().filter(|f| f.enabled).cloned() {
            let me = Arc::downgrade(self);
            rt.spawn(async move {
                let every = Duration::from_secs(f.refresh_secs.max(300));
                loop {
                    let Some(intel) = me.upgrade() else { return };
                    if intel.generation.load(Relaxed) != gen_ {
                        return;
                    }
                    intel.refresh(&f).await;
                    drop(intel);
                    tokio::time::sleep(every).await;
                }
            });
        }
    }

    /// Fetch or read one feed now and swap it in. Keeps the old list on failure.
    pub async fn refresh(&self, f: &FeedConfig) {
        self.status
            .lock()
            .entry(f.name.clone())
            .or_default()
            .last_try_ms = now_ms();
        let text = match (&f.url, &f.path) {
            (Some(u), _) => download(u, f).await,
            (None, Some(p)) => tokio::fs::read_to_string(p)
                .await
                .map_err(|e| format!("reading {p}: {e}")),
            (None, None) => Err("no url or path".into()),
        };
        let parsed = text.and_then(|t| {
            parse(&t, f.max_entries)
                .map(|r| (r, t))
                .map_err(|e| e.to_string())
        });
        match parsed {
            Ok(((v4, v6, n), text)) => {
                if f.url.is_some()
                    && let Some(dir) = self.cache_dir.lock().clone()
                {
                    let _ = std::fs::create_dir_all(&dir);
                    let tmp = dir.join(format!(".{}.tmp", f.name));
                    if std::fs::write(&tmp, text.as_bytes()).is_ok() {
                        let _ = std::fs::rename(&tmp, cache_file(&dir, &f.name));
                    }
                }
                let mut set = (*self.set.load_full()).clone();
                if let Some(d) = set.feeds.iter_mut().find(|d| *d.name == *f.name) {
                    d.v4 = v4;
                    d.v6 = v6;
                    let ranges = d.len();
                    self.set.store(Arc::new(set));
                    let mut st = self.status.lock();
                    let s = st.entry(f.name.clone()).or_default();
                    s.entries = n;
                    s.ranges = ranges;
                    s.last_ok_ms = now_ms();
                    s.last_error = None;
                    s.from_cache = false;
                    tracing::info!(target: "denali::intel", feed = %f.name, entries = n, ranges, "threat feed loaded");
                }
            }
            Err(e) => {
                tracing::warn!(target: "denali::intel", feed = %f.name, error = %e, "threat feed refresh failed; keeping the previous list");
                self.status
                    .lock()
                    .entry(f.name.clone())
                    .or_default()
                    .last_error = Some(e);
            }
        }
    }

    /// Refresh every feed (or one) now.
    pub async fn refresh_now(&self, name: Option<&str>) -> Result<usize, String> {
        let cfg = self.cfg.load_full();
        let feeds: Vec<&FeedConfig> = cfg
            .feeds
            .iter()
            .filter(|f| f.enabled && name.is_none_or(|n| f.name.eq_ignore_ascii_case(n)))
            .collect();
        if feeds.is_empty() {
            return Err(match name {
                Some(n) => format!("no enabled feed named {n:?}"),
                None => "no feeds configured ([[intel.feed]])".into(),
            });
        }
        for f in &feeds {
            self.refresh(f).await;
        }
        Ok(feeds.len())
    }

    pub fn status(&self) -> Value {
        let cfg = self.cfg.load();
        let st = self.status.lock();
        let feeds: Vec<Value> = cfg
            .feeds
            .iter()
            .map(|f| {
                let s = st.get(&f.name);
                json!({
                    "name": f.name,
                    "source": f.url.as_deref().map(redact_url).or(f.path.clone()),
                    "enabled": f.enabled,
                    "action": f.action,
                    "score": f.score,
                    "refresh_secs": f.refresh_secs.max(300),
                    "entries": s.map_or(0, |s| s.entries),
                    "ranges": s.map_or(0, |s| s.ranges),
                    "last_ok_ms": s.and_then(|s| (s.last_ok_ms > 0).then_some(s.last_ok_ms)),
                    "last_try_ms": s.and_then(|s| (s.last_try_ms > 0).then_some(s.last_try_ms)),
                    "last_error": s.and_then(|s| s.last_error.clone()),
                    "from_cache": s.is_some_and(|s| s.from_cache),
                })
            })
            .collect();
        json!({ "feeds": feeds, "hits": self.hits.load(Relaxed), "cache_dir": self.cache_dir.lock().as_ref().map(|d| d.display().to_string()) })
    }
}

/// Host part only: feed URLs can carry API keys in the query.
fn redact_url(u: &str) -> String {
    match u.split_once("://") {
        Some((s, rest)) => {
            let path = rest.split('?').next().unwrap_or(rest);
            format!("{s}://{path}{}", if rest.contains('?') { "?…" } else { "" })
        }
        None => "…".into(),
    }
}

async fn download(url: &str, f: &FeedConfig) -> Result<String, String> {
    use http_body_util::{BodyExt, Empty, Limited};
    let tls = crate::audit::sink::client_tls(f.ca_file.as_deref()).map_err(|e| e.to_string())?;
    let mut http = hyper_util::client::legacy::connect::HttpConnector::new();
    http.enforce_http(false);
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config((*tls).clone())
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    let client: hyper_util::client::legacy::Client<_, Empty<bytes::Bytes>> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(https);
    let mut url = url.to_string();
    // Follow up to 5 redirects (GitHub raw files, CDNs).
    for _ in 0..6 {
        let req = http::Request::get(&url)
            .header("user-agent", concat!("denali/", env!("CARGO_PKG_VERSION")))
            .body(Empty::new())
            .map_err(|_| "invalid feed URL".to_string())?;
        let resp = tokio::time::timeout(
            Duration::from_secs(f.timeout_secs.max(5)),
            client.request(req),
        )
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|e| {
            format!(
                "connection failed: {}",
                if e.is_connect() { "connect" } else { "request" }
            )
        })?;
        let status = resp.status();
        if status.is_redirection() {
            let next = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or("redirect without Location")?;
            url = if next.starts_with("http") {
                next.to_string()
            } else {
                format!(
                    "{}{next}",
                    url.split('/').take(3).collect::<Vec<_>>().join("/")
                )
            };
            continue;
        }
        if !status.is_success() {
            return Err(format!("HTTP {}", status.as_u16()));
        }
        let limit = (f.max_mb.max(1) * 1024 * 1024) as usize;
        let body = Limited::new(resp.into_body(), limit)
            .collect()
            .await
            .map_err(|_| format!("larger than max_mb ({} MiB) or cut off", f.max_mb))?
            .to_bytes();
        return String::from_utf8(body.to_vec()).map_err(|_| "not UTF-8 text".into());
    }
    Err("too many redirects".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lines_and_json_and_merges() {
        let drop = "; Spamhaus DROP\n1.10.16.0/20 ; SBL256894\n2.56.192.0/22 ; SBL459831\n# comment\n\n1.10.16.0/24\n";
        let (v4, v6, n) = parse(drop, 1000).unwrap();
        assert_eq!(n, 3);
        assert_eq!(v4.len(), 2, "the /24 inside the /20 merges");
        assert!(v6.is_empty());
        let aws = r#"{"syncToken":"1","prefixes":[{"ip_prefix":"3.5.140.0/22","region":"ap-northeast-2"}],"ipv6_prefixes":[{"ipv6_prefix":"2600:1f14::/35"}]}"#;
        let (v4, v6, n) = parse(aws, 1000).unwrap();
        assert_eq!((v4.len(), v6.len(), n), (1, 1, 2));
        let tor = "185.220.101.1\n185.220.101.2\n185.220.101.3\n";
        let (v4, _, _) = parse(tor, 1000).unwrap();
        assert_eq!(
            v4,
            vec![(
                u32::from(std::net::Ipv4Addr::new(185, 220, 101, 1)),
                u32::from(std::net::Ipv4Addr::new(185, 220, 101, 3))
            )],
            "adjacent addresses merge"
        );
        assert!(parse("<html>not a list</html>", 10).is_err());
        assert_eq!(
            parse("1.1.1.1\n2.2.2.2\n3.3.3.3\n", 2).unwrap().2,
            2,
            "max_entries"
        );
    }

    #[test]
    fn lookup_hits_ranges_and_mapped_v6() {
        let (v4, v6, _) = parse("10.0.0.0/8\n2001:db8::/32\n192.0.2.7\n", 100).unwrap();
        let set = IntelSet {
            feeds: vec![
                FeedData {
                    name: "x".into(),
                    v4,
                    v6,
                    ..Default::default()
                },
                FeedData {
                    name: "empty".into(),
                    ..Default::default()
                },
            ],
        };
        let hit = |s: &str| !set.lookup(s.parse().unwrap()).is_empty();
        assert!(hit("10.255.255.255"));
        assert!(hit("::ffff:10.1.2.3"), "IPv4-mapped IPv6");
        assert!(hit("2001:db8::1"));
        assert!(hit("192.0.2.7"));
        assert!(!hit("192.0.2.8"));
        assert!(!hit("11.0.0.0"));
        assert!(!hit("2001:db9::1"));
    }

    #[test]
    fn config_is_checked() {
        let c = |f: FeedConfig| {
            IntelConfig {
                feeds: vec![f],
                ..Default::default()
            }
            .validate()
            .map_err(|e| e.to_string())
        };
        assert!(
            c(FeedConfig {
                name: "tor".into(),
                url: Some("https://x/y".into()),
                ..Default::default()
            })
            .is_ok()
        );
        assert!(
            c(FeedConfig {
                name: "tor".into(),
                ..Default::default()
            })
            .unwrap_err()
            .contains("url or path")
        );
        assert!(
            c(FeedConfig {
                name: "bad name".into(),
                path: Some("/x".into()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            c(FeedConfig {
                name: "t".into(),
                path: Some("/x".into()),
                action: Some(Action::Allow),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn file_feed_loads_refreshes_and_keeps_old_list_on_error() {
        let dir = std::env::temp_dir().join(format!(
            "denali-intel-{}-{}",
            std::process::id(),
            crate::core::new_event_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("list.txt");
        std::fs::write(&file, "203.0.113.0/24\n").unwrap();
        let intel = Arc::new(Intel::default());
        let cfg = IntelConfig {
            cache_dir: Some(dir.join("cache").to_string_lossy().into()),
            feeds: vec![FeedConfig {
                name: "lab".into(),
                path: Some(file.to_string_lossy().into()),
                action: Some(Action::Block),
                ..Default::default()
            }],
        };
        intel.configure(&cfg, None);
        assert_eq!(
            intel
                .set
                .load()
                .lookup("203.0.113.9".parse().unwrap())
                .len(),
            1,
            "loaded at once"
        );
        std::fs::write(&file, "198.51.100.0/24\n").unwrap();
        intel.refresh_now(Some("lab")).await.unwrap();
        let s = intel.set.load();
        assert!(s.lookup("203.0.113.9".parse().unwrap()).is_empty());
        assert_eq!(s.lookup("198.51.100.1".parse().unwrap())[0].as_ref(), "lab");
        assert_eq!(s.get("lab").unwrap().action, Some(Action::Block));
        std::fs::write(&file, "garbage\n").unwrap();
        intel.refresh_now(None).await.unwrap();
        assert_eq!(
            intel
                .set
                .load()
                .lookup("198.51.100.1".parse().unwrap())
                .len(),
            1,
            "kept on a bad refresh"
        );
        let st = intel.status();
        assert!(
            st["feeds"][0]["last_error"]
                .as_str()
                .unwrap()
                .contains("no IP")
        );
        assert!(intel.refresh_now(Some("nope")).await.is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
    /// Serves `/list` (after a redirect from `/old`) and a 500 on `/broken`.
    async fn server() -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = l.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        |req: hyper::Request<hyper::body::Incoming>| async move {
                            let mut r = hyper::Response::new(http_body_util::Full::new(
                                bytes::Bytes::from_static(b""),
                            ));
                            match req.uri().path() {
                                "/old" => {
                                    *r.status_mut() = http::StatusCode::FOUND;
                                    r.headers_mut().insert("location", "/list".parse().unwrap());
                                }
                                "/list" => {
                                    *r.body_mut() = http_body_util::Full::new(
                                        bytes::Bytes::from_static(b"192.0.2.0/24\n"),
                                    )
                                }
                                _ => *r.status_mut() = http::StatusCode::INTERNAL_SERVER_ERROR,
                            }
                            Ok::<_, std::convert::Infallible>(r)
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(sock), svc)
                        .await;
                });
            }
        });
        base
    }

    #[tokio::test]
    async fn downloads_follow_redirects_cache_and_survive_errors() {
        let base = server().await;
        let dir = std::env::temp_dir().join(format!(
            "denali-intel-dl-{}-{}",
            std::process::id(),
            crate::core::new_event_id()
        ));
        let feed = |name: &str, path: &str| FeedConfig {
            name: name.into(),
            url: Some(format!("{base}{path}")),
            ..Default::default()
        };
        let intel = Arc::new(Intel::default());
        intel.configure(
            &IntelConfig {
                cache_dir: Some(dir.to_string_lossy().into()),
                feeds: vec![feed("ok", "/old"), feed("bad", "/broken")],
            },
            None,
        );
        intel.refresh_now(None).await.unwrap();
        let s = intel.set.load();
        assert_eq!(s.lookup("192.0.2.9".parse().unwrap())[0].as_ref(), "ok");
        assert!(dir.join("ok.txt").exists(), "cached");
        let st = intel.status();
        assert_eq!(st["feeds"][1]["last_error"], "HTTP 500");
        // A new process loads the cache without the network.
        let again = Arc::new(Intel::default());
        let cfg = IntelConfig {
            cache_dir: Some(dir.to_string_lossy().into()),
            feeds: vec![FeedConfig {
                name: "ok".into(),
                url: Some("http://127.0.0.1:1/x".into()),
                ..Default::default()
            }],
        };
        again.configure(&cfg, None);
        assert_eq!(
            again.set.load().lookup("192.0.2.9".parse().unwrap()).len(),
            1
        );
        assert_eq!(again.status()["feeds"][0]["from_cache"], true);
        let _ = std::fs::remove_dir_all(dir);
    }
}
