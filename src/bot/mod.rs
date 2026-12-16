//! Bot and AI-agent defense: rate limits, AI crawler policy, JA4 fingerprint checks,
//! proof-of-work challenge, trap paths and scanner behaviour.
//!
//! Order inside `check`: trap path -> scanner flag (set by `observe`) -> rate limits ->
//! attack-tool UA -> AI crawler policy -> service clients -> automation heuristics -> challenge
//! decision. Service clients (`[[bot.service_clients]]`, see [`service`]) skip the heuristics and,
//! when matched by network, the challenge; every earlier step still applies to them.
//! Every step is lock-light: one DashMap shard lock per request for the per-client state,
//! an `ArcSwap` load for the compiled config, one Aho-Corasick pass over the User-Agent.

pub mod agents;
pub mod challenge;
pub mod glob;
pub mod heuristics;
pub mod ja4;
pub mod ja4db;
pub mod service;
pub mod softban;
pub mod state;
pub mod webbotauth;

use crate::core::{Action, Category, Finding, Location, ReqView, truncate};
use agents::UaMatcher;
use arc_swap::ArcSwap;
use bytes::Bytes;
use challenge::{COOKIE_NAME, PageAssets, Signer, VERIFY_PATH};
use dashmap::DashMap;
use glob::{GlobSet, is_safe_redirect, normalize_path, query_param};
use serde::{Deserialize, Serialize};
pub use service::{ServiceClient, ServiceMatch};
pub use state::OverflowPolicy;
use state::{Bucket, IpTable, Limits, client_key, path_hash};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering, Ordering::Relaxed};

/// A stricter rate limit for paths matching `path` (glob, case-insensitive).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PathLimit {
    pub path: String,
    pub rps: f64,
    pub burst: f64,
    /// Only these methods count (empty = all).
    pub methods: Vec<String>,
    /// Who the limit applies to: `"ip"` (the client address, default), `"header:<name>"` (e.g.
    /// `header:x-api-key`), `"cookie:<name>"` (a session cookie), `"jwt_sub"` (the `sub` claim of a
    /// `Bearer` JWT, read without verifying it) or `"ja4"` (the TLS fingerprint). Keys other than
    /// the IP keep people behind one NAT or office address from sharing a limit; a request without
    /// the key falls back to its IP, and the per-client `rate_rps` limit still applies to every IP.
    pub key: String,
    /// With a key other than `ip`: one client address gets at most this many times the limit,
    /// across every identity it presents. Identities come from the client (a header, a cookie, an
    /// unverified JWT), so without it a client could send a new one each time. 0 = no ceiling.
    pub ip_ceiling: f64,
}

impl Default for PathLimit {
    fn default() -> Self {
        Self {
            path: String::new(),
            rps: 0.2,
            burst: 10.0,
            methods: Vec::new(),
            key: "ip".into(),
            ip_ceiling: 10.0,
        }
    }
}

/// What a path limit counts per: see [`PathLimit::key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LimitKey {
    Ip,
    Header(String),
    Cookie(String),
    JwtSub,
    Ja4,
}

impl LimitKey {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (kind, arg) = s.split_once(':').map_or((s, ""), |(a, b)| (a, b.trim()));
        match (kind.to_ascii_lowercase().as_str(), arg) {
            ("" | "ip", "") => Ok(LimitKey::Ip),
            ("header", n) if !n.is_empty() => Ok(LimitKey::Header(n.to_ascii_lowercase())),
            ("cookie", n) if !n.is_empty() => Ok(LimitKey::Cookie(n.to_string())),
            ("jwt_sub", "") => Ok(LimitKey::JwtSub),
            ("ja4", "") => Ok(LimitKey::Ja4),
            _ => Err(format!(
                "{s:?}: key is ip, header:<name>, cookie:<name>, jwt_sub or ja4"
            )),
        }
    }

    /// The identity of a request under this key (None = absent: the IP limit applies).
    pub(crate) fn identity(&self, req: &ReqView) -> Option<String> {
        let v = match self {
            LimitKey::Ip => return None,
            LimitKey::Header(n) => req.header(n)?.trim().to_string(),
            LimitKey::Cookie(n) => req
                .headers
                .get_all(http::header::COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|c| c.split(';'))
                .find_map(|kv| {
                    kv.trim()
                        .split_once('=')
                        .filter(|(k, _)| k.trim() == n)
                        .map(|(_, v)| v.trim().to_string())
                })?,
            LimitKey::JwtSub => {
                let auth = req.header("authorization")?;
                let tok = auth
                    .strip_prefix("Bearer ")
                    .or_else(|| auth.strip_prefix("bearer "))?;
                let payload = tok.split('.').nth(1)?;
                use base64::Engine as _;
                let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(payload.trim_end_matches('='))
                    .ok()?;
                let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
                match &v["sub"] {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Number(n) => n.to_string(),
                    _ => return None,
                }
            }
            LimitKey::Ja4 => req.ja4()?.to_string(),
        };
        (!v.is_empty() && v.len() <= 4096).then_some(v)
    }

    pub fn label(&self) -> String {
        match self {
            LimitKey::Ip => "ip".into(),
            LimitKey::Header(n) => format!("header {n}"),
            LimitKey::Cookie(n) => format!("cookie {n}"),
            LimitKey::JwtSub => "JWT sub".into(),
            LimitKey::Ja4 => "JA4".into(),
        }
    }
}

/// Buckets of identity-keyed path limits: (limit index, hashed identity) -> bucket and last use.
/// Bounded: when full, idle entries go; if still full, the request falls back to its IP.
struct IdBuckets {
    map: DashMap<(usize, u64), (Bucket, u64)>,
    seed: u64,
    /// Entries in `map` (`DashMap::len` would lock every shard on each request).
    count: std::sync::atomic::AtomicUsize,
    /// Last sweep of idle entries: at most one per `ID_SWEEP_MS`, never one per request.
    swept_ms: AtomicU64,
}

const ID_SWEEP_MS: u64 = 5_000;

const ID_BUCKETS_MAX: usize = 200_000;

impl IdBuckets {
    /// Identities are kept hashed with a per-process seed (no API keys or sessions in memory).
    fn hash(&self, id: &str) -> u64 {
        use std::hash::Hasher;
        let mut x = std::collections::hash_map::DefaultHasher::new();
        x.write_u64(self.seed);
        x.write(id.as_bytes());
        x.finish()
    }

    /// Take a token for `id` under limit `i`; None when the table is full (use the IP limit).
    fn take(
        &self,
        i: usize,
        id: &str,
        now_ms: u64,
        rps: f64,
        burst: f64,
        generation: u64,
    ) -> Option<(bool, u64)> {
        let key = (i, self.hash(id) ^ generation.rotate_left(32));
        if let Some(mut e) = self.map.get_mut(&key) {
            e.1 = now_ms;
            let ok = e.0.take(now_ms, rps, burst);
            return Some((ok, e.0.retry_after_secs(rps)));
        }
        if self.count.load(Relaxed) >= ID_BUCKETS_MAX {
            // Full: sweep idle identities, at most once per ID_SWEEP_MS (a table full of live
            // ones would otherwise be scanned on every request).
            let last = self.swept_ms.load(Relaxed);
            if now_ms.saturating_sub(last) >= ID_SWEEP_MS
                && self
                    .swept_ms
                    .compare_exchange(last, now_ms, Relaxed, Relaxed)
                    .is_ok()
            {
                self.map
                    .retain(|_, (_, last)| now_ms.saturating_sub(*last) < 600_000);
                self.count.store(self.map.len(), Relaxed);
            }
            if self.count.load(Relaxed) >= ID_BUCKETS_MAX {
                return None;
            }
        }
        let mut e = match self.map.entry(key) {
            dashmap::Entry::Occupied(o) => o.into_ref(),
            dashmap::Entry::Vacant(v) => {
                self.count.fetch_add(1, Relaxed);
                v.insert(Default::default())
            }
        };
        e.1 = now_ms;
        let ok = e.0.take(now_ms, rps, burst);
        Some((ok, e.0.retry_after_secs(rps)))
    }
}

/// Built-in limits on credential endpoints. Only `POST` counts: that is where credentials are
/// submitted, while page loads, token-refresh `GET`s and CORS preflights from services calling an
/// auth API many times a second are not brute force.
fn default_path_limits() -> Vec<PathLimit> {
    [
        "/login*",
        "/signin*",
        "/api/auth*",
        "/api/login*",
        "/wp-login.php*",
        "/xmlrpc.php*",
    ]
    .into_iter()
    .map(|p| PathLimit {
        path: p.into(),
        methods: vec!["POST".into()],
        ..Default::default()
    })
    .collect()
}

/// Paths only scanners ask for. A hit bans the client.
pub const DEFAULT_TRAP_PATHS: &[&str] = &[
    "/.env",
    "/.env.*",
    "/*/.env",
    "/.git/*",
    "/.git",
    "/.svn/*",
    "/.hg/*",
    "/.aws/*",
    "/.ssh/*",
    "/.docker/config.json",
    "/.npmrc",
    "/.bash_history",
    "/.htpasswd",
    "/.DS_Store",
    "/*/.DS_Store",
    "/.vscode/sftp.json",
    "/sftp-config.json",
    "/wp-config.php.*",
    "/wp-config.php~",
    "/wp-config.bak",
    "/config.php.bak",
    "/phpmyadmin*",
    "/pma/*",
    "/myadmin/*",
    "/vendor/phpunit/*",
    "/*/vendor/phpunit/*",
    "/actuator/env",
    "/actuator/heapdump",
    "/actuator/gateway/*",
    "/server-status",
    "/server-info",
    "/cgi-bin/luci*",
    "/boaform/*",
    "/HNAP1*",
    "/GponForm/*",
    "/_ignition/execute-solution",
    "/containers/json",
    "/backup.sql",
    "/dump.sql",
    "/db.sql",
    "/database.sql",
    "/id_rsa",
    "/id_dsa",
    "/terraform.tfstate",
    "/.terraform/*",
];

/// What to do with a request that must be challenged but cannot run the JavaScript challenge
/// (non-GET, or an `Accept` without `text/html`, e.g. `curl -H 'Accept: */*'` or a JSON client).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoJsPolicy {
    /// 403 with a short plain explanation. Exempt paths (`exempt_paths`) still pass.
    #[default]
    Block,
    /// Let it through unchallenged (the behaviour of Denali 0.1).
    Allow,
}

/// `[bot]` section.
///
/// # CGNAT-safe defaults (changed in 0.2)
///
/// One IPv4 address is often shared by hundreds of people: mobile carriers (CGNAT,
/// `100.64.0.0/10`), offices, schools, hotel Wi-Fi. Everything that bans by address therefore
/// punishes every user behind that address, so the defaults are chosen to make a wrong ban rare
/// and short:
///
/// * Scanner behaviour counts only `404` and `403` (`scanner_statuses`) on distinct paths that are
///   not static assets (`.js`, `.css`, images, fonts, source maps). `401` is left out because
///   expired session tokens on an SPA produce bursts of 401s on many API paths from honest users;
///   missing hashed bundles after a deploy produce bursts of asset 404s.
/// * Ban durations are short: trap paths 600 s (was 3600), scanner behaviour 600 s (was 3600),
///   rate-limit repeat offenders 300 s (was 600). A real scanner comes back and is banned again;
///   a wrongly banned carrier address recovers within minutes.
/// * `trusted_networks` (CIDRs) are never banned automatically, only rate limited and blocked per
///   request. Put your office, VPN egress, monitoring and known CGNAT ranges here.
/// * `auto_ban = false` turns every automatic ban off (trap/scanner hits still block the
///   request itself). Console and API bans are unaffected.
///
/// # Challenge secret and clusters
///
/// Pass cookies and challenge tokens are HMACs under `challenge_secret`. When it is empty, a random
/// 32-byte secret is generated once and kept in `<state_dir>/denali-challenge.key` (mode 0600), so
/// a restart does not log every visitor out of their pass. **Several instances behind one load
/// balancer must share one secret**: set the same `challenge_secret` on each (or copy the key file),
/// otherwise a pass minted by one node is rejected by the next. Single-use token tracking is per
/// node; with N nodes a solved token can be redeemed at most once per node within its TTL.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BotConfig {
    pub enabled: bool,
    /// Upper bound on tracked clients (memory bound under spoofed-source floods). Split over 64
    /// shards, so the effective cap is rounded down to a multiple of 64.
    pub max_tracked_ips: usize,
    /// IPv6 clients are tracked and banned per prefix of this length (one /64 is usually one subscriber).
    pub ipv6_prefix: u8,
    /// When the client table is full of active clients: `shared` (fail closed: unknown clients share
    /// one strict bucket, `overflow_rps`/`overflow_burst`) or `evict` (fail open: drop the least
    /// recently seen of a sample, losing its history).
    pub overflow: OverflowPolicy,
    pub overflow_rps: f64,
    pub overflow_burst: f64,
    /// Upper bound on the ban list; the bans that expire first are dropped beyond it.
    pub max_bans: usize,
    /// Where bans and the generated challenge secret are kept. Empty = the audit log's directory
    /// (no persistence when the audit log is off).
    pub state_dir: String,
    /// Master switch for automatic bans (traps, scanner behaviour, rate-limit repeat offenders).
    pub auto_ban: bool,
    /// CIDRs never banned automatically (still rate limited and blocked per request).
    pub trusted_networks: Vec<String>,
    /// Known machine-to-machine callers (`[[bot.service_clients]]`): still checked for attacks,
    /// rate limited and subject to custom rules, but not scored by the automation heuristics
    /// (and, when matched by network, never challenged). Reported as "internal service".
    /// See [`service`].
    pub service_clients: Vec<ServiceClient>,

    // Rate limiting.
    pub rate_limit_enabled: bool,
    pub rate_rps: f64,
    pub rate_burst: f64,
    pub path_limits: Vec<PathLimit>,
    /// CIDRs exempt from `path_limits` (the per-client `rate_rps` limit still applies): service
    /// networks whose backends call login or token endpoints many times a second from one address.
    pub path_limit_exempt_networks: Vec<String>,
    /// Count GET/HEAD requests for static files (scripts, styles, images, fonts, maps) against the
    /// per-client rate limit. Off by default: a single-page app loads dozens of hashed chunks at
    /// once, which is a page view, not abuse. They then go to their own bucket instead, of
    /// `asset_rate_multiplier` times the per-client limit.
    pub rate_limit_assets: bool,
    /// Size of the static-file bucket as a multiple of `rate_rps` / `rate_burst` (default 5). A
    /// flood of `GET /x-1.js, /x-2.js, ...` from one address is still limited. 0 = no limit for
    /// static files.
    pub asset_rate_multiplier: f64,
    /// What an automatic ban covers: `"ip"` (the address), `"ip_ua"` (the address and the user
    /// agent) or `"ip_ja4"` (the address and the TLS fingerprint, else the user agent). The narrow
    /// scopes keep the other users behind a carrier NAT or office proxy in. See [`softban`].
    pub ban_scope: softban::BanScope,
    /// Ban a client that trips this many different attack rules (SQL injection, XSS, command
    /// injection, traversal, SSRF, ...) within `attack_window_secs`: an automated tool or an AI
    /// agent rewriting its payload until one passes. 0 = never.
    pub attack_ban_after: u32,
    pub attack_window_secs: u64,
    pub attack_ban_secs: u64,
    /// Ban after this many consecutive rate-limited requests (0 = never).
    pub rate_ban_after: u32,
    pub rate_ban_secs: u64,

    // AI crawlers.
    pub ai_default_action: Action,
    /// Per-crawler override, by name from the built-in table (case-insensitive), e.g. `GPTBot = "block"`.
    pub ai_crawlers: HashMap<String, Action>,
    /// Extra UA tokens to treat as AI crawlers.
    pub ai_extra_agents: Vec<String>,
    /// Web Bot Auth: verify `Signature` / `Signature-Input` / `Signature-Agent` (RFC 9421,
    /// draft-ietf-webbotauth-httpsig-protocol) for the agents listed in `verified_agents`.
    pub web_bot_auth: bool,
    /// Signature-Agent URL (e.g. `"https://chatgpt.com"`) -> action, applied only when the request
    /// signature verifies against that URL's key directory. Only these directories are fetched.
    pub verified_agents: HashMap<String, Action>,

    // Automation heuristics.
    pub heuristics_enabled: bool,
    /// Challenge when the suspicion score reaches this (0 = never).
    pub challenge_threshold: u32,
    /// Block when the suspicion score reaches this (0 = never).
    pub block_threshold: u32,
    /// UA substrings exempt from heuristics (monitoring, own clients).
    pub allow_agents: Vec<String>,
    /// Extra JA4 fingerprints (full JA4 or the 12-char cipher hash) of non-browser TLS clients -> label.
    pub ja4_tools: HashMap<String, String>,
    /// Extra JA4 table in the FoxIO `ja4plus-mapping.csv` format (header row naming an `ja4`
    /// column plus `Application`/`Library`/`Device`), merged over the built-in table.
    pub ja4_db: String,
    /// Self-declared attack tools (sqlmap, nikto, nuclei, ...) get a critical finding.
    pub block_scanner_agents: bool,

    // Proof-of-work challenge.
    pub challenge_enabled: bool,
    /// Leading zero bits for an ordinary challenge.
    ///
    /// Defaults come from measurements on 2026-12-07 (lab VM, real challenge page under its CSP,
    /// Playwright 1.57 headless browsers, CPU limited with `podman --cpus`, solutions re-checked
    /// server side; n = 20/20/12/8 challenges at 16/18/20/22 bits). Mean / p95 solve time,
    /// page load included:
    ///
    /// | bits | Chromium 143, 4 cores | Chromium, 1 core | Firefox 144, 4 cores | Firefox, 1 core |
    /// |------|-----------------------|------------------|----------------------|-----------------|
    /// | 16   | 69 / 96 ms            | 110 / 258 ms     | 73 / 112 ms          | 194 / 407 ms    |
    /// | 18   | 189 / 370 ms          | 273 / 616 ms     | 92 / 170 ms          | 258 / 629 ms    |
    /// | 20   | 433 / 990 ms          | 687 / 1426 ms    | 251 / 704 ms         | 1265 / 3230 ms  |
    /// | 22   | 1151 / 2864 ms        | 2344 / 5710 ms   | 640 / 1109 ms        | 3709 / 7290 ms  |
    ///
    /// The previous single-threaded WebCrypto loop needed 0.7-0.9 s at 16 bits, 5.3 s at 18 and
    /// 12 s at 20 bits on 4-core Chromium (0.05-0.1 M hashes/s). A native solver does about 9 M
    /// hashes/s per core (Rust) or 1.1 M (Python), so the challenge prices scripted solving at
    /// 0.1-1 s of CPU per pass at these levels; its job is cost and attribution, not a wall.
    ///
    /// Rule: the default is the highest level with a 4-core Chromium mean <= 1 s and p95 <= 2.5 s
    /// (20 bits); the maximum is the highest measured level with a mean <= 4 s (22 bits).
    pub challenge_difficulty: u8,
    /// Raise the difficulty by 2 bits under attack (`challenge_all`) and by 2 more for clients
    /// whose suspicion is high, up to `challenge_difficulty_max`.
    pub adaptive_difficulty: bool,
    pub challenge_difficulty_max: u8,
    /// HMAC secret for tokens and pass cookies; empty = generated once and kept in `state_dir`.
    /// Every instance of a cluster needs the same value.
    pub challenge_secret: String,
    pub challenge_ttl_secs: u64,
    pub pass_ttl_secs: u64,
    pub pass_ipv4_prefix: u8,
    pub pass_ipv6_prefix: u8,
    /// Also bind the pass cookie to the client's JA4 TLS fingerprint (when Denali terminates TLS).
    pub pass_bind_ja4: bool,
    /// Refuse a solved challenge when the page reports a browser driven by automation
    /// (`navigator.webdriver`, a headless browser): Playwright, Selenium, Puppeteer and the AI
    /// agents built on them. Off for sites whose own test suites run through Denali.
    pub challenge_refuse_automation: bool,
    /// "Under attack" mode: challenge every challengeable request without a pass.
    pub challenge_all: bool,
    /// When `challenge_all` was switched on from the console for a limited time: it ends at this
    /// time (Unix ms; 0 = until switched off). Set from the console overrides, not the file.
    #[serde(skip)]
    pub challenge_all_until_ms: u64,
    /// Under attack, requests that cannot run the challenge (non-GET, no `text/html` in Accept).
    pub non_browser_under_attack: NoJsPolicy,
    /// AI crawlers whose policy is `challenge`, on requests that cannot run the challenge.
    pub challenge_non_html: NoJsPolicy,
    pub challenge_paths: Vec<String>,
    /// Never challenged (score/log only).
    pub exempt_paths: Vec<String>,
    /// Also challenge requests that cannot run JS (non-GET, no text/html in Accept). Off by default.
    pub challenge_any_request: bool,
    pub verify_rps: f64,
    pub verify_burst: f64,

    // Trap paths.
    pub trap_enabled: bool,
    pub trap_paths_add: Vec<String>,
    pub trap_paths_remove: Vec<String>,
    pub trap_ban_secs: u64,

    // Scanner behaviour.
    pub scanner_enabled: bool,
    pub scanner_window_secs: u64,
    pub scanner_min_errors: u32,
    pub scanner_min_paths: u32,
    pub scanner_ban_secs: u64,
    /// Response statuses that count as scanner errors (401 deliberately excluded, see above).
    pub scanner_statuses: Vec<u16>,
}

impl BotConfig {
    /// Under-attack mode is on now (switched on, and its time limit, if any, not reached).
    pub fn under_attack(&self) -> bool {
        self.challenge_all
            && (self.challenge_all_until_ms == 0
                || crate::core::now_ms() < self.challenge_all_until_ms)
    }
}

impl Default for BotConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_tracked_ips: 100_000,
            ipv6_prefix: 64,
            overflow: OverflowPolicy::Shared,
            overflow_rps: 100.0,
            overflow_burst: 200.0,
            max_bans: 200_000,
            state_dir: String::new(),
            auto_ban: true,
            trusted_networks: Vec::new(),
            service_clients: Vec::new(),
            rate_limit_enabled: true,
            rate_rps: 50.0,
            rate_burst: 200.0,
            path_limits: default_path_limits(),
            path_limit_exempt_networks: Vec::new(),
            rate_limit_assets: false,
            asset_rate_multiplier: 5.0,
            ban_scope: softban::BanScope::Ip,
            attack_ban_after: 5,
            attack_window_secs: 120,
            attack_ban_secs: 3600,
            rate_ban_after: 300,
            rate_ban_secs: 300,
            ai_default_action: Action::Log,
            ai_crawlers: HashMap::new(),
            ai_extra_agents: Vec::new(),
            web_bot_auth: true,
            verified_agents: HashMap::new(),
            heuristics_enabled: true,
            challenge_threshold: 6,
            block_threshold: 0,
            allow_agents: Vec::new(),
            ja4_tools: HashMap::new(),
            ja4_db: String::new(),
            block_scanner_agents: true,
            challenge_enabled: true,
            challenge_difficulty: 20,
            adaptive_difficulty: true,
            challenge_difficulty_max: 22,
            challenge_secret: String::new(),
            challenge_ttl_secs: 300,
            pass_ttl_secs: 86_400,
            pass_ipv4_prefix: 24,
            pass_ipv6_prefix: 64,
            pass_bind_ja4: false,
            challenge_refuse_automation: true,
            challenge_all: false,
            challenge_all_until_ms: 0,
            non_browser_under_attack: NoJsPolicy::Block,
            challenge_non_html: NoJsPolicy::Block,
            challenge_paths: Vec::new(),
            exempt_paths: vec![
                "/api/*".into(),
                "/.well-known/*".into(),
                "/robots.txt".into(),
                "/favicon.ico".into(),
                "/sitemap*.xml".into(),
            ],
            challenge_any_request: false,
            verify_rps: 0.5,
            verify_burst: 10.0,
            trap_enabled: true,
            trap_paths_add: Vec::new(),
            trap_paths_remove: Vec::new(),
            trap_ban_secs: 600,
            scanner_enabled: true,
            scanner_window_secs: 60,
            scanner_min_errors: 25,
            scanner_min_paths: 15,
            scanner_ban_secs: 600,
            scanner_statuses: vec![403, 404],
        }
    }
}

/// Result of a bot check. `action` forces an outcome regardless of the anomaly score
/// (e.g. Challenge for an unverified client, Block for a trap hit). `ban_secs` asks the caller to ban the IP.
#[derive(Debug, Default)]
pub struct BotVerdict {
    pub findings: Vec<Finding>,
    pub action: Option<Action>,
    pub ban_secs: Option<u64>,
    /// Response status to use instead of the default block page status (429 for rate limits).
    pub status: Option<u16>,
    /// Seconds for a `Retry-After` header (set together with status 429).
    pub retry_after_secs: Option<u64>,
    /// Explanation for the client when the block needs one (a non-browser request under attack
    /// mode). The proxy shows it on the block page; see [`no_js_response`].
    pub message: Option<&'static str>,
    /// The request comes from a configured service client (`[[bot.service_clients]]`).
    pub service: Option<ServiceMatch>,
}

/// Shown to clients that cannot run the challenge while it is required.
pub const NO_JS_MESSAGE: &str = "This site is temporarily accepting only web browsers that can run a short JavaScript check. Automated clients and API calls outside the published API paths are refused while this protection is on. If you operate an integration, ask the site owner for an exempt path or allow-listed network.";

/// A 403 page for a request blocked with [`BotVerdict::message`] (plain text, no-store).
pub fn no_js_response(event_id: &str, message: &str) -> http::Response<Bytes> {
    let mut r = simple(
        403,
        "text/plain; charset=utf-8",
        format!("403 Forbidden\n\n{message}\n\nReference: {event_id}\n"),
    );
    if let Ok(v) = http::HeaderValue::from_str(event_id) {
        r.headers_mut().insert("x-denali-event", v);
    }
    r
}

struct CompiledLimit {
    glob: GlobSet,
    label: String,
    rps: f64,
    burst: f64,
    methods: Vec<http::Method>,
    key: LimitKey,
    ip_ceiling: f64,
}

/// Config plus everything derived from it; swapped atomically on reload.
struct Compiled {
    cfg: BotConfig,
    generation: u64,
    ua: UaMatcher,
    ai_actions: HashMap<String, Action>,
    limits: Vec<CompiledLimit>,
    traps: GlobSet,
    challenge_paths: GlobSet,
    exempt_paths: GlobSet,
    allow_agents: Option<aho_corasick::AhoCorasick>,
    signer: Signer,
    trusted: Vec<ipnet::IpNet>,
    path_exempt: Vec<ipnet::IpNet>,
    table: Limits,
    ja4: ja4db::Ja4Db,
    /// Normalized Signature-Agent URL -> action.
    agents: HashMap<String, Action>,
    services: Vec<service::CompiledService>,
}

fn refill_ms(rps: f64, burst: f64) -> u64 {
    if rps <= 0.0 {
        return state::IDLE_MS;
    }
    ((burst.max(1.0) / rps) * 1000.0)
        .ceil()
        .min(state::IDLE_MS as f64) as u64
}

impl Compiled {
    fn new(cfg: &BotConfig, generation: u64, secret: &[u8; 32]) -> Self {
        let remove: Vec<String> = cfg
            .trap_paths_remove
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        let traps = GlobSet::new(
            DEFAULT_TRAP_PATHS
                .iter()
                .map(|s| s.to_string())
                .chain(cfg.trap_paths_add.iter().cloned())
                .filter(|p| !remove.contains(&p.trim().to_ascii_lowercase())),
        );
        let limits: Vec<CompiledLimit> = cfg
            .path_limits
            .iter()
            .filter(|l| !l.path.trim().is_empty())
            .map(|l| CompiledLimit {
                glob: GlobSet::new([&l.path]),
                key: LimitKey::parse(&l.key).unwrap_or(LimitKey::Ip),
                label: l.path.clone(),
                rps: l.rps,
                burst: l.burst,
                ip_ceiling: l.ip_ceiling.max(0.0),
                methods: l
                    .methods
                    .iter()
                    .filter_map(|m| {
                        http::Method::from_bytes(m.trim().to_ascii_uppercase().as_bytes()).ok()
                    })
                    .collect(),
            })
            .collect();
        let allow: Vec<&str> = cfg
            .allow_agents
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        let allow_agents = (!allow.is_empty()).then(|| {
            aho_corasick::AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(&allow)
                .expect("literal patterns compile")
        });
        let secret: Vec<u8> = if cfg.challenge_secret.is_empty() {
            secret.to_vec()
        } else {
            cfg.challenge_secret.as_bytes().to_vec()
        };
        let nets = |list: &[String], key: &str| -> Vec<ipnet::IpNet> {
            list.iter()
                .filter_map(|n| {
                    let t = n.trim();
                    t.parse::<ipnet::IpNet>()
                        .or_else(|_| t.parse::<IpAddr>().map(ipnet::IpNet::from))
                        .map_err(|_| tracing::warn!(network = t, "bot.{key}: not a CIDR, ignored"))
                        .ok()
                })
                .collect()
        };
        let trusted = nets(&cfg.trusted_networks, "trusted_networks");
        let path_exempt = nets(
            &cfg.path_limit_exempt_networks,
            "path_limit_exempt_networks",
        );
        // How long an idle client entry must be kept so dropping it loses no limit or window.
        let long = limits
            .iter()
            .map(|l| refill_ms(l.rps, l.burst))
            .chain([
                refill_ms(cfg.verify_rps, cfg.verify_burst),
                cfg.scanner_window_secs.saturating_mul(1000),
                refill_ms(cfg.rate_rps, cfg.rate_burst),
            ])
            .max()
            .unwrap_or(0)
            .min(state::IDLE_MS);
        let table = Limits {
            cap: cfg.max_tracked_ips,
            policy: cfg.overflow,
            short_idle_ms: refill_ms(cfg.rate_rps, cfg.rate_burst).max(1000),
            long_idle_ms: long.max(1000),
        };
        let agents = cfg
            .verified_agents
            .iter()
            .filter_map(|(u, a)| match webbotauth::normalize_agent_url(u) {
                Some(n) => Some((n, *a)),
                None => {
                    tracing::warn!(agent = u, "bot.verified_agents: not an https URL, ignored");
                    None
                }
            })
            .take(webbotauth::CACHE_CAP)
            .collect();
        Self {
            generation,
            ua: UaMatcher::new(&cfg.ai_extra_agents),
            ai_actions: cfg
                .ai_crawlers
                .iter()
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), *v))
                .collect(),
            limits,
            traps,
            challenge_paths: GlobSet::new(&cfg.challenge_paths),
            exempt_paths: GlobSet::new(&cfg.exempt_paths),
            allow_agents,
            signer: Signer::new(&secret),
            trusted,
            path_exempt,
            table,
            ja4: ja4db::Ja4Db::build(&cfg.ja4_db, &cfg.ja4_tools),
            agents,
            services: service::compile(&cfg.service_clients),
            cfg: cfg.clone(),
        }
    }

    fn ip_binding(&self, ip: IpAddr) -> String {
        challenge::ip_binding(ip, self.cfg.pass_ipv4_prefix, self.cfg.pass_ipv6_prefix)
    }

    /// What tokens and pass cookies are bound to besides the address: the User-Agent, and the JA4
    /// when `pass_bind_ja4` is on and Denali terminated the TLS connection.
    fn client_binding(&self, req: &ReqView) -> String {
        match req.ja4() {
            Some(j) if self.cfg.pass_bind_ja4 => {
                challenge::ua_hash(&format!("{}\n{j}", req.user_agent()))
            }
            _ => challenge::ua_hash(req.user_agent()),
        }
    }

    /// Automatic bans are allowed for this client (master switch, trusted networks).
    fn may_ban(&self, ip: IpAddr) -> bool {
        self.cfg.auto_ban && !self.trusted.iter().any(|n| n.contains(&ip))
    }

    fn ban(&self, ip: IpAddr, secs: u64) -> Option<u64> {
        (secs > 0 && self.may_ban(ip)).then_some(secs)
    }
}

/// Static assets: a burst of 404s on these is a stale deploy, not a scanner. Not `.json`: that is
/// as often a dynamic API answer (`/api/export.json`) as a static file.
const ASSET_EXTENSIONS: &[&str] = &[
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg",
    ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3",
];

fn is_asset(norm: &str) -> bool {
    let last = norm.rsplit('/').next().unwrap_or("");
    ASSET_EXTENSIONS.iter().any(|e| last.ends_with(e))
}

#[derive(Default)]
struct Stats {
    challenges_issued: AtomicU64,
    challenges_passed: AtomicU64,
    challenges_failed: AtomicU64,
    challenges_replayed: AtomicU64,
    /// Solved by a browser that reported automation (refused when `challenge_refuse_automation`).
    challenges_automation: AtomicU64,
    /// Solved by a browser with softer anomalies (no languages, a Chrome without `window.chrome`).
    challenges_odd_browser: AtomicU64,
    verify_rate_limited: AtomicU64,
    pass_cookie_seen: AtomicU64,
    rate_limited: AtomicU64,
    rate_limit_bans: AtomicU64,
    overflow_limited: AtomicU64,
    trap_hits: AtomicU64,
    scanner_bans: AtomicU64,
    scanner_agents: AtomicU64,
    suspicion_low: AtomicU64,
    suspicion_challenge: AtomicU64,
    suspicion_block: AtomicU64,
    no_js_blocked: AtomicU64,
    /// Requests whose JA4 matched a known non-browser TLS stack.
    tls_tool_hits: AtomicU64,
    /// Requests from configured service clients that reached the heuristics step (not scored).
    service_clients: AtomicU64,
    wba_verified: AtomicU64,
    wba_unverified: AtomicU64,
    ai_hits: DashMap<String, AtomicU64>,
    /// Requests refused (or, in monitor mode, that would have been) per `path_limits` glob.
    path_limited: DashMap<String, AtomicU64>,
}

fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

pub struct BotGuard {
    /// Cluster-wide counters (`[rate_store]`), checked after the local buckets.
    dist: arc_swap::ArcSwapOption<crate::ratestore::Dist>,
    cfg: ArcSwap<Compiled>,
    ips: IpTable,
    stats: Stats,
    /// Generated (or loaded from the state dir) secret, used when `challenge_secret` is empty.
    secret: [u8; 32],
    page: PageAssets,
    used: challenge::UsedTokens,
    keys: Arc<webbotauth::KeyCache>,
    ids: IdBuckets,
}

fn finding(
    rule_id: &str,
    category: Category,
    score: u32,
    location: Location,
    evidence: &str,
    message: String,
) -> Finding {
    Finding {
        rule_id: rule_id.into(),
        category,
        score,
        location,
        evidence: truncate(evidence, 160),
        message,
    }
}

/// Why the request is being challenged (decides what happens when it cannot run JS).
#[derive(Clone, Copy, Debug, PartialEq)]
enum ChallengeWhy {
    None,
    Paths,
    UnderAttack,
    Crawler,
    Suspicion,
}

impl BotGuard {
    /// Guard with a random per-process secret (when `challenge_secret` is empty).
    pub fn new(cfg: &BotConfig) -> Self {
        let mut secret = [0u8; 32];
        rand::fill(&mut secret);
        Self::with_secret(cfg, secret)
    }

    /// Guard whose generated secret is kept in `dir` (see [`crate::persist`]), so restarts keep
    /// pass cookies valid. Falls back to a random secret (logged) if the file cannot be used.
    pub fn with_state_dir(cfg: &BotConfig, dir: Option<&std::path::Path>) -> Self {
        let Some(dir) = dir.filter(|_| cfg.challenge_secret.is_empty()) else {
            return Self::new(cfg);
        };
        match crate::persist::load_or_create_secret(dir) {
            Ok(s) => Self::with_secret(cfg, s),
            Err(e) => {
                tracing::error!(error = %e, "challenge secret not persisted; using a random one for this process");
                Self::new(cfg)
            }
        }
    }

    fn with_secret(cfg: &BotConfig, secret: [u8; 32]) -> Self {
        Self {
            dist: arc_swap::ArcSwapOption::empty(),
            cfg: ArcSwap::from_pointee(Compiled::new(cfg, 1, &secret)),
            ips: IpTable::new(),
            stats: Stats::default(),
            secret,
            page: PageAssets::new(),
            used: challenge::UsedTokens::new(200_000),
            keys: Arc::new(webbotauth::KeyCache::default()),
            ids: IdBuckets {
                map: DashMap::new(),
                seed: rand::random(),
                count: std::sync::atomic::AtomicUsize::new(0),
                swept_ms: AtomicU64::new(0),
            },
        }
    }

    /// Use cluster-wide counters (`[rate_store]`) for the rate limits, or stop (None).
    pub fn set_dist(&self, d: Option<Arc<crate::ratestore::Dist>>) {
        self.dist.store(d);
    }

    pub fn dist(&self) -> Option<Arc<crate::ratestore::Dist>> {
        self.dist.load_full()
    }

    /// Hot reload. Counters, client state and the secret survive.
    pub fn reconfigure(&self, cfg: &BotConfig) {
        let generation = self.cfg.load().generation + 1;
        self.cfg
            .store(Arc::new(Compiled::new(cfg, generation, &self.secret)));
    }

    /// The configured service client this request comes from, if any (`[[bot.service_clients]]`,
    /// matched on the resolved client IP and the User-Agent). Works with bot defence off too, so
    /// reporting stays right.
    pub fn service_client(&self, req: &ReqView) -> Option<ServiceMatch> {
        let c = self.cfg.load();
        if c.services.is_empty() {
            return None;
        }
        service::find(&c.services, req.client_ip, req.user_agent())
    }

    /// Runs before the detection engine on every request.
    /// What the bot defence remembers about one client (`GET /api/bot/client?ip=`): progress
    /// towards the scanner threshold, the rate-limit buckets and consecutive denials. Explains why
    /// the same request scores 0 one minute and 5 the next.
    pub fn client_state(&self, ip: std::net::IpAddr, now_ms: u64) -> serde_json::Value {
        let c = self.cfg.load();
        let cfg = &c.cfg;
        let key = client_key(ip, cfg.ipv6_prefix);
        let service = if c.services.is_empty() {
            None
        } else {
            service::find(&c.services, ip, "")
        };
        let state = self.ips.with_existing(key, |s| {
            let now_s = (now_ms / 1000) as u32;
            let horizon = now_s.saturating_sub(cfg.scanner_window_secs.min(u32::MAX as u64) as u32);
            let (errors, paths) = s.errors.as_ref().map_or((0, 0), |q| {
                let mut hs: Vec<u32> = q.iter().filter(|(t, _)| *t >= horizon).map(|(_, h)| *h).collect();
                let n = hs.len();
                hs.sort_unstable();
                hs.dedup();
                (n, hs.len())
            });
            let m = cfg.asset_rate_multiplier;
            serde_json::json!({
                "last_seen_ms": s.last_seen,
                "scanner": {
                    "errors": errors,
                    "distinct_paths": paths,
                    "min_errors": cfg.scanner_min_errors,
                    "min_paths": cfg.scanner_min_paths,
                    "window_secs": cfg.scanner_window_secs,
                    "statuses": cfg.scanner_statuses,
                    "enabled": cfg.enabled && cfg.scanner_enabled,
                },
                "rate": {
                    "tokens": (s.global.peek(now_ms, cfg.rate_rps, cfg.rate_burst) * 10.0).round() / 10.0,
                    "burst": cfg.rate_burst,
                    "rps": cfg.rate_rps,
                    "asset_tokens": (s.assets.peek(now_ms, cfg.rate_rps * m, cfg.rate_burst * m) * 10.0).round() / 10.0,
                    "denied_in_a_row": s.denied,
                    "ban_after": cfg.rate_ban_after,
                    "enabled": cfg.enabled && cfg.rate_limit_enabled,
                },
                "suspicion": s.suspicion,
                "pending_challenges": s.pending_challenges,
            })
        });
        serde_json::json!({
            "ip": ip.to_string(),
            "key": key.to_string(),
            "service": service.map(|m| serde_json::json!({
                "name": m.name.to_string(),
                "skips_scanner": m.skip_scanner,
                "skips_rate_limits": m.skip_rate_limits,
            })),
            "seen": state.is_some(),
            "state": state,
        })
    }

    pub fn check(&self, req: &ReqView, now_ms: u64) -> BotVerdict {
        let c = self.cfg.load();
        let cfg = &c.cfg;
        let mut v = BotVerdict {
            service: if c.services.is_empty() {
                None
            } else {
                service::find(&c.services, req.client_ip, req.user_agent())
            },
            ..Default::default()
        };
        if !cfg.enabled {
            return v;
        }
        self.ips.maybe_sweep(now_ms);
        let norm = normalize_path(req.path);

        // 1. Trap paths.
        if cfg.trap_enabled && c.traps.matches(&norm) {
            inc(&self.stats.trap_hits);
            v.findings.push(finding(
                "bot-trap-path",
                Category::Trap,
                5,
                Location::Path,
                req.path,
                "request for a trap path that only scanners ask for".into(),
            ));
            v.action = Some(Action::Block);
            v.ban_secs = c.ban(req.client_ip, cfg.trap_ban_secs);
            return v;
        }

        // 2 + 3. Scanner flag and rate limits: one access to the per-client state.
        enum Gate {
            Pass,
            Scanner,
            Limited {
                label: String,
                retry: u64,
                ban: bool,
                overflow: bool,
                /// Index into `c.limits` when a path limit (not the global one) refused it.
                path: Option<usize>,
            },
        }
        let key = client_key(req.client_ip, cfg.ipv6_prefix);
        let path_exempt = c.path_exempt.iter().any(|n| n.contains(&req.client_ip));
        let dist = self.dist.load_full();
        // Static files a page loads by the dozen (hashed SPA chunks, images, fonts) are counted in
        // their own, larger bucket instead of the client's rate limit; service clients matched by
        // network skip the limits.
        let static_get = !cfg.rate_limit_assets
            && matches!(*req.method, http::Method::GET | http::Method::HEAD)
            && is_asset(&norm);
        let service_skip = v.service.as_ref().is_some_and(|m| m.skip_rate_limits);
        let skip_limits = static_get || service_skip;
        let skip_scanner = v.service.as_ref().is_some_and(|m| m.skip_scanner);
        let client =
            softban::fingerprint(cfg.ban_scope, req.user_agent(), req.ja4()).map_or(0, |f| f.0);
        let gate = self.ips.access(key, now_ms, &c.table, |s, overflow| {
            if !overflow
                && s.scanner_flag
                && (s.scanner_client == 0 || s.scanner_client == client)
            {
                s.scanner_flag = false;
                if !skip_scanner {
                    return Gate::Scanner;
                }
            }
            if static_get
                && !service_skip
                && !overflow
                && cfg.rate_limit_enabled
                && cfg.asset_rate_multiplier > 0.0
            {
                let m = cfg.asset_rate_multiplier;
                let (rps, burst) = (cfg.rate_rps * m, cfg.rate_burst * m);
                if !s.assets.take(now_ms, rps, burst) {
                    s.denied = s.denied.saturating_add(1);
                    let ban = cfg.rate_ban_after > 0 && s.denied >= cfg.rate_ban_after;
                    if ban {
                        s.denied = 0;
                    }
                    return Gate::Limited {
                        label: format!("static files: {rps} rps, burst {burst}"),
                        retry: s.assets.retry_after_secs(rps),
                        ban,
                        overflow: false,
                        path: None,
                    };
                }
                return Gate::Pass;
            }
            if (!cfg.rate_limit_enabled || skip_limits) && !overflow {
                return Gate::Pass;
            }
            // Clients the full table could not admit share one strict bucket (fail closed).
            let (rps, burst) = if overflow {
                (cfg.overflow_rps, cfg.overflow_burst)
            } else {
                (cfg.rate_rps, cfg.rate_burst)
            };
            let mut limited: Option<(String, u64, Option<usize>)> = None;
            if !s.global.take(now_ms, rps, burst) {
                limited = Some((
                    if overflow {
                        format!("overload: new clients share {rps} rps, burst {burst}")
                    } else {
                        format!("{rps} rps, burst {burst}")
                    },
                    s.global.retry_after_secs(rps),
                    None,
                ));
            } else if !overflow
                && let Some(d) = &dist
                && !d.check(&format!("g:{key}"), d.window_limit(rps, burst), now_ms)
            {
                // Within this node's bucket, over the limit counted across the cluster.
                limited = Some((
                    format!("{rps} rps, burst {burst}, across the cluster"),
                    s.global.retry_after_secs(rps).max(1),
                    None,
                ));
            } else if cfg.rate_limit_enabled && !path_exempt && !c.limits.is_empty() {
                if s.path_gen != c.generation {
                    s.path.clear();
                    s.path_gen = c.generation;
                }
                for (i, l) in c.limits.iter().enumerate() {
                    if (l.methods.is_empty() || l.methods.contains(req.method))
                        && l.glob.matches(&norm)
                    {
                        // Counted per identity (API key, session, JWT subject, JA4) when it has one.
                        if let Some(id) = l.key.identity(req)
                            && let Some((ok, retry)) =
                                self.ids.take(i, &id, now_ms, l.rps, l.burst, c.generation)
                        {
                            let ok = ok
                                && dist.as_ref().is_none_or(|d| {
                                    d.check(
                                        &format!("p:{}:{}:{id}", l.label, l.key.label()),
                                        d.window_limit(l.rps, l.burst),
                                        now_ms,
                                    )
                                });
                            if !ok {
                                limited = Some((
                                    format!(
                                        "{}: {} rps, burst {} per {}",
                                        l.label,
                                        l.rps,
                                        l.burst,
                                        l.key.label()
                                    ),
                                    retry,
                                    Some(i),
                                ));
                                break;
                            }
                            // Identities are the client's to choose: one address gets at most
                            // ip_ceiling times the limit however many it presents.
                            if l.ip_ceiling > 0.0 {
                                let (rps, burst) = (l.rps * l.ip_ceiling, l.burst * l.ip_ceiling);
                                // Its own bucket (not the keyless one): keyed by the address
                                // in the identity table, so it is bounded like the identities.
                                let addr = format!("\u{1}addr:{key}");
                                if let Some((false, retry)) =
                                    self.ids.take(i, &addr, now_ms, rps, burst, c.generation)
                                {
                                    limited = Some((
                                        format!(
                                            "{}: {rps} rps, burst {burst} per address across {} identities ({}x the per-{} limit)",
                                            l.label,
                                            l.key.label(),
                                            l.ip_ceiling,
                                            l.key.label()
                                        ),
                                        retry,
                                        Some(i),
                                    ));
                                    break;
                                }
                            }
                            continue;
                        }
                        if s.path.len() < c.limits.len() {
                            s.path.resize(c.limits.len(), Default::default());
                        }
                        if !s.path[i].take(now_ms, l.rps, l.burst)
                            || dist.as_ref().is_some_and(|d| {
                                !d.check(
                                    &format!("p:{}:{key}", l.label),
                                    d.window_limit(l.rps, l.burst),
                                    now_ms,
                                )
                            })
                        {
                            limited = Some((
                                format!("{}: {} rps, burst {}", l.label, l.rps, l.burst),
                                s.path[i].retry_after_secs(l.rps),
                                Some(i),
                            ));
                            break;
                        }
                    }
                }
            }
            match limited {
                None => {
                    if !overflow {
                        s.denied = 0;
                    }
                    Gate::Pass
                }
                // The shared state belongs to nobody: never count denials there or ban for them.
                Some((label, retry, path)) if overflow => Gate::Limited {
                    label,
                    retry,
                    ban: false,
                    overflow: true,
                    path,
                },
                Some((label, retry, path)) => {
                    s.denied = s.denied.saturating_add(1);
                    let ban = cfg.rate_ban_after > 0 && s.denied >= cfg.rate_ban_after;
                    if ban {
                        s.denied = 0;
                    }
                    Gate::Limited {
                        label,
                        retry,
                        ban,
                        overflow: false,
                        path,
                    }
                }
            }
        });
        match gate {
            Gate::Pass => {}
            Gate::Scanner => {
                inc(&self.stats.scanner_bans);
                v.findings.push(finding(
                    "bot-scanner-behaviour",
                    Category::Scanner,
                    5,
                    Location::Connection,
                    &req.client_ip.to_string(),
                    format!(
                        "scanner behaviour: at least {} {:?} responses on {}+ distinct non-asset paths within {} s",
                        cfg.scanner_min_errors,
                        cfg.scanner_statuses,
                        cfg.scanner_min_paths,
                        cfg.scanner_window_secs
                    ),
                ));
                v.action = Some(Action::Block);
                v.ban_secs = c.ban(req.client_ip, cfg.scanner_ban_secs);
                return v;
            }
            Gate::Limited {
                label,
                retry,
                ban,
                overflow,
                path,
            } => {
                inc(if overflow {
                    &self.stats.overflow_limited
                } else {
                    &self.stats.rate_limited
                });
                if let Some(l) = path.and_then(|i| c.limits.get(i)) {
                    self.count_path_limited(&l.label);
                }
                v.findings.push(finding(
                    "bot-rate-limit",
                    Category::RateLimit,
                    0,
                    Location::Connection,
                    &label,
                    format!("rate limit exceeded ({label})"),
                ));
                v.action = Some(Action::Block);
                v.status = Some(429);
                v.retry_after_secs = Some(retry);
                if ban && let Some(secs) = c.ban(req.client_ip, cfg.rate_ban_secs) {
                    inc(&self.stats.rate_limit_bans);
                    v.ban_secs = Some(secs);
                }
                return v;
            }
        }

        // 4. Who is this?
        let ua = req.user_agent();
        let class = c.ua.classify(ua);
        let mut why = if cfg.under_attack() {
            ChallengeWhy::UnderAttack
        } else if !c.challenge_paths.is_empty() && c.challenge_paths.matches(&norm) {
            ChallengeWhy::Paths
        } else {
            ChallengeWhy::None
        };
        let passed = self.has_valid_pass(&c, req, now_ms);
        if passed {
            inc(&self.stats.pass_cookie_seen);
        }

        if let Some(tool) = class.scanner
            && cfg.block_scanner_agents
        {
            inc(&self.stats.scanner_agents);
            v.findings.push(finding(
                "bot-scanner-agent",
                Category::Scanner,
                5,
                Location::Header("user-agent".into()),
                ua,
                format!("attack tool user-agent ({tool})"),
            ));
        }

        // 5. AI crawler / agent policy. A verified Web Bot Auth identity wins; a self-declared one
        // (UA token or unverified Signature-Agent) can be blocked or challenged, and an unverified
        // Signature-Agent is never allowed by its claim alone.
        let verified = self.verify_agent(&c, req, now_ms);
        let mut run_heuristics = true;
        let mut skip_challenge = false;
        let agent: Option<(String, Action, &'static str)> = if let Some((url, action)) = &verified {
            Some((url.clone(), *action, "verified Web Bot Auth agent"))
        } else if let Some(name) = class.ai {
            Some((
                name.to_string(),
                self.ai_policy(&c, name),
                "AI crawler/agent",
            ))
        } else if let Some(name) = signature_agent_name(req) {
            let a = match self.ai_policy(&c, name) {
                Action::Allow => Action::Log,
                a => a,
            };
            Some((
                name.to_string(),
                a,
                "unverified Signature-Agent (signature not checked)",
            ))
        } else {
            None
        };
        if let Some((name, action, kind)) = &agent {
            self.count_ai(name);
            if *action != Action::Allow {
                v.findings.push(finding(
                    "bot-ai-crawler",
                    Category::AiCrawler,
                    0,
                    Location::Header("user-agent".into()),
                    ua,
                    format!("{kind} {name} (policy: {})", action.as_str()),
                ));
            }
            match action {
                Action::Block => v.action = Some(Action::Block),
                Action::Challenge => why = ChallengeWhy::Crawler,
                Action::Allow if verified.is_some() => skip_challenge = true,
                Action::Allow | Action::Log => {}
            }
            // Declared crawlers are judged by their policy, not by browser heuristics; an unverified
            // Signature-Agent header proves nothing, so the heuristics still run for it.
            run_heuristics = verified.is_none() && class.ai.is_none();
        }
        // Service clients are known machine callers: no automation guesswork. A network match also
        // lifts every challenge (a User-Agent alone is the client's claim and does not).
        if let Some(svc) = &v.service {
            inc(&self.stats.service_clients);
            run_heuristics = false;
            if svc.by_network {
                skip_challenge = true;
            }
        }
        if run_heuristics
            && cfg.heuristics_enabled
            && !c.allow_agents.as_ref().is_some_and(|a| a.is_match(ua))
        {
            // 6. Automation heuristics.
            let mut s = heuristics::score(req, ua, &class, &c.ja4);
            if passed {
                s.points = s.points.saturating_sub(4);
            }
            if s.tls_tool.is_some() {
                inc(&self.stats.tls_tool_hits);
            }
            if s.points > 0 {
                let mut msg = format!(
                    "automation suspicion {}: {}",
                    s.points,
                    s.reasons.join("; ")
                );
                if let Some(t) = &s.tls_tool {
                    msg.push_str(&format!(" (TLS stack: {t})"));
                }
                let evidence = match req.ja4() {
                    Some(j) if s.tls_tool.is_some() => format!("{ua} | {j}"),
                    _ => ua.to_string(),
                };
                v.findings.push(finding(
                    "bot-suspicion",
                    Category::Bot,
                    if s.points >= 3 { 3 } else { 2 },
                    Location::Header("user-agent".into()),
                    &evidence,
                    msg,
                ));
                if cfg.block_threshold > 0 && s.points >= cfg.block_threshold {
                    inc(&self.stats.suspicion_block);
                    v.action = Some(Action::Block);
                } else if cfg.challenge_threshold > 0 && s.points >= cfg.challenge_threshold {
                    inc(&self.stats.suspicion_challenge);
                    if why == ChallengeWhy::None {
                        why = ChallengeWhy::Suspicion;
                    }
                } else {
                    inc(&self.stats.suspicion_low);
                }
                let points = s.points.min(255) as u8;
                self.ips.with_existing(key, |st| st.suspicion = points);
            }
        }

        // 7. Challenge, only where a browser can actually run it.
        if why != ChallengeWhy::None
            && cfg.challenge_enabled
            && !passed
            && !skip_challenge
            && v.action != Some(Action::Block)
            && !self.exempt(&c, &norm)
        {
            if self.can_run_js(&c, req) {
                v.action = Some(Action::Challenge);
                // The interstitial is served with 403; keep it out of the scanner error window.
                self.ips.with_existing(key, |s| {
                    s.pending_challenges = s.pending_challenges.saturating_add(1).min(8)
                });
            } else if (why == ChallengeWhy::UnderAttack
                && cfg.non_browser_under_attack == NoJsPolicy::Block)
                || (why == ChallengeWhy::Crawler && cfg.challenge_non_html == NoJsPolicy::Block)
            {
                inc(&self.stats.no_js_blocked);
                v.findings.push(finding(
                    "bot-no-js-client",
                    Category::Bot,
                    0,
                    Location::Header("accept".into()),
                    &format!("{} {}", req.method, req.header("accept").unwrap_or("")),
                    if why == ChallengeWhy::UnderAttack {
                        "under-attack mode: request cannot run the browser check (non-GET or no text/html in Accept)".into()
                    } else {
                        "crawler policy is challenge, but the request cannot run the browser check".into()
                    },
                ));
                v.action = Some(Action::Block);
                v.status = Some(403);
                v.message = Some(NO_JS_MESSAGE);
            }
        }
        v
    }

    fn ai_policy(&self, c: &Compiled, name: &str) -> Action {
        c.ai_actions
            .get(&name.to_ascii_lowercase())
            .copied()
            .unwrap_or(c.cfg.ai_default_action)
    }

    /// Web Bot Auth verification against configured agents. Starts a background key fetch on a
    /// cache miss (the request itself stays unverified).
    fn verify_agent(&self, c: &Compiled, req: &ReqView, now_ms: u64) -> Option<(String, Action)> {
        if !c.cfg.web_bot_auth || c.agents.is_empty() || !req.headers.contains_key("signature") {
            return None;
        }
        // Signatures over plain HTTP are refused (draft section 6.1).
        if !heuristics::secure_context(req) {
            return None;
        }
        let out = webbotauth::verify(req, true, now_ms / 1000, |id| {
            if !c.agents.contains_key(id) {
                return Err(false);
            }
            let (keys, fetch) = self.keys.get(id, now_ms);
            if fetch {
                self.spawn_fetch(id.to_string());
            }
            // No keys yet: a fetch is running (or retrying after a failure); unverified for now.
            keys.ok_or(true)
        });
        match out {
            webbotauth::Outcome::Verified(id) => {
                inc(&self.stats.wba_verified);
                let a = c.agents.get(&id).copied()?;
                Some((id, a))
            }
            webbotauth::Outcome::NotSigned => None,
            _ => {
                inc(&self.stats.wba_unverified);
                None
            }
        }
    }

    fn spawn_fetch(&self, id: String) {
        let keys = self.keys.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn(async move {
                    let r = webbotauth::fetch_directory(&id).await;
                    keys.put(&id, crate::core::now_ms(), r);
                });
            }
            Err(_) => keys.put(&id, 0, Err("no async runtime to fetch keys".into())),
        }
    }

    fn exempt(&self, c: &Compiled, norm: &str) -> bool {
        norm.starts_with("/.denali/") || c.exempt_paths.matches(norm)
    }

    fn can_run_js(&self, c: &Compiled, req: &ReqView) -> bool {
        if c.cfg.challenge_any_request {
            return true;
        }
        (*req.method == http::Method::GET || *req.method == http::Method::HEAD)
            && req
                .header("accept")
                .is_some_and(|a| a.contains("text/html"))
    }

    fn has_valid_pass(&self, c: &Compiled, req: &ReqView, now_ms: u64) -> bool {
        let Some(val) = req
            .headers
            .get_all(http::header::COOKIE)
            .iter()
            .filter_map(|h| h.to_str().ok())
            .find_map(|h| challenge::cookie_value(h, COOKIE_NAME))
        else {
            return false;
        };
        c.signer.pass_valid(
            val,
            &c.ip_binding(req.client_ip),
            &c.client_binding(req),
            now_ms / 1000,
        )
    }

    fn count_path_limited(&self, glob: &str) {
        if let Some(n) = self.stats.path_limited.get(glob) {
            inc(&n);
            return;
        }
        // Bounded by the number of configured path limits (globs from the config only).
        inc(&self.stats.path_limited.entry(glob.to_string()).or_default());
    }

    /// Requests refused (or that would have been, in monitor mode) per `path_limits` glob since
    /// start.
    pub fn path_limited(&self, glob: &str) -> u64 {
        self.stats
            .path_limited
            .get(glob)
            .map(|n| n.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    fn count_ai(&self, name: &str) {
        if let Some(n) = self.stats.ai_hits.get(name) {
            inc(&n);
            return;
        }
        // Bounded: names come from the built-in table and config.
        if self.stats.ai_hits.len() < 1024 {
            inc(&self.stats.ai_hits.entry(name.to_string()).or_default());
        }
    }

    /// Forget everything tracked for this client, e.g. after an operator lifts its ban,
    /// so stale scanner or rate-limit counters do not re-ban it on the next request.
    pub fn forget(&self, ip: IpAddr) -> bool {
        let cfg = self.cfg.load();
        self.ips.remove(&client_key(ip, cfg.cfg.ipv6_prefix))
    }

    /// Count the attack rules a request tripped against its client; Some(ban seconds) once the
    /// client has tripped `attack_ban_after` different ones within `attack_window_secs` (and may
    /// be banned: not a trusted network, automatic bans on).
    pub fn note_attack(&self, ip: IpAddr, rule_ids: &[&str], now_ms: u64) -> Option<u64> {
        let c = self.cfg.load();
        let cfg = &c.cfg;
        if !cfg.enabled || cfg.attack_ban_after == 0 || rule_ids.is_empty() {
            return None;
        }
        let hashes: Vec<u32> = rule_ids.iter().map(|r| path_hash(r)).collect();
        let key = client_key(ip, cfg.ipv6_prefix);
        let n = self.ips.access(key, now_ms, &c.table, |s, overflow| {
            if overflow {
                return 0;
            }
            s.record_attack(
                now_ms,
                &hashes,
                cfg.attack_window_secs.max(1),
                (cfg.attack_ban_after as usize).clamp(1, 64),
            )
        });
        (n >= cfg.attack_ban_after as usize)
            .then(|| c.ban(ip, cfg.attack_ban_secs))
            .flatten()
    }

    /// Called after the response status is known (feeds scanner behaviour). Only the statuses in
    /// `scanner_statuses` (default 403, 404) on non-asset paths count.
    pub fn observe(
        &self,
        ip: IpAddr,
        ua: &str,
        ja4: Option<&str>,
        path: &str,
        status: u16,
        now_ms: u64,
    ) {
        let c = self.cfg.load();
        let cfg = &c.cfg;
        if !cfg.enabled || !cfg.scanner_enabled || !cfg.scanner_statuses.contains(&status) {
            return;
        }
        // Service clients matched by network are not judged as scanners (unless `scanner = true`).
        if !c.services.is_empty()
            && service::find(&c.services, ip, ua).is_some_and(|m| m.skip_scanner)
        {
            return;
        }
        let norm = normalize_path(path);
        if norm.starts_with("/.denali/") || is_asset(&norm) {
            return;
        }
        self.ips.maybe_sweep(now_ms);
        let h = path_hash(&norm);
        let key = client_key(ip, cfg.ipv6_prefix);
        let client = softban::fingerprint(cfg.ban_scope, ua, ja4).map_or(0, |f| f.0);
        self.ips.access(key, now_ms, &c.table, |s, overflow| {
            if overflow {
                return;
            }
            if status == 403 && s.pending_challenges > 0 {
                s.pending_challenges -= 1;
                return;
            }
            if s.record_error(
                now_ms,
                h,
                cfg.scanner_window_secs,
                cfg.scanner_min_errors,
                cfg.scanner_min_paths,
            ) {
                s.scanner_flag = true;
                s.scanner_client = client;
                s.errors = None;
            }
        });
    }

    /// Serves internal endpoints under `/.denali/` (challenge verify, assets). None = not ours.
    pub fn handle_internal(&self, req: &ReqView, now_ms: u64) -> Option<http::Response<Bytes>> {
        if req.path == challenge::WORKER_PATH {
            return Some(worker_response());
        }
        if req.path != VERIFY_PATH {
            return None;
        }
        let c = self.cfg.load();
        let cfg = &c.cfg;
        let key = client_key(req.client_ip, cfg.ipv6_prefix);
        let allowed = self.ips.access(key, now_ms, &c.table, |s, _| {
            s.verify.take(now_ms, cfg.verify_rps, cfg.verify_burst)
        });
        if !allowed {
            inc(&self.stats.verify_rate_limited);
            return Some(simple(
                429,
                "text/plain; charset=utf-8",
                "too many verification attempts\n".into(),
            ));
        }
        let token = query_param(req.query, "c").unwrap_or_default();
        let nonce = query_param(req.query, "n").unwrap_or_default();
        let redirect = query_param(req.query, "r")
            .filter(|r| is_safe_redirect(r))
            .unwrap_or_else(|| "/".into());
        let ipk = c.ip_binding(req.client_ip);
        let bind = c.client_binding(req);
        let now_s = now_ms / 1000;
        // Browser signals from the page (`challenge::ENV_*`); absent from pages cached before 0.5.
        let env: u32 = query_param(req.query, "e")
            .and_then(|e| e.parse().ok())
            .unwrap_or(0);
        let verdict = c
            .signer
            .verify_solution(&token, &nonce, &ipk, &bind, now_s, cfg.challenge_ttl_secs)
            .and_then(|_| {
                if env & challenge::ENV_AUTOMATION != 0 {
                    inc(&self.stats.challenges_automation);
                    if cfg.challenge_refuse_automation {
                        return Err("automated browser (WebDriver or headless)");
                    }
                } else if env & challenge::ENV_ODD != 0 {
                    inc(&self.stats.challenges_odd_browser);
                }
                Ok(())
            })
            .and_then(|_| {
                // Single use: a solved token mints exactly one pass.
                let id = challenge::token_id(&token).ok_or("malformed")?;
                self.used
                    .claim(id, now_s, cfg.challenge_ttl_secs)
                    .inspect_err(|_| {
                        inc(&self.stats.challenges_replayed);
                    })
            });
        match verdict {
            Ok(()) => {
                inc(&self.stats.challenges_passed);
                let exp = now_s + cfg.pass_ttl_secs;
                let mut cookie = format!(
                    "{COOKIE_NAME}={}; Max-Age={}; Path=/; HttpOnly; SameSite=Lax",
                    c.signer.pass_cookie_value(&ipk, &bind, exp),
                    cfg.pass_ttl_secs
                );
                if heuristics::secure_context(req) {
                    cookie.push_str("; Secure");
                }
                let resp = http::Response::builder()
                    .status(302)
                    .header(http::header::LOCATION, &redirect)
                    .header(http::header::SET_COOKIE, cookie)
                    .header(http::header::CACHE_CONTROL, "no-store")
                    .body(Bytes::new())
                    .ok()?;
                Some(resp)
            }
            Err(why) => {
                inc(&self.stats.challenges_failed);
                let mut r = simple(
                    403,
                    "text/html; charset=utf-8",
                    challenge::render_failure(&redirect, why),
                );
                if let Ok(v) = http::HeaderValue::from_str(&self.page.csp) {
                    r.headers_mut()
                        .insert(http::header::CONTENT_SECURITY_POLICY, v);
                }
                Some(r)
            }
        }
    }

    /// Difficulty for this client: base, +2 bits under attack, +2 bits for high suspicion.
    fn difficulty(&self, c: &Compiled, req: &ReqView) -> u8 {
        let cfg = &c.cfg;
        let base = cfg.challenge_difficulty.min(32);
        if !cfg.adaptive_difficulty {
            return base;
        }
        let mut d = base;
        if cfg.under_attack() {
            d += 2;
        }
        let high = cfg.challenge_threshold.max(1) + 3;
        let suspicion = self
            .ips
            .with_existing(client_key(req.client_ip, cfg.ipv6_prefix), |s| s.suspicion)
            .unwrap_or(0);
        if u32::from(suspicion) >= high {
            d += 2;
        }
        d.min(cfg.challenge_difficulty_max.max(base)).min(32)
    }

    /// The interstitial page sent when the action is Challenge.
    pub fn challenge_response(&self, req: &ReqView, now_ms: u64) -> http::Response<Bytes> {
        self.challenge_response_with(
            req,
            now_ms,
            &crate::branding::challenge_texts(None, crate::branding::Lang::En),
        )
    }

    /// The interstitial page in a language and with a name (`[[branding]]`).
    pub fn challenge_response_with(
        &self,
        req: &ReqView,
        now_ms: u64,
        texts: &crate::branding::ChallengeTexts,
    ) -> http::Response<Bytes> {
        let c = self.cfg.load();
        inc(&self.stats.challenges_issued);
        let mut rnd = [0u8; 8];
        rand::fill(&mut rnd);
        let difficulty = self.difficulty(&c, req);
        let token = c.signer.issue_token(
            &c.ip_binding(req.client_ip),
            &c.client_binding(req),
            now_ms / 1000,
            difficulty,
            rnd,
        );
        let mut back = req.path.to_string();
        if !req.query.is_empty() {
            back.push('?');
            back.push_str(req.query);
        }
        if !is_safe_redirect(&back) {
            back = "/".into();
        }
        let mut r = simple(
            403,
            "text/html; charset=utf-8",
            challenge::render_page_with(&token, difficulty, &back, texts),
        );
        let h = r.headers_mut();
        if let Ok(v) = http::HeaderValue::from_str(&self.page.csp) {
            h.insert(http::header::CONTENT_SECURITY_POLICY, v);
        }
        h.insert(
            "x-robots-tag",
            http::HeaderValue::from_static("noindex, nofollow"),
        );
        h.insert(
            http::header::REFERRER_POLICY,
            http::HeaderValue::from_static("same-origin"),
        );
        r
    }

    pub fn stats(&self) -> serde_json::Value {
        let s = &self.stats;
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let mut ai: Vec<(String, u64)> = s
            .ai_hits
            .iter()
            .map(|e| (e.key().clone(), g(e.value())))
            .collect();
        ai.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let ai_map: serde_json::Map<String, serde_json::Value> =
            ai.into_iter().map(|(k, n)| (k, n.into())).collect();
        serde_json::json!({
            "enabled": self.cfg.load().cfg.enabled,
            "tracked_ips": self.ips.len(),
            "evicted_ips": g(&self.ips.evicted),
            "overflow_requests": g(&self.ips.overflowed),
            "overflow_limited": g(&s.overflow_limited),
            "challenges": {
                "issued": g(&s.challenges_issued),
                "passed": g(&s.challenges_passed),
                "failed": g(&s.challenges_failed),
                "replayed": g(&s.challenges_replayed),
                "automation": g(&s.challenges_automation),
                "odd_browser": g(&s.challenges_odd_browser),
                "verify_rate_limited": g(&s.verify_rate_limited),
                "pass_cookie_requests": g(&s.pass_cookie_seen),
                "no_js_blocked": g(&s.no_js_blocked),
            },
            "rate_limited": g(&s.rate_limited),
            "rate_limit_bans": g(&s.rate_limit_bans),
            "path_limited": s.path_limited.iter().map(|e| (e.key().clone(), serde_json::json!(g(e.value())))).collect::<serde_json::Map<_, _>>(),
            "trap_hits": g(&s.trap_hits),
            "scanner_bans": g(&s.scanner_bans),
            "scanner_agents": g(&s.scanner_agents),
            "ja4_tool_matches": g(&s.tls_tool_hits),
            "service_clients_exempted": g(&s.service_clients),
            "web_bot_auth": {
                "verified": g(&s.wba_verified),
                "unverified": g(&s.wba_unverified),
            },
            "ai_crawlers": ai_map,
            "suspicion": {
                "low": g(&s.suspicion_low),
                "challenge": g(&s.suspicion_challenge),
                "block": g(&s.suspicion_block),
            },
        })
    }

    #[cfg(test)]
    fn keys(&self) -> &webbotauth::KeyCache {
        &self.keys
    }
}

/// `Signature-Agent` names the agent only as an unverified claim (no signature check here):
/// usable to block or challenge, never to allow.
fn signature_agent_name(req: &ReqView) -> Option<&'static str> {
    let v = req.header("signature-agent")?;
    Some(if v.contains("chatgpt.com") {
        "ChatGPT Agent"
    } else {
        "web-bot-auth agent"
    })
}

/// The proof-of-work worker script: static, cacheable, under its own strict CSP.
fn worker_response() -> http::Response<Bytes> {
    let mut r = http::Response::new(Bytes::from_static(challenge::WORKER_JS.as_bytes()));
    let h = r.headers_mut();
    h.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    h.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("public, max-age=86400"),
    );
    h.insert(
        http::header::CONTENT_SECURITY_POLICY,
        http::HeaderValue::from_static(challenge::WORKER_CSP),
    );
    h.insert(
        "x-content-type-options",
        http::HeaderValue::from_static("nosniff"),
    );
    r
}

fn simple(status: u16, ctype: &'static str, body: String) -> http::Response<Bytes> {
    let mut r = http::Response::new(Bytes::from(body));
    *r.status_mut() = http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::FORBIDDEN);
    let h = r.headers_mut();
    h.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(ctype),
    );
    h.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    r
}

#[cfg(test)]
mod tests;
