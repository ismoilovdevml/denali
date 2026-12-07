//! Bot and AI-agent defense: rate limits, AI crawler policy, JA4 fingerprint checks,
//! proof-of-work challenge, trap paths and scanner behaviour.
//!
//! Order inside `check`: trap path -> scanner flag (set by `observe`) -> rate limits ->
//! attack-tool UA -> AI crawler policy -> automation heuristics -> challenge decision.
//! Every step is lock-light: one DashMap shard lock per request for the per-client state,
//! an `ArcSwap` load for the compiled config, one Aho-Corasick pass over the User-Agent.

pub mod agents;
pub mod challenge;
pub mod glob;
pub mod heuristics;
pub mod ja4;
pub mod state;

use crate::core::{Action, Category, Finding, Location, ReqView, truncate};
use agents::UaMatcher;
use arc_swap::ArcSwap;
use bytes::Bytes;
use challenge::{COOKIE_NAME, PageAssets, Signer, VERIFY_PATH};
use dashmap::DashMap;
use glob::{GlobSet, is_safe_redirect, normalize_path, query_param};
use serde::{Deserialize, Serialize};
use state::{IpTable, client_key, path_hash};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// A stricter rate limit for paths matching `path` (glob, case-insensitive).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PathLimit {
    pub path: String,
    pub rps: f64,
    pub burst: f64,
    /// Only these methods count (empty = all).
    pub methods: Vec<String>,
}

impl Default for PathLimit {
    fn default() -> Self {
        Self {
            path: String::new(),
            rps: 0.2,
            burst: 10.0,
            methods: Vec::new(),
        }
    }
}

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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BotConfig {
    pub enabled: bool,
    /// Upper bound on tracked clients (memory bound under spoofed-source floods).
    pub max_tracked_ips: usize,
    /// IPv6 clients are tracked per prefix of this length (one /64 is usually one subscriber).
    pub ipv6_prefix: u8,

    // Rate limiting.
    pub rate_limit_enabled: bool,
    pub rate_rps: f64,
    pub rate_burst: f64,
    pub path_limits: Vec<PathLimit>,
    /// Ban after this many consecutive rate-limited requests (0 = never).
    pub rate_ban_after: u32,
    pub rate_ban_secs: u64,

    // AI crawlers.
    pub ai_default_action: Action,
    /// Per-crawler override, by name from the built-in table (case-insensitive), e.g. `GPTBot = "block"`.
    pub ai_crawlers: HashMap<String, Action>,
    /// Extra UA tokens to treat as AI crawlers.
    pub ai_extra_agents: Vec<String>,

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
    /// Self-declared attack tools (sqlmap, nikto, nuclei, ...) get a critical finding.
    pub block_scanner_agents: bool,

    // Proof-of-work challenge.
    pub challenge_enabled: bool,
    pub challenge_difficulty: u8,
    /// HMAC secret for tokens and pass cookies; empty = random per process (set it when running several instances).
    pub challenge_secret: String,
    pub challenge_ttl_secs: u64,
    pub pass_ttl_secs: u64,
    pub pass_ipv4_prefix: u8,
    pub pass_ipv6_prefix: u8,
    /// "Under attack" mode: challenge every challengeable request without a pass.
    pub challenge_all: bool,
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
}

impl Default for BotConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_tracked_ips: 100_000,
            ipv6_prefix: 64,
            rate_limit_enabled: true,
            rate_rps: 50.0,
            rate_burst: 200.0,
            path_limits: default_path_limits(),
            rate_ban_after: 300,
            rate_ban_secs: 600,
            ai_default_action: Action::Log,
            ai_crawlers: HashMap::new(),
            ai_extra_agents: Vec::new(),
            heuristics_enabled: true,
            challenge_threshold: 6,
            block_threshold: 0,
            allow_agents: Vec::new(),
            ja4_tools: HashMap::new(),
            block_scanner_agents: true,
            challenge_enabled: true,
            challenge_difficulty: 16,
            challenge_secret: String::new(),
            challenge_ttl_secs: 300,
            pass_ttl_secs: 86_400,
            pass_ipv4_prefix: 24,
            pass_ipv6_prefix: 64,
            challenge_all: false,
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
            trap_ban_secs: 3600,
            scanner_enabled: true,
            scanner_window_secs: 60,
            scanner_min_errors: 25,
            scanner_min_paths: 15,
            scanner_ban_secs: 3600,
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
}

struct CompiledLimit {
    glob: GlobSet,
    label: String,
    rps: f64,
    burst: f64,
    methods: Vec<http::Method>,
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
}

impl Compiled {
    fn new(cfg: &BotConfig, generation: u64, random_secret: &[u8; 32]) -> Self {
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
        let limits = cfg
            .path_limits
            .iter()
            .filter(|l| !l.path.trim().is_empty())
            .map(|l| CompiledLimit {
                glob: GlobSet::new([&l.path]),
                label: l.path.clone(),
                rps: l.rps,
                burst: l.burst,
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
            random_secret.to_vec()
        } else {
            cfg.challenge_secret.as_bytes().to_vec()
        };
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
            cfg: cfg.clone(),
        }
    }

    fn ip_binding(&self, ip: IpAddr) -> String {
        challenge::ip_binding(ip, self.cfg.pass_ipv4_prefix, self.cfg.pass_ipv6_prefix)
    }
}

#[derive(Default)]
struct Stats {
    challenges_issued: AtomicU64,
    challenges_passed: AtomicU64,
    challenges_failed: AtomicU64,
    verify_rate_limited: AtomicU64,
    pass_cookie_seen: AtomicU64,
    rate_limited: AtomicU64,
    rate_limit_bans: AtomicU64,
    trap_hits: AtomicU64,
    scanner_bans: AtomicU64,
    scanner_agents: AtomicU64,
    suspicion_low: AtomicU64,
    suspicion_challenge: AtomicU64,
    suspicion_block: AtomicU64,
    /// Requests whose JA4 matched a known non-browser TLS stack.
    tls_tool_hits: AtomicU64,
    ai_hits: DashMap<String, AtomicU64>,
}

fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

pub struct BotGuard {
    cfg: ArcSwap<Compiled>,
    ips: IpTable,
    stats: Stats,
    random_secret: [u8; 32],
    page: PageAssets,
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

impl BotGuard {
    pub fn new(cfg: &BotConfig) -> Self {
        let mut random_secret = [0u8; 32];
        rand::fill(&mut random_secret);
        Self {
            cfg: ArcSwap::from_pointee(Compiled::new(cfg, 1, &random_secret)),
            ips: IpTable::new(),
            stats: Stats::default(),
            random_secret,
            page: PageAssets::new(),
        }
    }

    /// Hot reload. Counters, client state and the per-process secret survive.
    pub fn reconfigure(&self, cfg: &BotConfig) {
        let generation = self.cfg.load().generation + 1;
        self.cfg.store(Arc::new(Compiled::new(
            cfg,
            generation,
            &self.random_secret,
        )));
    }

    /// Runs before the detection engine on every request.
    pub fn check(&self, req: &ReqView, now_ms: u64) -> BotVerdict {
        let c = self.cfg.load();
        let cfg = &c.cfg;
        let mut v = BotVerdict::default();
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
            v.ban_secs = (cfg.trap_ban_secs > 0).then_some(cfg.trap_ban_secs);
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
            },
        }
        let key = client_key(req.client_ip, cfg.ipv6_prefix);
        let gate = self.ips.with(key, now_ms, cfg.max_tracked_ips, |s| {
            if s.scanner_flag {
                s.scanner_flag = false;
                return Gate::Scanner;
            }
            if !cfg.rate_limit_enabled {
                return Gate::Pass;
            }
            let mut limited: Option<(String, u64)> = None;
            if !s.global.take(now_ms, cfg.rate_rps, cfg.rate_burst) {
                limited = Some((
                    format!("{} rps, burst {}", cfg.rate_rps, cfg.rate_burst),
                    s.global.retry_after_secs(cfg.rate_rps),
                ));
            } else if !c.limits.is_empty() {
                if s.path_gen != c.generation {
                    s.path.clear();
                    s.path_gen = c.generation;
                }
                for (i, l) in c.limits.iter().enumerate() {
                    if (l.methods.is_empty() || l.methods.contains(req.method))
                        && l.glob.matches(&norm)
                    {
                        if s.path.len() < c.limits.len() {
                            s.path.resize(c.limits.len(), Default::default());
                        }
                        if !s.path[i].take(now_ms, l.rps, l.burst) {
                            limited = Some((
                                format!("{}: {} rps, burst {}", l.label, l.rps, l.burst),
                                s.path[i].retry_after_secs(l.rps),
                            ));
                            break;
                        }
                    }
                }
            }
            match limited {
                None => {
                    s.denied = 0;
                    Gate::Pass
                }
                Some((label, retry)) => {
                    s.denied = s.denied.saturating_add(1);
                    let ban = cfg.rate_ban_after > 0 && s.denied >= cfg.rate_ban_after;
                    if ban {
                        s.denied = 0;
                    }
                    Gate::Limited { label, retry, ban }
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
                        "scanner behaviour: at least {} error responses on {}+ distinct paths within {} s",
                        cfg.scanner_min_errors, cfg.scanner_min_paths, cfg.scanner_window_secs
                    ),
                ));
                v.action = Some(Action::Block);
                v.ban_secs = (cfg.scanner_ban_secs > 0).then_some(cfg.scanner_ban_secs);
                return v;
            }
            Gate::Limited { label, retry, ban } => {
                inc(&self.stats.rate_limited);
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
                if ban {
                    inc(&self.stats.rate_limit_bans);
                    v.ban_secs = Some(cfg.rate_ban_secs);
                }
                return v;
            }
        }

        // 4. Who is this?
        let ua = req.user_agent();
        let class = c.ua.classify(ua);
        let mut want_challenge = cfg.challenge_all
            || (!c.challenge_paths.is_empty() && c.challenge_paths.matches(&norm));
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

        // 5. AI crawler policy.
        let ai_name: Option<&str> = class.ai.or_else(|| signature_agent_name(req));
        if let Some(name) = ai_name {
            let action = c
                .ai_actions
                .get(&name.to_ascii_lowercase())
                .copied()
                .unwrap_or(cfg.ai_default_action);
            self.count_ai(name);
            if action != Action::Allow {
                v.findings.push(finding(
                    "bot-ai-crawler",
                    Category::AiCrawler,
                    0,
                    Location::Header("user-agent".into()),
                    ua,
                    format!("AI crawler/agent {name} (policy: {})", action.as_str()),
                ));
            }
            match action {
                Action::Block => v.action = Some(Action::Block),
                Action::Challenge => want_challenge = true,
                Action::Allow | Action::Log => {}
            }
        } else if cfg.heuristics_enabled && !c.allow_agents.as_ref().is_some_and(|a| a.is_match(ua))
        {
            // 6. Automation heuristics.
            let mut s = heuristics::score(req, ua, &class, &cfg.ja4_tools);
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
                    want_challenge = true;
                } else {
                    inc(&self.stats.suspicion_low);
                }
            }
        }

        // 7. Challenge, only where a browser can actually run it.
        if want_challenge
            && cfg.challenge_enabled
            && !passed
            && v.action != Some(Action::Block)
            && self.challengeable(&c, req, &norm)
        {
            v.action = Some(Action::Challenge);
            // The interstitial is served with 403; keep it out of the scanner error window.
            self.ips.with_existing(key, |s| {
                s.pending_challenges = s.pending_challenges.saturating_add(1).min(8)
            });
        }
        v
    }

    fn challengeable(&self, c: &Compiled, req: &ReqView, norm: &str) -> bool {
        if norm.starts_with("/.denali/") || c.exempt_paths.matches(norm) {
            return false;
        }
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
            &challenge::ua_hash(req.user_agent()),
            now_ms / 1000,
        )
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

    /// Called after the response status is known (feeds 404-ratio / scanner behaviour).
    /// Forget everything tracked for this client, e.g. after an operator lifts its ban,
    /// so stale scanner or rate-limit counters do not re-ban it on the next request.
    pub fn forget(&self, ip: IpAddr) -> bool {
        let cfg = self.cfg.load();
        self.ips.remove(&client_key(ip, cfg.cfg.ipv6_prefix))
    }

    pub fn observe(&self, ip: IpAddr, path: &str, status: u16, now_ms: u64) {
        let c = self.cfg.load();
        let cfg = &c.cfg;
        if !cfg.enabled || !cfg.scanner_enabled || !matches!(status, 401 | 403 | 404) {
            return;
        }
        let norm = normalize_path(path);
        if norm.starts_with("/.denali/") {
            return;
        }
        self.ips.maybe_sweep(now_ms);
        let h = path_hash(&norm);
        let key = client_key(ip, cfg.ipv6_prefix);
        self.ips.with(key, now_ms, cfg.max_tracked_ips, |s| {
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
                s.errors = None;
            }
        });
    }

    /// Serves internal endpoints under `/.denali/` (challenge verify, assets). None = not ours.
    pub fn handle_internal(&self, req: &ReqView, now_ms: u64) -> Option<http::Response<Bytes>> {
        if req.path != VERIFY_PATH {
            return None;
        }
        let c = self.cfg.load();
        let cfg = &c.cfg;
        let key = client_key(req.client_ip, cfg.ipv6_prefix);
        let allowed = self.ips.with(key, now_ms, cfg.max_tracked_ips, |s| {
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
        let uah = challenge::ua_hash(req.user_agent());
        let now_s = now_ms / 1000;
        match c
            .signer
            .verify_solution(&token, &nonce, &ipk, &uah, now_s, cfg.challenge_ttl_secs)
        {
            Ok(_) => {
                inc(&self.stats.challenges_passed);
                let exp = now_s + cfg.pass_ttl_secs;
                let mut cookie = format!(
                    "{COOKIE_NAME}={}; Max-Age={}; Path=/; HttpOnly; SameSite=Lax",
                    c.signer.pass_cookie_value(&ipk, &uah, exp),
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

    /// The interstitial page sent when the action is Challenge.
    pub fn challenge_response(&self, req: &ReqView, now_ms: u64) -> http::Response<Bytes> {
        let c = self.cfg.load();
        let cfg = &c.cfg;
        inc(&self.stats.challenges_issued);
        let mut rnd = [0u8; 8];
        rand::fill(&mut rnd);
        let difficulty = cfg.challenge_difficulty.min(32);
        let token = c.signer.issue_token(
            &c.ip_binding(req.client_ip),
            &challenge::ua_hash(req.user_agent()),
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
            challenge::render_page(&token, difficulty, &back),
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
            "challenges": {
                "issued": g(&s.challenges_issued),
                "passed": g(&s.challenges_passed),
                "failed": g(&s.challenges_failed),
                "verify_rate_limited": g(&s.verify_rate_limited),
                "pass_cookie_requests": g(&s.pass_cookie_seen),
            },
            "rate_limited": g(&s.rate_limited),
            "rate_limit_bans": g(&s.rate_limit_bans),
            "trap_hits": g(&s.trap_hits),
            "scanner_bans": g(&s.scanner_bans),
            "scanner_agents": g(&s.scanner_agents),
            "ja4_tool_matches": g(&s.tls_tool_hits),
            "ai_crawlers": ai_map,
            "suspicion": {
                "low": g(&s.suspicion_low),
                "challenge": g(&s.suspicion_challenge),
                "block": g(&s.suspicion_block),
            },
        })
    }
}

/// Web Bot Auth: agents that sign requests announce themselves in `Signature-Agent`.
/// The signature itself is not verified here; the header is only used to name the agent.
fn signature_agent_name(req: &ReqView) -> Option<&'static str> {
    let v = req.header("signature-agent")?;
    Some(if v.contains("chatgpt.com") {
        "ChatGPT Agent"
    } else {
        "web-bot-auth agent"
    })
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
