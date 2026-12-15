//! Process-wide state shared by the proxy and the admin API.

use crate::admin::overrides::{Overrides, SavedBan};
use crate::config::Config;
use crate::core::{Mode, now_ms};
use crate::{audit, bot, detect, geo, rules};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use serde::Serialize;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

pub struct AppState {
    pub cfg: ArcSwap<Config>,
    pub cfg_path: Option<PathBuf>,
    pub detect: ArcSwap<detect::Engine>,
    pub rules: ArcSwap<rules::RuleSet>,
    pub bot: bot::BotGuard,
    pub audit: audit::Auditor,
    pub bans: Bans,
    /// Automatic bans narrowed to one client on an address (`bot.ban_scope`).
    pub soft_bans: crate::bot::softban::SoftBans,
    pub geo: ArcSwap<geo::Geo>,
    mode: AtomicU8,
    pub started: Instant,
    /// Config as read from the file, before console overrides.
    pub base_cfg: ArcSwap<Config>,
    /// Changes made in the web console, layered over the file config.
    pub overrides: parking_lot::Mutex<Overrides>,
    /// Where `overrides` is persisted (None = memory only).
    pub overrides_path: Option<PathBuf>,
    /// Console sign-in: providers, sessions, roles.
    pub auth: Arc<crate::auth::AuthService>,
    /// The cluster this state replicates through (set by `cluster::start`; None when off).
    pub cluster: std::sync::OnceLock<Arc<crate::cluster::Cluster>>,
    /// Last time (ms) a trusted proxy forwarded a request with `X-Forwarded-Proto: https` to a
    /// plain listener (0 = never since start): TLS is terminated in front of Denali.
    upstream_tls_ms: AtomicU64,
    /// This state, for background parts started later (the alert engine on a reload).
    me: std::sync::OnceLock<std::sync::Weak<AppState>>,
    /// Threat-intelligence feeds (`[[intel.feed]]`).
    pub intel: Arc<crate::intel::Intel>,
    /// GraphQL limits and OpenAPI schemas (`[api]`).
    pub apisec: ArcSwap<crate::apisec::ApiSec>,
    /// Response data-loss prevention (`[dlp]`).
    pub dlp: ArcSwap<crate::dlp::Dlp>,
    /// Account-takeover detection (`[[ato.endpoint]]`).
    pub ato: ArcSwap<crate::ato::Ato>,
    /// Object enumeration detection (`[bola]`).
    pub bola: ArcSwap<crate::bola::Bola>,
    /// Bearer token verification (`[[jwt]]`).
    pub jwt: ArcSwap<crate::apijwt::JwtGate>,
    /// Signed rule bundles loaded from `[bundles] dir`.
    pub bundles: ArcSwap<crate::detect::bundle::Loaded>,
    /// Endpoints seen in the traffic (`[api] discovery`).
    pub apis: crate::apisec::discovery::Catalog,
    /// Every version of the console overrides, oldest first (see [`OverridesVersion`]).
    pub history: parking_lot::Mutex<std::collections::VecDeque<OverridesVersion>>,
    history_path: Option<PathBuf>,
    /// Lines in the history file; it is rewritten with the kept versions past twice the limit.
    history_lines: AtomicUsize,
    /// Scheduled reports (`[[alert.report]]`): what each one last did.
    pub reports: crate::admin::schedule::Reports,
}

/// One version of the console overrides: who changed them, how, and the result.
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct OverridesVersion {
    pub version: u32,
    pub ts_ms: u64,
    pub actor: String,
    pub action: String,
    pub overrides: Overrides,
}

/// Versions kept (memory and file).
pub const HISTORY_KEEP: usize = 200;

/// `denali-console-history.jsonl` next to the overrides file.
fn history_path(overrides: Option<&std::path::Path>) -> Option<PathBuf> {
    let p = overrides?;
    Some(p.with_file_name("denali-console-history.jsonl"))
}

fn load_history(p: Option<&std::path::Path>) -> std::collections::VecDeque<OverridesVersion> {
    let mut out = std::collections::VecDeque::new();
    let Some(p) = p else { return out };
    let Ok(text) = std::fs::read_to_string(p) else {
        return out;
    };
    for line in text.lines() {
        if let Ok(v) = serde_json::from_str::<OverridesVersion>(line) {
            out.push_back(v);
        }
    }
    while out.len() > HISTORY_KEEP {
        out.pop_front();
    }
    out
}

impl AppState {
    pub fn new(base: Config, cfg_path: Option<PathBuf>) -> anyhow::Result<Arc<Self>> {
        let overrides_path = crate::admin::overrides::resolve_path(&base, cfg_path.as_deref());
        let overrides = match &overrides_path {
            Some(p) => Overrides::load(p)?,
            None => Overrides::default(),
        };
        let mut cfg = base.clone();
        overrides.apply(&mut cfg);
        let bundles = crate::detect::bundle::load_dir(&cfg.bundles);
        let detect = detect::Engine::for_config_with(&cfg, &bundles);
        let rules = rules::RuleSet::compile(&cfg.rules, &cfg.access)?;
        let apisec = crate::apisec::ApiSec::compile(&cfg.api)?;
        let dlp = crate::dlp::Dlp::compile(&cfg.dlp)?;
        let ato = crate::ato::Ato::compile(&cfg.ato)?;
        let bola = crate::bola::Bola::compile(&cfg.bola)?;
        let jwt = crate::apijwt::JwtGate::compile(&cfg.jwt)?;
        let state_dir = crate::persist::state_dir(&cfg);
        let bot = bot::BotGuard::with_state_dir(&cfg.bot, state_dir.as_deref());
        let audit = audit::Auditor::new(&cfg.audit)?;
        audit.configure_scopes(&cfg);
        let auth = crate::auth::AuthService::new(&cfg.auth, cfg.admin.resolve_token()?)?;
        auth.tokens
            .open(crate::auth::tokens::path_next_to(overrides_path.as_deref()))?;
        auth.users
            .load(crate::auth::local::UserStore::path_next_to(
                overrides_path.as_deref(),
            ))?;
        // Console sessions survive a restart; a local user removed, disabled or given another
        // role while Denali was down loses them.
        let now0 = now_ms();
        let restored = auth.sessions.open(
            overrides_path
                .as_deref()
                .map(|p| p.with_file_name(crate::auth::session::FILE_NAME)),
            now0,
        );
        let dropped = auth.revalidate_sessions();
        if restored > 0 {
            tracing::info!(restored, dropped, "console sessions restored");
        }
        let geo = geo::Geo::open(&cfg.geoip)?;
        let mode = cfg.waf.mode;
        let bans = Bans::open(&cfg.bot, state_dir.as_deref());
        let now = now_ms();
        for b in &overrides.bans {
            if b.until_ms == 0 || b.until_ms > now {
                bans.restore(b);
            }
        }
        if !overrides.is_empty() {
            tracing::info!(
                path = ?overrides_path,
                rules = overrides.rules.len(),
                bans = overrides.bans.len(),
                "console overrides loaded"
            );
        }
        let hist_path = history_path(overrides_path.as_deref());
        let mut history = load_history(hist_path.as_deref());
        if history.is_empty() && !overrides.is_empty() {
            history.push_back(OverridesVersion {
                version: overrides.version,
                ts_ms: overrides.updated_ms,
                actor: "denali".into(),
                action: "loaded".into(),
                overrides: overrides.clone(),
            });
        }
        let st = Arc::new(Self {
            cfg: ArcSwap::from_pointee(cfg),
            cfg_path,
            detect: ArcSwap::from_pointee(detect),
            rules: ArcSwap::from_pointee(rules),
            bot,
            audit,
            bans,
            soft_bans: Default::default(),
            geo: ArcSwap::from_pointee(geo),
            mode: AtomicU8::new(mode as u8),
            started: Instant::now(),
            base_cfg: ArcSwap::from_pointee(base),
            overrides: parking_lot::Mutex::new(overrides),
            overrides_path,
            auth,
            cluster: std::sync::OnceLock::new(),
            upstream_tls_ms: AtomicU64::new(0),
            me: std::sync::OnceLock::new(),
            intel: Arc::new(crate::intel::Intel::default()),
            apisec: ArcSwap::from_pointee(apisec),
            dlp: ArcSwap::from_pointee(dlp),
            ato: ArcSwap::from_pointee(ato),
            bola: ArcSwap::from_pointee(bola),
            jwt: ArcSwap::from_pointee(jwt),
            bundles: ArcSwap::from_pointee(bundles),
            apis: crate::apisec::discovery::Catalog::default(),
            history_lines: AtomicUsize::new(
                hist_path
                    .as_deref()
                    .and_then(|p| std::fs::read_to_string(p).ok())
                    .map_or(0, |t| t.lines().count()),
            ),
            history: parking_lot::Mutex::new(history),
            history_path: hist_path,
            reports: Default::default(),
        });
        let _ = st.me.set(Arc::downgrade(&st));
        st.reports
            .load(st.overrides_path.as_deref().and_then(|p| p.parent()));
        st.start_alerts(&st.cfg.load())?;
        st.configure_rate_store(&st.cfg.load());
        st.schedule_under_attack_end();
        st.apis.set_capacity(if st.cfg.load().api.discovery {
            st.cfg.load().api.discovery_capacity
        } else {
            0
        });
        {
            let cfg = st.cfg.load();
            st.intel
                .configure(&cfg.intel, crate::persist::state_dir(&cfg).as_deref());
        }
        Ok(st)
    }

    /// Cluster-wide rate limits (`[rate_store]`): start, replace (config changed) or stop.
    fn configure_rate_store(&self, cfg: &Config) {
        let cur = self.bot.dist();
        if !cfg.rate_store.enabled() {
            if cur.is_some() {
                self.bot.set_dist(None);
                tracing::info!("rate_store off: rate limits are per node");
            }
            return;
        }
        if cur.as_ref().is_some_and(|d| *d.config() == cfg.rate_store) {
            return;
        }
        let d = Arc::new(crate::ratestore::Dist::new(&cfg.rate_store));
        match crate::ratestore::start(&d) {
            Ok(()) => {
                tracing::info!(store = %d.status()["store"], window_secs = cfg.rate_store.window_secs, "rate limits counted across the cluster");
                self.bot.set_dist(Some(d));
            }
            Err(e) => {
                tracing::error!(error = %e, "rate_store could not start: rate limits stay per node");
                self.bot.set_dist(None);
            }
        }
    }

    /// Start the alert engine when `[alert]` has rules or channels, or hand it a new config.
    /// Re-read `[bundles] dir` and rebuild the detection engine with it (after a console import
    /// or removal). Returns what loaded.
    pub fn reload_bundles(&self) -> Arc<crate::detect::bundle::Loaded> {
        let cfg = self.cfg.load();
        let loaded = Arc::new(crate::detect::bundle::load_dir(&cfg.bundles));
        self.detect
            .store(Arc::new(detect::Engine::for_config_with(&cfg, &loaded)));
        self.bundles.store(loaded.clone());
        loaded
    }

    fn start_alerts(&self, cfg: &Config) -> anyhow::Result<()> {
        if let Some(e) = self.audit.alerts() {
            e.reconfigure(&cfg.alert);
            return Ok(());
        }
        if cfg.alert.rules.is_empty() && cfg.alert.channels.is_empty() {
            return Ok(());
        }
        let me = self.me.get().cloned().unwrap_or_default();
        let e = crate::alert::Engine::start(&cfg.alert, me)?;
        self.audit.set_alerts(e);
        tracing::info!(
            rules = cfg.alert.rules.len(),
            channels = cfg.alert.channels.len(),
            "alert engine started"
        );
        Ok(())
    }

    pub fn mode(&self) -> Mode {
        match self.mode.load(Ordering::Relaxed) {
            1 => Mode::Monitor,
            _ => Mode::Block,
        }
    }

    pub fn set_mode(&self, m: Mode) {
        self.mode.store(m as u8, Ordering::Relaxed);
    }

    /// A trusted proxy sent `X-Forwarded-Proto: https` over a plain connection. Stored at most
    /// once a second, so the hot path stays a shared read.
    pub fn note_upstream_tls(&self) {
        let now = now_ms();
        if now.saturating_sub(self.upstream_tls_ms.load(Ordering::Relaxed)) >= 1000 {
            self.upstream_tls_ms.store(now, Ordering::Relaxed);
        }
    }

    /// When a trusted proxy last reported HTTPS (see [`Self::note_upstream_tls`]); None = never.
    pub fn upstream_tls_seen_ms(&self) -> Option<u64> {
        Some(self.upstream_tls_ms.load(Ordering::Relaxed)).filter(|t| *t > 0)
    }

    /// Mode for a request to this Host: a per-host / per-route mode of `cfg` (the live config),
    /// else the global mode.
    pub fn mode_for(&self, cfg: &Config, host: &str) -> Mode {
        cfg.mode_override(host)
            .map(|(m, _)| m)
            .unwrap_or_else(|| self.mode())
    }

    /// The cluster this node belongs to (None when `[cluster]` is off).
    pub fn cluster(&self) -> Option<&Arc<crate::cluster::Cluster>> {
        self.cluster.get()
    }

    /// Bot settings to run: the configured ones, rate limits divided by the live node count when
    /// the cluster asks for it.
    pub fn effective_bot(&self, cfg: &crate::bot::BotConfig) -> crate::bot::BotConfig {
        crate::cluster::effective_bot_for(self.cluster(), cfg)
    }

    /// Lift a ban here and on the other cluster nodes (client bans on the address too).
    pub fn unban(&self, ip: &IpAddr) -> bool {
        let soft = self.soft_bans.remove_ip(self.bans.key(*ip)) > 0;
        let had = self.bans.unban(ip) || soft;
        if let Some(c) = self.cluster() {
            c.record_unban(*ip);
        }
        had
    }

    /// An automatic ban under `bot.ban_scope`: the whole address (replicated to the cluster), or
    /// only this client on it (user agent or JA4; this node only).
    pub fn auto_ban_client(
        &self,
        ip: IpAddr,
        ua: &str,
        ja4: Option<&str>,
        secs: u64,
        reason: String,
    ) {
        let scope = self.cfg.load().bot.ban_scope;
        match crate::bot::softban::fingerprint(scope, ua, ja4) {
            Some(fp) => {
                // A script rotating its user agent collects client bans: past a few, the whole
                // address goes.
                if self
                    .soft_bans
                    .ban(self.bans.key(ip), fp, secs, reason.clone(), now_ms())
                {
                    self.auto_ban(
                        ip,
                        secs,
                        format!(
                            "{} client bans on this address in {} min (last: {reason})",
                            crate::bot::softban::ESCALATE_AFTER,
                            crate::bot::softban::ESCALATE_WINDOW_MS / 60_000
                        ),
                    );
                }
            }
            None => self.auto_ban(ip, secs, reason),
        }
    }

    /// Apply an automatic ban here and replicate it to the other cluster nodes.
    pub fn auto_ban(&self, ip: IpAddr, secs: u64, reason: String) {
        if let Some(c) = self.cluster() {
            c.record_ban(ip, secs, &reason);
        }
        self.bans.ban(ip, secs, reason);
    }

    /// Re-read the config file and swap the engine, rules and bot settings in place.
    /// Listeners and the audit sink are not restarted.
    /// A failure counts as `denali_errors_total{kind="config_reload"}`; the caller logs it.
    pub fn reload(&self) -> anyhow::Result<()> {
        let r = self.reload_inner();
        if r.is_err() {
            crate::metrics::error(crate::metrics::ErrorKind::ConfigReload);
        }
        r
    }

    fn reload_inner(&self) -> anyhow::Result<()> {
        let path = self
            .cfg_path
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no config file to reload"))?;
        let base = Config::load(path)?;
        let mut cfg = base.clone();
        self.overrides.lock().apply(&mut cfg);
        let rules = rules::RuleSet::compile(&cfg.rules, &cfg.access)?;
        let apisec = crate::apisec::ApiSec::compile(&cfg.api)?;
        let dlp = crate::dlp::Dlp::compile(&cfg.dlp)?;
        let ato = (cfg.ato != self.cfg.load().ato)
            .then(|| crate::ato::Ato::compile(&cfg.ato))
            .transpose()?;
        let bola = (cfg.bola != self.cfg.load().bola)
            .then(|| crate::bola::Bola::compile(&cfg.bola))
            .transpose()?;
        // Recompiled on every reload: a jwks_file may have been replaced (key rotation offline).
        let jwt = crate::apijwt::JwtGate::compile(&cfg.jwt)?;
        let geo = geo::Geo::open(&cfg.geoip)?;
        // Validate the sign-in providers before anything is swapped.
        let token = cfg.admin.resolve_token()?;
        self.auth.reload(&cfg.auth, token)?;
        self.geo.store(Arc::new(geo));
        self.audit.configure_scopes(&cfg);
        // Bundle files are re-read on every reload (a new version dropped into the directory).
        let bundles = crate::detect::bundle::load_dir(&cfg.bundles);
        self.detect
            .store(Arc::new(detect::Engine::for_config_with(&cfg, &bundles)));
        self.bundles.store(Arc::new(bundles));
        self.rules.store(Arc::new(rules));
        self.apisec.store(Arc::new(apisec));
        self.dlp.store(Arc::new(dlp));
        // Counts survive a reload that does not change [ato].
        if let Some(a) = ato {
            self.ato.store(Arc::new(a));
        }
        if let Some(b) = bola {
            self.bola.store(Arc::new(b));
        }
        let jwt = Arc::new(jwt);
        self.jwt.store(jwt.clone());
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move { jwt.prime().await });
        }
        self.apis.set_capacity(if cfg.api.discovery {
            cfg.api.discovery_capacity
        } else {
            0
        });
        self.bot.reconfigure(&self.effective_bot(&cfg.bot));
        self.bans.configure(&cfg.bot);
        self.set_mode(cfg.waf.mode);
        self.start_alerts(&cfg)?;
        self.configure_rate_store(&cfg);
        if cfg.intel != self.cfg.load().intel {
            self.intel
                .configure(&cfg.intel, crate::persist::state_dir(&cfg).as_deref());
        }
        self.cfg.store(Arc::new(cfg));
        self.base_cfg.store(Arc::new(base));
        Ok(())
    }

    /// Change the console overrides: validate the result, persist it atomically, then apply it to
    /// the running rules, bot policy and mode. Nothing changes if validation or saving fails.
    /// When under-attack mode was switched on for a limited time, switch it off at the end (the
    /// proxy already treats it as off from then on; this records it and tells the cluster).
    pub fn schedule_under_attack_end(self: &Arc<Self>) {
        let (on, until) = {
            let o = self.overrides.lock();
            (
                o.bot.challenge_all == Some(true),
                o.bot.challenge_all_until_ms,
            )
        };
        let (true, Some(until)) = (on, until) else {
            return;
        };
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let me = Arc::downgrade(self);
        rt.spawn(async move {
            let wait = until.saturating_sub(now_ms());
            tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
            let Some(st) = me.upgrade() else { return };
            // Only if nobody changed it meanwhile.
            if st.overrides.lock().bot.challenge_all_until_ms != Some(until) {
                return;
            }
            let r = st.update_overrides(|o| {
                o.bot.challenge_all = Some(false);
                o.bot.challenge_all_until_ms = None;
            });
            match r {
                Ok(()) => {
                    tracing::info!("under-attack mode ended (time limit reached)");
                    st.audit
                        .record_admin(
                            "denali",
                            "under_attack_ended",
                            serde_json::json!({ "until_ms": until }),
                        )
                        .await;
                }
                Err(e) => tracing::error!(error = %e, "could not switch under-attack mode off"),
            }
        });
    }

    /// [`Self::update_overrides_by`] for changes the node makes itself.
    pub fn update_overrides(&self, f: impl FnOnce(&mut Overrides)) -> anyhow::Result<()> {
        self.update_overrides_by("denali", "change", f)
    }

    /// Change the console overrides and keep the result as a new version (who, what).
    pub fn update_overrides_by(
        &self,
        actor: &str,
        action: &str,
        f: impl FnOnce(&mut Overrides),
    ) -> anyhow::Result<()> {
        let next = self.apply_overrides_change(f)?;
        let v = OverridesVersion {
            version: next.version,
            ts_ms: next.updated_ms,
            actor: actor.to_string(),
            action: action.to_string(),
            overrides: next,
        };
        if let Some(p) = &self.history_path {
            let line = serde_json::to_string(&v).unwrap_or_default();
            let mut h = self.history.lock();
            let rewrite = self.history_lines.fetch_add(1, Ordering::Relaxed) + 1 > HISTORY_KEEP * 2;
            h.push_back(v);
            while h.len() > HISTORY_KEEP {
                h.pop_front();
            }
            let r = if rewrite {
                let all: String = h
                    .iter()
                    .filter_map(|x| serde_json::to_string(x).ok())
                    .map(|l| l + "\n")
                    .collect();
                self.history_lines.store(h.len(), Ordering::Relaxed);
                std::fs::write(p, all)
            } else {
                use std::io::Write as _;
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)
                    .and_then(|mut f| f.write_all(format!("{line}\n").as_bytes()))
            };
            if let Err(e) = r {
                tracing::warn!(error = %e, path = %p.display(), "could not write the console change history");
            }
        } else {
            let mut h = self.history.lock();
            h.push_back(v);
            while h.len() > HISTORY_KEEP {
                h.pop_front();
            }
        }
        Ok(())
    }

    fn apply_overrides_change(&self, f: impl FnOnce(&mut Overrides)) -> anyhow::Result<Overrides> {
        let mut guard = self.overrides.lock();
        let mut next = guard.clone();
        f(&mut next);
        next.version = next.version.wrapping_add(1);
        next.updated_ms = now_ms();
        let mut cfg = (**self.base_cfg.load()).clone();
        next.apply(&mut cfg);
        let rules = rules::RuleSet::compile(&cfg.rules, &cfg.access)?;
        let alerts_changed = serde_json::to_value(&guard.alert_channels).ok()
            != serde_json::to_value(&next.alert_channels).ok()
            || serde_json::to_value(&guard.alert_rules).ok()
                != serde_json::to_value(&next.alert_rules).ok();
        if alerts_changed {
            cfg.alert.validate()?;
        }
        // Service clients, path limits, trusted networks, body overrides, branding: the whole
        // config is checked as at load.
        if crate::admin::overrides::traffic_value(&guard)
            != crate::admin::overrides::traffic_value(&next)
        {
            cfg.validate()?;
        }
        if let Some(p) = &self.overrides_path {
            next.save(p)?;
        }
        if let Some(c) = self.cluster() {
            c.record_overrides(&guard, &next);
        }
        // Console exceptions (`[[detect.exclusion]]`) live in the detection engine.
        if guard.exclusions != next.exclusions
            || guard.detect_disabled != next.detect_disabled
            || guard.packs != next.packs
        {
            self.detect.store(Arc::new(detect::Engine::for_config_with(
                &cfg,
                &self.bundles.load(),
            )));
        }
        self.rules.store(Arc::new(rules));
        self.bot.reconfigure(&self.effective_bot(&cfg.bot));
        self.set_mode(cfg.waf.mode);
        if alerts_changed && let Err(e) = self.start_alerts(&cfg) {
            tracing::error!(error = %e, "alert engine did not take the console change");
        }
        self.cfg.store(Arc::new(cfg));
        *guard = next.clone();
        Ok(next)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct BanEntry {
    pub created_ms: u64,
    /// 0 = permanent.
    pub until_ms: u64,
    pub reason: String,
    /// Prefix length the ban covers: 32 for IPv4, `bot.ipv6_prefix` for IPv6.
    pub prefix_len: u8,
}

/// Temporary or permanent IP bans (from traps, rate limits or the admin API).
///
/// * IPv6 addresses are banned per prefix (`bot.ipv6_prefix`, default /64, the same unit the rate
///   limiter tracks), so hopping inside one subscriber's /64 does not escape a ban. `check`,
///   `unban` and `ban` all normalize the address; `list` reports the address as banned.
/// * At most `bot.max_bans` entries; beyond it the bans that expire first are dropped
///   (permanent bans last). Eviction is O(log n) via an expiry index, never a scan.
/// * With a state directory every change is appended to `denali-bans.jsonl` by a background
///   thread (see `crate::persist`) and replayed at start, expired entries dropped.
pub struct Bans {
    inner: Arc<BansInner>,
}

struct BansInner {
    /// Key (IPv4 address or IPv6 prefix) -> (address as banned, entry).
    map: DashMap<IpAddr, (IpAddr, BanEntry)>,
    /// (until or u64::MAX for permanent, created, key): the eviction order. Every map mutation
    /// happens under this lock, so the journal sees changes in the order they were made.
    index: parking_lot::Mutex<std::collections::BTreeSet<(u64, u64, IpAddr)>>,
    max: AtomicUsize,
    v6_prefix: AtomicU8,
    journal: std::sync::OnceLock<crate::persist::Journal>,
    evicted: AtomicU64,
}

impl Default for Bans {
    fn default() -> Self {
        Self::new(200_000, 64)
    }
}

fn expiry_key(until_ms: u64) -> u64 {
    if until_ms == 0 { u64::MAX } else { until_ms }
}

impl Bans {
    /// In-memory ban list.
    pub fn new(max: usize, v6_prefix: u8) -> Self {
        Self {
            inner: Arc::new(BansInner {
                map: DashMap::new(),
                index: Default::default(),
                max: AtomicUsize::new(max.max(1)),
                v6_prefix: AtomicU8::new(v6_prefix.min(128)),
                journal: std::sync::OnceLock::new(),
                evicted: AtomicU64::new(0),
            }),
        }
    }

    /// Ban list for this config: replays and compacts the journal in `dir` (if any) and keeps
    /// appending to it. A journal that cannot be opened leaves the list in memory only (logged).
    pub fn open(cfg: &crate::bot::BotConfig, dir: Option<&std::path::Path>) -> Self {
        let bans = Self::new(cfg.max_bans, cfg.ipv6_prefix);
        let Some(dir) = dir else { return bans };
        let path = dir.join(crate::persist::BANS_FILE);
        let now = now_ms();
        let records =
            std::fs::create_dir_all(dir).and_then(|_| crate::persist::read_journal(&path));
        let records = match records {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "ban journal not readable; bans are memory-only");
                return bans;
            }
        };
        for r in records {
            match r {
                crate::persist::BanRecord::Ban {
                    ip,
                    created_ms,
                    until_ms,
                    reason,
                } if until_ms == 0 || until_ms > now => {
                    bans.insert(ip, created_ms, until_ms, reason, false);
                }
                crate::persist::BanRecord::Unban { ip } => {
                    bans.remove(&ip, false);
                }
                _ => {}
            }
        }
        let live = bans.snapshot();
        if let Err(e) = crate::persist::write_snapshot(&path, &live) {
            tracing::warn!(path = %path.display(), error = %e, "ban journal not writable; bans are memory-only");
            return bans;
        }
        let weak = Arc::downgrade(&bans.inner);
        match crate::persist::Journal::start(
            path.clone(),
            move || weak.upgrade().map(|i| Bans { inner: i }.snapshot()),
            live.len(),
        ) {
            Ok(j) => {
                let _ = bans.inner.journal.set(j);
                if !live.is_empty() {
                    tracing::info!(path = %path.display(), bans = live.len(), "bans restored");
                }
            }
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "ban journal writer not started")
            }
        }
        bans
    }

    /// Apply a reloaded config (cap and IPv6 prefix; existing keys keep their prefix).
    pub fn configure(&self, cfg: &crate::bot::BotConfig) {
        self.inner.max.store(cfg.max_bans.max(1), Ordering::Relaxed);
        self.inner
            .v6_prefix
            .store(cfg.ipv6_prefix.min(128), Ordering::Relaxed);
    }

    pub(crate) fn key(&self, ip: IpAddr) -> IpAddr {
        crate::bot::state::client_key(ip, self.inner.v6_prefix.load(Ordering::Relaxed))
    }

    fn snapshot(&self) -> Vec<crate::persist::BanRecord> {
        let now = now_ms();
        self.inner
            .map
            .iter()
            .filter(|e| e.1.until_ms == 0 || e.1.until_ms > now)
            .map(|e| crate::persist::BanRecord::Ban {
                ip: e.0,
                created_ms: e.1.created_ms,
                until_ms: e.1.until_ms,
                reason: e.1.reason.clone(),
            })
            .collect()
    }

    fn insert(&self, ip: IpAddr, created_ms: u64, until_ms: u64, reason: String, journal: bool) {
        let key = self.key(ip);
        let prefix_len = match key {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => self.inner.v6_prefix.load(Ordering::Relaxed),
        };
        let mut idx = self.inner.index.lock();
        if let Some(old) = self
            .inner
            .map
            .get(&key)
            .map(|e| (e.1.until_ms, e.1.created_ms))
        {
            idx.remove(&(expiry_key(old.0), old.1, key));
        } else {
            let max = self.inner.max.load(Ordering::Relaxed);
            while self.inner.map.len() >= max {
                let Some(first) = idx.pop_first() else { break };
                self.inner.map.remove(&first.2);
                self.inner.evicted.fetch_add(1, Ordering::Relaxed);
            }
        }
        idx.insert((expiry_key(until_ms), created_ms, key));
        if journal && let Some(j) = self.inner.journal.get() {
            j.send(crate::persist::BanRecord::Ban {
                ip,
                created_ms,
                until_ms,
                reason: reason.clone(),
            });
        }
        self.inner.map.insert(
            key,
            (
                ip,
                BanEntry {
                    created_ms,
                    until_ms,
                    reason,
                    prefix_len,
                },
            ),
        );
    }

    fn remove(&self, ip: &IpAddr, journal: bool) -> bool {
        let key = self.key(*ip);
        let mut idx = self.inner.index.lock();
        let Some((_, (_, e))) = self.inner.map.remove(&key) else {
            return false;
        };
        idx.remove(&(expiry_key(e.until_ms), e.created_ms, key));
        if journal && let Some(j) = self.inner.journal.get() {
            j.send(crate::persist::BanRecord::Unban { ip: key });
        }
        true
    }

    pub fn ban(&self, ip: IpAddr, secs: u64, reason: impl Into<String>) {
        let now = now_ms();
        let until = if secs == 0 { 0 } else { now + secs * 1000 };
        self.insert(ip, now, until, reason.into(), true);
    }

    /// Re-insert a ban saved by the console (keeps its original times). Not journaled: the
    /// console file already holds it.
    pub fn restore(&self, b: &SavedBan) {
        self.insert(b.ip, b.created_ms, b.until_ms, b.reason.clone(), false);
    }

    pub fn unban(&self, ip: &IpAddr) -> bool {
        self.remove(ip, true)
    }

    /// The ban covering `ip` (its IPv4 address or IPv6 prefix), if any. Lock-free on a miss.
    pub fn check(&self, ip: &IpAddr, now: u64) -> Option<BanEntry> {
        let key = self.key(*ip);
        let e = self.inner.map.get(&key)?;
        if e.1.until_ms != 0 && e.1.until_ms <= now {
            let stale = (expiry_key(e.1.until_ms), e.1.created_ms, key);
            drop(e);
            let mut idx = self.inner.index.lock();
            if self
                .inner
                .map
                .remove_if(&key, |_, v| v.1.until_ms != 0 && v.1.until_ms <= now)
                .is_some()
            {
                idx.remove(&stale);
            }
            return None;
        }
        Some(e.1.clone())
    }

    /// Active bans as (address as banned, entry). `prefix_len` tells how much the ban covers.
    pub fn list(&self) -> Vec<(IpAddr, BanEntry)> {
        let now = now_ms();
        self.inner
            .map
            .iter()
            .filter(|e| e.1.until_ms == 0 || e.1.until_ms > now)
            .map(|e| (e.0, e.1.clone()))
            .collect()
    }

    /// Drop expired bans: pops from the front of the expiry index, no full scan.
    pub fn purge(&self) {
        let now = now_ms();
        let mut idx = self.inner.index.lock();
        while let Some(&(until, _, key)) = idx.first() {
            if until == u64::MAX || until > now {
                break;
            }
            idx.pop_first();
            self.inner.map.remove(&key);
        }
    }

    pub fn len(&self) -> usize {
        self.inner.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.map.is_empty()
    }

    /// Bans dropped because the list was full.
    pub fn evicted(&self) -> u64 {
        self.inner.evicted.load(Ordering::Relaxed)
    }

    /// Wait until every change so far is in the journal (tests, shutdown). False without a journal.
    pub fn flush(&self) -> bool {
        self.inner.journal.get().is_some_and(|j| j.flush())
    }
}
