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
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;

pub struct AppState {
    pub cfg: ArcSwap<Config>,
    pub cfg_path: Option<PathBuf>,
    pub detect: ArcSwap<detect::Engine>,
    pub rules: ArcSwap<rules::RuleSet>,
    pub bot: bot::BotGuard,
    pub audit: audit::Auditor,
    pub bans: Bans,
    pub geo: ArcSwap<geo::Geo>,
    mode: AtomicU8,
    pub started: Instant,
    /// Config as read from the file, before console overrides.
    pub base_cfg: ArcSwap<Config>,
    /// Changes made in the web console, layered over the file config.
    pub overrides: parking_lot::Mutex<Overrides>,
    /// Where `overrides` is persisted (None = memory only).
    pub overrides_path: Option<PathBuf>,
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
        let detect = detect::Engine::new(&cfg.detect);
        let rules = rules::RuleSet::compile(&cfg.rules, &cfg.access)?;
        let bot = bot::BotGuard::new(&cfg.bot);
        let audit = audit::Auditor::new(&cfg.audit)?;
        let geo = geo::Geo::open(&cfg.geoip)?;
        let mode = cfg.waf.mode;
        let bans = Bans::default();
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
        Ok(Arc::new(Self {
            cfg: ArcSwap::from_pointee(cfg),
            cfg_path,
            detect: ArcSwap::from_pointee(detect),
            rules: ArcSwap::from_pointee(rules),
            bot,
            audit,
            bans,
            geo: ArcSwap::from_pointee(geo),
            mode: AtomicU8::new(mode as u8),
            started: Instant::now(),
            base_cfg: ArcSwap::from_pointee(base),
            overrides: parking_lot::Mutex::new(overrides),
            overrides_path,
        }))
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

    /// Re-read the config file and swap the engine, rules and bot settings in place.
    /// Listeners and the audit sink are not restarted.
    pub fn reload(&self) -> anyhow::Result<()> {
        let path = self
            .cfg_path
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no config file to reload"))?;
        let base = Config::load(path)?;
        let mut cfg = base.clone();
        self.overrides.lock().apply(&mut cfg);
        let rules = rules::RuleSet::compile(&cfg.rules, &cfg.access)?;
        let geo = geo::Geo::open(&cfg.geoip)?;
        self.geo.store(Arc::new(geo));
        self.detect
            .store(Arc::new(detect::Engine::new(&cfg.detect)));
        self.rules.store(Arc::new(rules));
        self.bot.reconfigure(&cfg.bot);
        self.set_mode(cfg.waf.mode);
        self.cfg.store(Arc::new(cfg));
        self.base_cfg.store(Arc::new(base));
        Ok(())
    }

    /// Change the console overrides: validate the result, persist it atomically, then apply it to
    /// the running rules, bot policy and mode. Nothing changes if validation or saving fails.
    pub fn update_overrides(&self, f: impl FnOnce(&mut Overrides)) -> anyhow::Result<()> {
        let mut guard = self.overrides.lock();
        let mut next = guard.clone();
        f(&mut next);
        next.version = next.version.wrapping_add(1);
        next.updated_ms = now_ms();
        let mut cfg = (**self.base_cfg.load()).clone();
        next.apply(&mut cfg);
        let rules = rules::RuleSet::compile(&cfg.rules, &cfg.access)?;
        if let Some(p) = &self.overrides_path {
            next.save(p)?;
        }
        self.rules.store(Arc::new(rules));
        self.bot.reconfigure(&cfg.bot);
        self.set_mode(cfg.waf.mode);
        self.cfg.store(Arc::new(cfg));
        *guard = next;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct BanEntry {
    pub created_ms: u64,
    /// 0 = permanent.
    pub until_ms: u64,
    pub reason: String,
}

/// Temporary or permanent IP bans (from traps, rate limits or the admin API).
#[derive(Default)]
pub struct Bans {
    map: DashMap<IpAddr, BanEntry>,
}

impl Bans {
    pub fn ban(&self, ip: IpAddr, secs: u64, reason: impl Into<String>) {
        let now = now_ms();
        let until = if secs == 0 { 0 } else { now + secs * 1000 };
        self.map.insert(
            ip,
            BanEntry {
                created_ms: now,
                until_ms: until,
                reason: reason.into(),
            },
        );
    }

    /// Re-insert a ban saved by the console (keeps its original times).
    pub fn restore(&self, b: &SavedBan) {
        self.map.insert(
            b.ip,
            BanEntry {
                created_ms: b.created_ms,
                until_ms: b.until_ms,
                reason: b.reason.clone(),
            },
        );
    }

    pub fn unban(&self, ip: &IpAddr) -> bool {
        self.map.remove(ip).is_some()
    }

    pub fn check(&self, ip: &IpAddr, now: u64) -> Option<BanEntry> {
        let e = self.map.get(ip)?;
        if e.until_ms != 0 && e.until_ms <= now {
            drop(e);
            self.map.remove(ip);
            return None;
        }
        Some(e.clone())
    }

    pub fn list(&self) -> Vec<(IpAddr, BanEntry)> {
        let now = now_ms();
        self.map
            .iter()
            .filter(|e| e.until_ms == 0 || e.until_ms > now)
            .map(|e| (*e.key(), e.value().clone()))
            .collect()
    }

    pub fn purge(&self) {
        let now = now_ms();
        self.map.retain(|_, e| e.until_ms == 0 || e.until_ms > now);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}
