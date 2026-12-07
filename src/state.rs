//! Process-wide state shared by the proxy and the admin API.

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
}

impl AppState {
    pub fn new(cfg: Config, cfg_path: Option<PathBuf>) -> anyhow::Result<Arc<Self>> {
        let detect = detect::Engine::new(&cfg.detect);
        let rules = rules::RuleSet::compile(&cfg.rules, &cfg.access)?;
        let bot = bot::BotGuard::new(&cfg.bot);
        let audit = audit::Auditor::new(&cfg.audit)?;
        let geo = geo::Geo::open(&cfg.geoip)?;
        let mode = cfg.waf.mode;
        Ok(Arc::new(Self {
            cfg: ArcSwap::from_pointee(cfg),
            cfg_path,
            detect: ArcSwap::from_pointee(detect),
            rules: ArcSwap::from_pointee(rules),
            bot,
            audit,
            bans: Bans::default(),
            geo: ArcSwap::from_pointee(geo),
            mode: AtomicU8::new(mode as u8),
            started: Instant::now(),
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
        let cfg = Config::load(path)?;
        let rules = rules::RuleSet::compile(&cfg.rules, &cfg.access)?;
        let geo = geo::Geo::open(&cfg.geoip)?;
        self.geo.store(Arc::new(geo));
        self.detect
            .store(Arc::new(detect::Engine::new(&cfg.detect)));
        self.rules.store(Arc::new(rules));
        self.bot.reconfigure(&cfg.bot);
        self.set_mode(cfg.waf.mode);
        self.cfg.store(Arc::new(cfg));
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
