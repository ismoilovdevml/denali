//! Changes made in the web console (mode, bot policy, custom rules, bans), persisted as JSON and
//! layered over `denali.toml` at startup and on every reload. The file is replaced atomically
//! (write to a temp file in the same directory, fsync, rename).

use crate::config::Config;
use crate::core::{Action, Mode};
use crate::rules::RuleConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const FILE_NAME: &str = "denali-console.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BotOverrides {
    /// "Under attack" mode: challenge every challengeable request.
    pub challenge_all: Option<bool>,
    pub ai_default_action: Option<Action>,
    /// Per-agent policy, by name from the built-in table.
    pub ai_crawlers: BTreeMap<String, Action>,
    pub heuristics_enabled: Option<bool>,
    pub challenge_enabled: Option<bool>,
    pub trap_enabled: Option<bool>,
    pub scanner_enabled: Option<bool>,
    pub rate_limit_enabled: Option<bool>,
    pub block_scanner_agents: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SavedBan {
    pub ip: IpAddr,
    pub created_ms: u64,
    /// 0 = permanent.
    pub until_ms: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Overrides {
    pub version: u32,
    pub updated_ms: u64,
    pub mode: Option<Mode>,
    pub bot: BotOverrides,
    /// Rules created in the console; appended after the `[[rule]]`s of the config file.
    pub rules: Vec<RuleConfig>,
    /// Bans made from the console.
    pub bans: Vec<SavedBan>,
}

impl Overrides {
    pub fn is_empty(&self) -> bool {
        self.mode.is_none()
            && self.bot == BotOverrides::default()
            && self.rules.is_empty()
            && self.bans.is_empty()
    }

    /// Layer the overrides over a config loaded from the file.
    pub fn apply(&self, cfg: &mut Config) {
        if let Some(m) = self.mode {
            cfg.waf.mode = m;
        }
        let b = &self.bot;
        let bc = &mut cfg.bot;
        let set = |dst: &mut bool, v: Option<bool>| {
            if let Some(v) = v {
                *dst = v;
            }
        };
        set(&mut bc.challenge_all, b.challenge_all);
        set(&mut bc.heuristics_enabled, b.heuristics_enabled);
        set(&mut bc.challenge_enabled, b.challenge_enabled);
        set(&mut bc.trap_enabled, b.trap_enabled);
        set(&mut bc.scanner_enabled, b.scanner_enabled);
        set(&mut bc.rate_limit_enabled, b.rate_limit_enabled);
        set(&mut bc.block_scanner_agents, b.block_scanner_agents);
        if let Some(a) = b.ai_default_action {
            bc.ai_default_action = a;
        }
        for (name, action) in &b.ai_crawlers {
            // The bot module matches names case-insensitively: drop any spelling from the file.
            bc.ai_crawlers.retain(|k, _| !k.eq_ignore_ascii_case(name));
            bc.ai_crawlers.insert(name.clone(), *action);
        }
        cfg.rules.extend(self.rules.iter().cloned());
    }

    /// Load the file; a missing file is an empty set of overrides.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| {
                anyhow::anyhow!(
                    "console overrides {}: {e} (fix or move the file away)",
                    path.display()
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(anyhow::anyhow!("console overrides {}: {e}", path.display())),
        }
    }

    /// Atomic replace: temp file in the same directory, fsync, rename, fsync the directory.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir)?;
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(format!(".tmp-{}", std::process::id()));
        let tmp = PathBuf::from(tmp);
        let data = serde_json::to_vec_pretty(self)?;
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            f.write_all(&data)?;
            f.write_all(b"\n")?;
            f.sync_all()?;
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }
}

/// Where console changes are stored: `[admin] state_file`, else next to the audit log, else next to
/// the config file. None = not persisted (tests, or no file paths configured).
pub fn resolve_path(cfg: &Config, cfg_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = cfg.admin.state_file.as_deref().filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    if let Some(a) = cfg.audit.path.as_deref().filter(|p| !p.is_empty()) {
        let dir = Path::new(a).parent().unwrap_or(Path::new(""));
        return Some(dir.join(FILE_NAME));
    }
    cfg_path.map(|p| p.parent().unwrap_or(Path::new("")).join(FILE_NAME))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_layers_over_file_config() {
        let mut cfg = Config::default();
        cfg.bot.ai_crawlers.insert("gptbot".into(), Action::Allow);
        let ov = Overrides {
            mode: Some(Mode::Monitor),
            bot: BotOverrides {
                challenge_all: Some(true),
                ai_default_action: Some(Action::Block),
                ai_crawlers: [("GPTBot".to_string(), Action::Challenge)].into(),
                trap_enabled: Some(false),
                ..Default::default()
            },
            rules: vec![RuleConfig {
                id: "ui-1".into(),
                action: Some(Action::Block),
                countries: vec!["XX".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        ov.apply(&mut cfg);
        assert_eq!(cfg.waf.mode, Mode::Monitor);
        assert!(cfg.bot.challenge_all);
        assert!(!cfg.bot.trap_enabled);
        assert_eq!(cfg.bot.ai_default_action, Action::Block);
        assert_eq!(cfg.bot.ai_crawlers.len(), 1);
        assert_eq!(cfg.bot.ai_crawlers["GPTBot"], Action::Challenge);
        assert_eq!(cfg.rules.last().unwrap().id, "ui-1");
    }

    #[test]
    fn save_is_atomic_and_round_trips() {
        let dir = std::env::temp_dir().join(format!(
            "denali-ov-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let p = dir.join("sub").join(FILE_NAME);
        assert!(Overrides::load(&p).unwrap().is_empty());
        let ov = Overrides {
            version: 1,
            bans: vec![SavedBan {
                ip: "2001:db8::1".parse().unwrap(),
                created_ms: 1,
                until_ms: 0,
                reason: "x".into(),
            }],
            ..Default::default()
        };
        ov.save(&p).unwrap();
        let back = Overrides::load(&p).unwrap();
        assert_eq!(back.bans, ov.bans);
        let leftovers: Vec<_> = std::fs::read_dir(p.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
        std::fs::write(&p, b"{not json").unwrap();
        assert!(Overrides::load(&p).is_err());
    }
}
