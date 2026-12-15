//! Changes made in the web console (mode, bot policy, custom rules, bans), persisted as JSON and
//! layered over `denali.toml` at startup and on every reload. The file is replaced atomically
//! (write to a temp file in the same directory, fsync, rename).

use crate::config::Config;
use crate::core::{Action, Mode};
use crate::detect::Exclusion;
use crate::rules::RuleConfig;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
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
    /// Under-attack mode switched on for a limited time ends at this time (Unix ms).
    pub challenge_all_until_ms: Option<u64>,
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
    /// Mode per host pattern (exact host or `*.example.com`), layered over `waf.host_mode`.
    pub host_modes: BTreeMap<String, Mode>,
    /// Detection exceptions made in the console, by id; added to `[[detect.exclusion]]`.
    pub exclusions: BTreeMap<String, Exclusion>,
    /// Detection rules switched off (true) or back on (false) in the console, by rule id; layered
    /// over `[detect] disabled_rules`.
    pub detect_disabled: BTreeMap<String, bool>,
    /// `[[rule]]`s of the file switched on or off in the console, by id (console rules carry
    /// their own `enabled`).
    pub rule_enabled: BTreeMap<String, bool>,
    /// Managed rule packs switched on (true) or off (false) in the console; layered over
    /// `[detect] packs`.
    #[serde(default)]
    pub packs: BTreeMap<String, bool>,
    /// Alert channels made or replaced in the console, by name (a file channel of the same name is
    /// replaced). Secrets in them are kept in the console file (mode 0600) and never shown back.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub alert_channels: BTreeMap<String, crate::alert::config::ChannelConfig>,
    /// Alert rules made or replaced in the console, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub alert_rules: BTreeMap<String, crate::alert::config::AlertRule>,
    /// `[[bot.service_clients]]` made or replaced in the console, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub service_clients: BTreeMap<String, crate::bot::service::ServiceClient>,
    /// `[[bot.path_limits]]` made or replaced in the console, by path glob.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub path_limits: BTreeMap<String, crate::bot::PathLimit>,
    /// `bot.trusted_networks` added (true) or removed (false) in the console, by CIDR.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_networks: BTreeMap<String, bool>,
    /// `[[server.body_override]]` made in the console, by name; they come before the file's (the
    /// first entry whose paths match wins).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub body_overrides: BTreeMap<String, crate::config::BodyOverride>,
    /// `[[branding]]` made in the console, by name; they come before the file's.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub branding: BTreeMap<String, crate::branding::BrandingConfig>,
}

/// The console-editable lists, as one JSON value per field (to tell whether a change touched
/// them).
pub fn traffic_value(o: &Overrides) -> Value {
    json!({
        "service_clients": o.service_clients,
        "path_limits": o.path_limits,
        "trusted_networks": o.trusted_networks,
        "body_overrides": o.body_overrides,
        "branding": o.branding,
    })
}

impl BotOverrides {
    /// The on/off settings: (name, console value, value in this bot config).
    fn switches(&self, file: &crate::bot::BotConfig) -> [(&'static str, Option<bool>, bool); 7] {
        [
            ("challenge_all", self.challenge_all, file.challenge_all),
            (
                "heuristics_enabled",
                self.heuristics_enabled,
                file.heuristics_enabled,
            ),
            (
                "challenge_enabled",
                self.challenge_enabled,
                file.challenge_enabled,
            ),
            ("trap_enabled", self.trap_enabled, file.trap_enabled),
            (
                "scanner_enabled",
                self.scanner_enabled,
                file.scanner_enabled,
            ),
            (
                "rate_limit_enabled",
                self.rate_limit_enabled,
                file.rate_limit_enabled,
            ),
            (
                "block_scanner_agents",
                self.block_scanner_agents,
                file.block_scanner_agents,
            ),
        ]
    }

    fn switch_mut(&mut self, name: &str) -> Option<&mut Option<bool>> {
        Some(match name {
            "challenge_all" => &mut self.challenge_all,
            "heuristics_enabled" => &mut self.heuristics_enabled,
            "challenge_enabled" => &mut self.challenge_enabled,
            "trap_enabled" => &mut self.trap_enabled,
            "scanner_enabled" => &mut self.scanner_enabled,
            "rate_limit_enabled" => &mut self.rate_limit_enabled,
            "block_scanner_agents" => &mut self.block_scanner_agents,
            _ => return None,
        })
    }
}

/// The mode `denali.toml` alone gives this host pattern.
fn file_mode_for(file: &Config, host: &str) -> Mode {
    file.mode_override(host)
        .map(|(m, _)| m)
        .unwrap_or(file.waf.mode)
}

impl Overrides {
    pub fn is_empty(&self) -> bool {
        self.mode.is_none()
            && self.bot == BotOverrides::default()
            && self.rules.is_empty()
            && self.bans.is_empty()
            && self.host_modes.is_empty()
            && self.exclusions.is_empty()
            && self.detect_disabled.is_empty()
            && self.rule_enabled.is_empty()
            && self.packs.is_empty()
    }

    /// Every value the console sets in place of a `denali.toml` value, with the file's value:
    /// `{key, label, file, console, differs}`. `differs` = the console value is not what the file
    /// says (the file is overridden); a console value equal to the file still pins it, so a later
    /// edit of the file does not take effect until the key is reset. `key` is what
    /// [`Overrides::reset`] takes. Console rules, bans and exceptions add to the file instead of
    /// replacing a value and are not listed.
    pub fn drift(&self, file: &Config) -> Vec<Value> {
        let mut out = Vec::new();
        let mut item = |key: String, label: String, file: Value, console: Value| {
            let differs = file != console;
            out.push(json!({ "key": key, "label": label, "file": file, "console": console, "differs": differs }));
        };
        if let Some(m) = self.mode {
            item(
                "mode".into(),
                "Enforcement mode".into(),
                json!(file.waf.mode),
                json!(m),
            );
        }
        for (h, m) in &self.host_modes {
            item(
                format!("host_mode/{h}"),
                format!("Mode for {h}"),
                json!(file_mode_for(file, h)),
                json!(m),
            );
        }
        let b = &self.bot;
        for (name, console, from_file) in b.switches(&file.bot) {
            if let Some(v) = console {
                item(
                    format!("bot.{name}"),
                    format!("bot.{name}"),
                    json!(from_file),
                    json!(v),
                );
            }
        }
        if let Some(a) = b.ai_default_action {
            item(
                "bot.ai_default_action".into(),
                "Default AI crawler policy".into(),
                json!(file.bot.ai_default_action),
                json!(a),
            );
        }
        for (name, on) in &self.packs {
            item(
                format!("pack/{name}"),
                format!("Rule pack {name}"),
                json!(crate::detect::packs::pack_on(&file.detect.packs, name)),
                json!(on),
            );
        }
        for (name, a) in &b.ai_crawlers {
            let f = file
                .bot
                .ai_crawlers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|x| *x.1)
                .unwrap_or(file.bot.ai_default_action);
            item(
                format!("ai/{name}"),
                format!("AI policy for {name}"),
                json!(f),
                json!(a),
            );
        }
        out
    }

    /// Drop one console value so the file's applies again. Keys: `mode`, `host_mode/<host>`,
    /// `bot.<setting>`, `ai/<agent>`, `rule/<id>`, `exclusion/<id>`. False = nothing was set.
    pub fn reset(&mut self, key: &str) -> bool {
        if key == "mode" {
            return self.mode.take().is_some();
        }
        if let Some(h) = key.strip_prefix("host_mode/") {
            let h = crate::config::normalize_host_glob(h).unwrap_or_else(|_| h.to_string());
            return self.host_modes.remove(&h).is_some();
        }
        if key == "bot.ai_default_action" {
            return self.bot.ai_default_action.take().is_some();
        }
        if let Some(f) = key.strip_prefix("bot.") {
            return self
                .bot
                .switch_mut(f)
                .is_some_and(|slot| slot.take().is_some());
        }
        if let Some(name) = key.strip_prefix("ai/") {
            let n = self.bot.ai_crawlers.len();
            self.bot
                .ai_crawlers
                .retain(|k, _| !k.eq_ignore_ascii_case(name));
            return self.bot.ai_crawlers.len() != n;
        }
        if let Some(id) = key.strip_prefix("rule/") {
            let n = self.rules.len();
            self.rules.retain(|r| r.id != id);
            return self.rules.len() != n;
        }
        if let Some(id) = key.strip_prefix("exclusion/") {
            return self.exclusions.remove(id).is_some();
        }
        if let Some(name) = key.strip_prefix("pack/") {
            return self.packs.remove(name).is_some();
        }
        false
    }

    /// Layer the overrides over a config loaded from the file.
    pub fn apply(&self, cfg: &mut Config) {
        if let Some(m) = self.mode {
            cfg.waf.mode = m;
        }
        for (h, m) in &self.host_modes {
            cfg.waf.host_mode.insert(h.clone(), *m);
        }
        cfg.detect
            .exclusion
            .extend(self.exclusions.values().cloned());
        for (name, c) in &self.alert_channels {
            cfg.alert.channels.retain(|x| &x.name != name);
            let mut c = c.clone();
            c.name = name.clone();
            cfg.alert.channels.push(c);
        }
        for (name, r) in &self.alert_rules {
            cfg.alert.rules.retain(|x| &x.name != name);
            let mut r = r.clone();
            r.name = name.clone();
            cfg.alert.rules.push(r);
        }
        let b = &self.bot;
        let bc = &mut cfg.bot;
        let set = |dst: &mut bool, v: Option<bool>| {
            if let Some(v) = v {
                *dst = v;
            }
        };
        set(&mut bc.challenge_all, b.challenge_all);
        bc.challenge_all_until_ms = match b.challenge_all {
            Some(true) => b.challenge_all_until_ms.unwrap_or(0),
            _ => 0,
        };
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
        for (name, sc) in &self.service_clients {
            cfg.bot.service_clients.retain(|x| &x.name != name);
            let mut sc = sc.clone();
            sc.name = name.clone();
            cfg.bot.service_clients.push(sc);
        }
        for (path, l) in &self.path_limits {
            cfg.bot.path_limits.retain(|x| &x.path != path);
            let mut l = l.clone();
            l.path = path.clone();
            cfg.bot.path_limits.push(l);
        }
        for (net, on) in &self.trusted_networks {
            cfg.bot.trusted_networks.retain(|x| x != net);
            if *on {
                cfg.bot.trusted_networks.push(net.clone());
            }
        }
        if !self.body_overrides.is_empty() {
            let mut v: Vec<_> = self.body_overrides.values().cloned().collect();
            v.append(&mut cfg.server.body_override);
            cfg.server.body_override = v;
        }
        if !self.branding.is_empty() {
            let mut v: Vec<_> = self.branding.values().cloned().collect();
            v.append(&mut cfg.branding);
            cfg.branding = v;
        }
        if !self.packs.is_empty() {
            let p = &mut cfg.detect.packs;
            // Spell out `all` so one pack can be switched off.
            if p.iter().any(|x| x.eq_ignore_ascii_case("all")) {
                *p = crate::detect::packs::PACKS
                    .iter()
                    .map(|d| d.name.to_string())
                    .collect();
            }
            for (name, on) in &self.packs {
                p.retain(|x| !x.eq_ignore_ascii_case(name));
                if *on {
                    p.push(name.clone());
                }
            }
        }
        for (id, off) in &self.detect_disabled {
            cfg.detect
                .disabled_rules
                .retain(|r| !r.eq_ignore_ascii_case(id));
            if *off {
                cfg.detect.disabled_rules.push(id.clone());
            }
        }
        for r in cfg.rules.iter_mut() {
            if let Some(on) = self.rule_enabled.get(&r.id) {
                r.enabled = Some(*on);
            }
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
    fn drift_reports_file_vs_console_and_reset_restores_the_file() {
        let file = Config::parse(
            "[server]\nupstream = \"http://d:1\"\n[waf]\nmode = \"monitor\"\n[waf.host_mode]\n\"pay.example.com\" = \"block\"\n[bot]\nchallenge_all = false\n",
        )
        .unwrap();
        let mut ov = Overrides {
            mode: Some(Mode::Block),
            host_modes: [
                ("pay.example.com".to_string(), Mode::Monitor),
                ("app.example.com".to_string(), Mode::Monitor),
            ]
            .into(),
            bot: BotOverrides {
                challenge_all: Some(true),
                trap_enabled: Some(true),
                ..Default::default()
            },
            exclusions: [(
                "ex-1".to_string(),
                Exclusion {
                    paths: vec!["/a".into()],
                    rules: vec!["xss-*".into()],
                    ..Default::default()
                },
            )]
            .into(),
            ..Default::default()
        };
        let d = ov.drift(&file);
        let get = |k: &str| d.iter().find(|x| x["key"] == k).cloned().unwrap();
        assert_eq!(get("mode")["file"], "monitor");
        assert_eq!(get("mode")["console"], "block");
        assert_eq!(get("mode")["differs"], true);
        assert_eq!(get("host_mode/pay.example.com")["file"], "block");
        // A host the file does not name inherits the file's global mode: same as the console.
        assert_eq!(get("host_mode/app.example.com")["file"], "monitor");
        assert_eq!(get("host_mode/app.example.com")["differs"], false);
        assert_eq!(get("bot.challenge_all")["differs"], true);
        assert_eq!(get("bot.trap_enabled")["differs"], false, "default is on");
        assert_eq!(d.len(), 5);

        let mut cfg = file.clone();
        ov.apply(&mut cfg);
        assert_eq!(cfg.waf.mode, Mode::Block);
        assert_eq!(
            cfg.mode_override("pay.example.com").unwrap().0,
            Mode::Monitor
        );
        assert_eq!(cfg.detect.exclusion.len(), 1);

        assert!(ov.reset("mode"));
        assert!(!ov.reset("mode"), "already reset");
        assert!(ov.reset("host_mode/PAY.example.com"));
        assert!(ov.reset("bot.challenge_all"));
        assert!(!ov.reset("bot.nope"));
        assert!(ov.reset("exclusion/ex-1"));
        let mut cfg = file.clone();
        ov.apply(&mut cfg);
        assert_eq!(cfg.waf.mode, Mode::Monitor);
        assert_eq!(cfg.mode_override("pay.example.com").unwrap().0, Mode::Block);
        assert!(!cfg.bot.challenge_all);
        assert!(cfg.detect.exclusion.is_empty());
        assert_eq!(ov.drift(&file).len(), 2);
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
