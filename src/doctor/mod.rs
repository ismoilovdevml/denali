//! `denali check` (static, no network, safe in CI) and `denali doctor` (the same plus live,
//! read-only checks on the host).
//!
//! Every check produces [`Finding`]s with a stable `code` (documented in
//! `docs/book/src/troubleshooting.md`), a level, the config section it concerns, a message and a
//! one-line fix hint. Exit codes: 0 = no errors (warnings allowed), 1 = warnings with `--strict`,
//! 2 = errors.

pub mod files;
pub mod keys;
pub mod live;
mod net;
pub mod statics;
pub mod x509;

#[cfg(test)]
mod tests;

use serde::Serialize;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Info,
    Warn,
    Error,
}

impl Level {
    fn marker(self) -> &'static str {
        match self {
            Level::Ok => "✓",
            Level::Info => "·",
            Level::Warn => "!",
            Level::Error => "✗",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub level: Level,
    pub code: &'static str,
    pub section: String,
    pub message: String,
    pub hint: Option<String>,
}

#[derive(Debug, Default)]
pub struct Report {
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn push(
        &mut self,
        level: Level,
        code: &'static str,
        section: &str,
        message: impl Into<String>,
        hint: Option<&str>,
    ) {
        self.findings.push(Finding {
            level,
            code,
            section: section.to_string(),
            message: message.into(),
            hint: hint.map(str::to_string),
        });
    }
    pub fn ok(&mut self, code: &'static str, section: &str, message: impl Into<String>) {
        self.push(Level::Ok, code, section, message, None);
    }
    pub fn info(
        &mut self,
        code: &'static str,
        section: &str,
        message: impl Into<String>,
        hint: Option<&str>,
    ) {
        self.push(Level::Info, code, section, message, hint);
    }
    pub fn warn(
        &mut self,
        code: &'static str,
        section: &str,
        message: impl Into<String>,
        hint: &str,
    ) {
        self.push(Level::Warn, code, section, message, Some(hint));
    }
    pub fn error(
        &mut self,
        code: &'static str,
        section: &str,
        message: impl Into<String>,
        hint: &str,
    ) {
        self.push(Level::Error, code, section, message, Some(hint));
    }

    pub fn count(&self, level: Level) -> usize {
        self.findings.iter().filter(|f| f.level == level).count()
    }

    pub fn has(&self, code: &str) -> bool {
        self.findings.iter().any(|f| f.code == code)
    }

    pub fn exit_code(&self, strict: bool) -> i32 {
        if self.count(Level::Error) > 0 {
            2
        } else if strict && self.count(Level::Warn) > 0 {
            1
        } else {
            0
        }
    }

    pub fn summary(&self) -> String {
        let n = |l| self.count(l);
        let plural = |k: usize, w: &str| {
            if k == 1 {
                format!("{k} {w}")
            } else {
                format!("{k} {w}s")
            }
        };
        format!(
            "{} ok, {}, {}{}",
            n(Level::Ok),
            plural(n(Level::Warn), "warning"),
            plural(n(Level::Error), "error"),
            match n(Level::Info) {
                0 => String::new(),
                i => format!(", {i} info"),
            }
        )
    }

    /// Grouped by section in order of first appearance.
    pub fn human(&self, title: &str) -> String {
        let mut sections: Vec<&str> = Vec::new();
        for f in &self.findings {
            if !sections.contains(&f.section.as_str()) {
                sections.push(&f.section);
            }
        }
        let mut out = format!("{title}\n");
        for s in sections {
            out.push_str(&format!(
                "\n[{}]\n",
                if s.is_empty() { "config" } else { s }
            ));
            for f in self.findings.iter().filter(|f| f.section == s) {
                out.push_str(&format!(
                    "  {} {} ({})\n",
                    f.level.marker(),
                    f.message,
                    f.code
                ));
                if let Some(h) = &f.hint
                    && f.level >= Level::Info
                {
                    out.push_str(&format!("      fix: {h}\n"));
                }
            }
        }
        out.push_str(&format!("\nsummary: {}\n", self.summary()));
        out
    }

    pub fn json(&self, command: &str, config: &Path, strict: bool) -> serde_json::Value {
        serde_json::json!({
            "command": command,
            "config": config.display().to_string(),
            "version": env!("CARGO_PKG_VERSION"),
            "exit_code": self.exit_code(strict),
            "summary": {
                "ok": self.count(Level::Ok),
                "info": self.count(Level::Info),
                "warn": self.count(Level::Warn),
                "error": self.count(Level::Error),
            },
            "findings": self.findings,
        })
    }

    /// Print in the requested format and return the process exit code.
    pub fn print(&self, command: &str, config: &Path, json: bool, strict: bool) -> i32 {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&self.json(command, config, strict))
                    .unwrap_or_default()
            );
        } else {
            print!(
                "{}",
                self.human(&format!("denali {command} {}", config.display()))
            );
        }
        self.exit_code(strict)
    }
}

/// `denali check`: static checks only.
pub fn check(path: &Path) -> Report {
    let mut r = Report::default();
    statics::run(path, &files::Host::detect(), &mut r);
    r
}

/// `denali doctor`: static checks, then the live ones.
pub async fn doctor(path: &Path, opts: &live::Options) -> Report {
    let mut r = Report::default();
    let host = files::Host::detect();
    let cfg = statics::run(path, &host, &mut r);
    if let Some(cfg) = cfg {
        live::run(&cfg, opts, &mut r).await;
    }
    r
}

/// Warnings for `denali run`: unknown keys in the config file (loading itself stays lenient).
pub fn unknown_key_warnings(path: &Path) -> Vec<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => keys::unknown_keys(&text)
            .into_iter()
            .map(|k| k.message())
            .collect(),
        Err(_) => Vec::new(),
    }
}
