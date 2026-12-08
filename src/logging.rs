//! Operational log setup: plain text for terminals, JSON lines for log shippers.
//!
//! This is the process log (startup, upstream health, reloads, errors). Security events go to the
//! audit log (`[audit]`), which has its own hash chain and SIEM sinks.

use serde::{Deserialize, Serialize};

/// Environment variable that overrides `[log] format`.
pub const FORMAT_ENV: &str = "DENALI_LOG_FORMAT";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human-readable lines.
    #[default]
    Text,
    /// One JSON object per line: timestamp, level, target, message and the event fields.
    Json,
}

impl std::str::FromStr for LogFormat {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            other => anyhow::bail!("log format {other:?}: expected \"text\" or \"json\""),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    /// "text" or "json". `DENALI_LOG_FORMAT` overrides it.
    pub format: LogFormat,
    /// Filter directives, e.g. "info" or "info,denali::net=debug". `RUST_LOG` overrides it.
    pub level: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Text,
            level: "info".into(),
        }
    }
}

impl LogConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        tracing_subscriber::EnvFilter::try_new(&self.level)
            .map_err(|e| anyhow::anyhow!("log.level {:?}: {e}", self.level))?;
        Ok(())
    }

    /// Format after the environment override (`env` = the value of `DENALI_LOG_FORMAT`).
    pub fn format_with(&self, env: Option<&str>) -> anyhow::Result<LogFormat> {
        match env.map(str::trim).filter(|v| !v.is_empty()) {
            Some(v) => v.parse().map_err(|e| anyhow::anyhow!("{FORMAT_ENV}: {e}")),
            None => Ok(self.format),
        }
    }

    /// Filter directives after the `RUST_LOG` override.
    pub fn level_with(&self, rust_log: Option<&str>) -> String {
        match rust_log.map(str::trim).filter(|v| !v.is_empty()) {
            Some(v) => v.to_string(),
            None => self.level.clone(),
        }
    }
}

/// Build the subscriber for `format`, writing to `writer`. Separate from [`init`] so tests can
/// capture the output.
pub fn subscriber<W>(
    format: LogFormat,
    filter: &str,
    ansi: bool,
    writer: W,
) -> anyhow::Result<Box<dyn tracing::Subscriber + Send + Sync>>
where
    W: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    let filter = tracing_subscriber::EnvFilter::try_new(filter)
        .map_err(|e| anyhow::anyhow!("log filter {filter:?}: {e}"))?;
    let b = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer);
    Ok(match format {
        LogFormat::Text => Box::new(b.with_ansi(ansi).finish()),
        // Flat objects: {"timestamp","level","message",<fields>,"target"}. Denali does not use
        // spans for request context, so span lists would only add noise.
        LogFormat::Json => Box::new(
            b.json()
                .flatten_event(true)
                .with_current_span(false)
                .with_span_list(false)
                .finish(),
        ),
    })
}

/// Install the global subscriber from the config and the environment
/// (`DENALI_LOG_FORMAT`, `RUST_LOG`). Returns the format in use.
pub fn init(cfg: &LogConfig) -> anyhow::Result<LogFormat> {
    use std::io::IsTerminal;
    let format = cfg.format_with(std::env::var(FORMAT_ENV).ok().as_deref())?;
    let filter = cfg.level_with(std::env::var("RUST_LOG").ok().as_deref());
    let ansi = std::io::stdout().is_terminal();
    let sub = subscriber(format, &filter, ansi, std::io::stdout)?;
    tracing::subscriber::set_global_default(sub)
        .map_err(|e| anyhow::anyhow!("installing the log subscriber: {e}"))?;
    Ok(format)
}

/// Lets at most one event through per `every_ms`, counting the rest, so a flood of identical
/// failures (TLS scans, a dead upstream under load) costs one log line per interval.
pub struct LogLimiter {
    every_ms: u64,
    next_ms: std::sync::atomic::AtomicU64,
    suppressed: std::sync::atomic::AtomicU64,
}

impl LogLimiter {
    pub const fn new(every_ms: u64) -> Self {
        Self {
            every_ms,
            next_ms: std::sync::atomic::AtomicU64::new(0),
            suppressed: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// `Some(n)` = log now; `n` events were suppressed since the last logged one.
    pub fn allow(&self, now_ms: u64) -> Option<u64> {
        use std::sync::atomic::Ordering::Relaxed;
        let next = self.next_ms.load(Relaxed);
        if now_ms >= next
            && self
                .next_ms
                .compare_exchange(next, now_ms + self.every_ms, Relaxed, Relaxed)
                .is_ok()
        {
            return Some(self.suppressed.swap(0, Relaxed));
        }
        self.suppressed.fetch_add(1, Relaxed);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn config_and_env_override() {
        let c: crate::config::Config = toml::from_str("[log]\nformat = \"json\"\n").unwrap();
        assert_eq!(c.log.format, LogFormat::Json);
        assert_eq!(c.log.level, "info");
        assert_eq!(crate::config::Config::default().log.format, LogFormat::Text);
        assert!(toml::from_str::<crate::config::Config>("[log]\nformat = \"xml\"\n").is_err());
        assert!(toml::from_str::<crate::config::Config>("[log]\nfromat = \"json\"\n").is_err());

        let text = LogConfig::default();
        assert_eq!(text.format_with(None).unwrap(), LogFormat::Text);
        assert_eq!(text.format_with(Some("")).unwrap(), LogFormat::Text);
        assert_eq!(text.format_with(Some(" JSON ")).unwrap(), LogFormat::Json);
        let e = text.format_with(Some("yaml")).unwrap_err().to_string();
        assert!(e.contains(FORMAT_ENV), "{e}");

        assert_eq!(text.level_with(None), "info");
        assert_eq!(text.level_with(Some("debug")), "debug");
        assert!(text.validate().is_ok());
        let bad = LogConfig {
            level: "info,[=".into(),
            ..LogConfig::default()
        };
        assert!(bad.validate().is_err());
    }

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn capture(format: LogFormat, f: impl FnOnce()) -> String {
        let buf = Buf::default();
        let b2 = buf.clone();
        let sub = subscriber(format, "info", false, move || b2.clone()).unwrap();
        tracing::subscriber::with_default(sub, f);
        String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn json_lines_carry_timestamp_level_target_message_and_fields() {
        let out = capture(LogFormat::Json, || {
            tracing::warn!(
                upstream = "http://app:8080",
                attempts = 3u64,
                "upstream connect failed"
            );
            tracing::debug!("filtered out");
        });
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 1, "{out}");
        let v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(v["level"], "WARN");
        assert_eq!(v["message"], "upstream connect failed");
        assert_eq!(v["upstream"], "http://app:8080");
        assert_eq!(v["attempts"], 3);
        assert_eq!(v["target"], "denali::logging::tests");
        let ts = v["timestamp"].as_str().unwrap();
        assert!(
            ts.len() >= 20 && ts.contains('T') && ts.ends_with('Z'),
            "{ts}"
        );
    }

    #[test]
    fn text_lines_have_no_ansi_when_disabled() {
        let out = capture(LogFormat::Text, || tracing::info!(k = 1, "hello"));
        assert!(
            out.contains("INFO") && out.contains("hello") && out.contains("k=1"),
            "{out}"
        );
        assert!(!out.contains('\u{1b}'), "{out:?}");
    }

    #[test]
    fn limiter_lets_one_through_per_interval() {
        let l = LogLimiter::new(1000);
        assert_eq!(l.allow(5_000), Some(0));
        assert_eq!(l.allow(5_100), None);
        assert_eq!(l.allow(5_999), None);
        assert_eq!(l.allow(6_000), Some(2));
        assert_eq!(l.allow(6_001), None);
    }
}
