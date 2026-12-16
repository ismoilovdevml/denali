//! `denali ctl`: manage a running Denali through its admin API.
//!
//! Connection, first match wins:
//! * server: `--server`, `DENALI_SERVER`, the saved `ctl.toml`;
//! * token: `--token`, `--token-file`, `DENALI_TOKEN`, `DENALI_TOKEN_FILE`, the saved `ctl.toml`
//!   (only when the server is the saved one, so a token is never sent to a different server);
//! * CA bundle: `--ca-file`, `DENALI_CA_FILE`, the saved `ctl.toml`.
//!
//! TLS certificates are always verified (there is no switch to skip that); `http://` is accepted
//! only for loopback addresses unless `--insecure-http` (or `DENALI_INSECURE_HTTP=1`) is given for
//! an admin API on a trusted management network without TLS. Exit codes: 0 ok, 1 error, 2 usage,
//! 3 authentication or permission.

pub mod client;
pub mod config;
pub mod output;

use clap::{Args, Parser, Subcommand, ValueEnum};
use client::{ApiError, Client};
use http::Method;
use output::{cell, dur, int, pretty, table, time};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Args, Debug, Clone)]
pub struct CtlArgs {
    /// Admin API URL, e.g. https://waf-admin.example.com:9090 (env DENALI_SERVER).
    #[arg(long, global = true, value_name = "URL")]
    pub server: Option<String>,
    /// API token (prefer --token-file or DENALI_TOKEN: arguments are visible to other local users).
    #[arg(long, global = true, value_name = "TOKEN")]
    pub token: Option<String>,
    /// File holding the API token (env DENALI_TOKEN_FILE).
    #[arg(long, global = true, value_name = "FILE")]
    pub token_file: Option<PathBuf>,
    /// PEM CA bundle that signs the admin API certificate (env DENALI_CA_FILE).
    #[arg(long, global = true, value_name = "FILE")]
    pub ca_file: Option<PathBuf>,
    /// Print the raw JSON answers.
    #[arg(long, global = true)]
    pub json: bool,
    /// ctl settings file (default ~/.config/denali/ctl.toml; env DENALI_CTL_CONFIG).
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Seconds to wait for an answer.
    #[arg(long, global = true, default_value_t = 30, value_name = "SECS")]
    pub timeout: u64,
    /// Allow plain http:// to an admin API that is not on loopback (env DENALI_INSECURE_HTTP=1).
    /// The token then crosses the network in clear text: only on a management network you trust.
    #[arg(long, global = true)]
    pub insecure_http: bool,
    #[command(subcommand)]
    pub cmd: CtlCmd,
}

#[derive(Subcommand, Debug, Clone)]
pub enum CtlCmd {
    /// Check a server and token, then save them to ctl.toml (mode 0600).
    Login,
    /// Remove the saved server and token.
    Logout {
        /// Also revoke the saved token on the server.
        #[arg(long)]
        revoke: bool,
    },
    /// Version, uptime, mode, traffic and who you are.
    Status,
    /// Enforcement mode.
    Mode {
        #[command(subcommand)]
        cmd: ModeCmd,
    },
    /// IP bans.
    Bans {
        #[command(subcommand)]
        cmd: BansCmd,
    },
    /// Custom rules.
    Rules {
        #[command(subcommand)]
        cmd: RulesCmd,
    },
    /// Changes made in the console or through the API.
    Overrides {
        #[command(subcommand)]
        cmd: OverridesCmd,
    },
    /// Re-read denali.toml (same as SIGHUP).
    Reload,
    /// Security events.
    Events {
        #[command(subcommand)]
        cmd: EventsCmd,
    },
    /// Audit exports.
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// Security report summary (JSON with --json; XLSX/PDF with `audit export`).
    Report {
        #[arg(long, default_value = "24h", value_parser = ["1h", "24h", "7d", "30d"])]
        period: String,
    },
    /// SIEM sinks and their delivery counters.
    Sinks,
    /// Console sessions (admin).
    Sessions {
        #[command(subcommand)]
        cmd: SessionsCmd,
    },
    /// Personal API tokens.
    Tokens {
        #[command(subcommand)]
        cmd: TokensCmd,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum ModeCmd {
    /// The global mode, per-host / per-route modes and where each comes from.
    Get,
    /// Set the global mode, or with --host the mode of one host (exact or *.example.com).
    /// A [[route]] is addressed by one of its host patterns.
    Set {
        mode: ModeArg,
        #[arg(long)]
        host: Option<String>,
    },
    /// Drop the console's mode (global, or with --host that host's) so denali.toml applies.
    Reset {
        #[arg(long)]
        host: Option<String>,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy)]
pub enum ModeArg {
    Block,
    Monitor,
}

#[derive(Subcommand, Debug, Clone)]
pub enum BansCmd {
    List,
    /// Ban an IP address.
    Add {
        ip: String,
        /// How long: 90s, 15m, 2h, 7d, or 0 for permanent. Default 1h.
        #[arg(long, default_value = "1h")]
        ttl: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Lift a ban.
    Rm {
        ip: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum RulesCmd {
    List,
    /// Print one rule as TOML.
    Show {
        id: String,
    },
    /// Create or replace console rules from a TOML file (`[[rule]]` tables or one rule table).
    Apply {
        file: PathBuf,
    },
    /// Run the rules of a TOML file against the events in memory without saving them.
    DryRun {
        file: PathBuf,
    },
    /// Delete a console rule.
    Rm {
        id: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum OverridesCmd {
    Show,
}

#[derive(Subcommand, Debug, Clone)]
pub enum EventsCmd {
    /// Recent events from memory, newest first.
    List {
        /// Only events newer than this: 90s, 15m, 2h, 7d.
        #[arg(long)]
        since: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// block, challenge, log, allow, !allow (comma list).
        #[arg(long)]
        action: Option<String>,
        /// Client IP (a trailing * matches a prefix).
        #[arg(long)]
        ip: Option<String>,
    },
    /// Follow live events until Ctrl-C.
    Tail {
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        ip: Option<String>,
        /// Exit after this many events.
        #[arg(long)]
        count: Option<usize>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum AuditCmd {
    /// Download events (json, csv) or the security report (xlsx, pdf).
    Export {
        #[arg(long, value_enum, default_value_t = ExportFormat::Json)]
        format: ExportFormat,
        /// Output file (`-` = stdout, json and csv only).
        #[arg(short, long)]
        output: PathBuf,
        /// memory (recent events) or audit (the on-disk audit log, rotated files included).
        #[arg(long, default_value = "memory", value_parser = ["memory", "audit"])]
        source: String,
        /// json/csv: only events newer than this (15m, 2h, 7d).
        #[arg(long)]
        since: Option<String>,
        /// xlsx/pdf: report period.
        #[arg(long, default_value = "24h", value_parser = ["1h", "24h", "7d", "30d"])]
        period: String,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Csv,
    Xlsx,
    Pdf,
}

#[derive(Subcommand, Debug, Clone)]
pub enum SessionsCmd {
    List,
}

#[derive(Subcommand, Debug, Clone)]
pub enum TokensCmd {
    /// Create a token. The token is printed once, on stdout; details go to stderr.
    Create {
        #[arg(long)]
        name: String,
        #[arg(long, value_enum, default_value_t = RoleArg::Viewer)]
        role: RoleArg,
        /// Lifetime in days (server default 90; 0 = never, only if the server allows it).
        #[arg(long)]
        expires_days: Option<u64>,
    },
    List,
    Revoke {
        id: String,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy)]
pub enum RoleArg {
    Viewer,
    Operator,
    Admin,
}

impl RoleArg {
    fn as_str(self) -> &'static str {
        match self {
            RoleArg::Viewer => "viewer",
            RoleArg::Operator => "operator",
            RoleArg::Admin => "admin",
        }
    }
}

/// Standalone parser (tests and embedding): `denali-ctl <args...>`.
#[derive(Parser, Debug)]
#[command(name = "denali ctl")]
pub struct CtlCli {
    #[command(flatten)]
    pub args: CtlArgs,
}

/// Parse `ctl` arguments (without the program name and `ctl`).
pub fn parse_from<I, T>(args: I) -> Result<CtlArgs, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let it = std::iter::once(std::ffi::OsString::from("denali-ctl"))
        .chain(args.into_iter().map(Into::into));
    CtlCli::try_parse_from(it).map(|c| c.args)
}

/// Run a command, print to stdout / stderr, and return the process exit code.
pub async fn main(args: CtlArgs) -> i32 {
    let mut out = std::io::stdout();
    let mut errw = std::io::stderr();
    let insecure = args.insecure_http
        || env("DENALI_INSECURE_HTTP").is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
    if insecure {
        client::set_insecure_http(true);
        let _ = writeln!(
            errw,
            "warning: --insecure-http: the API token is sent without TLS to a non-loopback address"
        );
    }
    match execute(&args, &mut out, &mut errw).await {
        Ok(()) => 0,
        Err(e) => {
            let _ = out.flush();
            let code = match e.downcast_ref::<ApiError>() {
                Some(a) if matches!(a.status, 401 | 403 | 429) => 3,
                _ => 1,
            };
            let _ = writeln!(errw, "error: {e:#}");
            code
        }
    }
}

/// Where the connection settings came from.
struct Conn {
    server: String,
    token: Option<String>,
    ca_file: Option<PathBuf>,
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.trim().is_empty())
}

fn read_token_file(p: &Path) -> anyhow::Result<String> {
    let t = std::fs::read_to_string(p).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
    let t = t.trim().to_string();
    if t.is_empty() {
        anyhow::bail!("{}: empty", p.display());
    }
    Ok(t)
}

fn resolve(args: &CtlArgs, saved: &config::CtlFile) -> anyhow::Result<Conn> {
    let server = args
        .server
        .clone()
        .or_else(|| env("DENALI_SERVER"))
        .or_else(|| saved.server.clone())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no server: pass --server URL, set DENALI_SERVER, or run `denali ctl login --server URL`"
            )
        })?;
    let server = client::normalize_server(&server)?;
    let same_as_saved = saved
        .server
        .as_deref()
        .and_then(|s| client::normalize_server(s).ok())
        .is_some_and(|s| s == server);
    let token = if let Some(t) = &args.token {
        Some(t.trim().to_string())
    } else if let Some(p) = &args.token_file {
        Some(read_token_file(p)?)
    } else if let Some(t) = env("DENALI_TOKEN") {
        Some(t.trim().to_string())
    } else if let Some(p) = env("DENALI_TOKEN_FILE") {
        Some(read_token_file(Path::new(&p))?)
    } else if same_as_saved {
        saved.token.clone()
    } else {
        None
    };
    let ca_file = args
        .ca_file
        .clone()
        .or_else(|| env("DENALI_CA_FILE").map(PathBuf::from))
        .or_else(|| same_as_saved.then(|| saved.ca_file.clone()).flatten());
    Ok(Conn {
        server,
        token,
        ca_file,
    })
}

fn connect(args: &CtlArgs, c: &Conn) -> anyhow::Result<Client> {
    Client::new(
        &c.server,
        c.token.clone(),
        c.ca_file.as_deref(),
        Duration::from_secs(args.timeout.max(1)),
    )
}

fn enc(s: &str) -> String {
    crate::auth::http::form_encode(s)
}

fn qs(pairs: &[(&str, Option<String>)]) -> String {
    let p: Vec<String> = pairs
        .iter()
        .filter_map(|(k, v)| v.as_ref().map(|v| format!("{k}={}", enc(v))))
        .collect();
    if p.is_empty() {
        String::new()
    } else {
        format!("?{}", p.join("&"))
    }
}

fn now_ms() -> u64 {
    crate::core::now_ms()
}

/// Run one command. `out` gets the result, `err` notes and prompts.
pub async fn execute(
    args: &CtlArgs,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> anyhow::Result<()> {
    let cfg_path = config::default_path(args.config.as_deref());
    let saved = match &cfg_path {
        Some(p) => config::load(p)?,
        None => config::CtlFile::default(),
    };
    match &args.cmd {
        CtlCmd::Login => return login(args, &saved, cfg_path.as_deref(), out, err).await,
        CtlCmd::Logout { revoke } => {
            return logout(args, &saved, cfg_path.as_deref(), *revoke, out).await;
        }
        _ => {}
    }
    let conn = resolve(args, &saved)?;
    let c = connect(args, &conn)?;
    let j = args.json;
    match &args.cmd {
        CtlCmd::Login | CtlCmd::Logout { .. } => unreachable!("handled above"),
        CtlCmd::Status => status(&c, j, out).await,
        CtlCmd::Mode { cmd } => {
            let v = match cmd {
                ModeCmd::Get => c.get("/api/mode").await?,
                ModeCmd::Set { mode, host } => {
                    let m = match mode {
                        ModeArg::Block => "block",
                        ModeArg::Monitor => "monitor",
                    };
                    c.json(
                        Method::PUT,
                        "/api/mode",
                        Some(json!({ "mode": m, "host": host })),
                    )
                    .await?
                }
                ModeCmd::Reset { host: Some(h) } => {
                    c.json(
                        Method::PUT,
                        "/api/mode",
                        Some(json!({ "mode": null, "host": h })),
                    )
                    .await?
                }
                ModeCmd::Reset { host: None } => {
                    // Nothing to reset is not an error: the file's mode already applies.
                    match c
                        .json(Method::DELETE, "/api/overrides?key=mode", None)
                        .await
                    {
                        Ok(_) => {}
                        Err(e)
                            if e.downcast_ref::<ApiError>()
                                .is_some_and(|a| a.status == 404) => {}
                        Err(e) => return Err(e),
                    }
                    c.get("/api/mode").await?
                }
            };
            if j {
                pretty(out, &v)?;
            } else {
                mode_text(&v, out)?;
            }
            Ok(())
        }
        CtlCmd::Bans { cmd } => bans(&c, cmd, j, out).await,
        CtlCmd::Rules { cmd } => rules(&c, cmd, j, out).await,
        CtlCmd::Overrides {
            cmd: OverridesCmd::Show,
        } => {
            let v = c.get("/api/overrides").await?;
            if j {
                return Ok(pretty(out, &v)?);
            }
            let o = &v["overrides"];
            let bot: Vec<String> = o["bot"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .filter(|(k, v)| {
                            !v.is_null()
                                && !(*k == "ai_crawlers"
                                    && v.as_object().is_some_and(|x| x.is_empty()))
                        })
                        .map(|(k, v)| format!("{k}={}", cell(v)))
                        .collect()
                })
                .unwrap_or_default();
            let rules: Vec<String> = o["rules"]
                .as_array()
                .map(|a| a.iter().map(|r| cell(&r["id"])).collect())
                .unwrap_or_default();
            writeln!(out, "file:        {}", cell(&v["path"]))?;
            writeln!(out, "mode:        {}", cell(&o["mode"]))?;
            writeln!(
                out,
                "bot policy:  {}",
                if bot.is_empty() {
                    "-".into()
                } else {
                    bot.join(", ")
                }
            )?;
            writeln!(
                out,
                "rules:       {}",
                if rules.is_empty() {
                    "-".into()
                } else {
                    rules.join(", ")
                }
            )?;
            writeln!(
                out,
                "bans:        {}",
                o["bans"].as_array().map_or(0, |a| a.len())
            )?;
            let keys = |f: &str| -> String {
                let k: Vec<String> = o[f]
                    .as_object()
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                if k.is_empty() {
                    "-".into()
                } else {
                    k.join(", ")
                }
            };
            writeln!(out, "host modes:  {}", keys("host_modes"))?;
            writeln!(out, "exceptions:  {}", keys("exclusions"))?;
            writeln!(out, "last change: {}", time(&o["updated_ms"]))?;
            let drift: Vec<&Value> = v["drift"]
                .as_array()
                .map(|a| a.iter().filter(|d| d["differs"] == true).collect())
                .unwrap_or_default();
            if !drift.is_empty() {
                writeln!(out, "overrides denali.toml:")?;
                for d in drift {
                    writeln!(
                        out,
                        "  {}: {} (denali.toml: {})",
                        cell(&d["key"]),
                        cell(&d["console"]),
                        cell(&d["file"])
                    )?;
                }
            }
            Ok(())
        }
        CtlCmd::Reload => {
            let v = c.json(Method::POST, "/api/reload", None).await?;
            if j {
                pretty(out, &v)?;
            } else {
                writeln!(out, "reloaded; mode: {}", cell(&v["mode"]))?;
            }
            Ok(())
        }
        CtlCmd::Events { cmd } => events(&c, cmd, j, out, err).await,
        CtlCmd::Audit {
            cmd:
                AuditCmd::Export {
                    format,
                    output,
                    source,
                    since,
                    period,
                },
        } => {
            let path = match format {
                ExportFormat::Json | ExportFormat::Csv => {
                    let since_ms = since
                        .as_deref()
                        .map(output::parse_duration)
                        .transpose()?
                        .map(|s| now_ms().saturating_sub(s * 1000).to_string());
                    let f = if *format == ExportFormat::Json {
                        "json"
                    } else {
                        "csv"
                    };
                    format!(
                        "/api/export{}",
                        qs(&[
                            ("format", Some(f.into())),
                            ("source", Some(source.clone())),
                            ("from_ms", since_ms),
                        ])
                    )
                }
                ExportFormat::Xlsx | ExportFormat::Pdf => {
                    if output.as_os_str() == "-" {
                        anyhow::bail!("xlsx and pdf are binary: give an output file with -o");
                    }
                    let f = if *format == ExportFormat::Xlsx {
                        "xlsx"
                    } else {
                        "pdf"
                    };
                    format!(
                        "/api/report{}",
                        qs(&[
                            ("format", Some(f.into())),
                            ("period", Some(period.clone())),
                            ("source", Some(source.clone())),
                        ])
                    )
                }
            };
            if output.as_os_str() == "-" {
                let mut buf = Vec::new();
                c.download(&path, &mut buf).await?;
                out.write_all(&buf)?;
                return Ok(());
            }
            let mut f = open_private(output).await?;
            let n = c.download(&path, &mut f).await?;
            writeln!(err, "wrote {} bytes to {}", n, output.display())?;
            Ok(())
        }
        CtlCmd::Report { period } => {
            let v = c
                .get(&format!("/api/report?format=json&period={}", enc(period)))
                .await?;
            if j {
                return Ok(pretty(out, &v)?);
            }
            writeln!(
                out,
                "{} ({}, {} to {})",
                cell(&v["title"]),
                cell(&v["period_label"]),
                time(&v["from_ms"]),
                time(&v["to_ms"])
            )?;
            let kpis: Vec<Vec<String>> = v["kpis"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|k| vec![cell(&k[0]), cell(&k[1]), cell(&k[2])])
                        .collect()
                })
                .unwrap_or_default();
            table(out, &["metric", "value", "note"], &kpis)?;
            let pairs = |key: &str| -> Vec<Vec<String>> {
                v[key]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .take(10)
                            .map(|p| vec![cell(&p[0]), int(&p[1])])
                            .collect()
                    })
                    .unwrap_or_default()
            };
            for (key, label) in [
                ("attacks", "attack"),
                ("countries", "country"),
                ("ips", "ip"),
            ] {
                let rows = pairs(key);
                if !rows.is_empty() {
                    writeln!(out)?;
                    table(out, &[label, "count"], &rows)?;
                }
            }
            Ok(())
        }
        CtlCmd::Sinks => {
            let v = c.get("/api/sinks").await?;
            if j {
                return Ok(pretty(out, &v)?);
            }
            let rows: Vec<Vec<String>> = v
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|s| {
                            vec![
                                cell(&s["name"]),
                                cell(&s["type"]),
                                cell(&s["target"]),
                                int(&s["sent"]),
                                int(&s["failed"]),
                                int(&s["dropped"]),
                                format!("{}/{}", int(&s["queued"]), int(&s["queue_size"])),
                                cell(&s["last_error"]),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            if rows.is_empty() {
                writeln!(out, "no sinks configured ([[audit.sink]] in denali.toml)")?;
            } else {
                table(
                    out,
                    &[
                        "name",
                        "type",
                        "target",
                        "sent",
                        "failed",
                        "dropped",
                        "queued",
                        "last error",
                    ],
                    &rows,
                )?;
            }
            Ok(())
        }
        CtlCmd::Sessions {
            cmd: SessionsCmd::List,
        } => {
            let v = c.get("/api/identity/sessions").await?;
            if j {
                return Ok(pretty(out, &v)?);
            }
            let rows: Vec<Vec<String>> = v["sessions"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|s| {
                            vec![
                                cell(&s["id"]),
                                cell(&s["username"]),
                                cell(&s["provider"]),
                                cell(&s["role"]),
                                cell(&s["ip"]),
                                time(&s["last_seen_ms"]),
                                time(&s["expires_ms"]),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            if rows.is_empty() {
                writeln!(out, "no console sessions")?;
            } else {
                table(
                    out,
                    &[
                        "id",
                        "user",
                        "provider",
                        "role",
                        "ip",
                        "last seen",
                        "expires",
                    ],
                    &rows,
                )?;
            }
            Ok(())
        }
        CtlCmd::Tokens { cmd } => tokens(&c, cmd, j, out, err).await,
    }
}

async fn open_private(p: &Path) -> anyhow::Result<tokio::fs::File> {
    let mut o = tokio::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(p)
        .await
        .map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))
}

/// Read a token from the terminal without echo (or a line from a pipe).
fn prompt_token(err: &mut dyn Write) -> anyhow::Result<String> {
    use std::io::IsTerminal;
    let tty = std::io::stdin().is_terminal();
    if tty {
        write!(err, "API token: ")?;
        err.flush()?;
        #[cfg(unix)]
        let _ = std::process::Command::new("stty").arg("-echo").status();
    }
    let mut line = String::new();
    let r = std::io::stdin().read_line(&mut line);
    if tty {
        #[cfg(unix)]
        let _ = std::process::Command::new("stty").arg("echo").status();
        writeln!(err)?;
    }
    r?;
    let t = line.trim().to_string();
    if t.is_empty() {
        anyhow::bail!("no token given");
    }
    Ok(t)
}

async fn login(
    args: &CtlArgs,
    saved: &config::CtlFile,
    path: Option<&Path>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> anyhow::Result<()> {
    let path =
        path.ok_or_else(|| anyhow::anyhow!("no place for ctl.toml: set HOME or --config"))?;
    let mut conn = resolve(args, saved)?;
    let explicit = args.token.is_some()
        || args.token_file.is_some()
        || env("DENALI_TOKEN").is_some()
        || env("DENALI_TOKEN_FILE").is_some();
    if !explicit {
        conn.token = Some(prompt_token(err)?);
    }
    let c = connect(args, &conn)?;
    let s = c.get("/api/session").await?;
    if s["auth_required"] == json!(true) && s["authenticated"] != json!(true) {
        return Err(ApiError {
            status: 401,
            message: "the server did not accept this token".into(),
        }
        .into());
    }
    let file = config::CtlFile {
        server: Some(conn.server.clone()),
        token: if s["auth_required"] == json!(false) {
            None
        } else {
            conn.token.clone()
        },
        ca_file: conn.ca_file.clone(),
    };
    config::save(path, &file)?;
    if args.json {
        pretty(
            out,
            &json!({ "server": conn.server, "session": s, "saved": path }),
        )?;
    } else {
        writeln!(
            out,
            "Logged in to {} as {}. Saved to {} (mode 0600).",
            conn.server,
            who(&s),
            path.display()
        )?;
    }
    Ok(())
}

async fn logout(
    args: &CtlArgs,
    saved: &config::CtlFile,
    path: Option<&Path>,
    revoke: bool,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let path = path.ok_or_else(|| anyhow::anyhow!("no ctl.toml location: set HOME or --config"))?;
    if revoke {
        let server = saved
            .server
            .clone()
            .ok_or_else(|| anyhow::anyhow!("nothing saved in {}", path.display()))?;
        let c = Client::new(
            &server,
            saved.token.clone(),
            saved.ca_file.as_deref(),
            Duration::from_secs(args.timeout.max(1)),
        )?;
        let s = c.get("/api/session").await?;
        match s["token"]["id"].as_str() {
            Some(id) => {
                c.json(Method::DELETE, &format!("/api/tokens/{}", enc(id)), None)
                    .await?;
                writeln!(out, "revoked token {id} on {server}")?;
            }
            None => writeln!(
                out,
                "the saved credential is not an API token; nothing revoked"
            )?,
        }
    }
    if config::remove(path)? {
        writeln!(out, "removed {}", path.display())?;
    } else {
        writeln!(out, "not logged in ({} does not exist)", path.display())?;
    }
    Ok(())
}

fn who(s: &Value) -> String {
    if s["auth_required"] == json!(false) {
        return "local admin (no sign-in configured)".into();
    }
    let u = &s["user"];
    let name = u["display_name"]
        .as_str()
        .or(u["username"].as_str())
        .unwrap_or("?");
    let mut w = format!("{name} via {} ({}", cell(&u["provider"]), cell(&s["role"]));
    if let Some(id) = s["token"]["id"].as_str() {
        w.push_str(&format!(", token {id}"));
    }
    w.push(')');
    w
}

/// `mode get` / `mode set` as text: the global mode on the first line, then one line per host
/// or route with its own mode.
fn mode_text(v: &Value, out: &mut dyn Write) -> anyhow::Result<()> {
    let mut line = format!("mode: {}", cell(&v["mode"]));
    if !v["console_mode"].is_null() && v["console_mode"] != v["file_mode"] {
        line.push_str(&format!(
            " (set in the console; denali.toml says {})",
            cell(&v["file_mode"])
        ));
    }
    writeln!(out, "{line}")?;
    for x in v["explicit"].as_array().into_iter().flatten() {
        let from = match (x["kind"].as_str(), x["source"].as_str()) {
            (Some("route"), _) => format!("[[route]] {}", cell(&x["route"])),
            (_, Some("console")) if x["file"].is_null() => "console".to_string(),
            (_, Some("console")) => format!("console; denali.toml says {}", cell(&x["file"])),
            _ => "denali.toml".to_string(),
        };
        writeln!(
            out,
            "  {}: {} ({from})",
            cell(&x["pattern"]),
            cell(&x["mode"])
        )?;
    }
    Ok(())
}

async fn status(c: &Client, j: bool, out: &mut dyn Write) -> anyhow::Result<()> {
    let session = c.get("/api/session").await?;
    if session["auth_required"] == json!(true) && session["authenticated"] != json!(true) {
        return Err(ApiError {
            status: 401,
            message: if c.has_token() {
                "the server did not accept the token (wrong, expired or revoked)".into()
            } else {
                "not signed in: give a token (--token-file, DENALI_TOKEN) or run `denali ctl login`"
                    .into()
            },
        }
        .into());
    }
    let stats = c.get("/api/stats").await?;
    if j {
        return Ok(pretty(
            out,
            &json!({ "server": c.base(), "session": session, "stats": stats }),
        )?);
    }
    let t = &stats["totals"];
    let total = t["requests"].as_u64().unwrap_or(0);
    let rate = t["block_rate"].as_f64().unwrap_or(0.0) * 100.0;
    let sys = &stats["system"];
    writeln!(out, "server:    {}", c.base())?;
    writeln!(
        out,
        "version:   {} (up {})",
        cell(&stats["version"]),
        dur(stats["uptime_secs"].as_u64().unwrap_or(0))
    )?;
    writeln!(out, "mode:      {}", cell(&stats["mode"]))?;
    writeln!(out, "signed in: {}", who(&session))?;
    writeln!(
        out,
        "requests:  {} total, {} blocked ({rate:.2}%), {} challenged, {} logged",
        int(&json!(total)),
        int(&t["block"]),
        int(&t["challenge"]),
        int(&t["log"])
    )?;
    writeln!(out, "bans:      {} active", int(&stats["bans_active"]))?;
    let cl = &sys["cluster"];
    if cl["enabled"] == json!(true) {
        writeln!(
            out,
            "cluster:   node {}, {} live node(s)",
            cell(&cl["node"]),
            cell(&cl["live_nodes"])
        )?;
    } else {
        writeln!(out, "cluster:   off")?;
    }
    if sys["under_attack"] == json!(true) {
        writeln!(
            out,
            "under attack mode: ON (every challengeable request is challenged)"
        )?;
    }
    Ok(())
}

async fn bans(c: &Client, cmd: &BansCmd, j: bool, out: &mut dyn Write) -> anyhow::Result<()> {
    match cmd {
        BansCmd::List => {
            let v = c.get("/api/bans").await?;
            if j {
                return Ok(pretty(out, &v)?);
            }
            let rows: Vec<Vec<String>> = v["bans"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|b| {
                            vec![
                                cell(&b["ip"]),
                                time(&b["created_ms"]),
                                if b["permanent"] == json!(true) {
                                    "permanent".into()
                                } else {
                                    format!(
                                        "{} left",
                                        dur(b["remaining_secs"].as_u64().unwrap_or(0))
                                    )
                                },
                                cell(&b["reason"]),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            if rows.is_empty() {
                writeln!(out, "no active bans")?;
            } else {
                table(out, &["ip", "since", "expires", "reason"], &rows)?;
            }
        }
        BansCmd::Add { ip, ttl, reason } => {
            let secs = match ttl.as_str() {
                "permanent" | "forever" => 0,
                t => output::parse_duration(t)?,
            };
            let mut body = json!({ "ip": ip, "secs": secs });
            if let Some(r) = reason {
                body["reason"] = json!(r);
            }
            let v = c.json(Method::POST, "/api/bans", Some(body)).await?;
            if j {
                pretty(out, &v)?;
            } else {
                writeln!(
                    out,
                    "banned {} ({})",
                    cell(&v["ip"]),
                    if secs == 0 {
                        "permanent".into()
                    } else {
                        dur(secs)
                    }
                )?;
            }
        }
        BansCmd::Rm { ip } => {
            let v = c
                .json(Method::DELETE, &format!("/api/bans/{}", enc(ip)), None)
                .await?;
            if j {
                pretty(out, &v)?;
            } else {
                writeln!(out, "unbanned {}", cell(&v["ip"]))?;
            }
        }
    }
    Ok(())
}

/// Rules in a TOML file: `[[rule]]` tables (as in denali.toml) or one rule at the top level.
fn read_rules(file: &Path) -> anyhow::Result<Vec<Value>> {
    let text =
        std::fs::read_to_string(file).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
    let doc: toml::Table =
        toml::from_str(&text).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
    let tables: Vec<toml::Value> = match doc.get("rule") {
        Some(toml::Value::Array(a)) => a.clone(),
        Some(t @ toml::Value::Table(_)) => vec![t.clone()],
        Some(_) => anyhow::bail!("{}: `rule` must be [[rule]] tables", file.display()),
        None => vec![toml::Value::Table(doc)],
    };
    if tables.is_empty() {
        anyhow::bail!("{}: no rules", file.display());
    }
    tables
        .into_iter()
        .map(|t| {
            let r: crate::rules::RuleConfig = t
                .try_into()
                .map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
            Ok(serde_json::to_value(r)?)
        })
        .collect()
}

async fn rules(c: &Client, cmd: &RulesCmd, j: bool, out: &mut dyn Write) -> anyhow::Result<()> {
    match cmd {
        RulesCmd::List => {
            let v = c.get("/api/rules").await?;
            if j {
                return Ok(pretty(out, &v["custom"])?);
            }
            let rows: Vec<Vec<String>> = v["custom"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|r| {
                            vec![
                                cell(&r["priority"]),
                                cell(&r["id"]),
                                cell(&r["source"]),
                                if r["enabled"] == json!(true) {
                                    "yes".into()
                                } else {
                                    "no".into()
                                },
                                cell(&r["rule"]["action"]),
                                int(&r["hits"]),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            if rows.is_empty() {
                writeln!(out, "no custom rules")?;
            } else {
                table(
                    out,
                    &["#", "id", "source", "enabled", "action", "hits"],
                    &rows,
                )?;
            }
        }
        RulesCmd::Show { id } => {
            let v = c.get("/api/rules").await?;
            let r = v["custom"]
                .as_array()
                .and_then(|a| a.iter().find(|r| r["id"] == json!(id)).cloned())
                .ok_or_else(|| anyhow::anyhow!("no custom rule with id {id:?}"))?;
            if j {
                pretty(out, &r)?;
            } else {
                writeln!(
                    out,
                    "# source: {}, hits: {}",
                    cell(&r["source"]),
                    int(&r["hits"])
                )?;
                write!(out, "{}", r["toml"].as_str().unwrap_or(""))?;
                if !r["toml"].as_str().unwrap_or("").ends_with('\n') {
                    writeln!(out)?;
                }
            }
        }
        RulesCmd::Apply { file } => {
            let list = read_rules(file)?;
            let current = c.get("/api/rules").await?;
            let console: Vec<String> = current["custom"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter(|r| r["source"] == json!("console"))
                        .filter_map(|r| r["id"].as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let mut results = Vec::new();
            for rule in list {
                let id = rule["id"].as_str().unwrap_or("").to_string();
                if id.is_empty() {
                    anyhow::bail!("every rule needs an id");
                }
                let (verb, r) = if console.contains(&id) {
                    (
                        "updated",
                        c.json(
                            Method::PUT,
                            &format!("/api/rules/{}", enc(&id)),
                            Some(json!({ "rule": rule })),
                        )
                        .await,
                    )
                } else {
                    (
                        "created",
                        c.json(Method::POST, "/api/rules", Some(json!({ "rule": rule })))
                            .await,
                    )
                };
                r.map_err(|e| e.context(format!("rule {id}")))?;
                results.push(json!({ "id": id, "result": verb }));
                if !j {
                    writeln!(out, "{verb} rule {id}")?;
                }
            }
            if j {
                pretty(out, &json!(results))?;
            }
        }
        RulesCmd::DryRun { file } => {
            let list = read_rules(file)?;
            let mut all = Vec::new();
            for rule in list {
                let id = rule["id"].as_str().unwrap_or("draft").to_string();
                let v = c
                    .json(
                        Method::POST,
                        "/api/rules/dry-run",
                        Some(json!({ "rule": rule })),
                    )
                    .await
                    .map_err(|e| e.context(format!("rule {id}")))?;
                if !j {
                    writeln!(
                        out,
                        "rule {id}: {} of {} recent events match ({} previously allowed, {} unique IPs)",
                        int(&v["matched"]),
                        int(&v["scanned"]),
                        int(&v["previously_allowed"]),
                        int(&v["unique_ips"])
                    )?;
                    for s in v["samples"].as_array().into_iter().flatten().take(5) {
                        writeln!(
                            out,
                            "  {}  {}  {} {}  {}",
                            time(&s["ts_ms"]),
                            cell(&s["client_ip"]),
                            cell(&s["method"]),
                            cell(&s["path"]),
                            cell(&s["action"])
                        )?;
                    }
                }
                all.push(json!({ "id": id, "result": v }));
            }
            if j {
                pretty(out, &json!(all))?;
            }
        }
        RulesCmd::Rm { id } => {
            let v = c
                .json(Method::DELETE, &format!("/api/rules/{}", enc(id)), None)
                .await?;
            if j {
                pretty(out, &v["custom"])?;
            } else {
                writeln!(out, "deleted rule {id}")?;
            }
        }
    }
    Ok(())
}

fn event_line(e: &Value) -> String {
    let top = e["findings"]
        .as_array()
        .and_then(|f| f.iter().max_by_key(|x| x["score"].as_u64().unwrap_or(0)))
        .map(|f| format!("{} ({})", cell(&f["category"]), cell(&f["rule_id"])))
        .unwrap_or_default();
    let q = e["query"].as_str().unwrap_or("");
    let target = if q.is_empty() {
        cell(&e["path"])
    } else {
        format!("{}?{q}", cell(&e["path"]))
    };
    let line = format!(
        "{}  {:<9} {:<15} {} {}  score={} {}",
        time(&e["ts_ms"]),
        cell(&e["action"]),
        cell(&e["client_ip"]),
        cell(&e["method"]),
        target,
        cell(&e["score"]),
        top
    );
    line.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim_end()
        .to_string()
}

async fn events(
    c: &Client,
    cmd: &EventsCmd,
    j: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> anyhow::Result<()> {
    match cmd {
        EventsCmd::List {
            since,
            limit,
            action,
            ip,
        } => {
            let since_ms = since
                .as_deref()
                .map(output::parse_duration)
                .transpose()?
                .map(|s| now_ms().saturating_sub(s * 1000).to_string());
            let path = format!(
                "/api/events{}",
                qs(&[
                    ("limit", Some(limit.to_string())),
                    ("since_ms", since_ms),
                    ("action", action.clone()),
                    ("ip", ip.clone()),
                ])
            );
            let v = c.get(&path).await?;
            if j {
                return Ok(pretty(out, &v)?);
            }
            let evs = v["events"].as_array().cloned().unwrap_or_default();
            if evs.is_empty() {
                writeln!(out, "no matching events in memory")?;
            }
            for e in &evs {
                writeln!(out, "{}", event_line(e))?;
            }
        }
        EventsCmd::Tail { action, ip, count } => {
            let path = format!(
                "/api/events/stream{}",
                qs(&[("action", action.clone()), ("ip", ip.clone())])
            );
            writeln!(
                err,
                "following live events from {} (Ctrl-C to stop)",
                c.base()
            )?;
            let mut seen = 0usize;
            let write_err = std::cell::RefCell::new(None::<std::io::Error>);
            let stream = c.sse(&path, |event, data| {
                let r = match event {
                    "event" => {
                        let line = if j {
                            data.to_string()
                        } else {
                            serde_json::from_str::<Value>(data)
                                .map(|v| event_line(&v))
                                .unwrap_or_else(|_| data.to_string())
                        };
                        seen += 1;
                        writeln!(out, "{line}").and_then(|_| out.flush())
                    }
                    "lagged" => writeln!(err, "warning: {data} events skipped (output too slow)"),
                    _ => Ok(()),
                };
                if let Err(e) = r {
                    *write_err.borrow_mut() = Some(e);
                    return false;
                }
                count.is_none_or(|n| seen < n)
            });
            let done = tokio::select! {
                r = stream => Some(r),
                _ = tokio::signal::ctrl_c() => None,
            };
            match done {
                // Ctrl-C: a clean stop.
                None => eprintln!("stopped"),
                Some(r) => {
                    if let Some(e) = write_err.borrow_mut().take() {
                        // A closed pipe (`| head`) is a normal way to stop.
                        if e.kind() == std::io::ErrorKind::BrokenPipe {
                            return Ok(());
                        }
                        return Err(e.into());
                    }
                    r?;
                }
            }
        }
    }
    Ok(())
}

async fn tokens(
    c: &Client,
    cmd: &TokensCmd,
    j: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> anyhow::Result<()> {
    match cmd {
        TokensCmd::Create {
            name,
            role,
            expires_days,
        } => {
            let mut body = json!({ "name": name, "role": role.as_str() });
            if let Some(d) = expires_days {
                body["expires_in_days"] = json!(d);
            }
            let v = c.json(Method::POST, "/api/tokens", Some(body)).await?;
            if j {
                return Ok(pretty(out, &v)?);
            }
            writeln!(
                err,
                "created token {} ({}, role {}, expires {}). It is shown only once:",
                cell(&v["id"]),
                cell(&v["name"]),
                cell(&v["role"]),
                if v["expires_ms"].is_null() {
                    "never".into()
                } else {
                    time(&v["expires_ms"])
                }
            )?;
            writeln!(out, "{}", cell(&v["token"]))?;
        }
        TokensCmd::List => {
            let v = c.get("/api/tokens").await?;
            if j {
                return Ok(pretty(out, &v)?);
            }
            let rows: Vec<Vec<String>> = v["tokens"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|t| {
                            vec![
                                cell(&t["id"]),
                                cell(&t["name"]),
                                cell(&t["role"]),
                                format!(
                                    "{} ({})",
                                    cell(&t["owner"]["username"]),
                                    cell(&t["owner"]["provider"])
                                ),
                                cell(&t["status"]),
                                if t["expires_ms"].is_null() {
                                    "never".into()
                                } else {
                                    time(&t["expires_ms"])
                                },
                                time(&t["last_used_ms"]),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            if rows.is_empty() {
                writeln!(out, "no API tokens")?;
            } else {
                table(
                    out,
                    &[
                        "id",
                        "name",
                        "role",
                        "owner",
                        "status",
                        "expires",
                        "last used",
                    ],
                    &rows,
                )?;
            }
        }
        TokensCmd::Revoke { id } => {
            let v = c
                .json(Method::DELETE, &format!("/api/tokens/{}", enc(id)), None)
                .await?;
            if j {
                pretty(out, &v)?;
            } else if v["already_revoked"] == json!(true) {
                writeln!(out, "token {id} was already revoked")?;
            } else {
                writeln!(out, "revoked token {id}")?;
            }
        }
    }
    Ok(())
}
