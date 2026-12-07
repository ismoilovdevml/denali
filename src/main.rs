use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use denali::{audit, config::Config, core, proxy, server, state::AppState};

#[derive(Parser)]
#[command(
    name = "denali",
    version,
    about = "Fast self-hosted web application firewall"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the proxy, the admin API and the dashboard.
    Run {
        #[arg(short, long, default_value = "denali.toml")]
        config: PathBuf,
    },
    /// Validate a config file and exit.
    Check {
        #[arg(short, long, default_value = "denali.toml")]
        config: PathBuf,
    },
    /// Inspect one request offline and print the findings as JSON.
    Inspect {
        /// e.g. "/search?q=1' or 1=1--"
        target: String,
        #[arg(short = 'X', long, default_value = "GET")]
        method: String,
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        #[arg(short, long)]
        data: Option<String>,
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Verify the hash chain of an audit log.
    VerifyAudit { path: PathBuf },
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run { config } => {
            init_tracing();
            run(config).await
        }
        Cmd::Check { config } => {
            let cfg = Config::load(&config)?;
            denali::rules::RuleSet::compile(&cfg.rules, &cfg.access)?;
            println!("ok: {}", config.display());
            Ok(())
        }
        Cmd::Inspect {
            target,
            method,
            headers,
            data,
            config,
        } => inspect(target, method, headers, data, config),
        Cmd::VerifyAudit { path } => {
            let r = audit::verify_file(&path)?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            if !r.ok {
                std::process::exit(2);
            }
            Ok(())
        }
    }
}

async fn run(path: PathBuf) -> anyhow::Result<()> {
    let cfg = Config::load(&path)?;
    let state = AppState::new(cfg.clone(), Some(path))?;
    let px = proxy::Proxy::new(state.clone())?;
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(addr) = cfg.server.listen.clone() {
        tasks.spawn(server::run_http(px.clone(), addr));
    }
    if let Some(tls) = cfg.tls.clone() {
        tasks.spawn(server::run_tls(px.clone(), tls));
    }
    if cfg.admin.enabled {
        tasks.spawn(denali::admin::serve(state.clone()));
    }
    {
        let st = state.clone();
        tasks.spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                st.bans.purge();
            }
        });
    }
    #[cfg(unix)]
    {
        let st = state.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let Ok(mut hup) = signal(SignalKind::hangup()) else {
                return;
            };
            while hup.recv().await.is_some() {
                match st.reload() {
                    Ok(()) => tracing::info!("config reloaded"),
                    Err(e) => {
                        tracing::error!(error = %e, "config reload failed; keeping old config")
                    }
                }
            }
        });
    }
    tracing::info!(mode = ?state.mode(), "denali started");
    // A task that returns Ok (e.g. a disabled component) is not a reason to exit; an error is.
    let failure = async {
        while let Some(r) = tasks.join_next().await {
            match r {
                Ok(Err(e)) => return Some(e),
                Err(e) => return Some(anyhow::anyhow!("task panicked: {e}")),
                Ok(Ok(())) => {}
            }
        }
        std::future::pending::<Option<anyhow::Error>>().await
    };
    tokio::select! {
        Some(e) = failure => {
            tracing::error!(error = %e, "fatal error");
            state.audit.flush().await;
            return Err(e);
        }
        _ = shutdown_signal() => tracing::info!("shutting down"),
    }
    state.audit.flush().await;
    Ok(())
}

fn inspect(
    target: String,
    method: String,
    headers: Vec<String>,
    data: Option<String>,
    config: Option<PathBuf>,
) -> anyhow::Result<()> {
    let cfg = match config {
        Some(p) => Config::load(&p)?,
        None => Config::default(),
    };
    let engine = denali::detect::Engine::new(&cfg.detect);
    let uri: http::Uri = target.parse()?;
    let m: http::Method = method.parse()?;
    let mut hm = http::HeaderMap::new();
    for h in headers {
        if let Some((k, v)) = h.split_once(':') {
            hm.append(
                http::HeaderName::from_bytes(k.trim().as_bytes())?,
                http::HeaderValue::from_str(v.trim())?,
            );
        }
    }
    let body = data.unwrap_or_default();
    let view = core::ReqView {
        client_ip: "127.0.0.1".parse()?,
        method: &m,
        uri: &uri,
        path: uri.path(),
        query: uri.query().unwrap_or(""),
        headers: &hm,
        body: body.as_bytes(),
        body_truncated: false,
        tls: None,
    };
    let t = std::time::Instant::now();
    let findings = engine.inspect(&view);
    let us = t.elapsed().as_micros();
    let score: u32 = findings.iter().map(|f| f.score).sum();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "score": score,
            "would_block": score >= cfg.waf.block_threshold,
            "inspect_us": us,
            "findings": findings,
        }))?
    );
    Ok(())
}

/// Ctrl-C, or SIGTERM from systemd / Docker.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
