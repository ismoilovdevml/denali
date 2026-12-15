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
    /// Check a config file and everything it references (static, no network; safe in CI).
    /// Exit 0 = ok, 1 = warnings with --strict, 2 = errors.
    Check {
        #[arg(short, long, default_value = "denali.toml")]
        config: PathBuf,
        /// Treat warnings as failures (exit 1).
        #[arg(long)]
        strict: bool,
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
    },
    /// Everything `check` does, plus read-only live checks on this host: ports, upstreams,
    /// sign-in providers, audit sinks, audit chain tail, disk, systemd, clock, running instance.
    Doctor {
        #[arg(short, long, default_value = "denali.toml")]
        config: PathBuf,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        json: bool,
        /// Seconds per network step (DNS, connect, handshake, request).
        #[arg(long, default_value_t = 3)]
        timeout: u64,
        /// Audit records to verify at the end of the log.
        #[arg(long, default_value_t = 1000)]
        tail: usize,
        /// Send one test record to every audit sink.
        #[arg(long)]
        send_test_event: bool,
        /// Compare with the latest GitHub release (the only call to the internet).
        #[arg(long)]
        check_update: bool,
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
    /// Verify the hash chain of an audit log (and its rotated predecessors).
    ///
    /// An HMAC-chained log (audit.hmac_key_file set) needs the same key: --key-file <file>, or
    /// DENALI_AUDIT_KEY (the key) or DENALI_AUDIT_KEY_FILE (a file holding it) in the environment.
    /// Prints a JSON report; exits 2 when the chain is broken or cannot be checked.
    VerifyAudit {
        /// The audit log (e.g. /var/log/denali/audit.jsonl).
        path: PathBuf,
        /// File holding the HMAC key (overrides DENALI_AUDIT_KEY / DENALI_AUDIT_KEY_FILE).
        #[arg(long, value_name = "FILE")]
        key_file: Option<PathBuf>,
    },
    /// Manage a running Denali through its admin API (bans, rules, mode, events, tokens...).
    Ctl(denali::ctl::CtlArgs),
    /// Signed rule bundles: make a signing key, sign a bundle, check one.
    #[command(subcommand)]
    Bundle(BundleCmd),
}

#[derive(Subcommand)]
enum BundleCmd {
    /// New Ed25519 signing key: writes the private key to FILE (mode 0600) and prints the public
    /// key for `[bundles] trusted_keys`.
    Keygen {
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Sign a bundle (the JSON with name, version and signatures) and print the envelope.
    Sign {
        /// The bundle JSON.
        payload: PathBuf,
        /// Private key file from `keygen`.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
    },
    /// Check a bundle file against a config's trusted keys and the built-in rule ids.
    Verify {
        bundle: PathBuf,
        #[arg(short, long, default_value = "denali.toml")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run { config } => {
            // The config decides the log format, so it is read before logging starts; a
            // config error is printed by main's error return.
            let cfg = Config::load(&config)?;
            denali::logging::init(&cfg.log)?;
            run(config, cfg).await
        }
        Cmd::Check {
            config,
            strict,
            json,
        } => {
            let report = denali::doctor::check(&config);
            std::process::exit(report.print("check", &config, json, strict));
        }
        Cmd::Doctor {
            config,
            strict,
            json,
            timeout,
            tail,
            send_test_event,
            check_update,
        } => {
            let opts = denali::doctor::live::Options {
                timeout: std::time::Duration::from_secs(timeout.clamp(1, 60)),
                tail,
                send_test_event,
                check_update,
                token: std::env::var("DENALI_TOKEN").ok().filter(|t| !t.is_empty()),
            };
            let report = denali::doctor::doctor(&config, &opts).await;
            std::process::exit(report.print("doctor", &config, json, strict));
        }
        Cmd::Bundle(b) => bundle(b),
        Cmd::Inspect {
            target,
            method,
            headers,
            data,
            config,
        } => inspect(target, method, headers, data, config),
        Cmd::VerifyAudit { path, key_file } => {
            let r = match key_file {
                Some(k) => {
                    let raw = std::fs::read(&k)
                        .map_err(|e| anyhow::anyhow!("--key-file {}: {e}", k.display()))?;
                    let key = String::from_utf8_lossy(&raw).trim_end().as_bytes().to_vec();
                    audit::verify_with_key(&path, Some(&key))?
                }
                None => audit::verify_file(&path)?,
            };
            println!("{}", serde_json::to_string_pretty(&r)?);
            if !r.ok {
                std::process::exit(2);
            }
            Ok(())
        }
        Cmd::Ctl(args) => std::process::exit(denali::ctl::main(args).await),
    }
}

async fn run(path: PathBuf, cfg: Config) -> anyhow::Result<()> {
    for w in denali::doctor::unknown_key_warnings(&path) {
        tracing::warn!(
            "{w} (denali check -c {} lists every finding)",
            path.display()
        );
    }
    let state = AppState::new(cfg.clone(), Some(path))?;
    denali::cluster::start(&state).await?;
    let px = proxy::Proxy::new(state.clone())?;
    let srv = server::Server::new(px.clone());
    let shutdown = srv.shutdown_token();
    // Listeners: bound up front so a busy port fails the start, not a background task.
    let mut listeners = tokio::task::JoinSet::new();
    let acceptors = cfg.server.acceptors.clamp(1, 64);
    let backlog = cfg.server.listen_backlog;
    if let Some(addr) = cfg.server.listen.clone() {
        for _ in 0..acceptors {
            let l = denali::net::conn::bind_listener(&addr, backlog, acceptors > 1)
                .map_err(|e| anyhow::anyhow!("binding {addr}: {e}"))?;
            listeners.spawn(srv.clone().serve_http(l));
        }
        tracing::info!(%addr, acceptors, backlog, "HTTP listener up");
    }
    let tls = match cfg.tls.clone() {
        Some(t) => {
            let reloader = denali::net::tls::TlsReloader::new(&t)?;
            for _ in 0..acceptors {
                let l = denali::net::conn::bind_listener(&t.listen, backlog, acceptors > 1)
                    .map_err(|e| anyhow::anyhow!("binding {}: {e}", t.listen))?;
                listeners.spawn(srv.clone().serve_tls(l, reloader.clone()));
            }
            tracing::info!(addr = %t.listen, acceptors, "TLS listener up");
            Some(reloader)
        }
        None => None,
    };
    let mut tasks = tokio::task::JoinSet::new();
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
    tokio::spawn(denali::admin::schedule::run(state.clone()));
    {
        let jwt = state.jwt.load_full();
        tokio::spawn(async move { jwt.prime().await });
    }
    tokio::spawn(denali::metrics::summary_loop(
        state.clone(),
        std::time::Duration::from_secs(60),
    ));
    #[cfg(unix)]
    {
        let st = state.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let Ok(mut hup) = signal(SignalKind::hangup()) else {
                return;
            };
            while hup.recv().await.is_some() {
                // trusted_proxies and upstream lists follow the live config automatically.
                match st.reload() {
                    Ok(()) => tracing::info!("config reloaded"),
                    Err(e) => {
                        tracing::error!(error = %e, "config reload failed; keeping old config")
                    }
                }
                // Certificates are re-read even when the config itself did not change
                // (certbot renewals rewrite the files in place).
                if let Some(r) = &tls {
                    match st.cfg.load().tls.as_ref() {
                        Some(t) => match r.reload(t) {
                            Ok(()) => tracing::info!("TLS certificates reloaded"),
                            Err(e) => {
                                denali::metrics::error(denali::metrics::ErrorKind::ConfigReload);
                                tracing::error!(
                                    error = %e,
                                    "TLS reload failed; keeping the old certificates"
                                )
                            }
                        },
                        None => tracing::warn!(
                            "[tls] removed from the config: restart to stop the TLS listener"
                        ),
                    }
                }
                denali::cluster::reload_tls();
            }
        });
    }
    tracing::info!(mode = ?state.mode(), "denali started");
    // A task that returns Ok (e.g. a disabled component) is not a reason to exit; an error is.
    async fn first_error(
        a: &mut tokio::task::JoinSet<anyhow::Result<()>>,
        b: &mut tokio::task::JoinSet<anyhow::Result<()>>,
    ) -> anyhow::Error {
        loop {
            let r = tokio::select! {
                Some(r) = a.join_next() => r,
                Some(r) = b.join_next() => r,
                else => std::future::pending().await,
            };
            match r {
                Ok(Err(e)) => return e,
                Err(e) => return anyhow::anyhow!("task panicked: {e}"),
                Ok(Ok(())) => {}
            }
        }
    }
    tokio::select! {
        e = first_error(&mut listeners, &mut tasks) => {
            tracing::error!(error = %e, "fatal error");
            state.audit.flush().await;
            return Err(e);
        }
        _ = shutdown_signal() => {}
    }
    // Graceful shutdown: stop accepting, let in-flight requests and WebSockets finish within
    // the grace period, then flush the audit log.
    let deadline = tokio::time::Instant::now() + srv.grace();
    tracing::info!(
        grace_secs = srv.grace().as_secs(),
        "shutting down: no new connections, draining"
    );
    shutdown.cancel();
    let listeners_drained =
        tokio::time::timeout_at(deadline + std::time::Duration::from_secs(1), async {
            while listeners.join_next().await.is_some() {}
        });
    // The cluster listener and replication drain in the same grace period.
    let _ = tokio::join!(listeners_drained, denali::cluster::shutdown(deadline));
    px.drain_upgrades(deadline).await;
    // Console sessions (with their last activity) for the next start.
    state.auth.sessions.save(denali::core::now_ms());
    state.auth.sessions.flush();
    state.audit.flush().await;
    tracing::info!("stopped");
    Ok(())
}

fn bundle(cmd: BundleCmd) -> anyhow::Result<()> {
    use denali::detect::bundle;
    match cmd {
        BundleCmd::Keygen { out } => {
            let (sk, pk) = bundle::keygen()?;
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&out)
                    .map_err(|e| anyhow::anyhow!("{}: {e}", out.display()))?;
                writeln!(f, "{sk}")?;
            }
            #[cfg(not(unix))]
            std::fs::write(&out, format!("{sk}\n"))?;
            println!("private key written to {}", out.display());
            println!("public key (add to [bundles] trusted_keys): {pk}");
            Ok(())
        }
        BundleCmd::Sign { payload, key } => {
            let p = std::fs::read(&payload)
                .map_err(|e| anyhow::anyhow!("{}: {e}", payload.display()))?;
            let k = std::fs::read_to_string(&key)
                .map_err(|e| anyhow::anyhow!("{}: {e}", key.display()))?;
            println!("{}", bundle::sign(&k, &p)?);
            Ok(())
        }
        BundleCmd::Verify {
            bundle: file,
            config,
        } => {
            let cfg = Config::load(&config)?;
            let bytes =
                std::fs::read(&file).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
            let taken = denali::detect::packs::SIGS
                .iter()
                .map(|s| s.id.to_string())
                .collect();
            match bundle::verify(&cfg.bundles, &bytes, &taken) {
                Ok((p, key)) => {
                    println!(
                        "ok: {} {} ({} signatures), signed by {key}",
                        p.name,
                        p.version,
                        p.signatures.len()
                    );
                    Ok(())
                }
                Err(e) => anyhow::bail!("refused: {e}"),
            }
        }
    }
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
    let engine = denali::detect::Engine::for_config_with(
        &cfg,
        &denali::detect::bundle::load_dir(&cfg.bundles),
    );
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
