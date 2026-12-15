//! Listeners: plain HTTP and TLS, with connection caps, TCP keepalive and graceful shutdown.
//! The TLS path reads the ClientHello once (no polling) so the JA4 fingerprint is available to
//! the bot guard, then replays those bytes into the handshake.

use crate::core::TlsInfo;
use crate::net::conn::{Refused, tune_socket};
use crate::net::tls::{PrefixedStream, TlsReloader, read_client_hello};
use crate::proxy::Proxy;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::{GracefulShutdown, Watcher};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// How long a client may take to send its ClientHello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the whole TLS handshake may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a load balancer may take to send its PROXY header.
const PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Server {
    proxy: Arc<Proxy>,
    builder: auto::Builder<TokioExecutor>,
    shutdown: CancellationToken,
    grace: Duration,
    keepalive: Option<Duration>,
}

impl Server {
    /// Listener settings come from the config at start; changing them needs a restart.
    pub fn new(proxy: Arc<Proxy>) -> Arc<Self> {
        let cfg = proxy.state.cfg.load();
        let s = &cfg.server;
        let mut b = auto::Builder::new(TokioExecutor::new());
        b.http1()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(s.header_timeout_secs.max(1)))
            .keep_alive(true)
            .max_buf_size(256 * 1024);
        b.http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(s.h2_max_concurrent_streams.max(1))
            .max_frame_size(16 * 1024)
            .max_header_list_size(s.h2_max_header_list_bytes.max(4096))
            .max_send_buf_size(256 * 1024)
            // Rapid-reset (CVE-2023-44487) and error-reset floods.
            .max_pending_accept_reset_streams(64)
            .max_local_error_reset_streams(256)
            .keep_alive_interval(Some(Duration::from_secs(30)))
            .keep_alive_timeout(Duration::from_secs(s.h2_keepalive_timeout_secs.max(1)));
        Arc::new(Self {
            builder: b,
            shutdown: CancellationToken::new(),
            grace: Duration::from_secs(s.shutdown_grace_secs),
            keepalive: (s.tcp_keepalive_secs > 0)
                .then(|| Duration::from_secs(s.tcp_keepalive_secs)),
            proxy: proxy.clone(),
        })
    }

    /// Cancel to stop accepting and drain: in-flight requests get `shutdown_grace_secs`.
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    pub fn grace(&self) -> Duration {
        self.grace
    }

    pub fn proxy(&self) -> &Arc<Proxy> {
        &self.proxy
    }

    /// Accepts until shutdown, then waits for open connections (up to the grace period).
    pub async fn serve_http(self: Arc<Self>, listener: TcpListener) -> anyhow::Result<()> {
        self.accept_loop(listener, None).await
    }

    pub async fn serve_tls(
        self: Arc<Self>,
        listener: TcpListener,
        tls: Arc<TlsReloader>,
    ) -> anyhow::Result<()> {
        self.accept_loop(listener, Some(tls)).await
    }

    async fn accept_loop(
        self: Arc<Self>,
        listener: TcpListener,
        tls: Option<Arc<TlsReloader>>,
    ) -> anyhow::Result<()> {
        let graceful = GracefulShutdown::new();
        loop {
            let (stream, peer) = tokio::select! {
                biased;
                _ = self.shutdown.cancelled() => break,
                r = listener.accept() => match r {
                    Ok(x) => x,
                    Err(e) => {
                        // EMFILE and friends: back off instead of spinning.
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let exempt = self.proxy.is_trusted_proxy(peer.ip());
            let guard = match self.proxy.limiter.try_acquire(peer.ip(), exempt) {
                Ok(g) => g,
                Err(why) => {
                    tracing::debug!(%peer, cap = match why { Refused::Global => "global", Refused::PerIp => "per-ip" }, "connection refused: over limit");
                    drop(stream);
                    continue;
                }
            };
            tune_socket(&stream, self.keepalive);
            let watcher = graceful.watcher();
            let me = self.clone();
            // PROXY protocol: only a trusted balancer may say who the client is.
            let pp = exempt && self.proxy.proxy_protocol();
            match &tls {
                None => {
                    tokio::spawn(async move {
                        let Some((stream, peer, _guard)) =
                            me.proxy_header(stream, peer, guard, pp).await
                        else {
                            return;
                        };
                        me.serve_conn(stream, peer, None, watcher).await;
                    });
                }
                Some(t) => {
                    let acceptor = t.acceptor();
                    tokio::spawn(async move {
                        let Some((mut stream, peer, _guard)) =
                            me.proxy_header(stream, peer, guard, pp).await
                        else {
                            return;
                        };
                        let (prefix, hello) = read_client_hello(&mut stream, HELLO_TIMEOUT).await;
                        let io = PrefixedStream::new(prefix, stream);
                        let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(io))
                            .await
                        {
                            Ok(Ok(s)) => s,
                            r => {
                                tls_handshake_failed(peer, r.map(|x| x.map(|_| ())));
                                return;
                            }
                        };
                        let mut info = hello.unwrap_or_default();
                        if info.alpn.is_none() {
                            info.alpn = tls
                                .get_ref()
                                .1
                                .alpn_protocol()
                                .map(|a| String::from_utf8_lossy(a).into_owned());
                        }
                        me.serve_conn(tls, peer, Some(Arc::new(info)), watcher)
                            .await;
                    });
                }
            }
        }
        drop(listener);
        let open = graceful.count();
        if open > 0 {
            tracing::info!(
                open,
                grace_secs = self.grace.as_secs(),
                "draining connections"
            );
        }
        if tokio::time::timeout(self.grace, graceful.shutdown())
            .await
            .is_err()
        {
            tracing::warn!("shutdown grace period over with requests still in flight");
        }
        Ok(())
    }

    /// With `pp`, read the balancer's PROXY header: the connection then belongs to the client it
    /// names (per-client connection cap included). None = drop the connection.
    async fn proxy_header(
        &self,
        mut stream: tokio::net::TcpStream,
        peer: SocketAddr,
        guard: crate::net::conn::ConnGuard,
        pp: bool,
    ) -> Option<(
        PrefixedStream<tokio::net::TcpStream>,
        SocketAddr,
        crate::net::conn::ConnGuard,
    )> {
        if !pp {
            return Some((PrefixedStream::new(Vec::new(), stream), peer, guard));
        }
        match crate::net::proxy_proto::read(&mut stream, peer, PROXY_HEADER_TIMEOUT).await {
            Ok((client, rest)) => {
                let guard = if client.ip() == peer.ip() {
                    guard
                } else {
                    let exempt = self.proxy.is_trusted_proxy(client.ip());
                    match self.proxy.limiter.try_acquire(client.ip(), exempt) {
                        Ok(g) => g,
                        Err(_) => {
                            tracing::debug!(%client, "connection refused: over limit");
                            return None;
                        }
                    }
                };
                Some((PrefixedStream::new(rest, stream), client, guard))
            }
            Err(why) => {
                tracing::debug!(%peer, why, "PROXY header refused");
                None
            }
        }
    }

    async fn serve_conn<I>(
        self: Arc<Self>,
        io: I,
        peer: SocketAddr,
        tls: Option<Arc<TlsInfo>>,
        watcher: Watcher,
    ) where
        I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let proxy = self.proxy.clone();
        let svc = service_fn(move |req| {
            let p = proxy.clone();
            let t = tls.clone();
            p.handle(req, peer, t)
        });
        let conn = self
            .builder
            .serve_connection_with_upgrades(TokioIo::new(io), svc);
        if let Err(e) = watcher.watch(conn).await {
            tracing::debug!(error = %e, %peer, "connection closed with error");
        }
    }
}

/// Counts a failed TLS handshake and logs at most one per 10 s (debug level): Internet scanners
/// produce these constantly, so a flood must not turn into a flood of log lines.
fn tls_handshake_failed(
    peer: SocketAddr,
    r: Result<std::io::Result<()>, tokio::time::error::Elapsed>,
) {
    static LIMIT: crate::logging::LogLimiter = crate::logging::LogLimiter::new(10_000);
    crate::metrics::error(crate::metrics::ErrorKind::TlsHandshake);
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }
    if let Some(suppressed) = LIMIT.allow(crate::core::now_ms()) {
        let error = match r {
            Err(_) => "handshake timed out".to_string(),
            Ok(Err(e)) => e.to_string(),
            Ok(Ok(())) => return,
        };
        tracing::debug!(%peer, %error, suppressed, "TLS handshake failed");
    }
}

/// Accept loop on an already-bound listener with a default [`Server`] (tests use port 0).
/// Runs until the process exits; use [`Server`] directly for graceful shutdown.
pub async fn serve_http(proxy: Arc<Proxy>, listener: TcpListener) -> anyhow::Result<()> {
    Server::new(proxy).serve_http(listener).await
}
