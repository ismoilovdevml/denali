//! Listeners: plain HTTP and TLS. The TLS path peeks the ClientHello first so the
//! JA4 fingerprint is available to the bot guard before the handshake completes.

use crate::bot::ja4;
use crate::config::TlsConfig;
use crate::core::TlsInfo;
use crate::proxy::Proxy;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

fn builder() -> auto::Builder<TokioExecutor> {
    let mut b = auto::Builder::new(TokioExecutor::new());
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(15))
        .keep_alive(true)
        .max_buf_size(256 * 1024);
    b.http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(256)
        .keep_alive_interval(Some(Duration::from_secs(30)));
    b
}

async fn serve_conn<I>(proxy: Arc<Proxy>, io: I, peer: SocketAddr, tls: Option<Arc<TlsInfo>>)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req| {
        let p = proxy.clone();
        let t = tls.clone();
        p.handle(req, peer, t)
    });
    if let Err(e) = builder()
        .serve_connection_with_upgrades(TokioIo::new(io), svc)
        .await
    {
        tracing::debug!(error = %e, %peer, "connection closed with error");
    }
}

pub async fn run_http(proxy: Arc<Proxy>, addr: String) -> anyhow::Result<()> {
    let listener = TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "HTTP listener up");
    serve_http(proxy, listener).await
}

/// Accept loop on an already-bound listener (used by tests with port 0).
pub async fn serve_http(proxy: Arc<Proxy>, listener: TcpListener) -> anyhow::Result<()> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        tokio::spawn(serve_conn(proxy.clone(), stream, peer, None));
    }
}

pub fn load_tls(cfg: &TlsConfig) -> anyhow::Result<TlsAcceptor> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut std::io::BufReader::new(
        std::fs::File::open(&cfg.cert)?,
    ))
    .collect::<Result<_, _>>()?;
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut std::io::BufReader::new(std::fs::File::open(&cfg.key)?))?
            .ok_or_else(|| anyhow::anyhow!("no private key in {}", cfg.key))?;
    let mut sc = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(sc)))
}

/// Peek (without consuming) until the first TLS record is complete, then parse it.
async fn peek_client_hello(stream: &TcpStream) -> Option<TlsInfo> {
    let mut buf = vec![0u8; 16 * 1024];
    for _ in 0..40 {
        let n = stream.peek(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        match ja4::record_len(&buf[..n]) {
            Some(need) if n >= need || n == buf.len() => return ja4::parse_client_hello(&buf[..n]),
            Some(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            None if n >= 5 => return None,
            None => tokio::time::sleep(Duration::from_millis(5)).await,
        }
    }
    None
}

pub async fn run_tls(proxy: Arc<Proxy>, cfg: TlsConfig) -> anyhow::Result<()> {
    let acceptor = load_tls(&cfg)?;
    let listener = TcpListener::bind(&cfg.listen).await?;
    tracing::info!(addr = %cfg.listen, "TLS listener up");
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let acceptor = acceptor.clone();
        let proxy = proxy.clone();
        tokio::spawn(async move {
            let hello = tokio::time::timeout(Duration::from_secs(5), peek_client_hello(&stream))
                .await
                .ok()
                .flatten();
            let tls = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
                .await
            {
                Ok(Ok(s)) => s,
                _ => return,
            };
            let mut info = hello.unwrap_or_default();
            if info.alpn.is_none() {
                info.alpn = tls
                    .get_ref()
                    .1
                    .alpn_protocol()
                    .map(|a| String::from_utf8_lossy(a).into_owned());
            }
            serve_conn(proxy, tls, peer, Some(Arc::new(info))).await;
        });
    }
}
