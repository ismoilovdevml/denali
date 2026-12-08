//! Network probes for `denali doctor`: DNS, TCP connect, TLS handshake and plain GETs, each with
//! a hard timeout. Probes only read; nothing is sent beyond a handshake or a GET.

use super::x509::{self, CertInfo};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// scheme, host (no brackets), port from a URL; default ports for http(s).
pub fn endpoint(url: &str) -> anyhow::Result<(String, String, u16)> {
    let u: http::Uri = url
        .parse()
        .map_err(|e| anyhow::anyhow!("bad URL {url:?}: {e}"))?;
    let scheme = u.scheme_str().unwrap_or("http").to_ascii_lowercase();
    let host = u
        .host()
        .ok_or_else(|| anyhow::anyhow!("URL {url:?} has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = u
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    Ok((scheme, host, port))
}

/// "host:port" (IPv6 in brackets) -> (host, port).
pub fn host_port(addr: &str) -> anyhow::Result<(String, u16)> {
    let (h, p) = addr
        .trim()
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("{addr:?} is not host:port"))?;
    let port = p
        .parse()
        .map_err(|_| anyhow::anyhow!("{addr:?}: bad port"))?;
    Ok((
        h.trim_start_matches('[').trim_end_matches(']').to_string(),
        port,
    ))
}

pub fn ms(d: Duration) -> String {
    if d < Duration::from_millis(10) {
        format!("{:.1} ms", d.as_secs_f64() * 1000.0)
    } else {
        format!("{} ms", d.as_millis())
    }
}

pub async fn resolve(
    host: &str,
    port: u16,
    t: Duration,
) -> anyhow::Result<(Vec<SocketAddr>, Duration)> {
    let t0 = Instant::now();
    let addrs: Vec<SocketAddr> = tokio::time::timeout(t, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| anyhow::anyhow!("DNS lookup of {host} timed out after {}s", t.as_secs()))?
        .map_err(|e| anyhow::anyhow!("DNS lookup of {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        anyhow::bail!("DNS lookup of {host}: no addresses");
    }
    Ok((addrs, t0.elapsed()))
}

/// Connect to the first address that answers (each attempt bounded by `t`).
pub async fn connect(
    addrs: &[SocketAddr],
    t: Duration,
) -> anyhow::Result<(TcpStream, SocketAddr, Duration)> {
    let mut last = None;
    for a in addrs.iter().take(4) {
        let t0 = Instant::now();
        match tokio::time::timeout(t, TcpStream::connect(a)).await {
            Ok(Ok(s)) => return Ok((s, *a, t0.elapsed())),
            Ok(Err(e)) => last = Some(format!("{a}: {e}")),
            Err(_) => last = Some(format!("{a}: connect timed out after {}s", t.as_secs())),
        }
    }
    anyhow::bail!(last.unwrap_or_else(|| "no address".into()))
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| {
            #[allow(deprecated)]
            Arc::new(rustls::crypto::ring::default_provider())
        })
}

/// Client TLS config: public web roots and/or the PEM bundle in `ca_file`.
pub fn tls_client(
    ca_file: Option<&str>,
    public_roots: bool,
) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    if public_roots || ca_file.is_none() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    if let Some(p) = ca_file {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let pem = std::fs::read(p).map_err(|e| anyhow::anyhow!("ca_file {p}: {e}"))?;
        for c in CertificateDer::pem_slice_iter(&pem) {
            roots
                .add(c.map_err(|e| anyhow::anyhow!("ca_file {p}: {e}"))?)
                .map_err(|e| anyhow::anyhow!("ca_file {p}: {e}"))?;
        }
    }
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// TLS handshake on an open connection. Returns the handshake time, the negotiated version and
/// the server's leaf certificate.
pub async fn handshake(
    stream: TcpStream,
    server_name: &str,
    cfg: Arc<rustls::ClientConfig>,
    t: Duration,
) -> anyhow::Result<(Duration, String, Option<CertInfo>)> {
    let name = rustls::pki_types::ServerName::try_from(server_name.to_string())
        .map_err(|e| anyhow::anyhow!("server name {server_name:?}: {e}"))?;
    let t0 = Instant::now();
    let tls = tokio::time::timeout(
        t,
        tokio_rustls::TlsConnector::from(cfg).connect(name, stream),
    )
    .await
    .map_err(|_| anyhow::anyhow!("TLS handshake timed out after {}s", t.as_secs()))?
    .map_err(|e| anyhow::anyhow!("TLS handshake: {e}"))?;
    let (_, conn) = tls.get_ref();
    let version = conn
        .protocol_version()
        .map(|v| format!("{v:?}").replace("TLSv1_", "TLS 1."))
        .unwrap_or_default();
    let leaf = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|c| x509::parse(c.as_ref()));
    Ok((t0.elapsed(), version, leaf))
}

pub struct HttpResp {
    pub status: u16,
    pub body: Bytes,
    pub elapsed: Duration,
}

/// GET with extra headers; http or https (verified against `tls`). Body capped at 1 MiB.
pub async fn get(
    url: &str,
    headers: &[(&str, String)],
    tls: Arc<rustls::ClientConfig>,
    t: Duration,
) -> anyhow::Result<HttpResp> {
    let mut http = hyper_util::client::legacy::connect::HttpConnector::new();
    http.enforce_http(false);
    http.set_connect_timeout(Some(t));
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config((*tls).clone())
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    let client: Client<_, Empty<Bytes>> = Client::builder(TokioExecutor::new()).build(https);
    let mut b = http::Request::get(url).header(
        http::header::USER_AGENT,
        concat!("denali-doctor/", env!("CARGO_PKG_VERSION")),
    );
    for (k, v) in headers {
        b = b.header(*k, v);
    }
    let req = b.body(Empty::new())?;
    let t0 = Instant::now();
    let fut = async {
        let resp = client.request(req).await?;
        let status = resp.status().as_u16();
        let body = Limited::new(resp.into_body(), 1024 * 1024)
            .collect()
            .await
            .map_err(|e| anyhow::anyhow!("reading response: {e}"))?
            .to_bytes();
        anyhow::Ok((status, body))
    };
    let (status, body) = tokio::time::timeout(t, fut)
        .await
        .map_err(|_| anyhow::anyhow!("GET {url} timed out after {}s", t.as_secs()))?
        .map_err(|e| anyhow::anyhow!("GET {url}: {e:#}"))?;
    Ok(HttpResp {
        status,
        body,
        elapsed: t0.elapsed(),
    })
}
