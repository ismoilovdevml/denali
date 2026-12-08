//! Node-to-node HTTP: a pooled keep-alive HTTP/1.1 client (plain or TLS, optional client
//! certificate) and the TLS server config for `cluster.listen`. Both re-read their certificate
//! files on [`super::Cluster::reload_tls`].

use super::ClusterConfig;
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::{FixedServerNameResolver, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as PoolClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use std::sync::Arc;
use std::time::Duration;

/// Largest response a peer may send (a full snapshot of a large ban table).
const MAX_RESPONSE: usize = 64 * 1024 * 1024;
/// Idle pooled connections are closed after this. Shorter than the listener's idle limit
/// (`http::IDLE_TIMEOUT`, 10 s) so the client never picks a connection the peer is closing; the
/// default 5 s sync interval keeps one connection per peer busy.
const POOL_IDLE: Duration = Duration::from_secs(8);
/// Idle connections kept per peer (the push sender and the sync round may overlap).
const POOL_MAX_IDLE_PER_PEER: usize = 4;

// The ring provider without post-quantum key exchange, as in main.rs.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn load_certs(path: &str) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    use rustls::pki_types::pem::PemObject;
    let pem = std::fs::read(path).map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
    if certs.is_empty() {
        anyhow::bail!("{path}: no PEM certificates");
    }
    Ok(certs)
}

fn load_key(path: &str) -> anyhow::Result<PrivateKeyDer<'static>> {
    use rustls::pki_types::pem::{self, PemObject};
    let pem_bytes = std::fs::read(path).map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
    PrivateKeyDer::from_pem_slice(&pem_bytes).map_err(|e| match e {
        pem::Error::NoItemsFound => anyhow::anyhow!("{path}: no private key"),
        e => anyhow::anyhow!("{path}: {e}"),
    })
}

fn roots(path: &str) -> anyhow::Result<rustls::RootCertStore> {
    let mut r = rustls::RootCertStore::empty();
    for c in load_certs(path)? {
        r.add(c)
            .map_err(|e| anyhow::anyhow!("cluster.tls_ca {path}: {e}"))?;
    }
    Ok(r)
}

/// Accepts any server certificate but still checks the handshake signature
/// (`insecure_skip_verify = true`; the cluster token remains the only authentication).
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// TLS client config for calls to peers: `tls_ca` (else public web roots) or no verification,
/// plus `tls_cert`/`tls_key` as the client certificate when both are set.
pub fn client_tls(cfg: &ClusterConfig) -> anyhow::Result<rustls::ClientConfig> {
    use hyper_rustls::ConfigBuilderExt;
    let b = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?;
    let b = if cfg.insecure_skip_verify {
        b.dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider())))
    } else if let Some(ca) = non_empty(&cfg.tls_ca) {
        b.with_root_certificates(roots(ca)?)
    } else {
        b.with_webpki_roots()
    };
    let cc = match (non_empty(&cfg.tls_cert), non_empty(&cfg.tls_key)) {
        (Some(c), Some(k)) => b.with_client_auth_cert(load_certs(c)?, load_key(k)?)?,
        _ => b.with_no_client_auth(),
    };
    Ok(cc)
}

/// TLS server config for `cluster.listen` (None = plain HTTP). With `require_client_cert`, peers
/// must present a certificate issued by `tls_ca`.
pub fn server_tls(cfg: &ClusterConfig) -> anyhow::Result<Option<rustls::ServerConfig>> {
    let (Some(cert), Some(key)) = (non_empty(&cfg.tls_cert), non_empty(&cfg.tls_key)) else {
        if cfg.require_client_cert {
            anyhow::bail!(
                "cluster.require_client_cert needs cluster.tls_cert, cluster.tls_key and cluster.tls_ca"
            );
        }
        return Ok(None);
    };
    let b = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?;
    let b = if cfg.require_client_cert {
        let ca = non_empty(&cfg.tls_ca).ok_or_else(|| {
            anyhow::anyhow!("cluster.require_client_cert needs cluster.tls_ca (the CA that issued the peer certificates)")
        })?;
        let v = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots(ca)?),
            provider(),
        )
        .build()?;
        b.with_client_cert_verifier(v)
    } else {
        b.with_no_client_auth()
    };
    let mut sc = b.with_single_cert(load_certs(cert)?, load_key(key)?)?;
    sc.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Some(sc))
}

pub fn non_empty(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// A peer's base URL, e.g. `https://10.0.0.2:9444`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub prefix: String,
}

impl PeerUrl {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let u: http::Uri = s
            .trim()
            .parse()
            .map_err(|e| anyhow::anyhow!("cluster peer {s:?}: {e}"))?;
        let https = match u.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => anyhow::bail!("cluster peer {s:?}: use http:// or https://"),
        };
        let host = u
            .host()
            .ok_or_else(|| anyhow::anyhow!("cluster peer {s:?}: no host"))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = u.port_u16().unwrap_or(if https { 443 } else { 80 });
        let prefix = u.path().trim_end_matches('/').to_string();
        Ok(Self {
            https,
            host,
            port,
            prefix,
        })
    }

    fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn is_loopback(&self) -> bool {
        self.host == "localhost"
            || self
                .host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }
}

pub type Pool = PoolClient<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Client for peer calls. Connections are pooled and reused (HTTP/1.1 keep-alive), so a sync
/// round costs no TCP or TLS handshake once a peer connection exists.
pub struct Client {
    pool: ArcSwap<Pool>,
    tls: bool,
    token: String,
    timeout: Duration,
}

impl Client {
    pub fn new(cfg: &ClusterConfig, token: String, needs_tls: bool) -> anyhow::Result<Self> {
        let timeout = Duration::from_secs_f64(cfg.request_timeout_secs.max(0.1));
        Ok(Self {
            pool: ArcSwap::from_pointee(build_pool(cfg, needs_tls, timeout)?),
            tls: needs_tls,
            token,
            timeout,
        })
    }

    /// A new pool with the certificate files re-read (`tls_ca`, `tls_cert`, `tls_key`), to be
    /// installed with [`Client::install`]. None when peers are plain HTTP.
    pub fn rebuild(&self, cfg: &ClusterConfig) -> anyhow::Result<Option<Pool>> {
        if !self.tls {
            return Ok(None);
        }
        build_pool(cfg, true, self.timeout).map(Some)
    }

    /// New calls use `pool`; calls in flight finish on the old one, whose idle connections close
    /// when it is dropped.
    pub fn install(&self, pool: Pool) {
        self.pool.store(Arc::new(pool));
    }

    /// One request; non-2xx answers are errors carrying the status and the start of the body.
    pub async fn call(
        &self,
        peer: &PeerUrl,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> anyhow::Result<Bytes> {
        tokio::time::timeout(self.timeout, self.call_inner(peer, method, path, body))
            .await
            .map_err(|_| anyhow::anyhow!("timed out after {:?}", self.timeout))?
    }

    async fn call_inner(
        &self,
        peer: &PeerUrl,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> anyhow::Result<Bytes> {
        if peer.https && !self.tls {
            anyhow::bail!("TLS client not configured");
        }
        let scheme = if peer.https { "https" } else { "http" };
        let req = Request::builder()
            .method(method)
            .uri(format!(
                "{scheme}://{}{}{}",
                peer.authority(),
                peer.prefix,
                path
            ))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::USER_AGENT,
                concat!("denali-cluster/", env!("CARGO_PKG_VERSION")),
            )
            .body(Full::new(Bytes::from(body.unwrap_or_default())))?;
        let pool = self.pool.load_full();
        let resp = pool
            .request(req)
            .await
            .map_err(|e| anyhow::anyhow!("{}", chain(&e)))?;
        let status = resp.status();
        let body = Limited::new(resp.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(|e| anyhow::anyhow!("reading response: {e}"))?
            .to_bytes();
        if !status.is_success() {
            let msg = String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned();
            anyhow::bail!("HTTP {status}: {msg}");
        }
        Ok(body)
    }
}

/// The pooled client. Without TLS peers the TLS config is an empty one that is never used
/// (`call` refuses `https://` peers then), so a bad `tls_ca` path only matters when TLS is used.
fn build_pool(cfg: &ClusterConfig, tls: bool, timeout: Duration) -> anyhow::Result<Pool> {
    let cc = if tls {
        client_tls(cfg)?
    } else {
        rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth()
    };
    let mut tcp = HttpConnector::new();
    tcp.enforce_http(false);
    tcp.set_nodelay(true);
    tcp.set_connect_timeout(Some(timeout));
    let b = HttpsConnectorBuilder::new()
        .with_tls_config(cc)
        .https_or_http();
    let b = match non_empty(&cfg.tls_server_name) {
        Some(name) => {
            let sn = ServerName::try_from(name.to_string())
                .map_err(|e| anyhow::anyhow!("cluster.tls_server_name {name:?}: {e}"))?;
            b.with_server_name_resolver(FixedServerNameResolver::new(sn))
        }
        None => b,
    };
    let connector = b.enable_http1().wrap_connector(tcp);
    Ok(PoolClient::builder(TokioExecutor::new())
        .pool_idle_timeout(POOL_IDLE)
        .pool_max_idle_per_host(POOL_MAX_IDLE_PER_PEER)
        .pool_timer(TokioTimer::new())
        .build(connector))
}

/// An error with its causes: "client error (Connect): invalid peer certificate: UnknownIssuer".
fn chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let m = c.to_string();
        if !s.contains(&m) {
            s.push_str(": ");
            s.push_str(&m);
        }
        cur = c.source();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_peer_urls() {
        let p = PeerUrl::parse("https://10.0.0.2:9444/").unwrap();
        assert_eq!((p.https, p.host.as_str(), p.port), (true, "10.0.0.2", 9444));
        assert_eq!(p.prefix, "");
        let p = PeerUrl::parse("http://[fd00::2]:9090/denali").unwrap();
        assert_eq!((p.host.as_str(), p.port), ("fd00::2", 9090));
        assert_eq!(p.authority(), "[fd00::2]:9090");
        assert_eq!(p.prefix, "/denali");
        assert_eq!(PeerUrl::parse("https://n1.internal").unwrap().port, 443);
        assert!(PeerUrl::parse("ftp://x").is_err());
        assert!(PeerUrl::parse("10.0.0.2:9090").is_err());
        assert!(PeerUrl::parse("http://127.0.0.1:1").unwrap().is_loopback());
    }
}
