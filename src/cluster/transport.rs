//! Node-to-node HTTP: a small client (one HTTP/1.1 connection per call, plain or TLS, optional
//! client certificate) and the TLS acceptor for `cluster.listen`.

use super::ClusterConfig;
use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Largest response a peer may send (a full snapshot of a large ban table).
const MAX_RESPONSE: usize = 64 * 1024 * 1024;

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
pub fn client_tls(cfg: &ClusterConfig) -> anyhow::Result<TlsConnector> {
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
    Ok(TlsConnector::from(Arc::new(cc)))
}

/// TLS acceptor for `cluster.listen` (None = plain HTTP). With `require_client_cert`, peers must
/// present a certificate issued by `tls_ca`.
pub fn server_tls(cfg: &ClusterConfig) -> anyhow::Result<Option<TlsAcceptor>> {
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
    Ok(Some(TlsAcceptor::from(Arc::new(sc))))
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

pub struct Client {
    tls: Option<TlsConnector>,
    server_name: Option<String>,
    token: String,
    timeout: Duration,
}

impl Client {
    pub fn new(cfg: &ClusterConfig, token: String, needs_tls: bool) -> anyhow::Result<Self> {
        Ok(Self {
            tls: if needs_tls {
                Some(client_tls(cfg)?)
            } else {
                None
            },
            server_name: non_empty(&cfg.tls_server_name).map(String::from),
            token,
            timeout: Duration::from_secs_f64(cfg.request_timeout_secs.max(0.1)),
        })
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
        let tcp = TcpStream::connect((peer.host.as_str(), peer.port)).await?;
        let _ = tcp.set_nodelay(true);
        let req = Request::builder()
            .method(method)
            .uri(format!("{}{}", peer.prefix, path))
            .header(header::HOST, peer.authority())
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::USER_AGENT,
                concat!("denali-cluster/", env!("CARGO_PKG_VERSION")),
            )
            .body(Full::new(Bytes::from(body.unwrap_or_default())))?;
        if peer.https {
            let tls = self
                .tls
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("TLS client not configured"))?;
            let name = self
                .server_name
                .clone()
                .unwrap_or_else(|| peer.host.clone());
            let sn = ServerName::try_from(name.clone())
                .map_err(|e| anyhow::anyhow!("TLS server name {name:?}: {e}"))?;
            let s = tls.connect(sn, tcp).await?;
            send(s, req).await
        } else {
            send(tcp, req).await
        }
    }
}

async fn send<IO>(io: IO, req: Request<Full<Bytes>>) -> anyhow::Result<Bytes>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await?;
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
