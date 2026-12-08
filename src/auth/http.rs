//! Outbound HTTPS for OIDC (discovery, JWKS, token endpoint) on the existing hyper + rustls stack,
//! plus TLS client configs shared with LDAP. Bounded bodies, hard timeouts, no redirects followed.

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use std::sync::Arc;
use std::time::Duration;

const MAX_RESPONSE: usize = 1024 * 1024;

/// rustls client config: the PEM bundle in `ca_file` if given (replacing the public roots),
/// otherwise the Mozilla web roots. Always verifies certificates and host names.
pub fn tls_config(ca_file: Option<&str>) -> anyhow::Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    match ca_file {
        Some(p) => {
            let pem = std::fs::read(p).map_err(|e| anyhow::anyhow!("ca_file {p}: {e}"))?;
            let mut n = 0;
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            for c in CertificateDer::pem_slice_iter(&pem) {
                let c = c.map_err(|e| anyhow::anyhow!("ca_file {p}: {e}"))?;
                roots
                    .add(c)
                    .map_err(|e| anyhow::anyhow!("ca_file {p}: {e}"))?;
                n += 1;
            }
            if n == 0 {
                anyhow::bail!("ca_file {p}: no PEM certificates found");
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    // The process-wide provider main() installs (ring), or ring directly (tests, library use).
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| {
            #[allow(deprecated)]
            Arc::new(rustls::crypto::ring::default_provider())
        });
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

#[derive(Clone)]
pub struct HttpClient {
    client: Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>,
    timeout: Duration,
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub body: Bytes,
}

impl HttpClient {
    pub fn new(ca_file: Option<&str>, timeout: Duration) -> anyhow::Result<Self> {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(timeout));
        // `https_or_http` only so loopback test IdPs work; config validation and
        // `oidc::check_endpoint` refuse plain http:// for anything that is not loopback.
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls_config(ca_file)?)
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(60))
            .build(https);
        Ok(Self { client, timeout })
    }

    pub async fn get(&self, url: &str) -> anyhow::Result<HttpResponse> {
        let req = Request::builder()
            .method(Method::GET)
            .uri(url)
            .header(header::ACCEPT, "application/json")
            .header(
                header::USER_AGENT,
                concat!("denali/", env!("CARGO_PKG_VERSION")),
            )
            .body(Full::new(Bytes::new()))?;
        self.send(req).await
    }

    pub async fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
        basic_auth: Option<(&str, &str)>,
    ) -> anyhow::Result<HttpResponse> {
        let body = form
            .iter()
            .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(url)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(
                header::USER_AGENT,
                concat!("denali/", env!("CARGO_PKG_VERSION")),
            );
        if let Some((id, secret)) = basic_auth {
            use base64::Engine;
            // RFC 6749 2.3.1: form-encode both parts before Basic.
            let raw = format!("{}:{}", form_encode(id), form_encode(secret));
            b = b.header(
                header::AUTHORIZATION,
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(raw)
                ),
            );
        }
        self.send(b.body(Full::new(Bytes::from(body)))?).await
    }

    async fn send(&self, req: Request<Full<Bytes>>) -> anyhow::Result<HttpResponse> {
        let host = req.uri().host().unwrap_or("").to_string();
        let fut = async {
            let resp = self.client.request(req).await?;
            let status = resp.status();
            let body = Limited::new(resp.into_body(), MAX_RESPONSE)
                .collect()
                .await
                .map_err(|e| anyhow::anyhow!("reading response: {e}"))?
                .to_bytes();
            anyhow::Ok(HttpResponse { status, body })
        };
        match tokio::time::timeout(self.timeout, fut).await {
            Ok(r) => r.map_err(|e| anyhow::anyhow!("{host}: {e}")),
            Err(_) => anyhow::bail!("{host}: timed out after {:?}", self.timeout),
        }
    }
}

/// `application/x-www-form-urlencoded` / query-string encoding (unreserved characters kept).
pub fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Decode one query-string component (`+` is a space).
pub fn form_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len()
                && b[i + 1].is_ascii_hexdigit()
                && b[i + 2].is_ascii_hexdigit() =>
            {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("0");
                out.push(u8::from_str_radix(hex, 16).unwrap_or(0));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse a query string into pairs.
pub fn parse_query(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (form_decode(k), form_decode(v))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let s = "a b&c=d/é?%+~";
        assert_eq!(form_decode(&form_encode(s)), s);
        assert_eq!(form_decode("a+b%2"), "a b%2");
        assert_eq!(form_decode("%zz"), "%zz");
        let q = parse_query("code=abc%20d&state=x&&empty=&flag");
        assert_eq!(
            q,
            vec![
                ("code".into(), "abc d".into()),
                ("state".into(), "x".into()),
                ("empty".into(), "".into()),
                ("flag".into(), "".into())
            ]
        );
    }

    #[test]
    fn tls_config_with_and_without_ca_file() {
        assert!(tls_config(None).is_ok());
        assert!(tls_config(Some("/nonexistent/ca.pem")).is_err());
        let dir = std::env::temp_dir().join(format!("denali-auth-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, "not a cert").unwrap();
        assert!(tls_config(Some(empty.to_str().unwrap())).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
