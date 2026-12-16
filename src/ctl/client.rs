//! HTTP client for the admin API: hyper + rustls (ring), always verifying certificates.
//! Plain `http://` is only accepted for loopback addresses.

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;
use std::path::Path;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// Largest JSON answer read into memory.
const MAX_JSON: usize = 64 * 1024 * 1024;

/// The server answered with an error status. `message` is the server's `error` field.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = StatusCode::from_u16(self.status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("");
        write!(f, "HTTP {} {reason}: {}", self.status, self.message)
    }
}

impl std::error::Error for ApiError {}

/// `true` for `localhost`, `127.0.0.0/8` and `::1`.
pub fn host_is_loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

static INSECURE_HTTP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `--insecure-http` / `DENALI_INSECURE_HTTP=1`: allow plain `http://` to a non-loopback admin
/// API (an admin listener on a management LAN without TLS). Set once at start.
pub fn set_insecure_http(on: bool) {
    INSECURE_HTTP.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Check and normalise a server URL: `https://host[:port][/prefix]`, or `http://` to loopback
/// (to any host with `--insecure-http`).
pub fn normalize_server(url: &str) -> anyhow::Result<String> {
    normalize_server_with(
        url,
        INSECURE_HTTP.load(std::sync::atomic::Ordering::Relaxed),
    )
}

pub fn normalize_server_with(url: &str, insecure_http: bool) -> anyhow::Result<String> {
    let url = url.trim().trim_end_matches('/');
    let uri: http::Uri = url
        .parse()
        .map_err(|e| anyhow::anyhow!("server URL {url:?}: {e}"))?;
    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("server URL {url:?}: no host"))?;
    match uri.scheme_str() {
        Some("https") => {}
        Some("http") if host_is_loopback(host) || insecure_http => {}
        Some("http") => anyhow::bail!(
            "server URL {url:?}: plain http:// is only allowed to a loopback address; use https:// (the token would cross the network in clear text), or pass --insecure-http on a network you trust"
        ),
        _ => {
            anyhow::bail!("server URL {url:?}: must start with https:// (or http:// for loopback)")
        }
    }
    if uri.query().is_some() {
        anyhow::bail!("server URL {url:?}: must not have a query string");
    }
    Ok(url.to_string())
}

pub struct Client {
    http: HyperClient<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>,
    base: String,
    token: Option<String>,
    timeout: Duration,
    /// CSRF value for an admin API without sign-in (open, loopback-only mode).
    csrf: tokio::sync::Mutex<Option<String>>,
}

impl Client {
    /// `server` must already be normalised ([`normalize_server`]). `ca_file`: PEM bundle to trust
    /// instead of the public web roots (private CA). Certificates are always verified.
    pub fn new(
        server: &str,
        token: Option<String>,
        ca_file: Option<&Path>,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        let base = normalize_server(server)?;
        let ca = ca_file.map(|p| p.to_string_lossy().into_owned());
        let tls = crate::auth::http::tls_config(ca.as_deref())?;
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(timeout.min(Duration::from_secs(15))));
        // https_or_http: plain http was already limited to loopback (or --insecure-http) by
        // normalize_server.
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);
        let http = HyperClient::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .build(https);
        Ok(Self {
            http,
            base,
            token: token.filter(|t| !t.is_empty()),
            timeout,
            csrf: tokio::sync::Mutex::new(None),
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    /// Without a token the server is either open (loopback, no sign-in) or refuses us. In open
    /// mode state changes need the per-process CSRF value from `/api/session`.
    async fn csrf(&self) -> anyhow::Result<Option<String>> {
        if self.token.is_some() {
            return Ok(None);
        }
        let mut g = self.csrf.lock().await;
        if g.is_none() {
            let s = self
                .send_raw(Method::GET, "/api/session", None, None)
                .await?;
            let v = read_json(s, self.timeout).await?;
            *g = v["csrf"].as_str().map(String::from);
        }
        Ok(g.clone())
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> anyhow::Result<Response<Incoming>> {
        let csrf = if method == Method::GET {
            None
        } else {
            self.csrf().await?
        };
        self.send_raw(method, path, body, csrf).await
    }

    async fn send_raw(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        csrf: Option<String>,
    ) -> anyhow::Result<Response<Incoming>> {
        let url = format!("{}{path}", self.base);
        let mut b = Request::builder()
            .method(method.clone())
            .uri(&url)
            .header(
                header::USER_AGENT,
                concat!("denali-ctl/", env!("CARGO_PKG_VERSION")),
            )
            .header(header::ACCEPT, "application/json, */*");
        if let Some(t) = &self.token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        if let Some(c) = csrf {
            b = b.header("x-denali-csrf", c);
        }
        let body = match body {
            Some(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Full::new(Bytes::from(serde_json::to_vec(v)?))
            }
            None => Full::new(Bytes::new()),
        };
        let req = b.body(body)?;
        match tokio::time::timeout(self.timeout, self.http.request(req)).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(anyhow::anyhow!("{}: {}", self.base, chain(&e))),
            Err(_) => anyhow::bail!("{}: no answer within {:?}", self.base, self.timeout),
        }
    }

    /// Send a request and return the JSON answer; an error status becomes [`ApiError`].
    pub async fn json(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> anyhow::Result<Value> {
        let r = self.send(method, path, body.as_ref()).await?;
        read_json(r, self.timeout).await
    }

    pub async fn get(&self, path: &str) -> anyhow::Result<Value> {
        self.json(Method::GET, path, None).await
    }

    /// Stream a download into `out`. Returns the bytes written.
    pub async fn download(
        &self,
        path: &str,
        out: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
    ) -> anyhow::Result<u64> {
        let r = self.send(Method::GET, path, None).await?;
        if !r.status().is_success() {
            return Err(read_json(r, self.timeout).await.unwrap_err());
        }
        let mut body = r.into_body();
        let mut n = 0u64;
        while let Some(f) = body.frame().await {
            let f = f.map_err(|e| anyhow::anyhow!("reading the download: {e}"))?;
            if let Some(d) = f.data_ref() {
                out.write_all(d).await?;
                n += d.len() as u64;
            }
        }
        out.flush().await?;
        Ok(n)
    }

    /// Open a server-sent event stream. Calls `on` with (event name, data) for every event until
    /// the server closes the stream, `on` returns false, or the future is dropped.
    pub async fn sse(
        &self,
        path: &str,
        mut on: impl FnMut(&str, &str) -> bool,
    ) -> anyhow::Result<()> {
        let r = self.send(Method::GET, path, None).await?;
        if !r.status().is_success() {
            return Err(read_json(r, self.timeout).await.unwrap_err());
        }
        let mut body = r.into_body();
        let mut buf: Vec<u8> = Vec::new();
        while let Some(f) = body.frame().await {
            let f = f.map_err(|e| anyhow::anyhow!("event stream: {e}"))?;
            let Some(d) = f.data_ref() else { continue };
            buf.extend_from_slice(d);
            while let Some(end) = find_block_end(&buf) {
                let block: Vec<u8> = buf.drain(..end.0).collect();
                buf.drain(..end.1);
                let text = String::from_utf8_lossy(&block);
                let mut event = "message".to_string();
                let mut data = String::new();
                for line in text.lines() {
                    if let Some(v) = line.strip_prefix("event:") {
                        event = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("data:") {
                        if !data.is_empty() {
                            data.push('\n');
                        }
                        data.push_str(v.strip_prefix(' ').unwrap_or(v));
                    }
                }
                if !data.is_empty() && !on(&event, &data) {
                    return Ok(());
                }
            }
            if buf.len() > 8 * 1024 * 1024 {
                anyhow::bail!("event stream: event larger than 8 MiB");
            }
        }
        anyhow::bail!("the server closed the event stream")
    }
}

/// End of the first SSE block: (block length, separator length).
fn find_block_end(b: &[u8]) -> Option<(usize, usize)> {
    let lf = b.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
    let crlf = b.windows(4).position(|w| w == b"\r\n\r\n").map(|i| (i, 4));
    match (lf, crlf) {
        (Some(a), Some(c)) => Some(if a.0 <= c.0 { a } else { c }),
        (a, c) => a.or(c),
    }
}

async fn read_json(r: Response<Incoming>, timeout: Duration) -> anyhow::Result<Value> {
    let status = r.status();
    let collected = tokio::time::timeout(timeout, Limited::new(r.into_body(), MAX_JSON).collect())
        .await
        .map_err(|_| anyhow::anyhow!("reading the answer timed out"))?
        .map_err(|e| anyhow::anyhow!("reading the answer: {e}"))?
        .to_bytes();
    let parsed: Option<Value> = serde_json::from_slice(&collected).ok();
    if !status.is_success() {
        let message = parsed
            .as_ref()
            .and_then(|v| v["error"].as_str().map(String::from))
            .unwrap_or_else(|| {
                let t = String::from_utf8_lossy(&collected);
                let t = t.trim();
                if t.is_empty() {
                    status.canonical_reason().unwrap_or("error").to_string()
                } else {
                    t.chars().take(300).collect()
                }
            });
        return Err(ApiError {
            status: status.as_u16(),
            message,
        }
        .into());
    }
    parsed.ok_or_else(|| anyhow::anyhow!("the server did not answer with JSON"))
}

fn chain(e: &dyn std::error::Error) -> String {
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
    fn server_urls() {
        assert_eq!(
            normalize_server("https://waf.example.com/").unwrap(),
            "https://waf.example.com"
        );
        assert_eq!(
            normalize_server("https://waf.example.com:9443/denali").unwrap(),
            "https://waf.example.com:9443/denali"
        );
        assert!(normalize_server("http://127.0.0.1:9090").is_ok());
        assert!(normalize_server("http://localhost:9090").is_ok());
        assert!(normalize_server("http://[::1]:9090").is_ok());
        for bad in [
            "http://10.0.0.5:9090",
            "http://waf.example.com",
            "ftp://x",
            "waf.example.com",
            "https://x/?a=1",
        ] {
            assert!(normalize_server(bad).is_err(), "{bad}");
        }
        // An admin API on a management LAN without TLS, only when asked for.
        assert!(normalize_server_with("http://172.17.1.6:9095", true).is_ok());
        assert!(normalize_server_with("http://172.17.1.6:9095", false).is_err());
        assert!(normalize_server_with("ftp://172.17.1.6", true).is_err());
    }

    #[test]
    fn sse_block_split() {
        assert_eq!(find_block_end(b"data: 1\n\nx"), Some((7, 2)));
        assert_eq!(find_block_end(b"data: 1\r\n\r\nx"), Some((7, 4)));
        assert_eq!(find_block_end(b"data: 1\n"), None);
    }
}
