//! SIEM streaming sinks (`[[audit.sink]]`): webhook, Grafana Loki, Splunk HEC and syslog
//! (RFC 5424 over UDP, TCP or TLS; CEF or JSON messages).
//!
//! Every sink owns a bounded queue and a thread running its own small tokio runtime. The request
//! path only does a `try_send`: a full queue drops the record and counts it, nothing ever waits.
//! The sink thread batches (`batch_size` records or `flush_ms`, whichever comes first), delivers with
//! exponential backoff (`max_retries`, `backoff_ms` .. `max_backoff_ms`) and counts what was sent,
//! what failed after the last retry and what was dropped. Records are already redacted (see
//! [`super::redact`]) when they get here.

use crate::core::{Action, Event, now_ms};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, mpsc};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkKind {
    #[default]
    Webhook,
    Loki,
    SplunkHec,
    Syslog,
}

impl SinkKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SinkKind::Webhook => "webhook",
            SinkKind::Loki => "loki",
            SinkKind::SplunkHec => "splunk_hec",
            SinkKind::Syslog => "syslog",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyslogProtocol {
    #[default]
    Udp,
    Tcp,
    Tls,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyslogFormat {
    #[default]
    Json,
    Cef,
}

/// Which request events a sink receives.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SinkEvents {
    /// The same records as the disk log: non-allowed and monitored requests (all with `log_allowed`).
    #[default]
    Logged,
    /// Every inspected request.
    All,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SinkConfig {
    #[serde(rename = "type")]
    pub kind: SinkKind,
    /// Label in the console and metrics. Default: `<type>-<n>`.
    pub name: Option<String>,
    /// webhook / loki / splunk_hec: full URL (http or https). Loki: the push endpoint
    /// (`…/loki/api/v1/push`); Splunk: the HEC event endpoint (`…/services/collector/event`).
    pub url: Option<String>,
    /// syslog: `host:port`.
    pub address: Option<String>,
    pub protocol: SyslogProtocol,
    pub format: SyslogFormat,
    pub events: SinkEvents,
    /// Also forward administrative actions (logins, bans, rule changes).
    pub include_admin: bool,
    pub queue_size: usize,
    pub batch_size: usize,
    pub flush_ms: u64,
    pub timeout_secs: u64,
    pub max_retries: u32,
    pub backoff_ms: u64,
    pub max_backoff_ms: u64,
    /// Extra HTTP headers (e.g. `Authorization` for a proxy in front of Loki).
    pub headers: BTreeMap<String, String>,
    /// webhook: HMAC-SHA256 key; the body signature goes in `signature_header` as `sha256=<hex>`.
    pub hmac_secret: Option<String>,
    pub hmac_secret_file: Option<String>,
    pub signature_header: String,
    /// splunk_hec: HEC token (`Authorization: Splunk <token>`).
    pub token: Option<String>,
    pub token_file: Option<String>,
    pub index: Option<String>,
    pub sourcetype: Option<String>,
    /// loki: tenant (`X-Scope-OrgID`).
    pub tenant: Option<String>,
    /// PEM file with extra CA certificates (https URLs and syslog over TLS).
    pub ca_file: Option<String>,
    /// TLS server name when it differs from the host in `address` / `url`.
    pub server_name: Option<String>,
    /// syslog facility (16 = local0).
    pub facility: u8,
    pub app_name: String,
    /// syslog HOSTNAME field. Default: the machine's host name.
    pub hostname: Option<String>,
    /// Longest syslog message; longer ones are cut (UDP datagrams in particular).
    pub max_message_bytes: usize,
}

impl Default for SinkConfig {
    fn default() -> Self {
        Self {
            kind: SinkKind::Webhook,
            name: None,
            url: None,
            address: None,
            protocol: SyslogProtocol::Udp,
            format: SyslogFormat::Json,
            events: SinkEvents::Logged,
            include_admin: true,
            queue_size: 10_000,
            batch_size: 500,
            flush_ms: 1000,
            timeout_secs: 10,
            max_retries: 5,
            backoff_ms: 500,
            max_backoff_ms: 30_000,
            headers: BTreeMap::new(),
            hmac_secret: None,
            hmac_secret_file: None,
            signature_header: "X-Denali-Signature".into(),
            token: None,
            token_file: None,
            index: None,
            sourcetype: None,
            tenant: None,
            ca_file: None,
            server_name: None,
            facility: 16,
            app_name: "denali".into(),
            hostname: None,
            max_message_bytes: 8192,
        }
    }
}

pub(crate) fn read_secret(
    inline: &Option<String>,
    file: &Option<String>,
    what: &str,
) -> anyhow::Result<Option<String>> {
    if let Some(p) = file {
        let s = std::fs::read_to_string(p).map_err(|e| anyhow::anyhow!("{what}_file {p}: {e}"))?;
        return Ok(Some(s.trim_end().to_string()).filter(|s| !s.is_empty()));
    }
    Ok(inline.clone().filter(|s| !s.is_empty()))
}

/// One queued record.
#[derive(Clone)]
pub enum Item {
    Event(Arc<Event>),
    Admin(Arc<Value>),
}

impl Item {
    fn ts_ms(&self) -> u64 {
        match self {
            Item::Event(e) => e.ts_ms,
            Item::Admin(v) => v["ts_ms"].as_u64().unwrap_or_else(now_ms),
        }
    }
    fn json(&self) -> Value {
        match self {
            Item::Event(e) => serde_json::to_value(&**e).unwrap_or(Value::Null),
            Item::Admin(v) => (**v).clone(),
        }
    }
    fn json_string(&self) -> String {
        match self {
            Item::Event(e) => serde_json::to_string(&**e).unwrap_or_default(),
            Item::Admin(v) => v.to_string(),
        }
    }
}

/// Counters shown in the console and in `/metrics`.
#[derive(Default)]
pub struct SinkStats {
    pub sent: AtomicU64,
    pub failed: AtomicU64,
    pub dropped: AtomicU64,
    pub retries: AtomicU64,
    pub batches: AtomicU64,
    pub last_ok_ms: AtomicU64,
    pub last_error_ms: AtomicU64,
    pub last_error: Mutex<Option<String>>,
    flush_req: AtomicU64,
    flush_done: AtomicU64,
}

pub struct SinkHandle {
    pub name: String,
    pub kind: SinkKind,
    /// Where it sends to, without credentials.
    pub target: String,
    events: SinkEvents,
    include_admin: bool,
    tx: mpsc::Sender<Item>,
    queue_size: usize,
    pub stats: Arc<SinkStats>,
    flush: Arc<Notify>,
}

impl SinkHandle {
    /// Hot path: never blocks.
    pub fn offer_event(&self, ev: &Arc<Event>, logged: bool) {
        if !logged && self.events == SinkEvents::Logged {
            return;
        }
        if self.tx.try_send(Item::Event(ev.clone())).is_err() {
            self.stats.dropped.fetch_add(1, Relaxed);
        }
    }

    pub fn offer_admin(&self, rec: &Arc<Value>) {
        if self.include_admin && self.tx.try_send(Item::Admin(rec.clone())).is_err() {
            self.stats.dropped.fetch_add(1, Relaxed);
        }
    }

    pub fn queued(&self) -> usize {
        self.queue_size.saturating_sub(self.tx.capacity())
    }

    pub fn flusher(&self) -> Flusher {
        Flusher {
            stats: self.stats.clone(),
            flush: self.flush.clone(),
        }
    }

    /// Ask the sink to deliver what it holds now; waits up to `max` for it to finish.
    pub fn flush_blocking(&self, max: Duration) {
        self.flusher().flush_blocking(max)
    }

    pub fn status(&self) -> Value {
        let s = &self.stats;
        let ms = |a: &AtomicU64| match a.load(Relaxed) {
            0 => Value::Null,
            v => json!(v),
        };
        json!({
            "name": self.name,
            "type": self.kind.as_str(),
            "target": self.target,
            "sent": s.sent.load(Relaxed),
            "failed": s.failed.load(Relaxed),
            "dropped": s.dropped.load(Relaxed),
            "retries": s.retries.load(Relaxed),
            "batches": s.batches.load(Relaxed),
            "queued": self.queued(),
            "queue_size": self.queue_size,
            "last_ok_ms": ms(&s.last_ok_ms),
            "last_error_ms": ms(&s.last_error_ms),
            "last_error": s.last_error.lock().clone(),
        })
    }
}

/// Detached flush trigger (usable from a blocking task).
pub struct Flusher {
    stats: Arc<SinkStats>,
    flush: Arc<Notify>,
}

impl Flusher {
    pub fn flush_blocking(&self, max: Duration) {
        let want = self.stats.flush_req.fetch_add(1, Relaxed) + 1;
        self.flush.notify_one();
        let t = std::time::Instant::now();
        while self.stats.flush_done.load(Relaxed) < want && t.elapsed() < max {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// URL without user info or query string (for display).
fn display_target(url: &str) -> String {
    match url.parse::<http::Uri>() {
        Ok(u) => {
            format!(
                "{}://{}{}",
                u.scheme_str().unwrap_or("http"),
                u.host().unwrap_or(""),
                u.port_u16().map(|p| format!(":{p}")).unwrap_or_default()
            ) + u.path()
        }
        Err(_) => "(invalid url)".into(),
    }
}

/// Validate a sink config and start its thread.
pub fn start(cfg: &SinkConfig, index: usize) -> anyhow::Result<SinkHandle> {
    let name = cfg
        .name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| format!("{}-{}", cfg.kind.as_str(), index + 1));
    let target = match cfg.kind {
        SinkKind::Syslog => {
            let a = cfg
                .address
                .clone()
                .filter(|a| !a.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("audit.sink {name}: syslog needs address = \"host:port\"")
                })?;
            if !a.contains(':') {
                anyhow::bail!("audit.sink {name}: address must be host:port");
            }
            format!(
                "syslog+{}://{a} ({})",
                match cfg.protocol {
                    SyslogProtocol::Udp => "udp",
                    SyslogProtocol::Tcp => "tcp",
                    SyslogProtocol::Tls => "tls",
                },
                match cfg.format {
                    SyslogFormat::Json => "json",
                    SyslogFormat::Cef => "cef",
                }
            )
        }
        _ => {
            let u = cfg.url.clone().filter(|u| !u.is_empty()).ok_or_else(|| {
                anyhow::anyhow!("audit.sink {name}: {} needs url", cfg.kind.as_str())
            })?;
            let parsed: http::Uri = u
                .parse()
                .map_err(|e| anyhow::anyhow!("audit.sink {name}: url {u}: {e}"))?;
            if !matches!(parsed.scheme_str(), Some("http" | "https")) || parsed.host().is_none() {
                anyhow::bail!("audit.sink {name}: url must be http:// or https://");
            }
            display_target(&u)
        }
    };
    let secret = read_secret(&cfg.hmac_secret, &cfg.hmac_secret_file, "hmac_secret")?;
    let token = read_secret(&cfg.token, &cfg.token_file, "token")?;
    if cfg.kind == SinkKind::SplunkHec && token.is_none() {
        anyhow::bail!("audit.sink {name}: splunk_hec needs token or token_file");
    }
    let tls = client_tls(cfg.ca_file.as_deref())?;
    let queue_size = cfg.queue_size.clamp(16, 10_000_000);
    let (tx, rx) = mpsc::channel(queue_size);
    let stats = Arc::new(SinkStats::default());
    let flush = Arc::new(Notify::new());
    let worker = Worker {
        cfg: cfg.clone(),
        name: name.clone(),
        secret,
        token,
        tls,
        stats: stats.clone(),
        flush: flush.clone(),
        hostname: cfg.hostname.clone().unwrap_or_else(local_hostname),
        conn: None,
    };
    std::thread::Builder::new()
        .name(format!("denali-sink-{}", index + 1))
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    tracing::error!(error = %e, "audit sink runtime failed to start");
                    return;
                }
            };
            rt.block_on(worker.run(rx));
        })?;
    tracing::info!(sink = %name, kind = cfg.kind.as_str(), endpoint = %target, "audit sink started");
    Ok(SinkHandle {
        name,
        kind: cfg.kind,
        target,
        events: cfg.events,
        include_admin: cfg.include_admin,
        tx,
        queue_size,
        stats,
        flush,
    })
}

pub(crate) fn local_hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|h| !h.is_empty())
        })
        .unwrap_or_else(|| "-".into())
}

pub(crate) fn client_tls(ca_file: Option<&str>) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(p) = ca_file {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let pem = std::fs::read(p).map_err(|e| anyhow::anyhow!("audit.sink ca_file {p}: {e}"))?;
        for c in CertificateDer::pem_slice_iter(&pem) {
            roots
                .add(c.map_err(|e| anyhow::anyhow!("audit.sink ca_file {p}: {e}"))?)
                .map_err(|e| anyhow::anyhow!("audit.sink ca_file {p}: {e}"))?;
        }
    }
    // The process-wide provider when main installed one; ring otherwise (tests). ring is what the
    // rest of Denali uses, so its deprecation note (no post-quantum key exchange) applies equally.
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| {
            #[allow(deprecated)]
            Arc::new(rustls::crypto::ring::default_provider())
        });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

enum Conn {
    Udp(tokio::net::UdpSocket),
    Tcp(tokio::net::TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
    Http(Box<HttpsClient>),
}

/// A delivery error: `retry` false means retrying the same batch cannot help (e.g. HTTP 400).
struct DeliveryError {
    msg: String,
    retry: bool,
}

impl<E: std::fmt::Display> From<E> for DeliveryError {
    fn from(e: E) -> Self {
        Self {
            msg: e.to_string(),
            retry: true,
        }
    }
}

struct Worker {
    cfg: SinkConfig,
    name: String,
    secret: Option<String>,
    token: Option<String>,
    tls: Arc<rustls::ClientConfig>,
    stats: Arc<SinkStats>,
    flush: Arc<Notify>,
    hostname: String,
    conn: Option<Conn>,
}

impl Worker {
    async fn run(mut self, mut rx: mpsc::Receiver<Item>) {
        let batch_size = self.cfg.batch_size.clamp(1, 100_000);
        let flush_every = Duration::from_millis(self.cfg.flush_ms.max(10));
        let mut batch: Vec<Item> = Vec::with_capacity(batch_size);
        let mut deadline: Option<tokio::time::Instant> = None;
        loop {
            let sleep = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                _ = self.flush.notified() => {
                    let want = self.stats.flush_req.load(Relaxed);
                    while let Ok(it) = rx.try_recv() {
                        batch.push(it);
                        if batch.len() >= batch_size {
                            self.deliver(std::mem::take(&mut batch)).await;
                        }
                    }
                    if !batch.is_empty() {
                        self.deliver(std::mem::take(&mut batch)).await;
                    }
                    deadline = None;
                    self.stats.flush_done.fetch_max(want, Relaxed);
                }
                m = rx.recv() => match m {
                    Some(it) => {
                        batch.push(it);
                        while batch.len() < batch_size {
                            match rx.try_recv() {
                                Ok(it) => batch.push(it),
                                Err(_) => break,
                            }
                        }
                        if batch.len() >= batch_size {
                            self.deliver(std::mem::take(&mut batch)).await;
                            deadline = None;
                        } else if deadline.is_none() {
                            deadline = Some(tokio::time::Instant::now() + flush_every);
                        }
                    }
                    None => {
                        if !batch.is_empty() {
                            self.deliver(std::mem::take(&mut batch)).await;
                        }
                        return;
                    }
                },
                _ = sleep => {
                    deadline = None;
                    if !batch.is_empty() {
                        self.deliver(std::mem::take(&mut batch)).await;
                    }
                }
            }
        }
    }

    /// Send one batch with retries; count the outcome.
    async fn deliver(&mut self, mut batch: Vec<Item>) {
        batch.sort_by_key(|i| i.ts_ms());
        let n = batch.len() as u64;
        let mut backoff = self.cfg.backoff_ms.max(1);
        let mut attempt = 0u32;
        loop {
            let r = tokio::time::timeout(
                Duration::from_secs(self.cfg.timeout_secs.max(1)),
                self.send(&batch),
            )
            .await
            .unwrap_or_else(|_| {
                Err(DeliveryError {
                    msg: format!("timed out after {} s", self.cfg.timeout_secs.max(1)),
                    retry: true,
                })
            });
            match r {
                Ok(()) => {
                    self.stats.sent.fetch_add(n, Relaxed);
                    self.stats.batches.fetch_add(1, Relaxed);
                    self.stats.last_ok_ms.store(now_ms(), Relaxed);
                    return;
                }
                Err(e) => {
                    // Reconnect next time: the stream state is unknown.
                    if !matches!(self.conn, Some(Conn::Http(_)) | Some(Conn::Udp(_))) {
                        self.conn = None;
                    }
                    *self.stats.last_error.lock() = Some(crate::core::truncate(&e.msg, 300));
                    self.stats.last_error_ms.store(now_ms(), Relaxed);
                    if !e.retry || attempt >= self.cfg.max_retries {
                        self.stats.failed.fetch_add(n, Relaxed);
                        tracing::warn!(sink = %self.name, error = %e.msg, records = n, "audit sink gave up on a batch");
                        return;
                    }
                    attempt += 1;
                    self.stats.retries.fetch_add(1, Relaxed);
                    let jitter = rand::random::<u64>() % (backoff / 4 + 1);
                    tokio::time::sleep(Duration::from_millis(backoff + jitter)).await;
                    backoff = (backoff * 2).min(self.cfg.max_backoff_ms.max(backoff));
                }
            }
        }
    }

    async fn send(&mut self, batch: &[Item]) -> Result<(), DeliveryError> {
        match self.cfg.kind {
            SinkKind::Webhook => {
                let body = webhook_body(batch);
                let mut h: Vec<(String, String)> =
                    vec![("content-type".into(), "application/json".into())];
                if let Some(sec) = &self.secret {
                    h.push((self.cfg.signature_header.clone(), sign(sec, &body)));
                }
                self.post(body, h).await
            }
            SinkKind::Loki => {
                let body = loki_body(batch).into_bytes();
                let mut h = vec![("content-type".to_string(), "application/json".to_string())];
                if let Some(t) = &self.cfg.tenant {
                    h.push(("x-scope-orgid".into(), t.clone()));
                }
                self.post(body, h).await
            }
            SinkKind::SplunkHec => {
                let body = splunk_body(batch, &self.cfg).into_bytes();
                let h = vec![
                    ("content-type".to_string(), "application/json".to_string()),
                    (
                        "authorization".to_string(),
                        format!("Splunk {}", self.token.as_deref().unwrap_or("")),
                    ),
                ];
                self.post(body, h).await
            }
            SinkKind::Syslog => self.syslog(batch).await,
        }
    }

    async fn post(
        &mut self,
        body: Vec<u8>,
        headers: Vec<(String, String)>,
    ) -> Result<(), DeliveryError> {
        if !matches!(self.conn, Some(Conn::Http(_))) {
            let mut http = HttpConnector::new();
            http.enforce_http(false);
            let https = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config((*self.tls).clone())
                .https_or_http()
                .enable_http1()
                .wrap_connector(http);
            self.conn = Some(Conn::Http(Box::new(
                Client::builder(TokioExecutor::new())
                    .pool_idle_timeout(Duration::from_secs(60))
                    .build(https),
            )));
        }
        let Some(Conn::Http(client)) = &self.conn else {
            unreachable!()
        };
        let url = self.cfg.url.clone().unwrap_or_default();
        let mut b = http::Request::builder()
            .method(http::Method::POST)
            .uri(&url);
        for (k, v) in self.cfg.headers.iter() {
            b = b.header(k.as_str(), v.as_str());
        }
        for (k, v) in &headers {
            b = b.header(k.as_str(), v.as_str());
        }
        b = b.header("user-agent", concat!("denali/", env!("CARGO_PKG_VERSION")));
        let req = b.body(Full::new(Bytes::from(body)))?;
        let resp = client.request(req).await?;
        let status = resp.status();
        let text = resp
            .into_body()
            .collect()
            .await
            .map(|b| String::from_utf8_lossy(&b.to_bytes()).into_owned())
            .unwrap_or_default();
        if status.is_success() {
            return Ok(());
        }
        let retry = status.is_server_error() || status.as_u16() == 429 || status.as_u16() == 408;
        Err(DeliveryError {
            msg: format!(
                "HTTP {}: {}",
                status.as_u16(),
                crate::core::truncate(text.trim(), 200)
            ),
            retry,
        })
    }

    async fn syslog(&mut self, batch: &[Item]) -> Result<(), DeliveryError> {
        let addr = self.cfg.address.clone().unwrap_or_default();
        if self.conn.is_none() {
            self.conn = Some(match self.cfg.protocol {
                SyslogProtocol::Udp => {
                    let bind = if addr.starts_with('[') {
                        "[::]:0"
                    } else {
                        "0.0.0.0:0"
                    };
                    let s = tokio::net::UdpSocket::bind(bind).await?;
                    s.connect(&addr).await?;
                    Conn::Udp(s)
                }
                SyslogProtocol::Tcp => {
                    let s = tokio::net::TcpStream::connect(&addr).await?;
                    let _ = s.set_nodelay(true);
                    Conn::Tcp(s)
                }
                SyslogProtocol::Tls => {
                    let s = tokio::net::TcpStream::connect(&addr).await?;
                    let host = self.cfg.server_name.clone().unwrap_or_else(|| {
                        let h = addr.rsplit_once(':').map(|x| x.0).unwrap_or(&addr);
                        h.trim_start_matches('[').trim_end_matches(']').to_string()
                    });
                    let sn = rustls::pki_types::ServerName::try_from(host)
                        .map_err(|e| anyhow::anyhow!("TLS server name: {e}"))?;
                    let c = tokio_rustls::TlsConnector::from(self.tls.clone());
                    Conn::Tls(Box::new(c.connect(sn, s).await?))
                }
            });
        }
        let max = self.cfg.max_message_bytes.clamp(480, 1 << 20);
        let msgs: Vec<String> = batch
            .iter()
            .map(|it| {
                let m = syslog_line(it, &self.cfg, &self.hostname);
                if m.len() > max {
                    let mut end = max;
                    while !m.is_char_boundary(end) {
                        end -= 1;
                    }
                    m[..end].to_string()
                } else {
                    m
                }
            })
            .collect();
        match self.conn.as_mut() {
            Some(Conn::Udp(s)) => {
                for m in &msgs {
                    s.send(m.as_bytes()).await?;
                }
            }
            Some(Conn::Tcp(s)) => {
                s.write_all(&octet_frames(&msgs)).await?;
                s.flush().await?;
            }
            Some(Conn::Tls(s)) => {
                s.write_all(&octet_frames(&msgs)).await?;
                s.flush().await?;
            }
            _ => {}
        }
        Ok(())
    }
}

/// RFC 6587 octet counting: `<len> <msg>` per message.
fn octet_frames(msgs: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msgs.iter().map(|m| m.len() + 8).sum());
    for m in msgs {
        out.extend_from_slice(format!("{} ", m.len()).as_bytes());
        out.extend_from_slice(m.as_bytes());
    }
    out
}

/// `sha256=<hex HMAC-SHA256(secret, body)>`.
pub fn sign(secret: &str, body: &[u8]) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    m.update(body);
    format!("sha256={}", hex::encode(m.finalize().into_bytes()))
}

/// JSON array of records, oldest first.
pub fn webhook_body(batch: &[Item]) -> Vec<u8> {
    let mut out = Vec::with_capacity(batch.len() * 512 + 2);
    out.push(b'[');
    for (i, it) in batch.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(it.json_string().as_bytes());
    }
    out.push(b']');
    out
}

/// Strongest finding's category, or "none".
fn top_category(e: &Event) -> &'static str {
    e.findings
        .iter()
        .max_by_key(|f| f.score)
        .map(|f| f.category.as_str())
        .unwrap_or("none")
}

/// Loki label value: printable ASCII, bounded (the Host header is client-controlled).
fn label(s: &str) -> String {
    let h = s.split(':').next().unwrap_or("").to_ascii_lowercase();
    let clean: String = h
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "-._".contains(*c))
        .take(64)
        .collect();
    if clean.is_empty() { "-".into() } else { clean }
}

/// Loki push body: one stream per (action, category, host).
pub fn loki_body(batch: &[Item]) -> String {
    let mut streams: BTreeMap<(String, String, String), Vec<(u64, String)>> = BTreeMap::new();
    for it in batch {
        let key = match it {
            Item::Event(e) => (
                e.action.as_str().to_string(),
                top_category(e).to_string(),
                label(&e.host),
            ),
            Item::Admin(_) => ("admin".into(), "admin".into(), "-".into()),
        };
        streams
            .entry(key)
            .or_default()
            .push((it.ts_ms(), it.json_string()));
    }
    let streams: Vec<Value> = streams
        .into_iter()
        .map(|((action, category, host), values)| {
            json!({
                "stream": { "job": "denali", "action": action, "category": category, "host": host },
                "values": values.into_iter().map(|(ts, line)| json!([format!("{}", ts as u128 * 1_000_000), line])).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({ "streams": streams }).to_string()
}

/// Splunk HEC body: one JSON event object per record, newline separated.
pub fn splunk_body(batch: &[Item], cfg: &SinkConfig) -> String {
    let mut out = String::new();
    for it in batch {
        let mut o = json!({
            "time": format!("{:.3}", it.ts_ms() as f64 / 1000.0).parse::<f64>().unwrap_or(0.0),
            "source": "denali",
            "sourcetype": cfg.sourcetype.clone().unwrap_or_else(|| match it {
                Item::Event(_) => "denali:event".into(),
                Item::Admin(_) => "denali:admin".into(),
            }),
            "event": it.json(),
        });
        if let Item::Event(e) = it
            && !e.host.is_empty()
        {
            o["host"] = json!(crate::core::truncate(&e.host, 128));
        }
        if let Some(i) = &cfg.index {
            o["index"] = json!(i);
        }
        out.push_str(&o.to_string());
        out.push('\n');
    }
    out
}

fn severity(it: &Item) -> u8 {
    match it {
        Item::Event(e) => match e.action {
            Action::Block => 4,
            Action::Challenge => 5,
            Action::Log | Action::Allow => 6,
        },
        Item::Admin(_) => 5,
    }
}

/// RFC 5424 field: printable US-ASCII without spaces, at most `max` chars, "-" when empty.
fn sd_name(s: &str, max: usize) -> String {
    let v: String = s
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(max)
        .collect();
    if v.is_empty() { "-".into() } else { v }
}

/// One RFC 5424 message (without framing).
pub fn syslog_line(it: &Item, cfg: &SinkConfig, hostname: &str) -> String {
    let pri = (cfg.facility.min(23) as u16) * 8 + severity(it) as u16;
    let msgid = match it {
        Item::Event(_) => "event",
        Item::Admin(_) => "admin",
    };
    let msg = match cfg.format {
        SyslogFormat::Json => it.json_string(),
        SyslogFormat::Cef => cef(it),
    };
    format!(
        "<{pri}>1 {} {} {} {} {msgid} - {msg}",
        super::export::rfc3339(it.ts_ms()),
        sd_name(hostname, 255),
        sd_name(&cfg.app_name, 48),
        std::process::id(),
    )
}

fn cef_header(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

fn cef_ext(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('=', "\\=")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

/// ArcSight CEF:0 rendering of a record.
pub fn cef(it: &Item) -> String {
    let ver = env!("CARGO_PKG_VERSION");
    match it {
        Item::Event(e) => {
            let top = e.findings.iter().max_by_key(|f| f.score);
            let sig = top.map(|f| f.rule_id.as_str()).unwrap_or(e.action.as_str());
            let name = top
                .map(|f| f.message.as_str())
                .unwrap_or("request inspected");
            let sev = match e.action {
                Action::Block => 8,
                Action::Challenge => 5,
                Action::Log => 3,
                Action::Allow => 1,
            };
            let mut rules: Vec<&str> = e.findings.iter().map(|f| f.rule_id.as_str()).collect();
            rules.dedup();
            let mut cats: Vec<&str> = e.findings.iter().map(|f| f.category.as_str()).collect();
            cats.sort_unstable();
            cats.dedup();
            let url = if e.query.is_empty() {
                e.path.clone()
            } else {
                format!("{}?{}", e.path, e.query)
            };
            let mut ext = String::new();
            let _ = write!(
                ext,
                "rt={} src={} requestMethod={} request={} dhost={} requestClientApplication={} act={} outcome={} cn1Label=score cn1={} cs1Label=rules cs1={} cs2Label=categories cs2={} externalId={}",
                e.ts_ms,
                e.client_ip,
                cef_ext(&e.method),
                cef_ext(&url),
                cef_ext(&e.host),
                cef_ext(&e.user_agent),
                e.action.as_str(),
                e.status,
                e.score,
                cef_ext(&rules.join(" ")),
                cef_ext(&cats.join(" ")),
                cef_ext(&e.id),
            );
            if let Some(cc) = &e.country {
                let _ = write!(ext, " cs3Label=country cs3={}", cef_ext(cc));
            }
            if e.monitored {
                ext.push_str(" cs4Label=monitored cs4=true");
            }
            format!(
                "CEF:0|Denali|Denali WAF|{ver}|{}|{}|{sev}|{ext}",
                cef_header(sig),
                cef_header(name)
            )
        }
        Item::Admin(v) => format!(
            "CEF:0|Denali|Denali WAF|{ver}|admin:{}|admin action|3|rt={} suser={} cs1Label=detail cs1={}",
            cef_header(v["action"].as_str().unwrap_or("")),
            v["ts_ms"].as_u64().unwrap_or(0),
            cef_ext(v["actor"].as_str().unwrap_or("")),
            cef_ext(&v["detail"].to_string()),
        ),
    }
}

/// Prometheus lines for every sink.
pub fn prometheus(sinks: &[SinkHandle], out: &mut String) {
    if sinks.is_empty() {
        return;
    }
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', " ")
    };
    out.push_str("# HELP denali_audit_sink_records_total Records handled by each SIEM sink, by result (sent, failed after retries, dropped because the queue was full).\n");
    out.push_str("# TYPE denali_audit_sink_records_total counter\n");
    for s in sinks {
        for (res, v) in [
            ("sent", &s.stats.sent),
            ("failed", &s.stats.failed),
            ("dropped", &s.stats.dropped),
        ] {
            let _ = writeln!(
                out,
                "denali_audit_sink_records_total{{sink=\"{}\",type=\"{}\",result=\"{res}\"}} {}",
                esc(&s.name),
                s.kind.as_str(),
                v.load(Relaxed)
            );
        }
    }
    out.push_str("# HELP denali_audit_sink_retries_total Delivery retries per SIEM sink.\n# TYPE denali_audit_sink_retries_total counter\n");
    for s in sinks {
        let _ = writeln!(
            out,
            "denali_audit_sink_retries_total{{sink=\"{}\",type=\"{}\"}} {}",
            esc(&s.name),
            s.kind.as_str(),
            s.stats.retries.load(Relaxed)
        );
    }
    out.push_str("# HELP denali_audit_sink_queued Records waiting in each SIEM sink queue.\n# TYPE denali_audit_sink_queued gauge\n");
    for s in sinks {
        let _ = writeln!(
            out,
            "denali_audit_sink_queued{{sink=\"{}\",type=\"{}\"}} {}",
            esc(&s.name),
            s.kind.as_str(),
            s.queued()
        );
    }
    out.push_str("# HELP denali_audit_sink_last_success_timestamp_seconds Last successful delivery per SIEM sink (0 = never).\n# TYPE denali_audit_sink_last_success_timestamp_seconds gauge\n");
    for s in sinks {
        let _ = writeln!(
            out,
            "denali_audit_sink_last_success_timestamp_seconds{{sink=\"{}\",type=\"{}\"}} {}",
            esc(&s.name),
            s.kind.as_str(),
            s.stats.last_ok_ms.load(Relaxed) / 1000
        );
    }
}
