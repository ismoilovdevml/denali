//! TLS: SNI certificate selection, hot reload, and reading the ClientHello once for JA4.

use crate::config::{SniCert, TlsConfig};
use crate::core::TlsInfo;
use arc_swap::ArcSwap;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio_rustls::TlsAcceptor;

fn provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default().cloned().unwrap_or_else(|| {
        // Same provider main() installs; deprecated only for lacking post-quantum KEMs.
        #[allow(deprecated)]
        Arc::new(rustls::crypto::ring::default_provider())
    })
}

fn load_key(e: &SniCert, provider: &CryptoProvider) -> anyhow::Result<Arc<CertifiedKey>> {
    use rustls::pki_types::pem::{self, PemObject};
    let open = |p: &str| std::fs::read(p).map_err(|err| anyhow::anyhow!("opening {p}: {err}"));
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&open(&e.cert)?)
        .collect::<Result<_, _>>()
        .map_err(|err| anyhow::anyhow!("reading {}: {err}", e.cert))?;
    if certs.is_empty() {
        anyhow::bail!("no certificate in {}", e.cert);
    }
    let key: PrivateKeyDer<'static> =
        PrivateKeyDer::from_pem_slice(&open(&e.key)?).map_err(|err| match err {
            pem::Error::NoItemsFound => anyhow::anyhow!("no private key in {}", e.key),
            err => anyhow::anyhow!("reading {}: {err}", e.key),
        })?;
    let ck = CertifiedKey::from_der(certs, key, provider)
        .map_err(|err| anyhow::anyhow!("{} / {}: {err}", e.cert, e.key))?;
    Ok(Arc::new(ck))
}

/// Picks a certificate by SNI: exact host, then the longest matching `*.suffix`, then the default.
#[derive(Debug)]
pub struct SniResolver {
    exact: HashMap<String, Arc<CertifiedKey>>,
    /// (".example.com", key), longest suffix first.
    wildcard: Vec<(String, Arc<CertifiedKey>)>,
    default: Arc<CertifiedKey>,
}

impl SniResolver {
    pub fn load(entries: &[SniCert]) -> anyhow::Result<Self> {
        if entries.is_empty() {
            anyhow::bail!("tls: no certificate configured");
        }
        let provider = provider();
        let mut exact = HashMap::new();
        let mut wildcard = Vec::new();
        let mut default = None;
        for e in entries {
            let ck = load_key(e, &provider)?;
            if e.hosts.is_empty() && default.is_none() {
                default = Some(ck.clone());
            }
            for h in &e.hosts {
                let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
                if let Some(suffix) = h.strip_prefix('*') {
                    wildcard.push((suffix.to_string(), ck.clone()));
                } else {
                    exact.entry(h).or_insert_with(|| ck.clone());
                }
            }
        }
        wildcard.sort_by_key(|(s, _)| std::cmp::Reverse(s.len()));
        let default = match default {
            Some(d) => d,
            None => load_key(&entries[0], &provider)?,
        };
        Ok(Self {
            exact,
            wildcard,
            default,
        })
    }

    pub fn pick(&self, sni: Option<&str>) -> Arc<CertifiedKey> {
        if let Some(name) = sni {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if let Some(k) = self.exact.get(&name) {
                return k.clone();
            }
            for (suffix, k) in &self.wildcard {
                if name.len() > suffix.len() && name.ends_with(suffix.as_str()) {
                    return k.clone();
                }
            }
        }
        self.default.clone()
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.pick(hello.server_name()))
    }
}

pub fn build_server_config(cfg: &TlsConfig) -> anyhow::Result<rustls::ServerConfig> {
    let resolver = SniResolver::load(&cfg.entries()?)?;
    let mut sc = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(sc)
}

/// The live TLS server config. `reload` swaps it atomically; a failed reload keeps the old one.
pub struct TlsReloader {
    current: ArcSwap<rustls::ServerConfig>,
}

impl TlsReloader {
    pub fn new(cfg: &TlsConfig) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            current: ArcSwap::from_pointee(build_server_config(cfg)?),
        }))
    }

    /// Re-read every certificate and key. On error nothing changes and the error is returned.
    pub fn reload(&self, cfg: &TlsConfig) -> anyhow::Result<()> {
        let sc = build_server_config(cfg)?;
        self.current.store(Arc::new(sc));
        Ok(())
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.current.load_full())
    }
}

enum Hello {
    Complete,
    NeedMore,
    NotTls,
}

/// Whether `buf` holds the whole first handshake message (which may span several records).
fn hello_state(buf: &[u8]) -> Hello {
    let mut off = 0;
    let mut hs_len: Option<usize> = None;
    let mut have = 0usize;
    let mut hs_head: Vec<u8> = Vec::with_capacity(4);
    loop {
        if buf.len() < off + 5 {
            return Hello::NeedMore;
        }
        if buf[off] != 0x16 || buf[off + 1] != 0x03 {
            return Hello::NotTls;
        }
        let rec = u16::from_be_bytes([buf[off + 3], buf[off + 4]]) as usize;
        let body_end = off + 5 + rec;
        let avail = &buf[off + 5..buf.len().min(body_end)];
        if hs_len.is_none() {
            for b in avail.iter().take(4 - hs_head.len()) {
                hs_head.push(*b);
            }
            if hs_head.len() == 4 {
                if hs_head[0] != 0x01 {
                    return Hello::NotTls;
                }
                hs_len = Some(u32::from_be_bytes([0, hs_head[1], hs_head[2], hs_head[3]]) as usize);
            }
        }
        have += avail.len();
        if let Some(n) = hs_len
            && have >= n + 4
        {
            return Hello::Complete;
        }
        if buf.len() < body_end {
            return Hello::NeedMore;
        }
        off = body_end;
    }
}

/// Upper bound on what is buffered before the handshake (a ClientHello is a few KiB at most).
const MAX_HELLO: usize = 64 * 1024;

/// Reads (consuming) the ClientHello, waking exactly when each TCP segment arrives, and returns
/// the bytes read plus the parsed facts. The bytes must be replayed to the TLS acceptor through
/// [`PrefixedStream`]. Stops at `max_wait`, at EOF, or on anything that is not a ClientHello.
pub async fn read_client_hello<S: AsyncRead + Unpin>(
    s: &mut S,
    max_wait: Duration,
) -> (Vec<u8>, Option<TlsInfo>) {
    let deadline = tokio::time::Instant::now() + max_wait;
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    loop {
        match hello_state(&buf) {
            Hello::Complete => {
                let info = crate::bot::ja4::parse_client_hello(&buf);
                return (buf, info);
            }
            Hello::NotTls => return (buf, None),
            Hello::NeedMore if buf.len() >= MAX_HELLO => return (buf, None),
            Hello::NeedMore => {}
        }
        if buf.capacity() == buf.len() {
            buf.reserve(4096);
        }
        match tokio::time::timeout_at(deadline, s.read_buf(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => return (buf, None),
        }
    }
}

/// A stream that first replays `prefix`, then reads from `inner`.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(payload: &[u8]) -> Vec<u8> {
        let mut r = vec![0x16, 0x03, 0x01];
        r.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        r.extend_from_slice(payload);
        r
    }

    #[test]
    fn hello_across_records_and_segments() {
        let mut hs = vec![0x01, 0x00, 0x00, 0x0a];
        hs.extend_from_slice(&[7u8; 10]);
        let one = record(&hs);
        assert!(matches!(hello_state(&one), Hello::Complete));
        assert!(matches!(hello_state(&one[..8]), Hello::NeedMore));
        assert!(matches!(hello_state(&one[..3]), Hello::NeedMore));
        // Split into two records.
        let mut two = record(&hs[..6]);
        two.extend(record(&hs[6..]));
        assert!(matches!(hello_state(&two[..11]), Hello::NeedMore));
        assert!(matches!(hello_state(&two), Hello::Complete));
        assert!(matches!(hello_state(b"GET / HTTP/1.1\r\n"), Hello::NotTls));
    }

    #[tokio::test]
    async fn prefixed_stream_replays_then_reads() {
        let (mut a, b) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::write_all(&mut a, b"world")
            .await
            .unwrap();
        drop(a);
        let mut s = PrefixedStream::new(b"hello ".to_vec(), b);
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "hello world");
    }
}
