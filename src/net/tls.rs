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

/// Picks a certificate by SNI: exact host, then a `*.base` wildcard, then the default.
///
/// A wildcard covers exactly one left-most label (RFC 6125 6.4.3, as certificate verifiers do):
/// `*.example.com` matches `a.example.com` but neither `a.b.example.com` nor `example.com`. So at
/// most one wildcard can match a name, the one for the name minus its first label: that is also
/// the longest matching suffix.
#[derive(Debug)]
pub struct SniResolver {
    exact: HashMap<String, Arc<CertifiedKey>>,
    /// "example.com" (from `*.example.com`) -> key.
    wildcard: HashMap<String, Arc<CertifiedKey>>,
    default: Arc<CertifiedKey>,
}

impl SniResolver {
    pub fn load(entries: &[SniCert]) -> anyhow::Result<Self> {
        if entries.is_empty() {
            anyhow::bail!("tls: no certificate configured");
        }
        let provider = provider();
        let mut exact = HashMap::new();
        let mut wildcard = HashMap::new();
        let mut default = None;
        for e in entries {
            let ck = load_key(e, &provider)?;
            if e.hosts.is_empty() && default.is_none() {
                default = Some(ck.clone());
            }
            for h in &e.hosts {
                let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
                if let Some(base) = h.strip_prefix("*.") {
                    if base.is_empty() || base.contains('*') {
                        anyhow::bail!("tls: host {h:?}: a wildcard must be \"*.\" plus a name");
                    }
                    wildcard
                        .entry(base.to_string())
                        .or_insert_with(|| ck.clone());
                } else if h.contains('*') {
                    anyhow::bail!(
                        "tls: host {h:?}: a wildcard must be the whole left-most label, e.g. \"*.example.com\""
                    );
                } else {
                    exact.entry(h).or_insert_with(|| ck.clone());
                }
            }
        }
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
            // One label (non-empty) replaced by the wildcard: "a.example.com" -> "example.com".
            if let Some((label, base)) = name.split_once('.')
                && !label.is_empty()
                && let Some(k) = self.wildcard.get(base)
            {
                return k.clone();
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
/// Connections already established keep the config they were accepted with.
pub struct TlsReloader {
    current: ArcSwap<rustls::ServerConfig>,
}

impl TlsReloader {
    pub fn new(cfg: &TlsConfig) -> anyhow::Result<Arc<Self>> {
        Ok(Self::from_config(build_server_config(cfg)?))
    }

    /// A reloader around a config built elsewhere (the cluster listener's mutual-TLS config).
    pub fn from_config(sc: rustls::ServerConfig) -> Arc<Self> {
        Arc::new(Self {
            current: ArcSwap::from_pointee(sc),
        })
    }

    /// Re-read every certificate and key. On error nothing changes and the error is returned.
    pub fn reload(&self, cfg: &TlsConfig) -> anyhow::Result<()> {
        self.replace(build_server_config(cfg)?);
        Ok(())
    }

    /// Serve new handshakes with `sc`.
    pub fn replace(&self, sc: rustls::ServerConfig) {
        self.current.store(Arc::new(sc));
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

/// rustls client config for https:// upstreams: the public roots plus `server.upstream_ca_file`
/// (an internal CA), and a client certificate when `upstream_client_cert` / `_key` are set
/// (mutual TLS). Certificates and host names are always verified.
pub fn upstream_client_config(
    s: &crate::config::ServerConfig,
) -> anyhow::Result<rustls::ClientConfig> {
    use rustls::pki_types::pem::{self, PemObject};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(p) = s.upstream_ca_file.as_deref().filter(|p| !p.is_empty()) {
        let bytes =
            std::fs::read(p).map_err(|e| anyhow::anyhow!("server.upstream_ca_file {p}: {e}"))?;
        let mut n = 0;
        for c in CertificateDer::pem_slice_iter(&bytes) {
            let c = c.map_err(|e| anyhow::anyhow!("server.upstream_ca_file {p}: {e}"))?;
            roots
                .add(c)
                .map_err(|e| anyhow::anyhow!("server.upstream_ca_file {p}: {e}"))?;
            n += 1;
        }
        if n == 0 {
            anyhow::bail!("server.upstream_ca_file {p}: no PEM certificates found");
        }
    }
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| {
            #[allow(deprecated)]
            std::sync::Arc::new(rustls::crypto::ring::default_provider())
        });
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots);
    let cert = s.upstream_client_cert.as_deref().filter(|p| !p.is_empty());
    let key = s.upstream_client_key.as_deref().filter(|p| !p.is_empty());
    Ok(match (cert, key) {
        (None, None) => b.with_no_client_auth(),
        (Some(c), Some(k)) => {
            let cb = std::fs::read(c)
                .map_err(|e| anyhow::anyhow!("server.upstream_client_cert {c}: {e}"))?;
            let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cb)
                .collect::<Result<_, _>>()
                .map_err(|e| anyhow::anyhow!("server.upstream_client_cert {c}: {e}"))?;
            if chain.is_empty() {
                anyhow::bail!("server.upstream_client_cert {c}: no PEM certificates found");
            }
            let kb = std::fs::read(k)
                .map_err(|e| anyhow::anyhow!("server.upstream_client_key {k}: {e}"))?;
            let key = PrivateKeyDer::from_pem_slice(&kb).map_err(|e| match e {
                pem::Error::NoItemsFound => {
                    anyhow::anyhow!("server.upstream_client_key {k}: no private key")
                }
                e => anyhow::anyhow!("server.upstream_client_key {k}: {e}"),
            })?;
            b.with_client_auth_cert(chain, key)
                .map_err(|e| anyhow::anyhow!("server.upstream_client_cert / _key: {e}"))?
        }
        _ => anyhow::bail!("server.upstream_client_cert and upstream_client_key go together"),
    })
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

    /// Writes one self-signed certificate per entry and loads them into a resolver.
    fn resolver(entries: &[(&str, &[&str])]) -> (SniResolver, HashMap<String, Vec<u8>>) {
        let (r, ders) = try_resolver(entries);
        (r.unwrap(), ders)
    }

    fn try_resolver(
        entries: &[(&str, &[&str])],
    ) -> (anyhow::Result<SniResolver>, HashMap<String, Vec<u8>>) {
        let dir = std::env::temp_dir().join(format!(
            "denali-sni-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut list = Vec::new();
        let mut ders = HashMap::new();
        for (label, hosts) in entries {
            let ck = rcgen::generate_simple_self_signed(vec![format!("{label}.test")]).unwrap();
            let (c, k) = (
                dir.join(format!("{label}.pem")),
                dir.join(format!("{label}.key")),
            );
            std::fs::write(&c, ck.cert.pem()).unwrap();
            std::fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
            ders.insert(label.to_string(), ck.cert.der().to_vec());
            list.push(SniCert {
                hosts: hosts.iter().map(|h| h.to_string()).collect(),
                cert: c.display().to_string(),
                key: k.display().to_string(),
            });
        }
        let r = SniResolver::load(&list);
        let _ = std::fs::remove_dir_all(&dir);
        (r, ders)
    }

    #[test]
    fn sni_partial_label_wildcards_are_refused() {
        for bad in [
            "*foo.example.com",
            "a.*.example.com",
            "*.",
            "*.*.example.com",
        ] {
            let e = try_resolver(&[("x", &[bad])]).0.unwrap_err().to_string();
            assert!(e.contains("wildcard"), "{bad}: {e}");
        }
    }

    /// RFC 6125 6.4.3: `*.example.com` covers exactly one left-most label.
    #[test]
    fn sni_wildcard_covers_exactly_one_label() {
        let (r, ders) = resolver(&[
            ("default", &[]),
            ("wild", &["*.example.com"]),
            ("deep", &["*.b.example.com"]),
            ("exact", &["api.example.com"]),
        ]);
        let picked = |sni: &str| {
            let k = r.pick(Some(sni));
            ders.iter()
                .find(|(_, d)| k.cert[0].as_ref() == d.as_slice())
                .map(|(l, _)| l.clone())
                .unwrap()
        };
        assert_eq!(picked("a.example.com"), "wild");
        assert_eq!(picked("A.Example.COM."), "wild");
        assert_eq!(picked("api.example.com"), "exact");
        // Longest suffix: a name under b.example.com gets the deeper wildcard.
        assert_eq!(picked("x.b.example.com"), "deep");
        // Two labels below the wildcard's base: not covered.
        assert_eq!(picked("a.b.c.example.com"), "default");
        assert_eq!(picked("a.x.example.com"), "default");
        // The base name itself and an empty left-most label: not covered.
        assert_eq!(picked("example.com"), "default");
        assert_eq!(picked(".example.com"), "default");
        assert_eq!(picked("b.example.com"), "wild");
        assert_eq!(picked("other.test"), "default");
        assert_eq!(
            ders["default"],
            r.pick(None).cert[0].as_ref().to_vec(),
            "no SNI: the default certificate"
        );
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
