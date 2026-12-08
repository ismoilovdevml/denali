//! JA4 TLS client fingerprint from a raw ClientHello record.
//!
//! Implements the TLS-client JA4 fingerprint as specified by FoxIO
//! (<https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md>, BSD-3-Clause).
//! The FoxIO-licensed JA4+ variants (JA4S, JA4H, JA4X, ...) are deliberately not implemented.
//!
//! Layout: `t` + version + `d|i` + cipher count + extension count + ALPN first/last char
//! `_` sha256[:12] of the sorted cipher list `_` sha256[:12] of the sorted extension list
//! (without SNI 0x0000 and ALPN 0x0010) followed by `_` and the signature algorithms in
//! their original order. GREASE values are ignored everywhere.
//!
//! The parser is defensive: every length is bounds-checked and malformed input returns `None`.

use crate::core::TlsInfo;
use sha2::{Digest, Sha256};

/// Parse a raw TLS record stream (starting with 0x16) that holds a ClientHello.
/// Handshake messages fragmented over several consecutive records are reassembled.
/// Returns None if the bytes are not a complete ClientHello.
pub fn parse_client_hello(record: &[u8]) -> Option<TlsInfo> {
    let hs = handshake_bytes(record)?;
    let hello = ClientHello::parse(&hs)?;
    Some(TlsInfo {
        ja4: Some(hello.ja4()),
        sni: hello.sni.clone(),
        alpn: hello
            .alpn_first()
            .map(|a| String::from_utf8_lossy(a).into_owned()),
    })
}

/// Bytes needed to hold the full first TLS record, if the 5-byte header is present.
pub fn record_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    Some(5 + u16::from_be_bytes([buf[3], buf[4]]) as usize)
}

/// Concatenate handshake-record payloads until the first handshake message is complete.
fn handshake_bytes(mut buf: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    // A ClientHello cannot legitimately exceed 64 KiB here; cap the work on garbage.
    for _ in 0..8 {
        if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
            return None;
        }
        let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        if len == 0 || buf.len() < 5 + len {
            return None;
        }
        out.extend_from_slice(&buf[5..5 + len]);
        buf = &buf[5 + len..];
        if out.len() >= 4 {
            if out[0] != 0x01 {
                return None;
            }
            let need = 4 + (((out[1] as usize) << 16) | ((out[2] as usize) << 8) | out[3] as usize);
            if out.len() >= need {
                out.truncate(need);
                return Some(out);
            }
        }
    }
    None
}

/// GREASE values (RFC 8701): 0x0a0a, 0x1a1a, ..., 0xfafa.
pub fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

/// Minimal bounds-checked big-endian reader.
struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.b.len() < n {
            return None;
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Some(h)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_be_bytes([s[0], s[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        self.take(3)
            .map(|s| ((s[0] as usize) << 16) | ((s[1] as usize) << 8) | s[2] as usize)
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn is_empty(&self) -> bool {
        self.b.is_empty()
    }
}

fn u16_list(b: &[u8]) -> Vec<u16> {
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect()
}

/// The ClientHello fields JA4 needs (GREASE already removed).
#[derive(Debug, Default)]
struct ClientHello {
    legacy_version: u16,
    ciphers: Vec<u16>,
    extensions: Vec<u16>,
    supported_versions: Vec<u16>,
    sig_algs: Vec<u16>,
    alpn: Vec<Vec<u8>>,
    sni: Option<String>,
    has_sni_ext: bool,
}

impl ClientHello {
    /// `hs` is a complete handshake message (type + 24-bit length + body).
    fn parse(hs: &[u8]) -> Option<Self> {
        let mut r = Reader::new(hs);
        if r.u8()? != 0x01 {
            return None;
        }
        let len = r.u24()?;
        let body = r.take(len)?;
        let mut r = Reader::new(body);
        let mut ch = ClientHello {
            legacy_version: r.u16()?,
            ..Default::default()
        };
        r.take(32)?; // random
        r.vec8()?; // session id
        let ciphers = r.vec16()?;
        if ciphers.len() % 2 != 0 {
            return None;
        }
        ch.ciphers = u16_list(ciphers)
            .into_iter()
            .filter(|c| !is_grease(*c))
            .collect();
        r.vec8()?; // compression methods
        if r.is_empty() {
            // Extensions are optional (pre-TLS1.2 clients).
            return Some(ch);
        }
        let mut exts = Reader::new(r.vec16()?);
        while !exts.is_empty() {
            let typ = exts.u16()?;
            let data = exts.vec16()?;
            if is_grease(typ) {
                continue;
            }
            ch.extensions.push(typ);
            match typ {
                0x0000 => {
                    ch.has_sni_ext = true;
                    ch.sni = parse_sni(data);
                }
                0x0010 => {
                    let mut lr = Reader::new(data);
                    if let Some(list) = lr.vec16() {
                        let mut pr = Reader::new(list);
                        while let Some(p) = pr.vec8() {
                            ch.alpn.push(p.to_vec());
                        }
                    }
                }
                0x000d => {
                    let mut sr = Reader::new(data);
                    if let Some(list) = sr.vec16() {
                        ch.sig_algs = u16_list(list)
                            .into_iter()
                            .filter(|s| !is_grease(*s))
                            .collect();
                    }
                }
                0x002b => {
                    let mut vr = Reader::new(data);
                    if let Some(list) = vr.vec8() {
                        ch.supported_versions = u16_list(list)
                            .into_iter()
                            .filter(|v| !is_grease(*v))
                            .collect();
                    }
                }
                _ => {}
            }
        }
        Some(ch)
    }

    fn alpn_first(&self) -> Option<&[u8]> {
        self.alpn.first().map(|v| v.as_slice())
    }

    fn version(&self) -> &'static str {
        let v = if self.supported_versions.is_empty() {
            self.legacy_version
        } else {
            *self
                .supported_versions
                .iter()
                .max()
                .unwrap_or(&self.legacy_version)
        };
        match v {
            0x0304 => "13",
            0x0303 => "12",
            0x0302 => "11",
            0x0301 => "10",
            0x0300 => "s3",
            0x0002 => "s2",
            0xfeff => "d1",
            0xfefd => "d2",
            0xfefc => "d3",
            _ => "00",
        }
    }

    fn ja4(&self) -> String {
        let alpn = alpn_chars(self.alpn_first());
        let a = format!(
            "t{}{}{:02}{:02}{}",
            self.version(),
            if self.has_sni_ext { 'd' } else { 'i' },
            self.ciphers.len().min(99),
            self.extensions.len().min(99),
            alpn
        );
        let mut ciphers: Vec<String> = self.ciphers.iter().map(|c| format!("{c:04x}")).collect();
        ciphers.sort();
        let b = hash12_or_zero(&ciphers.join(","), ciphers.is_empty());
        let mut exts: Vec<String> = self
            .extensions
            .iter()
            .filter(|e| **e != 0x0000 && **e != 0x0010)
            .map(|e| format!("{e:04x}"))
            .collect();
        exts.sort();
        let mut c_in = exts.join(",");
        if !self.sig_algs.is_empty() {
            c_in.push('_');
            let sigs: Vec<String> = self.sig_algs.iter().map(|s| format!("{s:04x}")).collect();
            c_in.push_str(&sigs.join(","));
        }
        let c = hash12_or_zero(&c_in, exts.is_empty());
        format!("{a}_{b}_{c}")
    }
}

fn parse_sni(data: &[u8]) -> Option<String> {
    let mut r = Reader::new(data);
    let mut list = Reader::new(r.vec16()?);
    while !list.is_empty() {
        let typ = list.u8()?;
        let name = list.vec16()?;
        if typ == 0 {
            let s = std::str::from_utf8(name).ok()?;
            return Some(s.to_ascii_lowercase());
        }
    }
    None
}

/// First and last character of the first ALPN value; hex fallback for non-alphanumerics.
fn alpn_chars(first: Option<&[u8]>) -> String {
    let Some(v) = first.filter(|v| !v.is_empty()) else {
        return "00".into();
    };
    let (f, l) = (v[0], v[v.len() - 1]);
    if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() {
        format!("{}{}", f as char, l as char)
    } else {
        let h = hex::encode(v);
        let hb = h.as_bytes();
        format!("{}{}", hb[0] as char, hb[hb.len() - 1] as char)
    }
}

fn hash12_or_zero(s: &str, empty: bool) -> String {
    if empty {
        return "000000000000".into();
    }
    let d = Sha256::digest(s.as_bytes());
    hex::encode(&d[..6])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference ClientHellos extracted from FoxIO's own test captures
    /// (github.com/FoxIO-LLC/ja4, pcap/*.pcap*), with the JA4 values from the
    /// FoxIO Rust implementation's insta snapshots at commit c6469a7b
    /// (rust/ja4/src/snapshots/ja4__insta@<pcap>.snap). Format: `<ja4> <sni> <record hex>`.
    const FOXIO_VECTORS: &str = include_str!("../../tests/bot/ja4_foxio_vectors.txt");

    #[test]
    fn foxio_reference_vectors() {
        let mut n = 0;
        for line in FOXIO_VECTORS
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        {
            let mut it = line.split_whitespace();
            let (want, sni, hexs) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
            let rec = hex::decode(hexs).unwrap();
            let info = parse_client_hello(&rec).expect("parse");
            assert_eq!(info.ja4.as_deref(), Some(want), "sni {sni}");
            if sni != "-" {
                assert_eq!(info.sni.as_deref(), Some(sni));
            }
            n += 1;
        }
        assert!(n >= 5, "expected several vectors, got {n}");
    }

    #[test]
    fn spec_examples() {
        // Cipher hash example from the spec.
        let c = "002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9";
        assert_eq!(hash12_or_zero(c, false), "8daaf6152771");
        let e = "0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601";
        assert_eq!(hash12_or_zero(e, false), "e5627efa2ab1");
        let e2 = "0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01";
        assert_eq!(hash12_or_zero(e2, false), "6d807ffa2a79");
    }

    #[test]
    fn alpn_spec_examples() {
        let cases: &[(&[u8], &str)] = &[
            (b"h2", "h2"),
            (b"http/1.1", "h1"),
            (b"h", "hh"),
            (&[0xab], "ab"),
            (&[0x20], "20"),
            (&[0xab, 0xcd], "ad"),
            (&[0x20, 0x61], "21"),
            (&[0x30, 0xab], "3b"),
            (&[0x61, 0x20], "60"),
            (&[0x30, 0x31, 0xab, 0xcd], "3d"),
            (&[0x30, 0xab, 0xcd, 0x31], "01"),
        ];
        for (v, want) in cases {
            assert_eq!(alpn_chars(Some(v)), *want, "{v:?}");
        }
        assert_eq!(alpn_chars(None), "00");
        assert_eq!(alpn_chars(Some(b"")), "00");
    }

    #[test]
    fn grease() {
        for v in [0x0a0a, 0x1a1a, 0xfafa, 0x7a7a] {
            assert!(is_grease(v));
        }
        for v in [0x0a1a, 0x1301, 0x0000, 0xabab, 0x0a0b] {
            assert!(!is_grease(v));
        }
    }

    /// A rustls client's real ClientHello, captured in-process.
    #[test]
    fn rustls_client_hello() {
        use rustls::pki_types::ServerName;
        use std::sync::Arc;
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let mut conn = rustls::ClientConnection::new(
            Arc::new(cfg),
            ServerName::try_from("example.com").unwrap(),
        )
        .unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        assert_eq!(record_len(&out), Some(out.len()));
        let info = parse_client_hello(&out).expect("rustls hello parses");
        assert_eq!(info.sni.as_deref(), Some("example.com"));
        assert_eq!(info.alpn.as_deref(), Some("h2"));
        let ja4 = info.ja4.unwrap();
        // rustls 0.23 / ring: TLS1.3+1.2, SNI, 9 ciphers (incl. the TLS_EMPTY_RENEGOTIATION_INFO SCSV).
        assert!(ja4.starts_with("t13d"), "{ja4}");
        assert_eq!(&ja4[8..10], "h2");
        assert_eq!(ja4.len(), 36);

        // Without SNI (IP address) -> 'i'.
        let mut conn2 = rustls::ClientConnection::new(
            conn_cfg_no_alpn(),
            ServerName::try_from("192.0.2.1").unwrap(),
        )
        .unwrap();
        let mut out2 = Vec::new();
        conn2.write_tls(&mut out2).unwrap();
        let ja4b = parse_client_hello(&out2).unwrap().ja4.unwrap();
        assert!(ja4b.starts_with("t13i"), "{ja4b}");
        assert_eq!(&ja4b[8..10], "00");
        // Same cipher list -> same JA4_b section.
        assert_eq!(&ja4[11..23], &ja4b[11..23]);
    }

    fn conn_cfg_no_alpn() -> std::sync::Arc<rustls::ClientConfig> {
        std::sync::Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        )
    }

    #[test]
    fn fragmented_handshake_is_reassembled() {
        let line = FOXIO_VECTORS
            .lines()
            .find(|l| !l.starts_with('#') && !l.trim().is_empty())
            .unwrap();
        let mut it = line.split_whitespace();
        let want = it.next().unwrap();
        let rec = hex::decode(it.nth(1).unwrap()).unwrap();
        let body = &rec[5..];
        let (a, b) = body.split_at(body.len() / 2);
        let mut frag = Vec::new();
        for part in [a, b] {
            frag.extend_from_slice(&[0x16, 0x03, 0x01]);
            frag.extend_from_slice(&(part.len() as u16).to_be_bytes());
            frag.extend_from_slice(part);
        }
        assert_eq!(
            parse_client_hello(&frag).unwrap().ja4.as_deref(),
            Some(want)
        );
        // Only the first fragment: incomplete -> None.
        assert!(parse_client_hello(&frag[..5 + a.len()]).is_none());
    }

    #[test]
    fn garbage_never_panics() {
        // Deterministic xorshift so failures are reproducible.
        let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..20_000 {
            let len = (next() % 600) as usize;
            let mut v: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if v.len() >= 6 && next() % 2 == 0 {
                v[0] = 0x16;
                v[1] = 0x03;
                v[5] = 0x01;
            }
            let _ = parse_client_hello(&v);
            let _ = record_len(&v);
        }
        // Every truncation and single-byte corruption of a real hello.
        for line in FOXIO_VECTORS
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .take(3)
        {
            let rec = hex::decode(line.split_whitespace().nth(2).unwrap()).unwrap();
            for cut in 0..rec.len() {
                let _ = parse_client_hello(&rec[..cut]);
            }
            for i in 0..rec.len() {
                let mut m = rec.clone();
                m[i] ^= (next() as u8) | 1;
                let _ = parse_client_hello(&m);
            }
        }
    }
}
