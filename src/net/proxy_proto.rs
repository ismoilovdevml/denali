//! PROXY protocol v1 and v2 (HAProxy): the client address an L4 load balancer passes in front of
//! the TCP stream (TLS passthrough, NLB, F5, keepalived/LVS setups).
//!
//! Read only from peers in `server.trusted_proxies` and only with `server.proxy_protocol = true`:
//! anyone else who sends a PROXY header just sends an invalid HTTP request. A trusted peer that
//! sends no header (a health check) keeps its own address; `LOCAL` (v2) and `UNKNOWN` (v1) do too.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

const V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
/// Longest v1 line (spec: 107 bytes with CRLF).
const V1_MAX: usize = 107;
/// Largest v2 payload accepted (addresses plus TLVs).
const V2_MAX: usize = 2048;

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Not enough bytes yet to decide.
    Incomplete,
    /// No PROXY header: the bytes belong to the connection.
    Absent,
    /// A header of `len` bytes; `Some(addr)` is the client, `None` keeps the peer (LOCAL, UNKNOWN).
    Header {
        len: usize,
        client: Option<SocketAddr>,
    },
    /// A PROXY header that cannot be read.
    Invalid(&'static str),
}

/// Parse a PROXY header at the start of `b`.
pub fn parse(b: &[u8]) -> Parsed {
    // v2
    let n = b.len().min(V2_SIG.len());
    if b[..n] == V2_SIG[..n] {
        if b.len() < 16 {
            return Parsed::Incomplete;
        }
        if b[12] >> 4 != 2 {
            return Parsed::Invalid("unsupported PROXY v2 version");
        }
        let cmd = b[12] & 0x0F;
        let fam = b[13];
        let len = usize::from(u16::from_be_bytes([b[14], b[15]]));
        if len > V2_MAX {
            return Parsed::Invalid("PROXY v2 header too long");
        }
        if b.len() < 16 + len {
            return Parsed::Incomplete;
        }
        let a = &b[16..16 + len];
        let client = match (cmd, fam >> 4) {
            (0, _) => None, // LOCAL: the balancer's own connection (health check)
            (1, 1) if a.len() >= 12 => Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])),
                u16::from_be_bytes([a[8], a[9]]),
            )),
            (1, 2) if a.len() >= 36 => {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&a[..16]);
                Some(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(ip)),
                    u16::from_be_bytes([a[32], a[33]]),
                ))
            }
            (1, 0) => None, // AF_UNSPEC
            (1, _) => return Parsed::Invalid("PROXY v2 address block too short or unknown family"),
            _ => return Parsed::Invalid("unsupported PROXY v2 command"),
        };
        return Parsed::Header {
            len: 16 + len,
            client,
        };
    }
    // v1
    let n = b.len().min(6);
    if b[..n] == b"PROXY "[..n] {
        let Some(end) = b.windows(2).take(V1_MAX).position(|w| w == b"\r\n") else {
            return if b.len() >= V1_MAX {
                Parsed::Invalid("PROXY v1 line too long")
            } else {
                Parsed::Incomplete
            };
        };
        let Ok(line) = std::str::from_utf8(&b[..end]) else {
            return Parsed::Invalid("PROXY v1 line is not text");
        };
        let f: Vec<&str> = line.split(' ').collect();
        let client = match f.get(1).copied() {
            Some("UNKNOWN") => None,
            Some("TCP4") | Some("TCP6") if f.len() == 6 => {
                let ip: IpAddr = match f[2].parse() {
                    Ok(ip) => ip,
                    Err(_) => return Parsed::Invalid("PROXY v1 source address"),
                };
                let port: u16 = match f[4].parse() {
                    Ok(p) => p,
                    Err(_) => return Parsed::Invalid("PROXY v1 source port"),
                };
                Some(SocketAddr::new(ip, port))
            }
            _ => return Parsed::Invalid("PROXY v1 line"),
        };
        return Parsed::Header {
            len: end + 2,
            client,
        };
    }
    if b.is_empty() {
        Parsed::Incomplete
    } else {
        Parsed::Absent
    }
}

/// Read a PROXY header from `s` (within `wait`). Returns the client address (or `peer` when there
/// is none to take) and the bytes read past the header, which belong to the connection.
pub async fn read<S: AsyncRead + Unpin>(
    s: &mut S,
    peer: SocketAddr,
    wait: Duration,
) -> Result<(SocketAddr, Vec<u8>), &'static str> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut buf: Vec<u8> = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    loop {
        match parse(&buf) {
            Parsed::Absent => return Ok((peer, buf)),
            Parsed::Header { len, client } => {
                return Ok((client.unwrap_or(peer), buf[len..].to_vec()));
            }
            Parsed::Invalid(why) => return Err(why),
            Parsed::Incomplete => {}
        }
        if buf.len() > 16 + V2_MAX {
            return Err("PROXY header too long");
        }
        match tokio::time::timeout_at(deadline, s.read(&mut chunk)).await {
            Ok(Ok(0)) => return Err("connection closed before the PROXY header"),
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => return Err("read error"),
            Err(_) => return Err("no PROXY header in time"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(cmd: u8, fam: u8, addr: &[u8]) -> Vec<u8> {
        let mut b = V2_SIG.to_vec();
        b.push(0x20 | cmd);
        b.push(fam);
        b.extend_from_slice(&(addr.len() as u16).to_be_bytes());
        b.extend_from_slice(addr);
        b
    }

    #[test]
    fn v1_v2_and_none() {
        let h = b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\nGET / HTTP/1.1\r\n";
        assert_eq!(
            parse(h),
            Parsed::Header {
                len: 43,
                client: Some("203.0.113.7:51234".parse().unwrap())
            }
        );
        assert_eq!(
            parse(b"PROXY TCP6 2001:db8::7 2001:db8::1 4000 443\r\n"),
            Parsed::Header {
                len: 45,
                client: Some("[2001:db8::7]:4000".parse().unwrap())
            }
        );
        assert_eq!(
            parse(b"PROXY UNKNOWN\r\n"),
            Parsed::Header {
                len: 15,
                client: None
            }
        );
        assert_eq!(parse(b"PROXY TCP4 203.0"), Parsed::Incomplete);
        assert!(matches!(
            parse(b"PROXY TCP4 nope 10.0.0.1 1 2\r\n"),
            Parsed::Invalid(_)
        ));
        let mut a = vec![198, 51, 100, 9, 10, 0, 0, 1];
        a.extend_from_slice(&4321u16.to_be_bytes());
        a.extend_from_slice(&443u16.to_be_bytes());
        a.extend_from_slice(&[0x01, 0x00, 0x02, b'h', b'2']); // a TLV, skipped
        let mut h = v2(1, 0x11, &a);
        let len = h.len();
        h.extend_from_slice(b"\x16\x03\x01");
        assert_eq!(
            parse(&h),
            Parsed::Header {
                len,
                client: Some("198.51.100.9:4321".parse().unwrap())
            }
        );
        assert_eq!(parse(&h[..10]), Parsed::Incomplete);
        assert_eq!(
            parse(&v2(0, 0x00, &[])),
            Parsed::Header {
                len: 16,
                client: None
            }
        );
        assert_eq!(parse(b"GET / HTTP/1.1\r\n"), Parsed::Absent);
        assert_eq!(parse(b"\x16\x03\x01\x02\x00"), Parsed::Absent);
        assert_eq!(parse(b"PR"), Parsed::Incomplete);
        assert_eq!(parse(b"PRX"), Parsed::Absent);
    }

    #[tokio::test]
    async fn read_returns_the_client_and_the_rest() {
        let mut data: &[u8] = b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 80\r\nGET / HTTP/1.1\r\n\r\n";
        let peer: SocketAddr = "10.0.0.5:9999".parse().unwrap();
        let (client, rest) = read(&mut data, peer, Duration::from_secs(1)).await.unwrap();
        assert_eq!(client, "203.0.113.7:51234".parse().unwrap());
        assert_eq!(rest, b"GET / HTTP/1.1\r\n\r\n");
        let mut plain: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
        let (client, rest) = read(&mut plain, peer, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(client, peer);
        assert_eq!(rest, b"GET / HTTP/1.1\r\n\r\n");
    }
}
