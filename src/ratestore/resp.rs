//! A small RESP2 client for Valkey / Redis: one connection, pipelined commands, `redis://` and
//! `rediss://` (TLS). Enough for the rate-limit counters; no pub/sub, no cluster redirects.

use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Largest bulk string accepted from the server.
const MAX_BULK: usize = 1 << 20;
/// Largest array accepted from the server.
const MAX_ARRAY: usize = 1 << 16;
const MAX_NESTING: usize = 8;

#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    Simple(String),
    Error(String),
    Int(i64),
    Bulk(Option<Vec<u8>>),
    Array(Option<Vec<Reply>>),
}

impl Reply {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Reply::Int(i) => Some(*i),
            Reply::Bulk(Some(b)) => std::str::from_utf8(b).ok()?.parse().ok(),
            _ => None,
        }
    }
}

/// Where and how to connect, from a `redis://[user:password@]host[:port][/db]` URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub db: u32,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Target {
    pub fn parse(url: &str) -> Result<Self, String> {
        let (tls, rest) = if let Some(r) = url.strip_prefix("rediss://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("redis://") {
            (false, r)
        } else if let Some(r) = url.strip_prefix("valkey://") {
            (false, r)
        } else if let Some(r) = url.strip_prefix("valkeys://") {
            (true, r)
        } else {
            return Err("url must start with redis://, rediss://, valkey:// or valkeys://".into());
        };
        let (auth, hostpart) = match rest.rsplit_once('@') {
            Some((a, h)) => (Some(a), h),
            None => (None, rest),
        };
        let (hostport, db) = match hostpart.split_once('/') {
            Some((h, d)) if !d.is_empty() => (
                h,
                d.parse::<u32>()
                    .map_err(|_| format!("database {d:?} is not a number"))?,
            ),
            Some((h, _)) => (h, 0),
            None => (hostpart, 0),
        };
        let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
            // [::1]:6379
            let (h, p) = r.split_once(']').ok_or("bad IPv6 host")?;
            (h.to_string(), p.strip_prefix(':').unwrap_or(""))
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p),
                None => (hostport.to_string(), ""),
            }
        };
        if host.is_empty() {
            return Err("no host".into());
        }
        let port = if port.is_empty() {
            6379
        } else {
            port.parse()
                .map_err(|_| format!("port {port:?} is not a number"))?
        };
        let dec = |s: &str| crate::net::path::percent_decode(s).into_owned();
        let (username, password) = match auth {
            None => (None, None),
            Some(a) => match a.split_once(':') {
                Some((u, p)) => ((!u.is_empty()).then(|| dec(u)), Some(dec(p))),
                None => (None, Some(dec(a))),
            },
        };
        Ok(Self {
            tls,
            host,
            port,
            db,
            username,
            password,
        })
    }

    /// `redis://host:port/db` without credentials, for logs and the console.
    pub fn display(&self) -> String {
        format!(
            "{}://{}:{}/{}",
            if self.tls { "rediss" } else { "redis" },
            self.host,
            self.port,
            self.db
        )
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub struct Conn {
    io: BufReader<Box<dyn Io>>,
}

/// Encode one command.
pub fn encode(args: &[&[u8]], out: &mut Vec<u8>) {
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
}

impl Conn {
    /// Connect, authenticate and select the database.
    pub async fn connect(
        t: &Target,
        tls: Option<Arc<rustls::ClientConfig>>,
    ) -> Result<Self, String> {
        let tcp = tokio::net::TcpStream::connect((t.host.as_str(), t.port))
            .await
            .map_err(|e| format!("connect {}:{}: {e}", t.host, t.port))?;
        let _ = tcp.set_nodelay(true);
        let io: Box<dyn Io> = if t.tls {
            let cfg = tls.ok_or("TLS is not configured")?;
            let name = rustls::pki_types::ServerName::try_from(t.host.clone())
                .map_err(|_| format!("bad TLS server name {:?}", t.host))?;
            let s = tokio_rustls::TlsConnector::from(cfg)
                .connect(name, tcp)
                .await
                .map_err(|e| format!("TLS handshake: {e}"))?;
            Box::new(s)
        } else {
            Box::new(tcp)
        };
        let mut c = Conn {
            io: BufReader::new(io),
        };
        if let Some(p) = &t.password {
            let r = match &t.username {
                Some(u) => c.call(&[b"AUTH", u.as_bytes(), p.as_bytes()]).await?,
                None => c.call(&[b"AUTH", p.as_bytes()]).await?,
            };
            if let Reply::Error(e) = r {
                return Err(format!("AUTH: {e}"));
            }
        }
        if t.db != 0 {
            let db = t.db.to_string();
            if let Reply::Error(e) = c.call(&[b"SELECT", db.as_bytes()]).await? {
                return Err(format!("SELECT {db}: {e}"));
            }
        }
        Ok(c)
    }

    /// Send one command and read its reply.
    pub async fn call(&mut self, args: &[&[u8]]) -> Result<Reply, String> {
        let mut buf = Vec::new();
        encode(args, &mut buf);
        self.send(&buf).await?;
        self.read().await
    }

    /// Write encoded commands (a pipeline).
    pub async fn send(&mut self, bytes: &[u8]) -> Result<(), String> {
        let w = self.io.get_mut();
        w.write_all(bytes)
            .await
            .map_err(|e| format!("write: {e}"))?;
        w.flush().await.map_err(|e| format!("write: {e}"))
    }

    /// Read one reply.
    pub async fn read(&mut self) -> Result<Reply, String> {
        read_reply(&mut self.io).await
    }
}

/// One reply from a buffered stream (iterative, so a hostile server cannot nest without limit).
pub async fn read_reply<R: AsyncRead + Unpin>(r: &mut BufReader<R>) -> Result<Reply, String> {
    // Stack of arrays being filled: (expected length, items so far).
    let mut stack: Vec<(usize, Vec<Reply>)> = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = r
            .read_until(b'\n', &mut line)
            .await
            .map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("connection closed".into());
        }
        if line.len() < 3 || !line.ends_with(b"\r\n") || line.len() > 64 * 1024 {
            return Err("malformed reply".into());
        }
        let body = std::str::from_utf8(&line[1..line.len() - 2])
            .map_err(|_| "malformed reply".to_string())?;
        let num = || {
            body.parse::<i64>()
                .map_err(|_| "malformed length".to_string())
        };
        let mut item = match line[0] {
            b'+' => Reply::Simple(body.to_string()),
            b'-' => Reply::Error(body.to_string()),
            b':' => Reply::Int(num()?),
            b'$' => {
                let len = num()?;
                if len < 0 {
                    Reply::Bulk(None)
                } else {
                    let len = len as usize;
                    if len > MAX_BULK {
                        return Err("bulk reply too large".into());
                    }
                    let mut b = vec![0u8; len + 2];
                    r.read_exact(&mut b)
                        .await
                        .map_err(|e| format!("read: {e}"))?;
                    b.truncate(len);
                    Reply::Bulk(Some(b))
                }
            }
            b'*' => {
                let len = num()?;
                if len < 0 {
                    Reply::Array(None)
                } else if len == 0 {
                    Reply::Array(Some(vec![]))
                } else {
                    let len = len as usize;
                    if len > MAX_ARRAY || stack.len() >= MAX_NESTING {
                        return Err("array reply too large".into());
                    }
                    stack.push((len, Vec::with_capacity(len)));
                    continue;
                }
            }
            _ => return Err("unknown reply type".into()),
        };
        // Attach to the open arrays, closing the full ones.
        loop {
            match stack.last_mut() {
                None => return Ok(item),
                Some((want, items)) => {
                    items.push(item);
                    if items.len() < *want {
                        break;
                    }
                    let (_, done) = stack.pop().unwrap_or_default();
                    item = Reply::Array(Some(done));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn parse(bytes: &[u8]) -> Result<Reply, String> {
        let mut r = BufReader::new(bytes);
        read_reply(&mut r).await
    }

    #[tokio::test]
    async fn replies_are_parsed() {
        assert_eq!(parse(b"+OK\r\n").await, Ok(Reply::Simple("OK".into())));
        assert_eq!(
            parse(b"-ERR nope\r\n").await,
            Ok(Reply::Error("ERR nope".into()))
        );
        assert_eq!(parse(b":42\r\n").await, Ok(Reply::Int(42)));
        assert_eq!(parse(b"$-1\r\n").await, Ok(Reply::Bulk(None)));
        assert_eq!(
            parse(b"$3\r\nabc\r\n").await,
            Ok(Reply::Bulk(Some(b"abc".to_vec())))
        );
        assert_eq!(
            parse(b"*2\r\n:7\r\n*2\r\n$1\r\n5\r\n$-1\r\n").await,
            Ok(Reply::Array(Some(vec![
                Reply::Int(7),
                Reply::Array(Some(vec![
                    Reply::Bulk(Some(b"5".to_vec())),
                    Reply::Bulk(None)
                ]))
            ])))
        );
        assert_eq!(parse(b"*0\r\n").await, Ok(Reply::Array(Some(vec![]))));
        assert!(parse(b"$99999999\r\n").await.is_err());
        assert!(
            parse(b"*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n:1\r\n")
                .await
                .is_err()
        );
        assert!(parse(b"?\r\n").await.is_err());
        assert!(parse(b"").await.is_err());
        assert_eq!(Reply::Bulk(Some(b"12".to_vec())).as_i64(), Some(12));
        let mut out = Vec::new();
        encode(&[b"GET", b"k"], &mut out);
        assert_eq!(out, b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n");
    }

    #[test]
    fn urls() {
        let t = Target::parse("redis://default:p%40ss@10.0.0.5:6380/2").unwrap();
        assert_eq!(
            t,
            Target {
                tls: false,
                host: "10.0.0.5".into(),
                port: 6380,
                db: 2,
                username: Some("default".into()),
                password: Some("p@ss".into()),
            }
        );
        assert_eq!(t.display(), "redis://10.0.0.5:6380/2");
        let t = Target::parse("rediss://:secret@cache.internal").unwrap();
        assert!(t.tls && t.port == 6379 && t.username.is_none());
        assert_eq!(t.password.as_deref(), Some("secret"));
        let t = Target::parse("valkey://[::1]:7000").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("::1", 7000));
        assert!(Target::parse("http://x").is_err());
        assert!(Target::parse("redis://h:notaport").is_err());
        assert!(Target::parse("redis://h/x").is_err());
    }
}
