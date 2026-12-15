//! WebSocket message inspection (`[websocket]`).
//!
//! After the upgrade, client-to-server frames (RFC 6455) are parsed as they pass. Each frame is
//! held until it is complete; the frame that completes a text message is held until the message
//! has been through the detection engine, so a message the WAF refuses never reaches the
//! application whole. In block mode the connection is then cut; in monitor mode the message
//! passes. Every message with findings is an audit event (method `WS`, the upgrade request's
//! path, host, client and geography).
//!
//! Messages over `max_message_bytes` and binary messages pass uninspected (counted). Compressed
//! messages cannot be read on the fly, so the client's `permessage-deflate` offer is removed from
//! the upgrade request when inspection is on: the server then sends and expects plain frames.
//! Server-to-client traffic is copied unchanged.

use crate::core::{Action, Event, ReqView, new_event_id, now_ms};
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// `[websocket]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct WsConfig {
    /// Inspect client messages on upgraded connections.
    pub inspect: bool,
    /// Text messages up to this size are inspected; larger ones pass uninspected.
    pub max_message_bytes: usize,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            inspect: true,
            max_message_bytes: 64 * 1024,
        }
    }
}

/// Counters since start.
#[derive(Default)]
pub struct WsStats {
    pub messages: AtomicU64,
    pub inspected: AtomicU64,
    pub uninspected: AtomicU64,
    pub flagged: AtomicU64,
    pub closed: AtomicU64,
    /// Data that was not valid client frames.
    pub invalid: AtomicU64,
}

pub static STATS: std::sync::LazyLock<WsStats> = std::sync::LazyLock::new(WsStats::default);

pub fn stats_json() -> serde_json::Value {
    let g = |a: &AtomicU64| a.load(Relaxed);
    serde_json::json!({
        "messages": g(&STATS.messages),
        "inspected": g(&STATS.inspected),
        "uninspected": g(&STATS.uninspected),
        "flagged": g(&STATS.flagged),
        "closed": g(&STATS.closed),
        "invalid": g(&STATS.invalid),
    })
}

/// What one upgraded connection needs to inspect and report.
pub struct WsInspect {
    pub state: Arc<AppState>,
    /// The upgrade request's audit event: client, host, path, geography.
    pub template: Event,
    /// Cut the connection on an attack (false in monitor mode).
    pub block: bool,
    pub max_message: usize,
}

/// Relay an upgraded connection, inspecting the client's messages.
pub async fn relay<C, U>(client: C, upstream: U, ins: WsInspect)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let down = tokio::io::copy(&mut ur, &mut cw);
    let up = inspect_copy(&mut cr, &mut uw, &ins);
    tokio::pin!(down);
    tokio::pin!(up);
    tokio::select! {
        r = &mut up => {
            if r == Outcome::Blocked {
                STATS.closed.fetch_add(1, Relaxed);
                return;
            }
            // The client is done sending; let the server finish its side (close handshake).
            let _ = (&mut down).await;
        }
        _ = &mut down => {}
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Ended,
    Blocked,
}

/// A frame header: (header length, payload length, opcode, fin, mask key).
type FrameHeader = (usize, u64, u8, bool, Option<[u8; 4]>);

fn header(b: &[u8]) -> Option<FrameHeader> {
    if b.len() < 2 {
        return None;
    }
    let fin = b[0] & 0x80 != 0;
    let op = b[0] & 0x0f;
    let masked = b[1] & 0x80 != 0;
    let (mut n, len) = match b[1] & 0x7f {
        126 => {
            if b.len() < 4 {
                return None;
            }
            (4, u16::from_be_bytes([b[2], b[3]]) as u64)
        }
        127 => {
            if b.len() < 10 {
                return None;
            }
            (10, u64::from_be_bytes(b[2..10].try_into().ok()?))
        }
        l => (2, l as u64),
    };
    let mask = if masked {
        if b.len() < n + 4 {
            return None;
        }
        let m = [b[n], b[n + 1], b[n + 2], b[n + 3]];
        n += 4;
        Some(m)
    } else {
        None
    };
    Some((n, len, op, fin, mask))
}

fn unmask(payload: &[u8], mask: Option<[u8; 4]>, offset: usize) -> Vec<u8> {
    match mask {
        Some(m) => payload
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ m[(offset + i) % 4])
            .collect(),
        None => payload.to_vec(),
    }
}

async fn inspect_copy<R, W>(r: &mut R, w: &mut W, ins: &WsInspect) -> Outcome
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut chunk = vec![0u8; 16 * 1024];
    // The message being assembled: text, its bytes, and whether it is still inspectable.
    let mut msg: Vec<u8> = Vec::new();
    let mut msg_text = false;
    let mut msg_ok = true;
    // Bytes of an oversized frame still to pass through untouched.
    let mut passthrough: u64 = 0;
    loop {
        // Forward everything that is complete (or passing through).
        loop {
            if passthrough > 0 {
                let n = (passthrough as usize).min(buf.len());
                if n == 0 {
                    break;
                }
                if w.write_all(&buf[..n]).await.is_err() {
                    return Outcome::Ended;
                }
                buf.drain(..n);
                passthrough -= n as u64;
                continue;
            }
            let Some((hl, len, op, fin, mask)) = header(&buf) else {
                break;
            };
            // Reserved bits without a negotiated extension, an unknown opcode or an unmasked
            // client frame: not WebSocket. Cut in block mode; in monitor mode stop parsing.
            if buf[0] & 0x70 != 0 || !matches!(op, 0..=2 | 8..=10) || mask.is_none() {
                STATS.invalid.fetch_add(1, Relaxed);
                if ins.block {
                    return Outcome::Blocked;
                }
                passthrough = u64::MAX;
                continue;
            }
            let control = op >= 8;
            if !control && (len as usize > ins.max_message || len > (1 << 30)) {
                // Too large to hold: the rest of this message passes uninspected.
                if msg_ok {
                    STATS.uninspected.fetch_add(1, Relaxed);
                }
                msg_ok = false;
                msg.clear();
                passthrough = hl as u64 + len;
                if fin {
                    STATS.messages.fetch_add(1, Relaxed);
                    msg_ok = true;
                }
                continue;
            }
            let total = hl + len as usize;
            if buf.len() < total {
                break;
            }
            if !control {
                if op != 0 {
                    msg.clear();
                    msg_text = op == 1;
                    msg_ok = true;
                }
                if msg_ok && msg_text {
                    let start = msg.len();
                    if start + len as usize > ins.max_message {
                        STATS.uninspected.fetch_add(1, Relaxed);
                        msg_ok = false;
                        msg.clear();
                    } else {
                        msg.extend(unmask(&buf[hl..total], mask, 0));
                    }
                }
                if fin {
                    STATS.messages.fetch_add(1, Relaxed);
                    if !msg_text {
                        STATS.uninspected.fetch_add(1, Relaxed);
                    } else if msg_ok {
                        STATS.inspected.fetch_add(1, Relaxed);
                        if inspect(ins, &msg) {
                            return Outcome::Blocked;
                        }
                    }
                    msg.clear();
                }
            }
            if w.write_all(&buf[..total]).await.is_err() {
                return Outcome::Ended;
            }
            buf.drain(..total);
        }
        match r.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                let _ = w.write_all(&buf).await;
                let _ = w.shutdown().await;
                return Outcome::Ended;
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Run one text message through the engine; record it when anything was found. True = cut the
/// connection.
fn inspect(ins: &WsInspect, msg: &[u8]) -> bool {
    let t0 = std::time::Instant::now();
    let st = &ins.state;
    let cfg = st.cfg.load();
    let t = &ins.template;
    let trimmed = msg.trim_ascii_start();
    let ct = if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
        "application/json"
    } else {
        "text/plain"
    };
    let mut headers = http::HeaderMap::new();
    if let Ok(v) = http::HeaderValue::from_str(&t.host) {
        headers.insert(http::header::HOST, v);
    }
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(ct),
    );
    let method = http::Method::POST;
    let uri: http::Uri = t
        .path
        .parse()
        .unwrap_or_else(|_| http::Uri::from_static("/"));
    let view = ReqView {
        client_ip: t.client_ip,
        method: &method,
        uri: &uri,
        path: &t.path,
        query: "",
        headers: &headers,
        body: msg,
        body_truncated: false,
        tls: None,
    };
    let findings: Vec<_> = st
        .detect
        .load()
        .inspect(&view)
        .into_iter()
        .map(|mut f| {
            f.message = format!("WebSocket message: {}", f.message);
            f
        })
        .collect();
    if findings.is_empty() {
        return false;
    }
    let (action, score) = crate::proxy::decide(&findings, false, None, &cfg.waf);
    let attack = matches!(action, Action::Block | Action::Challenge);
    STATS.flagged.fetch_add(1, Relaxed);
    let mut ev = t.clone();
    ev.id = new_event_id();
    ev.ts_ms = now_ms();
    ev.method = "WS".into();
    ev.query = String::new();
    ev.findings = findings;
    ev.score = score;
    ev.status = if attack && ins.block { 1008 } else { 101 };
    ev.monitored = attack && !ins.block;
    ev.action = if attack && ins.block {
        Action::Block
    } else {
        Action::Log
    };
    ev.waf_us = t0.elapsed().as_micros() as u64;
    ev.upstream_ms = None;
    ev.bytes_in = msg.len() as u64;
    st.audit.record(ev);
    attack && ins.block
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A masked client frame.
    pub(crate) fn frame(op: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![if fin { 0x80 } else { 0 } | op];
        let n = payload.len();
        if n < 126 {
            f.push(0x80 | n as u8);
        } else if n < 65536 {
            f.push(0x80 | 126);
            f.extend((n as u16).to_be_bytes());
        } else {
            f.push(0x80 | 127);
            f.extend((n as u64).to_be_bytes());
        }
        let m = [0x37, 0xfa, 0x21, 0x3d];
        f.extend(m);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ m[i % 4]));
        f
    }

    #[test]
    fn frame_headers() {
        let f = frame(1, true, b"hello");
        let (hl, len, op, fin, mask) = header(&f).unwrap();
        assert_eq!((hl, len, op, fin), (6, 5, 1, true));
        assert_eq!(unmask(&f[hl..], mask, 0), b"hello");
        let big = frame(2, false, &vec![7u8; 70_000]);
        let (hl, len, op, fin, _) = header(&big).unwrap();
        assert_eq!((hl, len, op, fin), (14, 70_000, 2, false));
        assert!(header(&big[..5]).is_none());
        assert!(header(&[0x81]).is_none());
    }
}
