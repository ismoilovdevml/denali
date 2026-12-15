//! Connection admission: a global cap (semaphore) and a per-client-IP cap (bounded map),
//! checked right after `accept()` so an over-limit connection costs one syscall to close.

use dashmap::DashMap;
use serde::Serialize;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Why a connection was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Global,
    PerIp,
}

pub struct ConnLimiter {
    global: Arc<Semaphore>,
    max_global: usize,
    /// Open connections per client key. An entry exists only while the count is > 0, so the map
    /// never holds more than `max_global` entries.
    per_ip: DashMap<IpAddr, u32>,
    max_per_ip: u32,
    refused_global: AtomicU64,
    refused_per_ip: AtomicU64,
    accepted: AtomicU64,
}

#[derive(Serialize)]
pub struct ConnStats {
    pub open: usize,
    pub max: usize,
    pub max_per_ip: u32,
    pub tracked_ips: usize,
    pub accepted: u64,
    pub refused_global: u64,
    pub refused_per_ip: u64,
}

/// Held for the life of a connection; frees both slots on drop.
pub struct ConnGuard {
    _permit: OwnedSemaphorePermit,
    key: Option<IpAddr>,
    lim: Arc<ConnLimiter>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Some(k) = self.key {
            self.lim.per_ip.remove_if_mut(&k, |_, n| {
                *n = n.saturating_sub(1);
                *n == 0
            });
        }
    }
}

/// IPv6 clients are keyed by /64: one subscriber usually owns the whole prefix.
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

impl ConnLimiter {
    /// `max_global` 0 = unlimited (capped at the semaphore maximum); `max_per_ip` 0 = no per-IP cap.
    pub fn new(max_global: usize, max_per_ip: u32) -> Arc<Self> {
        let max_global = if max_global == 0 {
            Semaphore::MAX_PERMITS
        } else {
            max_global.min(Semaphore::MAX_PERMITS)
        };
        Arc::new(Self {
            global: Arc::new(Semaphore::new(max_global)),
            max_global,
            per_ip: DashMap::new(),
            max_per_ip,
            refused_global: AtomicU64::new(0),
            refused_per_ip: AtomicU64::new(0),
            accepted: AtomicU64::new(0),
        })
    }

    /// Admit a connection from `ip`. `exempt_ip` skips the per-IP cap (trusted proxies carry
    /// many clients on one address).
    pub fn try_acquire(
        self: &Arc<Self>,
        ip: IpAddr,
        exempt_ip: bool,
    ) -> Result<ConnGuard, Refused> {
        let Ok(permit) = self.global.clone().try_acquire_owned() else {
            self.refused_global.fetch_add(1, Relaxed);
            return Err(Refused::Global);
        };
        let mut key = None;
        if self.max_per_ip > 0 && !exempt_ip {
            let k = client_key(ip);
            let mut e = self.per_ip.entry(k).or_insert(0);
            if *e >= self.max_per_ip {
                drop(e);
                self.refused_per_ip.fetch_add(1, Relaxed);
                return Err(Refused::PerIp);
            }
            *e += 1;
            key = Some(k);
        }
        self.accepted.fetch_add(1, Relaxed);
        Ok(ConnGuard {
            _permit: permit,
            key,
            lim: self.clone(),
        })
    }

    pub fn open(&self) -> usize {
        self.max_global - self.global.available_permits()
    }

    pub fn stats(&self) -> ConnStats {
        ConnStats {
            open: self.open(),
            max: self.max_global,
            max_per_ip: self.max_per_ip,
            tracked_ips: self.per_ip.len(),
            accepted: self.accepted.load(Relaxed),
            refused_global: self.refused_global.load(Relaxed),
            refused_per_ip: self.refused_per_ip.load(Relaxed),
        }
    }
}

/// TCP_NODELAY plus kernel keepalive probes, so dead peers do not pin a connection slot.
pub fn tune_socket(stream: &tokio::net::TcpStream, keepalive: Option<Duration>) {
    let _ = stream.set_nodelay(true);
    if let Some(idle) = keepalive {
        let ka = socket2::TcpKeepalive::new()
            .with_time(idle)
            .with_interval(Duration::from_secs(15));
        let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&ka);
    }
}

/// Bind a TCP listener with `backlog`; with `reuse_port` several listeners can share the address
/// (SO_REUSEPORT, Linux and BSD) and the kernel balances new connections between them.
pub fn bind_listener(
    addr: &str,
    backlog: u32,
    reuse_port: bool,
) -> anyhow::Result<tokio::net::TcpListener> {
    use std::net::ToSocketAddrs;
    let sa = addr
        .to_socket_addrs()
        .map_err(|e| anyhow::anyhow!("{addr}: {e}"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("{addr}: no address"))?;
    let domain = if sa.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let s = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        s.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    s.set_nonblocking(true)?;
    s.bind(&sa.into())?;
    s.listen(backlog.clamp(128, 65_535) as i32)?;
    Ok(tokio::net::TcpListener::from_std(s.into())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_and_release() {
        let l = ConnLimiter::new(3, 2);
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let g1 = l.try_acquire(a, false).unwrap();
        let _g2 = l.try_acquire(a, false).unwrap();
        assert_eq!(l.try_acquire(a, false).err(), Some(Refused::PerIp));
        let _g3 = l.try_acquire(b, false).unwrap();
        assert_eq!(l.try_acquire(b, false).err(), Some(Refused::Global));
        drop(g1);
        assert_eq!(l.open(), 2);
        let _g4 = l.try_acquire(a, false).unwrap();
        assert_eq!(l.stats().tracked_ips, 2);
    }

    #[test]
    fn map_entries_are_removed_at_zero() {
        let l = ConnLimiter::new(10, 5);
        let g = l.try_acquire("10.0.0.9".parse().unwrap(), false).unwrap();
        assert_eq!(l.per_ip.len(), 1);
        drop(g);
        assert_eq!(l.per_ip.len(), 0);
    }

    #[test]
    fn exempt_and_v6_prefix() {
        let l = ConnLimiter::new(10, 1);
        let p: IpAddr = "10.0.0.1".parse().unwrap();
        let _a = l.try_acquire(p, true).unwrap();
        let _b = l.try_acquire(p, true).unwrap();
        let _c = l
            .try_acquire("2001:db8::1".parse().unwrap(), false)
            .unwrap();
        assert_eq!(
            l.try_acquire("2001:db8::ffff".parse().unwrap(), false)
                .err(),
            Some(Refused::PerIp),
            "same /64"
        );
    }
}
