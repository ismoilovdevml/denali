//! Client bans that spare the rest of an address: `bot.ban_scope = "ip_ua"` or `"ip_ja4"`.
//!
//! Behind carrier-grade NAT or an office proxy one IPv4 address carries thousands of people. An
//! automatic ban (trap path, scanner behaviour, rate limit) then cuts all of them off for one
//! script. With a narrower ban scope the automatic ban covers the address together with the
//! offender's user agent (`ip_ua`) or TLS fingerprint (`ip_ja4`, falling back to the user agent when
//! there is no JA4): the script stays out, the other clients behind the address do not notice.
//! A client that changes its user agent gets a fresh start, which is the price of not banning the
//! whole address; repeat offenders are banned again within seconds. An address that collects
//! [`ESCALATE_AFTER`] client bans within [`ESCALATE_WINDOW_MS`] (a script rotating its user agent)
//! is banned as a whole after all. These bans live in memory on this node (they are short; a restart
//! or another node starts clean). Console bans stay IP bans.

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// What an automatic ban covers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BanScope {
    /// The whole address (IPv6: its prefix).
    #[default]
    Ip,
    /// The address and the user agent.
    IpUa,
    /// The address and the JA4 fingerprint, else the user agent.
    IpJa4,
}

#[derive(Clone, Debug, Serialize)]
pub struct SoftBan {
    pub created_ms: u64,
    pub until_ms: u64,
    pub reason: String,
    /// What else besides the address is banned: `user agent "sqlmap/1.8"`, `JA4 t13d...`.
    pub client: String,
}

fn fp(kind: u8, v: &str) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    kind.hash(&mut h);
    v.hash(&mut h);
    h.finish()
}

/// The fingerprint a ban under `scope` uses: (hash, description). None for `Ip`.
pub fn fingerprint(scope: BanScope, ua: &str, ja4: Option<&str>) -> Option<(u64, String)> {
    let ua_fp = || {
        Some((
            fp(1, ua),
            format!("user agent {:?}", crate::core::truncate(ua, 80)),
        ))
    };
    match scope {
        BanScope::Ip => None,
        BanScope::IpUa => ua_fp(),
        BanScope::IpJa4 => match ja4.filter(|j| !j.is_empty()) {
            Some(j) => Some((fp(2, j), format!("JA4 {j}"))),
            None => ua_fp(),
        },
    }
}

#[derive(Default)]
pub struct SoftBans {
    map: DashMap<(IpAddr, u64), SoftBan>,
    len: AtomicUsize,
    /// Client bans per address in the current escalation window: (count, window start).
    per_addr: DashMap<IpAddr, (u32, u64)>,
    /// Last full sweep of expired entries (at most one per [`PURGE_EVERY_MS`]).
    purged_ms: std::sync::atomic::AtomicU64,
}

/// Entries kept at most; beyond it new bans are refused (the IP-wide limits still apply).
const MAX: usize = 100_000;
/// Client bans on one address within the window after which the whole address is banned.
pub const ESCALATE_AFTER: u32 = 10;
pub const ESCALATE_WINDOW_MS: u64 = 10 * 60 * 1000;
/// Expired entries are swept at most this often when the table is full.
const PURGE_EVERY_MS: u64 = 5_000;

impl SoftBans {
    /// Ban `key` (the client key: IPv4 address or IPv6 prefix) with fingerprint `fp`. Returns
    /// true when the address has collected [`ESCALATE_AFTER`] client bans within the window: the
    /// caller then bans the whole address.
    pub fn ban(&self, key: IpAddr, fp: (u64, String), secs: u64, reason: String, now: u64) -> bool {
        let escalate = {
            let mut e = self.per_addr.entry(key).or_insert((0, now));
            if now.saturating_sub(e.1) > ESCALATE_WINDOW_MS {
                *e = (0, now);
            }
            e.0 += 1;
            e.0 >= ESCALATE_AFTER
        };
        if escalate {
            self.per_addr.remove(&key);
            self.remove_ip(key);
            return true;
        }
        if self.len.load(Relaxed) >= MAX {
            let last = self.purged_ms.load(Relaxed);
            if now >= last + PURGE_EVERY_MS
                && self
                    .purged_ms
                    .compare_exchange(last, now, Relaxed, Relaxed)
                    .is_ok()
            {
                self.purge(now);
            }
            if self.len.load(Relaxed) >= MAX {
                return false;
            }
        }
        let until = if secs == 0 { 0 } else { now + secs * 1000 };
        let e = SoftBan {
            created_ms: now,
            until_ms: until,
            reason,
            client: fp.1,
        };
        if self.map.insert((key, fp.0), e).is_none() {
            self.len.fetch_add(1, Relaxed);
        }
        if self.per_addr.len() > MAX {
            self.per_addr
                .retain(|_, (_, start)| now.saturating_sub(*start) <= ESCALATE_WINDOW_MS);
        }
        false
    }

    /// The ban of this client (address + user agent or JA4), if any. A plain atomic load when
    /// there are no such bans.
    pub fn check(&self, key: IpAddr, ua: &str, ja4: Option<&str>, now: u64) -> Option<SoftBan> {
        if self.len.load(Relaxed) == 0 {
            return None;
        }
        let keys = [
            Some(fp(1, ua)),
            ja4.filter(|j| !j.is_empty()).map(|j| fp(2, j)),
        ];
        for k in keys.into_iter().flatten() {
            let hit = self.map.get(&(key, k)).map(|e| e.clone());
            if let Some(e) = hit {
                if e.until_ms != 0 && e.until_ms <= now {
                    if self.map.remove(&(key, k)).is_some() {
                        self.len.fetch_sub(1, Relaxed);
                    }
                    continue;
                }
                return Some(e);
            }
        }
        None
    }

    /// Remove the entries `drop` selects, counting exactly what was removed (concurrent inserts
    /// are not miscounted).
    fn remove_where(&self, drop: impl Fn(&(IpAddr, u64), &SoftBan) -> bool) -> usize {
        let removed = AtomicUsize::new(0);
        self.map.retain(|k, e| {
            let d = drop(k, e);
            if d {
                removed.fetch_add(1, Relaxed);
            }
            !d
        });
        let n = removed.into_inner();
        self.len.fetch_sub(n, Relaxed);
        n
    }

    /// Lift every client ban on `key`; how many.
    pub fn remove_ip(&self, key: IpAddr) -> usize {
        self.per_addr.remove(&key);
        self.remove_where(|k, _| k.0 == key)
    }

    fn purge(&self, now: u64) {
        self.remove_where(|_, e| e.until_ms != 0 && e.until_ms <= now);
    }

    /// Active client bans: (client key, ban), newest first.
    pub fn list(&self, now: u64) -> Vec<(IpAddr, SoftBan)> {
        self.purge(now);
        let mut v: Vec<(IpAddr, SoftBan)> = self
            .map
            .iter()
            .map(|e| (e.key().0, e.value().clone()))
            .collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1.created_ms));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_is_banned_not_the_address() {
        let b = SoftBans::default();
        let ip: IpAddr = "100.64.1.2".parse().unwrap();
        assert!(b.check(ip, "sqlmap/1.8", None, 0).is_none());
        let f = fingerprint(BanScope::IpUa, "sqlmap/1.8", None).unwrap();
        b.ban(ip, f, 60, "trap path".into(), 1_000);
        assert!(b.check(ip, "sqlmap/1.8", None, 2_000).is_some());
        // Everyone else behind the same address is untouched.
        assert!(b.check(ip, "Mozilla/5.0 (iPhone)", None, 2_000).is_none());
        assert!(
            b.check("100.64.1.3".parse().unwrap(), "sqlmap/1.8", None, 2_000)
                .is_none()
        );
        // Expires.
        assert!(b.check(ip, "sqlmap/1.8", None, 62_000).is_none());
        assert!(b.list(62_000).is_empty());
        // JA4 scope bans the fingerprint, whatever the user agent says.
        let f = fingerprint(
            BanScope::IpJa4,
            "curl/8",
            Some("t13d1516h2_8daaf6152771_e5627efa2ab1"),
        )
        .unwrap();
        assert!(f.1.starts_with("JA4 "));
        b.ban(ip, f, 0, "rate limit".into(), 1_000);
        assert!(
            b.check(
                ip,
                "Mozilla/5.0",
                Some("t13d1516h2_8daaf6152771_e5627efa2ab1"),
                99_000_000
            )
            .is_some()
        );
        assert!(
            b.check(
                ip,
                "Mozilla/5.0",
                Some("t13d1715h2_5b57614c22b0_3d5424432f57"),
                99_000_000
            )
            .is_none()
        );
        assert_eq!(b.remove_ip(ip), 1);
        assert!(fingerprint(BanScope::Ip, "x", None).is_none());
    }

    #[test]
    fn rotating_user_agents_escalate_to_the_address() {
        let b = SoftBans::default();
        let ip: IpAddr = "100.64.9.9".parse().unwrap();
        for i in 0..ESCALATE_AFTER - 1 {
            let f = fingerprint(BanScope::IpUa, &format!("bot/{i}"), None).unwrap();
            assert!(!b.ban(ip, f, 60, "trap".into(), 1_000 + u64::from(i)));
        }
        assert_eq!(b.list(2_000).len(), (ESCALATE_AFTER - 1) as usize);
        let f = fingerprint(BanScope::IpUa, "bot/last", None).unwrap();
        assert!(
            b.ban(ip, f, 60, "trap".into(), 2_000),
            "the tenth one bans the address"
        );
        assert!(b.list(2_000).is_empty(), "replaced by the address ban");
        assert_eq!(b.len.load(Relaxed), 0);
        // Another address is counted on its own, and the window resets.
        let other: IpAddr = "100.64.9.10".parse().unwrap();
        for i in 0..ESCALATE_AFTER - 1 {
            let f = fingerprint(BanScope::IpUa, &format!("x/{i}"), None).unwrap();
            assert!(!b.ban(other, f, 60, "trap".into(), 1_000));
        }
        let f = fingerprint(BanScope::IpUa, "x/late", None).unwrap();
        assert!(!b.ban(other, f, 60, "trap".into(), 1_000 + ESCALATE_WINDOW_MS + 1));
    }
}
