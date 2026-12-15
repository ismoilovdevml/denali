//! The replicated key/value state: one last-writer-wins register per key.
//!
//! Keys are split into `BUCKETS` buckets by a hash of the key. Each bucket keeps a running digest
//! (XOR of a 128-bit hash of every `(key, stamp)` pair), updated in O(1) on every write, so
//! anti-entropy compares 64 short strings and then transfers only the buckets that differ.
//! A deleted key stays as a tombstone (`value = null`) until it is older than the tombstone TTL.

use super::hlc::Hlc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const BUCKETS: usize = 64;

/// One replicated write. `value = null` deletes the key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub key: String,
    pub value: Value,
    pub hlc: Hlc,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub value: Value,
    pub hlc: Hlc,
}

pub struct Store {
    buckets: Vec<BTreeMap<String, Entry>>,
    digests: [u128; BUCKETS],
    len: usize,
    tombstones: usize,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            buckets: vec![BTreeMap::new(); BUCKETS],
            digests: [0; BUCKETS],
            len: 0,
            tombstones: 0,
        }
    }
}

pub fn bucket_of(key: &str) -> usize {
    Sha256::digest(key.as_bytes())[0] as usize % BUCKETS
}

fn entry_hash(key: &str, hlc: &Hlc) -> u128 {
    let mut h = Sha256::new();
    h.update(key.as_bytes());
    h.update([0]);
    h.update(hlc.wall.to_be_bytes());
    h.update(hlc.logical.to_be_bytes());
    h.update(hlc.node.as_bytes());
    let d = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    u128::from_be_bytes(b)
}

impl Store {
    pub fn get(&self, key: &str) -> Option<&Entry> {
        self.buckets[bucket_of(key)].get(key)
    }

    /// Last writer wins. Returns true when the change replaced what we had.
    pub fn merge(&mut self, c: Change) -> bool {
        let b = bucket_of(&c.key);
        let map = &mut self.buckets[b];
        if let Some(old) = map.get(&c.key) {
            if old.hlc >= c.hlc {
                return false;
            }
            self.digests[b] ^= entry_hash(&c.key, &old.hlc);
            if old.value.is_null() {
                self.tombstones -= 1;
            }
        } else {
            self.len += 1;
        }
        self.digests[b] ^= entry_hash(&c.key, &c.hlc);
        if c.value.is_null() {
            self.tombstones += 1;
        }
        map.insert(
            c.key,
            Entry {
                value: c.value,
                hlc: c.hlc,
            },
        );
        true
    }

    fn remove(&mut self, key: &str) {
        let b = bucket_of(key);
        if let Some(old) = self.buckets[b].remove(key) {
            self.digests[b] ^= entry_hash(key, &old.hlc);
            self.len -= 1;
            if old.value.is_null() {
                self.tombstones -= 1;
            }
        }
    }

    pub fn digest(&self) -> Vec<String> {
        self.digests.iter().map(|d| format!("{d:032x}")).collect()
    }

    pub fn bucket_changes(&self, b: usize) -> Vec<Change> {
        self.buckets
            .get(b)
            .into_iter()
            .flatten()
            .map(|(k, e)| Change {
                key: k.clone(),
                value: e.value.clone(),
                hlc: e.hlc.clone(),
            })
            .collect()
    }

    pub fn all_changes(&self) -> Vec<Change> {
        (0..BUCKETS).flat_map(|b| self.bucket_changes(b)).collect()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Entry)> {
        self.buckets.iter().flatten()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn tombstones(&self) -> usize {
        self.tombstones
    }

    pub fn max_wall(&self) -> u64 {
        self.iter().map(|(_, e)| e.hlc.wall).max().unwrap_or(0)
    }

    /// Drop tombstones older than `ttl_ms`, and bans and login-attack blocks that expired more
    /// than `ban_grace_ms` ago.
    /// Returns how many keys were removed.
    pub fn gc(&mut self, now_ms: u64, ttl_ms: u64, ban_grace_ms: u64) -> usize {
        let dead: Vec<String> = self
            .iter()
            .filter(|(k, e)| {
                if e.value.is_null() {
                    return e.hlc.wall.saturating_add(ttl_ms) < now_ms;
                }
                if k.starts_with(super::keys::BAN) || k.starts_with(super::keys::ATO) {
                    let until = e.value.get("until_ms").and_then(Value::as_u64).unwrap_or(0);
                    return until != 0 && until.saturating_add(ban_grace_ms) < now_ms;
                }
                false
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in &dead {
            self.remove(k);
        }
        dead.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ch(k: &str, v: Value, wall: u64, node: &str) -> Change {
        Change {
            key: k.into(),
            value: v,
            hlc: Hlc::new(wall, 0, node),
        }
    }

    #[test]
    fn last_writer_wins_in_any_order() {
        let writes = [
            ch("ov/mode", json!("monitor"), 10, "a"),
            ch("ov/mode", json!("block"), 12, "b"),
            ch("ov/mode", Value::Null, 11, "c"),
            ch("ban/1.2.3.4", json!({"until_ms": 0}), 5, "a"),
        ];
        let mut a = Store::default();
        let mut b = Store::default();
        for w in &writes {
            a.merge(w.clone());
        }
        for w in writes.iter().rev() {
            b.merge(w.clone());
        }
        assert_eq!(a.get("ov/mode").unwrap().value, json!("block"));
        assert_eq!(a.digest(), b.digest());
        assert_eq!(a.all_changes(), b.all_changes());
        assert!(!a.merge(writes[1].clone()), "same write twice is a no-op");
    }

    #[test]
    fn digest_tracks_content_and_gc() {
        let mut s = Store::default();
        let empty = s.digest();
        s.merge(ch("ban/10.0.0.1", Value::Null, 1_000, "a"));
        s.merge(ch("ban/10.0.0.2", json!({"until_ms": 2_000}), 1_000, "a"));
        s.merge(ch("ov/mode", json!("block"), 1_000, "a"));
        assert_ne!(s.digest(), empty);
        assert_eq!((s.len(), s.tombstones()), (3, 1));
        assert_eq!(s.gc(10_000, 5_000, 1_000), 2);
        assert_eq!((s.len(), s.tombstones()), (1, 0));
        let mut only = Store::default();
        only.merge(ch("ov/mode", json!("block"), 1_000, "a"));
        assert_eq!(s.digest(), only.digest());
    }
}
