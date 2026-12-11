//! On-disk layout of the event index (redb) and the write side: insert, retention, size cap.
//!
//! Tables:
//! - `events`: (ts_ms, seq) -> the event as JSON. `seq` is a per-index counter, so keys are unique
//!   and ordered by time.
//! - `idx`: (field, value, ts_ms, seq) -> (). One entry per indexed value of an event (its IP, host,
//!   each rule id, ...). A range over (field, value, since..until) yields that value's events in
//!   time order.
//! - `ids`: event id -> (ts_ms, seq). Lookups by id, and de-duplication when the same event arrives
//!   twice (live and from the audit-log backfill).
//! - `meta`: counters (`seq`, `bytes`, `backfilled`).

use crate::core::Event;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use std::net::IpAddr;

pub(super) const EVENTS: TableDefinition<(u64, u64), &[u8]> = TableDefinition::new("events");
pub(super) const IDX: TableDefinition<(u8, &str, u64, u64), ()> = TableDefinition::new("idx");
pub(super) const IDS: TableDefinition<&str, (u64, u64)> = TableDefinition::new("ids");
pub(super) const META: TableDefinition<&str, u64> = TableDefinition::new("meta");

/// Indexed fields. The numbers are stored on disk: never renumber, only append.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Field {
    Ip = 1,
    Host = 2,
    Rule = 3,
    Country = 4,
    Asn = 5,
    Ja4 = 6,
    Action = 7,
    Category = 8,
    Status = 9,
    Method = 10,
}

/// Bytes counted per index entry on top of its value: key overhead in the B-tree.
const ENTRY_OVERHEAD: u64 = 40;

/// Host without port or trailing dot, lowercase: the value the host index stores.
pub(super) fn bare_host(h: &str) -> String {
    let h = h.trim().trim_end_matches('.');
    let h = if let Some(rest) = h.strip_prefix('[') {
        rest.split_once(']').map_or(rest, |(a, _)| a)
    } else if h.matches(':').count() == 1 {
        h.split_once(':').map_or(h, |(a, _)| a)
    } else {
        h
    };
    h.to_ascii_lowercase()
}

/// Canonical text of an IP as the IP index stores it (the event's own `client_ip.to_string()`).
pub(super) fn ip_key(ip: &IpAddr) -> String {
    ip.to_string()
}

/// Every (field, value) an event is indexed under.
pub(super) fn index_values(ev: &Event) -> Vec<(Field, String)> {
    let mut v = Vec::with_capacity(10 + ev.findings.len() * 2);
    v.push((Field::Ip, ip_key(&ev.client_ip)));
    v.push((Field::Host, bare_host(&ev.host)));
    v.push((Field::Action, ev.action.as_str().to_string()));
    if ev.monitored {
        v.push((Field::Action, "monitored".to_string()));
    }
    v.push((Field::Status, ev.status.to_string()));
    v.push((Field::Method, ev.method.to_ascii_uppercase()));
    if let Some(c) = &ev.country {
        v.push((Field::Country, c.to_ascii_uppercase()));
    }
    if let Some(a) = ev.asn {
        v.push((Field::Asn, a.to_string()));
    }
    if let Some(j) = &ev.ja4 {
        v.push((Field::Ja4, j.to_ascii_lowercase()));
    }
    for f in &ev.findings {
        let r = (Field::Rule, f.rule_id.to_ascii_lowercase());
        if !v.contains(&r) {
            v.push(r);
        }
        let c = (Field::Category, f.category.as_str().to_string());
        if !v.contains(&c) {
            v.push(c);
        }
    }
    v
}

/// Logical size of one stored event (JSON plus its index entries), for the size cap.
pub(super) fn logical_bytes(json_len: usize, ev: &Event) -> u64 {
    let idx: u64 = index_values(ev)
        .iter()
        .map(|(_, s)| s.len() as u64 + ENTRY_OVERHEAD)
        .sum();
    json_len as u64 + idx + ev.id.len() as u64 + ENTRY_OVERHEAD
}

fn meta_get(db: &Database, k: &str) -> Result<u64, redb::Error> {
    let r = db.begin_read()?;
    let t = match r.open_table(META) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    Ok(t.get(k)?.map(|g| g.value()).unwrap_or(0))
}

/// Create the tables if missing.
pub(super) fn init(db: &Database) -> Result<(), redb::Error> {
    let w = db.begin_write()?;
    {
        w.open_table(EVENTS)?;
        w.open_table(IDX)?;
        w.open_table(IDS)?;
        w.open_table(META)?;
    }
    w.commit()?;
    Ok(())
}

pub(super) fn meta(db: &Database, k: &str) -> u64 {
    meta_get(db, k).unwrap_or(0)
}

/// Insert a batch in one transaction. Events already present (same id) are skipped.
/// Returns (inserted, skipped as duplicates).
pub(super) fn insert_batch(db: &Database, evs: &[&Event]) -> Result<(u64, u64), redb::Error> {
    let w = db.begin_write()?;
    let mut added = 0u64;
    let mut dup = 0u64;
    {
        let mut events = w.open_table(EVENTS)?;
        let mut idx = w.open_table(IDX)?;
        let mut ids = w.open_table(IDS)?;
        let mut meta = w.open_table(META)?;
        let mut seq = meta.get("seq")?.map(|g| g.value()).unwrap_or(0);
        let mut bytes = meta.get("bytes")?.map(|g| g.value()).unwrap_or(0);
        for ev in evs {
            let id = ev.id.to_ascii_lowercase();
            if ids.get(id.as_str())?.is_some() {
                dup += 1;
                continue;
            }
            let json = match serde_json::to_vec(ev) {
                Ok(j) => j,
                Err(_) => continue,
            };
            seq += 1;
            let key = (ev.ts_ms, seq);
            events.insert(key, json.as_slice())?;
            ids.insert(id.as_str(), key)?;
            for (f, v) in index_values(ev) {
                idx.insert((f as u8, v.as_str(), ev.ts_ms, seq), ())?;
            }
            bytes += logical_bytes(json.len(), ev);
            added += 1;
        }
        meta.insert("seq", seq)?;
        meta.insert("bytes", bytes)?;
    }
    w.commit()?;
    Ok((added, dup))
}

/// Delete up to `max` of the oldest events, but only those older than `before_ms` (None = any
/// age, for the size cap). Returns how many were deleted.
pub(super) fn delete_oldest(
    db: &Database,
    before_ms: Option<u64>,
    max: usize,
) -> Result<u64, redb::Error> {
    let w = db.begin_write()?;
    let mut n = 0u64;
    {
        let mut events = w.open_table(EVENTS)?;
        let mut idx = w.open_table(IDX)?;
        let mut ids = w.open_table(IDS)?;
        let mut meta = w.open_table(META)?;
        let mut victims: Vec<((u64, u64), Vec<u8>)> = Vec::new();
        for e in events.range::<(u64, u64)>(..)? {
            let (k, v) = e?;
            let key = k.value();
            if before_ms.is_some_and(|b| key.0 >= b) || victims.len() >= max {
                break;
            }
            victims.push((key, v.value().to_vec()));
        }
        let mut bytes = meta.get("bytes")?.map(|g| g.value()).unwrap_or(0);
        for (key, json) in &victims {
            events.remove(*key)?;
            if let Ok(ev) = serde_json::from_slice::<Event>(json) {
                for (f, v) in index_values(&ev) {
                    idx.remove((f as u8, v.as_str(), key.0, key.1))?;
                }
                ids.remove(ev.id.to_ascii_lowercase().as_str())?;
                bytes = bytes.saturating_sub(logical_bytes(json.len(), &ev));
            }
            n += 1;
        }
        meta.insert("bytes", bytes)?;
    }
    w.commit()?;
    Ok(n)
}

pub(super) fn set_meta(db: &Database, k: &str, v: u64) -> Result<(), redb::Error> {
    let w = db.begin_write()?;
    w.open_table(META)?.insert(k, v)?;
    w.commit()?;
    Ok(())
}

/// (event count, oldest ts, newest ts).
pub(super) fn span(db: &Database) -> Result<(u64, Option<u64>, Option<u64>), redb::Error> {
    use redb::ReadableTableMetadata;
    let r = db.begin_read()?;
    let t = r.open_table(EVENTS)?;
    let n = t.len()?;
    let first = t.first()?.map(|(k, _)| k.value().0);
    let last = t.last()?.map(|(k, _)| k.value().0);
    Ok((n, first, last))
}
