//! Read side of the event index: pick the most selective indexed condition, walk its entries
//! newest first, and check every candidate with [`EventFilter::matches`] so results are exactly
//! what the memory and audit-log sources return for the same filter.
//!
//! An index condition only narrows the candidates (a superset of the matches); the full filter,
//! exclusions included, always decides. When the filter is a single condition the index answers
//! exactly, totals are counted from index keys without reading the events.

use super::store::{EVENTS, Field, IDS, IDX, bare_host};
use crate::audit::EventFilter;
use crate::core::Event;
use redb::{Database, ReadableDatabase};
use std::sync::Arc;
use std::time::Instant;

/// How a filter value maps onto index entries.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Pat {
    Exact(String),
    Prefix(String),
}

/// One indexed condition: the field and the values any of which matches.
#[derive(Clone, Debug)]
struct Cond {
    field: Field,
    pats: Vec<Pat>,
    /// The index alone decides this condition (no extra rule in `EventFilter::matches`).
    exact: bool,
}

fn items(s: &str) -> impl Iterator<Item = &str> {
    s.split(',').map(str::trim).filter(|x| !x.is_empty())
}

fn set(o: &Option<String>) -> Option<&str> {
    o.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// Case-folded list of exact values or `prefix*`s.
fn list(s: &str, fold: fn(&str) -> String) -> Vec<Pat> {
    items(s)
        .map(|w| match w.strip_suffix('*') {
            Some(p) => Pat::Prefix(fold(p)),
            None => Pat::Exact(fold(w)),
        })
        .collect()
}

/// The indexed conditions of a filter (each one alone yields a superset of its matches).
fn conditions(f: &EventFilter) -> Vec<Cond> {
    let lower = |s: &str| s.to_ascii_lowercase();
    let upper = |s: &str| s.to_ascii_uppercase();
    let mut out = Vec::new();
    if let Some(ip) = set(&f.ip) {
        // Exact addresses only: CIDRs and prefixes are checked by the filter on a time scan.
        let mut pats = Vec::new();
        let mut ok = true;
        for w in items(ip) {
            match w.parse::<std::net::IpAddr>() {
                Ok(a) if !w.ends_with('*') && !w.contains('/') => {
                    pats.push(Pat::Exact(a.to_string()))
                }
                _ => ok = false,
            }
        }
        if ok && !pats.is_empty() {
            out.push(Cond {
                field: Field::Ip,
                pats,
                exact: true,
            });
        }
    }
    if let Some(h) = set(&f.host)
        && !h.starts_with("*.")
    {
        // Ports and the host-stats key rules are left to the filter.
        out.push(Cond {
            field: Field::Host,
            pats: vec![Pat::Exact(bare_host(h))],
            exact: false,
        });
    }
    if let Some(r) = set(&f.rule) {
        out.push(Cond {
            field: Field::Rule,
            pats: list(r, lower),
            exact: true,
        });
    }
    if let Some(c) = set(&f.country) {
        out.push(Cond {
            field: Field::Country,
            pats: list(c, upper),
            exact: true,
        });
    }
    if let Some(a) = set(&f.asn) {
        let pats: Vec<Pat> = items(a)
            .filter_map(|w| {
                let w = w
                    .strip_prefix("AS")
                    .or_else(|| w.strip_prefix("as"))
                    .unwrap_or(w);
                w.parse::<u32>().ok().map(|n| Pat::Exact(n.to_string()))
            })
            .collect();
        // A value that is not a number matches nothing; an empty pattern list says so.
        out.push(Cond {
            field: Field::Asn,
            pats,
            exact: true,
        });
    }
    if let Some(j) = set(&f.ja4) {
        out.push(Cond {
            field: Field::Ja4,
            pats: list(j, lower),
            exact: true,
        });
    }
    if let Some(a) = set(&f.action) {
        let mut pats = Vec::new();
        for x in items(a) {
            match x {
                "!allow" | "non-allow" => {
                    for v in ["block", "challenge", "log"] {
                        pats.push(Pat::Exact(v.into()));
                    }
                }
                x => pats.push(Pat::Exact(x.to_string())),
            }
        }
        out.push(Cond {
            field: Field::Action,
            pats,
            exact: true,
        });
    }
    if let Some(c) = set(&f.category) {
        out.push(Cond {
            field: Field::Category,
            pats: items(c).map(|x| Pat::Exact(x.to_string())).collect(),
            exact: true,
        });
    }
    if let Some(s) = set(&f.status) {
        let mut pats = Vec::new();
        let mut ok = true;
        for w in items(s) {
            let b = w.as_bytes();
            if b.len() == 3 && b[1..].eq_ignore_ascii_case(b"xx") && b[0].is_ascii_digit() {
                pats.push(Pat::Prefix((b[0] as char).to_string()));
            } else if let Ok(n) = w.parse::<u16>() {
                pats.push(Pat::Exact(n.to_string()));
            } else {
                ok = false;
            }
        }
        if ok {
            out.push(Cond {
                field: Field::Status,
                pats,
                exact: true,
            });
        }
    }
    if let Some(m) = set(&f.method) {
        out.push(Cond {
            field: Field::Method,
            pats: list(m, upper),
            exact: true,
        });
    }
    out
}

/// True when the filter is exactly one exact indexed condition (plus the time window).
fn single_exact(f: &EventFilter, c: &Cond) -> bool {
    if !c.exact || f.exclude.is_some() {
        return false;
    }
    let mut g = f.clone();
    g.limit = None;
    g.offset = None;
    g.since_ms = None;
    g.until_ms = None;
    match c.field {
        Field::Ip => g.ip = None,
        Field::Host => g.host = None,
        Field::Rule => g.rule = None,
        Field::Country => g.country = None,
        Field::Asn => g.asn = None,
        Field::Ja4 => g.ja4 = None,
        Field::Action => g.action = None,
        Field::Category => g.category = None,
        Field::Status => g.status = None,
        Field::Method => g.method = None,
    }
    !g.has_conditions()
}

type Key = (u64, u64);

/// Keys of the entries for `c` inside [since, until], newest first, at most `cap` (None = all).
/// Returns (keys, complete).
fn cond_keys(
    idx: &redb::ReadOnlyTable<(u8, &str, u64, u64), ()>,
    c: &Cond,
    since: u64,
    until: u64,
    cap: Option<usize>,
) -> Result<(Vec<Key>, bool), redb::Error> {
    let f = c.field as u8;
    let mut keys: Vec<Key> = Vec::new();
    let full = |keys: &Vec<Key>| cap.is_some_and(|c| keys.len() >= c);
    for p in &c.pats {
        match p {
            Pat::Exact(v) => {
                let lo = (f, v.as_str(), since, 0u64);
                let hi = (f, v.as_str(), until, u64::MAX);
                for e in idx.range(lo..=hi)?.rev() {
                    let (k, _) = e?;
                    let (_, _, ts, seq) = k.value();
                    keys.push((ts, seq));
                    if full(&keys) {
                        return Ok((keys, false));
                    }
                }
            }
            Pat::Prefix(pfx) => {
                let lo = (f, pfx.as_str(), 0u64, 0u64);
                for e in idx.range(lo..)? {
                    let (k, _) = e?;
                    let (kf, v, ts, seq) = k.value();
                    if kf != f || !v.starts_with(pfx.as_str()) {
                        break;
                    }
                    if ts >= since && ts <= until {
                        keys.push((ts, seq));
                        if full(&keys) {
                            return Ok((keys, false));
                        }
                    }
                }
            }
        }
    }
    keys.sort_unstable_by(|a, b| b.cmp(a));
    keys.dedup();
    Ok((keys, true))
}

/// Limits for one query, so a broad search cannot run for minutes.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    /// Events read and checked at most.
    pub max_scan: u64,
    /// Wall-clock limit.
    pub max_ms: u64,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_scan: 2_000_000,
            max_ms: 8_000,
        }
    }
}

/// What a query did.
#[derive(Debug, Default)]
pub struct Run {
    /// Matching events seen.
    pub matched: u64,
    /// Events read from the index and checked against the filter.
    pub scanned: u64,
    /// Stopped by the budget: `matched` is a lower bound.
    pub partial: bool,
    /// The plan: `"ip"`, `"time"`, ... and whether the total came from index keys alone.
    pub plan: String,
    pub ms: u64,
}

/// Every matching event, newest first, until `visit` returns false or the budget runs out.
/// With `count_only_after` set, events past that many matches are counted from index keys when the
/// filter is a single exact condition (pages need the total, not the events).
pub fn scan(
    db: &Arc<Database>,
    f: &EventFilter,
    budget: Budget,
    count_only_after: Option<u64>,
    mut visit: impl FnMut(&Arc<Event>) -> bool,
) -> Result<Run, redb::Error> {
    let t0 = Instant::now();
    let since = f.since_ms.unwrap_or(0);
    let until = f.until_ms.unwrap_or(u64::MAX);
    let mut run = Run::default();
    let r = db.begin_read()?;
    let events = r.open_table(EVENTS)?;
    let over = |run: &Run| {
        run.scanned >= budget.max_scan || t0.elapsed().as_millis() as u64 >= budget.max_ms
    };
    let mut check = |run: &mut Run, json: &[u8]| -> bool {
        run.scanned += 1;
        let Ok(ev) = serde_json::from_slice::<Event>(json) else {
            return true;
        };
        if f.matches(&ev) {
            run.matched += 1;
            return visit(&Arc::new(ev));
        }
        true
    };

    // An event id names one event.
    if let Some(id) = set(&f.id) {
        run.plan = "id".into();
        let ids = r.open_table(IDS)?;
        let mut keys: Vec<Key> = Vec::new();
        for x in items(id) {
            if let Some(k) = ids.get(x.to_ascii_lowercase().as_str())? {
                keys.push(k.value());
            }
        }
        keys.sort_unstable_by(|a, b| b.cmp(a));
        for k in keys {
            if let Some(v) = events.get(k)?
                && !check(&mut run, v.value())
            {
                break;
            }
        }
        run.ms = t0.elapsed().as_millis() as u64;
        return Ok(run);
    }

    // The most selective indexed condition drives the scan; counting stops at a cap.
    let conds = conditions(f);
    let mut best: Option<(usize, Vec<Key>, bool)> = None;
    if !conds.is_empty() {
        let idx = r.open_table(IDX)?;
        const PROBE: usize = 50_000;
        for (i, c) in conds.iter().enumerate() {
            let (keys, complete) = cond_keys(&idx, c, since, until, Some(PROBE))?;
            let better = match &best {
                None => true,
                Some((_, b, bc)) => (complete && !bc) || (complete == *bc && keys.len() < b.len()),
            };
            if better {
                best = Some((i, keys, complete));
            }
            if best.as_ref().is_some_and(|b| b.1.is_empty() && b.2) {
                break; // nothing can match
            }
        }
        if let Some((i, keys, complete)) = best.take() {
            let c = &conds[i];
            let keys = if complete {
                keys
            } else {
                cond_keys(&idx, c, since, until, None)?.0
            };
            let exact = single_exact(f, c);
            run.plan = format!("{:?}{}", c.field, if exact { " (exact)" } else { "" })
                .to_ascii_lowercase();
            for (n, k) in keys.iter().enumerate() {
                if exact && count_only_after.is_some_and(|c| run.matched >= c) {
                    // The index alone decides: the rest are matches, no need to read them.
                    run.matched += (keys.len() - n) as u64;
                    break;
                }
                if over(&run) {
                    run.partial = true;
                    break;
                }
                if let Some(v) = events.get(*k)?
                    && !check(&mut run, v.value())
                {
                    break;
                }
            }
            run.ms = t0.elapsed().as_millis() as u64;
            return Ok(run);
        }
    }

    // No indexed condition: walk the time range, newest first.
    run.plan = "time".into();
    let no_conditions = !f.has_conditions() && f.exclude.is_none();
    if no_conditions
        && since == 0
        && until == u64::MAX
        && let Some(want) = count_only_after
    {
        // Everything matches: read the page, take the total from the table.
        use redb::ReadableTableMetadata;
        for e in events.range::<(u64, u64)>(..)?.rev() {
            if run.matched >= want {
                break;
            }
            let (_, v) = e?;
            if !check(&mut run, v.value()) {
                break;
            }
        }
        run.matched = events.len()?;
        run.plan = "all".into();
        run.ms = t0.elapsed().as_millis() as u64;
        return Ok(run);
    }
    for e in events.range((since, 0u64)..=(until, u64::MAX))?.rev() {
        let (_, v) = e?;
        if no_conditions && count_only_after.is_some_and(|c| run.matched >= c) {
            // Every event in the window matches: count the rest without parsing them.
            run.matched += 1;
            run.scanned += 1;
            continue;
        }
        if over(&run) {
            run.partial = true;
            break;
        }
        if !check(&mut run, v.value()) {
            break;
        }
    }
    run.ms = t0.elapsed().as_millis() as u64;
    Ok(run)
}
