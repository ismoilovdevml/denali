//! Event exploration for the console: paged results with a total, and facets (top values per
//! field, outcome counts and an activity histogram) for the Events explorer and entity dossiers.
//!
//! Both work on any stream of events: the in-memory ring (newest first) or the on-disk audit log
//! (oldest first). Neither keeps more than `offset + limit` events, and facets keep at most
//! [`MAX_DISTINCT`] distinct values per field.

use crate::core::{Action, Event};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// Shortest time axis of a histogram derived from the events themselves.
const MIN_HIST_SPAN_MS: u64 = 10 * 60 * 1000;

/// Largest page read from the audit log on disk (memory pages are capped by the ring size).
pub const MAX_LIMIT: usize = 500;
/// Largest offset (deep pages on disk would hold too many events).
pub const MAX_OFFSET: usize = 20_000;
/// Distinct values counted per facet field; further new values are counted as "other".
pub const MAX_DISTINCT: usize = 5_000;
/// Fields `facets` can group by.
pub const FIELDS: &[&str] = &[
    "action", "ip", "country", "asn", "ja4", "host", "path", "rule", "category", "status",
    "method", "ua", "intel",
];

/// One page of matching events, newest first.
pub struct Page {
    pub events: Vec<Arc<Event>>,
    /// Every matching event in the source, not only this page.
    pub total: u64,
}

/// Collects one page from a stream of matching events.
pub struct Pager {
    offset: usize,
    limit: usize,
    newest_first: bool,
    total: u64,
    buf: VecDeque<Arc<Event>>,
}

impl Pager {
    /// `newest_first`: the order the events arrive in (the ring is newest first, files are not).
    pub fn new(offset: usize, limit: usize, newest_first: bool) -> Self {
        Self {
            offset: offset.min(MAX_OFFSET),
            limit: limit.max(1),
            newest_first,
            total: 0,
            buf: VecDeque::new(),
        }
    }

    pub fn offer(&mut self, ev: &Arc<Event>) {
        self.total += 1;
        if self.newest_first {
            if self.total as usize > self.offset && self.buf.len() < self.limit {
                self.buf.push_back(ev.clone());
            }
        } else {
            // Oldest first: keep the newest offset+limit, then cut the page from the end.
            self.buf.push_back(ev.clone());
            if self.buf.len() > self.offset + self.limit {
                self.buf.pop_front();
            }
        }
    }

    pub fn finish(self) -> Page {
        let events = if self.newest_first {
            self.buf.into_iter().collect()
        } else {
            let mut v: Vec<_> = self.buf.into_iter().rev().collect();
            let end = v.len().min(self.offset + self.limit);
            let start = self.offset.min(end);
            v.truncate(end);
            v.drain(..start);
            v
        };
        Page {
            events,
            total: self.total,
        }
    }
}

#[derive(Default)]
struct Counter {
    map: HashMap<String, (u64, u64)>, // value -> (count, last_ms)
    other: u64,
}

impl Counter {
    fn add(&mut self, v: &str, ts: u64) {
        if let Some(e) = self.map.get_mut(v) {
            e.0 += 1;
            e.1 = e.1.max(ts);
        } else if self.map.len() < MAX_DISTINCT {
            self.map.insert(v.to_string(), (1, ts));
        } else {
            self.other += 1;
        }
    }
    fn top(&self, n: usize) -> Value {
        let mut v: Vec<_> = self.map.iter().collect();
        v.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(b.0)));
        let values: Vec<Value> = v
            .iter()
            .take(n)
            .map(|(k, (c, last))| json!({ "value": k, "count": c, "last_ms": last }))
            .collect();
        json!({ "values": values, "distinct": self.map.len(), "other": self.other })
    }
}

/// Outcome slot of an event: block, challenge, log, allow, monitored.
fn slot(ev: &Event) -> usize {
    if ev.monitored {
        return 4;
    }
    match ev.action {
        Action::Block => 0,
        Action::Challenge => 1,
        Action::Log => 2,
        Action::Allow => 3,
    }
}
const SLOTS: [&str; 5] = ["block", "challenge", "log", "allow", "monitored"];

/// Top values per field, outcome counts and a histogram of matching events.
pub struct Facets {
    fields: Vec<&'static str>,
    counters: Vec<Counter>,
    by_action: [u64; 5],
    total: u64,
    first_ms: u64,
    last_ms: u64,
    /// Histogram window; `None` until known (`finish` uses the first / last event then).
    from_ms: Option<u64>,
    to_ms: Option<u64>,
    buckets: usize,
    /// (ts, slot) of every event, only kept while the window is open-ended.
    times: Vec<(u64, u8)>,
    hist: Vec<[u64; 5]>,
    as_orgs: HashMap<u32, String>,
    max_score: u32,
    max_waf_us: u64,
    sum_waf_us: u64,
}

impl Facets {
    /// `fields` are names from [`FIELDS`] (others are ignored); `from_ms`/`to_ms` fix the histogram
    /// window (else it spans the matching events).
    pub fn new(
        fields: &[String],
        from_ms: Option<u64>,
        to_ms: Option<u64>,
        buckets: usize,
    ) -> Self {
        let fields: Vec<&'static str> = FIELDS
            .iter()
            .copied()
            .filter(|f| fields.iter().any(|x| x == f))
            .collect();
        let buckets = buckets.clamp(1, 240);
        let fixed = matches!((from_ms, to_ms), (Some(a), Some(b)) if b > a);
        Self {
            counters: fields.iter().map(|_| Counter::default()).collect(),
            fields,
            by_action: [0; 5],
            total: 0,
            first_ms: u64::MAX,
            last_ms: 0,
            from_ms,
            to_ms,
            buckets,
            times: Vec::new(),
            hist: if fixed {
                vec![[0; 5]; buckets]
            } else {
                Vec::new()
            },
            as_orgs: HashMap::new(),
            max_score: 0,
            max_waf_us: 0,
            sum_waf_us: 0,
        }
    }

    fn fixed(&self) -> Option<(u64, u64)> {
        match (self.from_ms, self.to_ms) {
            (Some(a), Some(b)) if b > a => Some((a, b)),
            _ => None,
        }
    }

    fn bucket_of(from: u64, to: u64, n: usize, ts: u64) -> Option<usize> {
        if ts < from || ts > to {
            return None;
        }
        let span = (to - from).max(1);
        Some((((ts - from) as u128 * n as u128 / span as u128) as usize).min(n - 1))
    }

    pub fn offer(&mut self, ev: &Event) {
        self.total += 1;
        let sl = slot(ev);
        self.by_action[sl] += 1;
        self.first_ms = self.first_ms.min(ev.ts_ms);
        self.last_ms = self.last_ms.max(ev.ts_ms);
        self.max_score = self.max_score.max(ev.score);
        self.max_waf_us = self.max_waf_us.max(ev.waf_us);
        self.sum_waf_us = self.sum_waf_us.saturating_add(ev.waf_us);
        if let (Some(a), Some(o)) = (ev.asn, ev.as_org.as_deref())
            && self.as_orgs.len() < MAX_DISTINCT
        {
            self.as_orgs.entry(a).or_insert_with(|| o.to_string());
        }
        if let Some((from, to)) = self.fixed() {
            if let Some(b) = Self::bucket_of(from, to, self.buckets, ev.ts_ms) {
                self.hist[b][sl] += 1;
            }
        } else if self.times.len() < 2_000_000 {
            self.times.push((ev.ts_ms, sl as u8));
        }
        let ts = ev.ts_ms;
        for (i, f) in self.fields.iter().enumerate() {
            let c = &mut self.counters[i];
            match *f {
                "action" => c.add(SLOTS[sl], ts),
                "ip" => c.add(&ev.client_ip.to_string(), ts),
                "country" => {
                    if let Some(cc) = &ev.country {
                        c.add(cc, ts)
                    }
                }
                "asn" => {
                    if let Some(a) = ev.asn {
                        c.add(&a.to_string(), ts)
                    }
                }
                "ja4" => {
                    if let Some(j) = &ev.ja4 {
                        c.add(j, ts)
                    }
                }
                "host" => c.add(&ev.host.to_ascii_lowercase(), ts),
                "path" => c.add(&crate::core::truncate(&ev.path, 300), ts),
                "rule" => {
                    let mut seen: Vec<&str> = Vec::new();
                    for f in &ev.findings {
                        if !seen.contains(&f.rule_id.as_str()) {
                            seen.push(&f.rule_id);
                            c.add(&f.rule_id, ts);
                        }
                    }
                }
                "category" => {
                    let mut seen: Vec<&str> = Vec::new();
                    for f in &ev.findings {
                        let k = f.category.as_str();
                        if !seen.contains(&k) {
                            seen.push(k);
                            c.add(k, ts);
                        }
                    }
                }
                "status" => c.add(&ev.status.to_string(), ts),
                "method" => c.add(&ev.method, ts),
                "ua" => c.add(&crate::core::truncate(&ev.user_agent, 300), ts),
                "intel" => {
                    if let Some(fx) = &ev.forensics {
                        for t in &fx.intel {
                            c.add(t, ts)
                        }
                    }
                }
                _ => {}
            }
        }
    }

    pub fn finish(mut self, top: usize) -> Value {
        let top = top.clamp(1, 100);
        let (from, to) = match self.fixed() {
            Some(w) => w,
            None if self.total > 0 => {
                let mut from = self.from_ms.unwrap_or(self.first_ms);
                let to = self.to_ms.unwrap_or(self.last_ms).max(from + 1);
                // Events within a few seconds (or a single one) still get a readable time axis:
                // the window is at least ten minutes, ending at the newest event.
                if self.from_ms.is_none() && to - from < MIN_HIST_SPAN_MS {
                    from = to.saturating_sub(MIN_HIST_SPAN_MS);
                }
                (from, to)
            }
            None => (0, 0),
        };
        if self.fixed().is_none() && to > from {
            self.hist = vec![[0; 5]; self.buckets];
            for (ts, sl) in std::mem::take(&mut self.times) {
                if let Some(b) = Self::bucket_of(from, to, self.buckets, ts) {
                    self.hist[b][sl as usize] += 1;
                }
            }
        }
        let mut facets = serde_json::Map::new();
        for (i, f) in self.fields.iter().enumerate() {
            let mut v = self.counters[i].top(top);
            if *f == "asn"
                && let Some(arr) = v["values"].as_array_mut()
            {
                for x in arr {
                    let org = x["value"]
                        .as_str()
                        .and_then(|s| s.parse::<u32>().ok())
                        .and_then(|a| self.as_orgs.get(&a));
                    if let Some(o) = org {
                        x["label"] = json!(o);
                    }
                }
            }
            facets.insert((*f).to_string(), v);
        }
        let by_action: serde_json::Map<String, Value> = SLOTS
            .iter()
            .zip(self.by_action)
            .map(|(k, v)| ((*k).to_string(), json!(v)))
            .collect();
        let step = if to > from {
            (to - from).div_ceil(self.buckets as u64)
        } else {
            0
        };
        json!({
            "total": self.total,
            "first_ms": (self.total > 0).then_some(self.first_ms),
            "last_ms": (self.total > 0).then_some(self.last_ms),
            "by_action": by_action,
            "max_score": self.max_score,
            "max_waf_us": self.max_waf_us,
            "avg_waf_us": self.sum_waf_us.checked_div(self.total).unwrap_or(0),
            "facets": facets,
            "histogram": {
                "from_ms": from,
                "to_ms": to,
                "step_ms": step,
                "series": SLOTS,
                "buckets": self.hist,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Category, Finding, Location};

    fn ev(i: u64, action: Action) -> Arc<Event> {
        Arc::new(Event {
            id: format!("e{i}"),
            ts_ms: 1_000 + i * 10,
            client_ip: format!("10.0.0.{}", i % 3).parse().unwrap(),
            method: "GET".into(),
            host: "App.example.com".into(),
            path: format!("/p/{i}"),
            query: String::new(),
            user_agent: "curl/8".into(),
            ja4: Some("t13d_abc".into()),
            action,
            monitored: false,
            status: if i.is_multiple_of(2) { 403 } else { 200 },
            score: i as u32,
            findings: vec![Finding {
                rule_id: "sqli-union".into(),
                category: Category::Sqli,
                score: 5,
                location: Location::Path,
                evidence: String::new(),
                message: String::new(),
            }],
            waf_us: 10 * i,
            upstream_ms: None,
            bytes_in: 0,
            country: Some("DE".into()),
            asn: Some(14061),
            as_org: Some("DigitalOcean".into()),
            loc: None,
            service: None,
            forensics: None,
        })
    }

    #[test]
    fn pager_newest_first_and_oldest_first_agree() {
        let evs: Vec<_> = (0..25).map(|i| ev(i, Action::Block)).collect();
        // Ring order (newest first).
        let mut a = Pager::new(5, 10, true);
        for e in evs.iter().rev() {
            a.offer(e);
        }
        // File order (oldest first).
        let mut b = Pager::new(5, 10, false);
        for e in &evs {
            b.offer(e);
        }
        let (a, b) = (a.finish(), b.finish());
        let ids = |p: &Page| p.events.iter().map(|e| e.id.clone()).collect::<Vec<_>>();
        assert_eq!(a.total, 25);
        assert_eq!(b.total, 25);
        assert_eq!(ids(&a), ids(&b));
        assert_eq!(ids(&a).first().unwrap(), "e19");
        assert_eq!(ids(&a).last().unwrap(), "e10");
        // A page past the end is empty but keeps the total.
        let mut c = Pager::new(30, 10, false);
        for e in &evs {
            c.offer(e);
        }
        let c = c.finish();
        assert!(c.events.is_empty());
        assert_eq!(c.total, 25);
        // The last, partial page.
        let mut d = Pager::new(20, 10, false);
        for e in &evs {
            d.offer(e);
        }
        assert_eq!(ids(&d.finish()), ["e4", "e3", "e2", "e1", "e0"]);
    }

    #[test]
    fn facets_count_values_outcomes_and_histogram() {
        let fields: Vec<String> = ["ip", "asn", "status", "rule", "host"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut f = Facets::new(&fields, Some(1_000), Some(1_100), 10);
        for i in 0..10 {
            f.offer(&ev(i, if i < 4 { Action::Block } else { Action::Log }));
        }
        let v = f.finish(5);
        assert_eq!(v["total"], 10);
        assert_eq!(v["by_action"]["block"], 4);
        assert_eq!(v["by_action"]["log"], 6);
        assert_eq!(v["facets"]["ip"]["values"][0]["value"], "10.0.0.0");
        assert_eq!(v["facets"]["ip"]["values"][0]["count"], 4);
        assert_eq!(v["facets"]["asn"]["values"][0]["label"], "DigitalOcean");
        assert_eq!(v["facets"]["rule"]["values"][0]["count"], 10);
        assert_eq!(v["facets"]["host"]["values"][0]["value"], "app.example.com");
        let b = v["histogram"]["buckets"].as_array().unwrap();
        assert_eq!(b.len(), 10);
        let sum: u64 = b
            .iter()
            .map(|x| {
                x.as_array()
                    .unwrap()
                    .iter()
                    .map(|n| n.as_u64().unwrap())
                    .sum::<u64>()
            })
            .sum();
        assert_eq!(sum, 10);
        assert_eq!(v["histogram"]["step_ms"], 10);
    }

    #[test]
    fn facets_open_window_spans_the_events() {
        let mut f = Facets::new(&["action".to_string()], None, None, 4);
        for i in 0..8 {
            f.offer(&ev(i, Action::Challenge));
        }
        let v = f.finish(10);
        // 70 ms of events: the axis is widened to the minimum span, ending at the newest event.
        assert_eq!(
            v["histogram"]["from_ms"],
            1_070u64.saturating_sub(MIN_HIST_SPAN_MS)
        );
        assert_eq!(v["histogram"]["to_ms"], 1_070);
        // A long enough span keeps the events' own window.
        let mut f = Facets::new(&["action".to_string()], None, None, 4);
        for t in [5_000_000u64, 5_000_000 + 2 * MIN_HIST_SPAN_MS] {
            let mut e = (*ev(0, Action::Challenge)).clone();
            e.ts_ms = t;
            f.offer(&Arc::new(e));
        }
        let v = f.finish(10);
        assert_eq!(v["histogram"]["from_ms"], 5_000_000);
        assert_eq!(v["histogram"]["to_ms"], 5_000_000 + 2 * MIN_HIST_SPAN_MS);
        assert_eq!(v["facets"]["action"]["values"][0]["value"], "challenge");
        let empty = Facets::new(&[], None, None, 4).finish(10);
        assert_eq!(empty["total"], 0);
        assert_eq!(empty["histogram"]["buckets"].as_array().unwrap().len(), 0);
    }
}
