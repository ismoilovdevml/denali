//! Rule evaluation, free of I/O and clocks: events and ticks come in with their time, alerts come
//! out. The engine thread feeds it; the tests drive it with made-up times.

use super::config::{AlertConfig, AlertRule, GroupBy, OpsCheck, RuleKind, Severity};
use crate::audit::EventFilter;
use crate::core::Event;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};

/// Counters of the node's own machinery, read every tick (cumulative since start).
#[derive(Clone, Debug, Default)]
pub struct OpsSnapshot {
    pub audit_dropped: u64,
    pub audit_write_errors: u64,
    pub index_dropped: u64,
    pub sink_failed: u64,
    pub alert_dropped: u64,
    /// Names of cluster peers that are not up.
    pub peers_down: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FireState {
    /// Started firing.
    Firing,
    /// Still firing after the cooldown.
    Repeat,
    /// Cleared.
    Resolved,
}

/// The essentials of the event that fired an `event` rule.
#[derive(Clone, Debug, Serialize)]
pub struct EventBrief {
    pub id: String,
    pub ts_ms: u64,
    pub client_ip: String,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub method: String,
    pub host: String,
    pub path: String,
    pub action: String,
    pub monitored: bool,
    pub status: u16,
    pub score: u32,
    pub rules: Vec<String>,
}

impl EventBrief {
    fn of(e: &Event) -> Self {
        let mut rules: Vec<String> = e.findings.iter().map(|f| f.rule_id.clone()).collect();
        rules.dedup();
        Self {
            id: e.id.clone(),
            ts_ms: e.ts_ms,
            client_ip: e.client_ip.to_string(),
            country: e.country.clone(),
            asn: e.asn,
            method: e.method.clone(),
            host: e.host.clone(),
            path: crate::core::truncate(&e.path, 300),
            action: e.action.as_str().into(),
            monitored: e.monitored,
            status: e.status,
            score: e.score,
            rules,
        }
    }
}

/// One alert: a rule fired, repeated or resolved.
#[derive(Clone, Debug, Serialize)]
pub struct Fire {
    pub rule: String,
    pub kind: RuleKind,
    pub severity: Severity,
    pub state: FireState,
    pub value: f64,
    pub threshold: f64,
    pub window_secs: u64,
    /// One line: "523 matching events in 60 s (threshold 500)".
    pub summary: String,
    /// The rule's filter (API query syntax) and the window it covers, for the console link.
    pub filter: String,
    pub from_ms: u64,
    pub to_ms: u64,
    /// Top values in the window: ("IPs", [(value, count)]), ("Paths", ...), ("Rules", ...).
    pub top: Vec<(String, Vec<(String, u64)>)>,
    pub event: Option<EventBrief>,
    /// event: the group value (IP, rule, ...) this message is for.
    pub group: Option<String>,
}

/// Per-second counts over a sliding window.
#[derive(Default)]
struct Buckets(VecDeque<(u64, u64)>);

impl Buckets {
    fn add(&mut self, sec: u64) {
        match self.0.back_mut() {
            Some((s, n)) if *s == sec => *n += 1,
            _ => self.0.push_back((sec, 1)),
        }
    }
    fn sum(&mut self, now_sec: u64, window: u64) -> u64 {
        let first = now_sec.saturating_sub(window.saturating_sub(1));
        while self.0.front().is_some_and(|(s, _)| *s < first) {
            self.0.pop_front();
        }
        self.0.iter().map(|(_, n)| n).sum()
    }
}

/// A matching event kept for the "top" lines of a message.
struct Sample {
    ts_ms: u64,
    ip: String,
    path: String,
    rule: Option<String>,
}

const MAX_SAMPLES: usize = 5_000;
const MAX_GROUPS: usize = 50_000;

#[derive(Default)]
struct State {
    num: Buckets,
    den: Buckets,
    samples: VecDeque<Sample>,
    firing: bool,
    last_sent_ms: u64,
    last_fired_ms: u64,
    fired: u64,
    value: f64,
    groups: HashMap<String, u64>,
    /// event: messages in the current budget period, its start, and matches not sent.
    budget_used: u32,
    budget_from: u64,
    suppressed: u64,
    /// ops counters: (ts_ms, cumulative value).
    hist: VecDeque<(u64, u64)>,
}

impl State {
    /// Advance the firing state; returns what to send.
    fn step(&mut self, above: bool, now: u64, r: &AlertRule) -> Option<FireState> {
        if above {
            if !self.firing {
                self.firing = true;
                self.last_sent_ms = now;
                self.last_fired_ms = now;
                self.fired += 1;
                return Some(FireState::Firing);
            }
            if now.saturating_sub(self.last_sent_ms) >= r.cooldown_secs.saturating_mul(1000) {
                self.last_sent_ms = now;
                return Some(FireState::Repeat);
            }
        } else if self.firing {
            self.firing = false;
            return r.notify_resolved.then_some(FireState::Resolved);
        }
        None
    }
}

struct Compiled {
    rule: AlertRule,
    filter: EventFilter,
    /// ratio: the denominator (None = every event).
    of: Option<EventFilter>,
}

pub struct Evaluator {
    rules: Vec<(Compiled, State)>,
}

fn parse_filter(q: &str) -> EventFilter {
    crate::admin::filter_from_query(q)
}

fn top(
    samples: &VecDeque<Sample>,
    from: u64,
    pick: impl Fn(&Sample) -> Option<&str>,
) -> Vec<(String, u64)> {
    let mut m: HashMap<&str, u64> = HashMap::new();
    for s in samples.iter().filter(|s| s.ts_ms >= from) {
        if let Some(k) = pick(s) {
            *m.entry(k).or_default() += 1;
        }
    }
    let mut v: Vec<(String, u64)> = m.into_iter().map(|(k, n)| (k.to_string(), n)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(3);
    v
}

fn fmt_num(v: f64) -> String {
    if v.fract() == 0.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.1}")
    }
}

impl Evaluator {
    /// Rules carry over their state (firing, counts) when they keep their name and definition.
    pub fn new(cfg: &AlertConfig, old: Option<Evaluator>) -> Self {
        let mut prev: HashMap<String, (AlertRule, State)> = old
            .map(|o| {
                o.rules
                    .into_iter()
                    .map(|(c, s)| (c.rule.name.clone(), (c.rule, s)))
                    .collect()
            })
            .unwrap_or_default();
        let rules = cfg
            .rules
            .iter()
            .map(|r| {
                let state = match prev.remove(&r.name) {
                    Some((old, s)) if same_rule(&old, r) => s,
                    _ => State::default(),
                };
                let c = Compiled {
                    rule: r.clone(),
                    filter: parse_filter(&r.filter),
                    of: (r.kind == RuleKind::Ratio && !r.of.trim().is_empty())
                        .then(|| parse_filter(&r.of)),
                };
                (c, state)
            })
            .collect();
        Self { rules }
    }

    /// True when some rule looks at events (threshold, event, ratio).
    pub fn wants_events(&self) -> bool {
        self.rules
            .iter()
            .any(|(c, _)| c.rule.enabled && c.rule.kind != RuleKind::Ops)
    }

    /// Count one event; `event` rules may fire at once.
    pub fn observe(&mut self, ev: &Event, now: u64) -> Vec<Fire> {
        let sec = now / 1000;
        let mut out = Vec::new();
        for (c, st) in &mut self.rules {
            let r = &c.rule;
            if !r.enabled {
                continue;
            }
            match r.kind {
                RuleKind::Threshold => {
                    if c.filter.matches(ev) {
                        st.num.add(sec);
                        push_sample(&mut st.samples, ev, now);
                    }
                }
                RuleKind::Ratio => {
                    if c.of.as_ref().is_none_or(|f| f.matches(ev)) {
                        st.den.add(sec);
                        if c.filter.matches(ev) {
                            st.num.add(sec);
                            push_sample(&mut st.samples, ev, now);
                        }
                    }
                }
                RuleKind::Event => {
                    if !c.filter.matches(ev) {
                        continue;
                    }
                    let key = match r.group_by {
                        GroupBy::None => String::new(),
                        GroupBy::Ip => ev.client_ip.to_string(),
                        GroupBy::Rule => ev
                            .findings
                            .first()
                            .map(|f| f.rule_id.clone())
                            .unwrap_or_default(),
                        GroupBy::Host => ev.host.to_ascii_lowercase(),
                        GroupBy::Path => ev.path.clone(),
                        GroupBy::Asn => ev.asn.map(|a| a.to_string()).unwrap_or_default(),
                        GroupBy::Country => ev.country.clone().unwrap_or_default(),
                    };
                    let cd = r.cooldown_secs.saturating_mul(1000);
                    if st
                        .groups
                        .get(&key)
                        .is_some_and(|t| now.saturating_sub(*t) < cd)
                    {
                        continue;
                    }
                    if st.groups.len() >= MAX_GROUPS {
                        st.groups.retain(|_, t| now.saturating_sub(*t) < cd);
                    }
                    st.groups.insert(key.clone(), now);
                    if r.max_messages > 0 {
                        if now.saturating_sub(st.budget_from) >= cd {
                            st.budget_from = now;
                            st.budget_used = 0;
                        }
                        if st.budget_used >= r.max_messages {
                            st.suppressed += 1;
                            continue;
                        }
                        st.budget_used += 1;
                    }
                    let held = std::mem::take(&mut st.suppressed);
                    st.fired += 1;
                    st.last_fired_ms = now;
                    st.value = ev.score as f64;
                    let brief = EventBrief::of(ev);
                    let what = brief
                        .rules
                        .first()
                        .cloned()
                        .unwrap_or_else(|| brief.action.clone());
                    out.push(Fire {
                        rule: r.name.clone(),
                        kind: r.kind,
                        severity: r.severity,
                        state: FireState::Firing,
                        value: ev.score as f64,
                        threshold: 0.0,
                        window_secs: r.window_secs,
                        summary: format!(
                            "{} {} {}{} from {} ({}, score {}, {}){}",
                            brief.method,
                            brief.host,
                            brief.path,
                            if ev.query.is_empty() { "" } else { "?…" },
                            brief.client_ip,
                            what,
                            brief.score,
                            if brief.monitored {
                                "would block"
                            } else {
                                brief.action.as_str()
                            },
                            if held > 0 {
                                format!(" · {held} more matched without a message (max_messages)")
                            } else {
                                String::new()
                            }
                        ),
                        filter: format!("id={}", ev.id),
                        from_ms: ev.ts_ms.saturating_sub(1),
                        to_ms: ev.ts_ms + 1,
                        top: Vec::new(),
                        event: Some(brief),
                        group: (r.group_by != GroupBy::None).then_some(key),
                    });
                }
                RuleKind::Ops => {}
            }
        }
        out
    }

    /// Evaluate the windowed rules (once a second or so).
    pub fn tick(&mut self, now: u64, ops: &OpsSnapshot) -> Vec<Fire> {
        let sec = now / 1000;
        let mut out = Vec::new();
        for (c, st) in &mut self.rules {
            let r = &c.rule;
            if !r.enabled || r.kind == RuleKind::Event {
                continue;
            }
            let from = now.saturating_sub(r.window_secs * 1000);
            while st.samples.front().is_some_and(|s| s.ts_ms < from) {
                st.samples.pop_front();
            }
            let (value, above, summary) = match r.kind {
                RuleKind::Threshold => {
                    let n = st.num.sum(sec, r.window_secs);
                    let v = n as f64;
                    (
                        v,
                        v >= r.threshold,
                        format!(
                            "{n} matching events in {} s (threshold {})",
                            r.window_secs,
                            fmt_num(r.threshold)
                        ),
                    )
                }
                RuleKind::Ratio => {
                    let n = st.num.sum(sec, r.window_secs);
                    let d = st.den.sum(sec, r.window_secs);
                    let pct = if d > 0 {
                        n as f64 * 100.0 / d as f64
                    } else {
                        0.0
                    };
                    (
                        (pct * 10.0).round() / 10.0,
                        d >= r.min_events && pct >= r.threshold,
                        format!(
                            "{:.1}% ({n} of {d}) in {} s (threshold {}%)",
                            pct,
                            r.window_secs,
                            fmt_num(r.threshold)
                        ),
                    )
                }
                RuleKind::Ops => {
                    let check = r.check.unwrap_or(OpsCheck::AuditDropped);
                    let min = r.threshold.max(1.0);
                    if check == OpsCheck::PeerDown {
                        let n = ops.peers_down.len() as f64;
                        (
                            n,
                            n >= min,
                            if n > 0.0 {
                                format!("cluster peers down: {}", ops.peers_down.join(", "))
                            } else {
                                "every cluster peer is up".into()
                            },
                        )
                    } else {
                        let cur = match check {
                            OpsCheck::AuditDropped => ops.audit_dropped,
                            OpsCheck::AuditWriteErrors => ops.audit_write_errors,
                            OpsCheck::IndexDropped => ops.index_dropped,
                            OpsCheck::SinkFailed => ops.sink_failed,
                            OpsCheck::AlertDropped => ops.alert_dropped,
                            OpsCheck::PeerDown => 0,
                        };
                        st.hist.push_back((now, cur));
                        while st.hist.len() > 1 && st.hist.front().is_some_and(|(t, _)| *t < from) {
                            st.hist.pop_front();
                        }
                        let base = st.hist.front().map(|x| x.1).unwrap_or(cur);
                        let d = cur.saturating_sub(base) as f64;
                        (
                            d,
                            d >= min,
                            format!(
                                "{}: {} in {} s",
                                check.as_str().replace('_', " "),
                                fmt_num(d),
                                r.window_secs
                            ),
                        )
                    }
                }
                RuleKind::Event => unreachable!(),
            };
            st.value = value;
            if let Some(state) = st.step(above, now, r) {
                let t = |label: &str, f: fn(&Sample) -> Option<&str>| {
                    (label.to_string(), top(&st.samples, from, f))
                };
                let tops = if matches!(r.kind, RuleKind::Threshold | RuleKind::Ratio)
                    && state != FireState::Resolved
                {
                    vec![
                        t("IPs", |s| Some(s.ip.as_str())),
                        t("Paths", |s| Some(s.path.as_str())),
                        t("Rules", |s| s.rule.as_deref()),
                    ]
                    .into_iter()
                    .filter(|(_, v)| !v.is_empty())
                    .collect()
                } else {
                    Vec::new()
                };
                out.push(Fire {
                    rule: r.name.clone(),
                    kind: r.kind,
                    severity: r.severity,
                    state,
                    value,
                    threshold: r.threshold,
                    window_secs: r.window_secs,
                    summary,
                    filter: r.filter.clone(),
                    from_ms: from,
                    to_ms: now,
                    top: tops,
                    event: None,
                    group: None,
                });
            }
        }
        out
    }

    pub fn status(&self) -> Vec<Value> {
        self.rules
            .iter()
            .map(|(c, st)| {
                let r = &c.rule;
                json!({
                    "name": r.name,
                    "kind": r.kind.as_str(),
                    "severity": r.severity.as_str(),
                    "enabled": r.enabled,
                    "filter": r.filter,
                    "of": r.of,
                    "threshold": r.threshold,
                    "window_secs": r.window_secs,
                    "min_events": r.min_events,
                    "group_by": r.group_by,
                    "check": r.check.map(|c| c.as_str()),
                    "cooldown_secs": r.cooldown_secs,
                    "max_messages": r.max_messages,
                    "suppressed": st.suppressed,
                    "channels": r.channels,
                    "firing": st.firing,
                    "value": st.value,
                    "fired": st.fired,
                    "last_fired_ms": (st.last_fired_ms > 0).then_some(st.last_fired_ms),
                })
            })
            .collect()
    }
}

fn same_rule(a: &AlertRule, b: &AlertRule) -> bool {
    serde_json::to_value(a).ok() == serde_json::to_value(b).ok()
}

fn push_sample(q: &mut VecDeque<Sample>, ev: &Event, now: u64) {
    if q.len() >= MAX_SAMPLES {
        q.pop_front();
    }
    q.push_back(Sample {
        ts_ms: now,
        ip: ev.client_ip.to_string(),
        path: crate::core::truncate(&ev.path, 200),
        rule: ev.findings.first().map(|f| f.rule_id.clone()),
    });
}
