//! Alert engine (`[alert]`): rules on this node's traffic and machinery, notifications to
//! Telegram, Slack and webhooks, with cooldowns, "resolved" messages, mutes and a history.
//!
//! Hot path: [`Engine::offer`] is a `try_send` into a bounded queue, only while some rule looks
//! at events; a full queue counts a drop (and the `alert_dropped` check can report it). One thread
//! with its own small runtime evaluates (see [`eval`]) and sends; a slow channel never holds up
//! evaluation. In a cluster every node evaluates its own traffic and names itself in messages.

pub mod config;
mod eval;
pub mod schedule;
pub(crate) mod send;
#[cfg(test)]
mod tests;

pub use config::{
    AlertConfig, AlertRule, ChannelConfig, ChannelKind, Every, OpsCheck, ReportSchedule, RuleKind,
    Severity,
};
pub use eval::{Fire, FireState, OpsSnapshot};

use crate::core::{Event, now_ms};
use crate::state::AppState;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

#[derive(Default)]
struct ChanStat {
    sent: u64,
    failed: u64,
    last_ok_ms: u64,
    last_error_ms: u64,
    last_error: Option<String>,
}

struct Shared {
    cfg: ArcSwap<AlertConfig>,
    rules: Mutex<Vec<Value>>,
    channels: Mutex<HashMap<String, ChanStat>>,
    history: Mutex<VecDeque<Value>>,
    mutes: Mutex<HashMap<String, u64>>,
    received: AtomicU64,
    dropped: AtomicU64,
    seq: AtomicU64,
}

enum Ctl {
    Reconfigure(AlertConfig),
    Test(String, oneshot::Sender<Result<u32, String>>),
    /// Answered once every control message sent before it has been applied.
    Sync(oneshot::Sender<()>),
}

pub struct Engine {
    tx: mpsc::Sender<Arc<Event>>,
    ctl: mpsc::UnboundedSender<Ctl>,
    shared: Arc<Shared>,
    wants_events: AtomicBool,
}

impl Engine {
    /// Start the engine thread. `state` gives the ops checks their counters and the audit trail.
    pub fn start(cfg: &AlertConfig, state: Weak<AppState>) -> anyhow::Result<Arc<Self>> {
        cfg.validate()?;
        let (tx, rx) = mpsc::channel(cfg.queue_size.max(16));
        let (ctl, crx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            cfg: ArcSwap::from_pointee(cfg.clone()),
            rules: Mutex::new(Vec::new()),
            channels: Mutex::new(HashMap::new()),
            history: Mutex::new(VecDeque::new()),
            mutes: Mutex::new(HashMap::new()),
            received: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            seq: AtomicU64::new(0),
        });
        let eval = eval::Evaluator::new(cfg, None);
        let e = Arc::new(Self {
            tx,
            ctl,
            shared: shared.clone(),
            wants_events: AtomicBool::new(eval.wants_events()),
        });
        *shared.rules.lock() = eval.status();
        let weak_engine = Arc::downgrade(&e);
        std::thread::Builder::new()
            .name("denali-alert".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        tracing::error!(error = %err, "alert engine could not start");
                        return;
                    }
                };
                rt.block_on(run(eval, rx, crx, shared, state, weak_engine));
            })?;
        Ok(e)
    }

    /// Hand an inspected request to the engine. Never blocks.
    pub fn offer(&self, ev: &Arc<Event>) {
        if !self.wants_events.load(Relaxed) {
            return;
        }
        if self.tx.try_send(ev.clone()).is_err() {
            self.shared.dropped.fetch_add(1, Relaxed);
        }
    }

    /// New rules and channels (config reload). Rules that did not change keep their state.
    pub fn reconfigure(&self, cfg: &AlertConfig) {
        let _ = self.ctl.send(Ctl::Reconfigure(cfg.clone()));
    }

    /// Wait until every change sent before (`reconfigure`) has been applied, so a status read
    /// right after shows it.
    pub async fn settled(&self) {
        let (tx, rx) = oneshot::channel();
        if self.ctl.send(Ctl::Sync(tx)).is_ok() {
            let _ = rx.await;
        }
    }

    /// Send a test message to `channel` and wait for the outcome.
    pub async fn test(&self, channel: &str) -> Result<u32, String> {
        let (tx, rx) = oneshot::channel();
        self.ctl
            .send(Ctl::Test(channel.to_string(), tx))
            .map_err(|_| "the alert engine is not running".to_string())?;
        rx.await
            .map_err(|_| "the alert engine stopped".to_string())?
    }

    /// Silence `rule` for `minutes` (0 = lift the mute). Returns the end of the mute.
    pub fn mute(&self, rule: &str, minutes: u64) -> Result<Option<u64>, String> {
        if !self.shared.cfg.load().rules.iter().any(|r| r.name == rule) {
            return Err(format!("no alert rule named {rule:?}"));
        }
        let mut m = self.shared.mutes.lock();
        if minutes == 0 {
            m.remove(rule);
            return Ok(None);
        }
        let until = now_ms() + minutes.min(60 * 24 * 30) * 60_000;
        m.insert(rule.to_string(), until);
        Ok(Some(until))
    }

    pub fn status(&self) -> Value {
        let cfg = self.shared.cfg.load();
        let now = now_ms();
        let mutes = self.shared.mutes.lock().clone();
        let mut rules = self.shared.rules.lock().clone();
        for r in &mut rules {
            let name = r["name"].as_str().unwrap_or("").to_string();
            r["muted_until_ms"] = json!(mutes.get(&name).filter(|u| **u > now));
        }
        let stats = self.shared.channels.lock();
        let channels: Vec<Value> = cfg
            .channels
            .iter()
            .map(|c| {
                let s = stats.get(&c.name);
                json!({
                    "name": c.name,
                    "type": c.kind.as_str(),
                    "min_severity": c.min_severity.as_str(),
                    "target": match c.kind {
                        ChannelKind::Telegram => format!("chat {}", c.chat_id.as_deref().unwrap_or("?")),
                        _ => c.url.as_deref().map(redact_url).unwrap_or_else(|| "url from file".into()),
                    },
                    "sent": s.map_or(0, |s| s.sent),
                    "failed": s.map_or(0, |s| s.failed),
                    "last_ok_ms": s.and_then(|s| (s.last_ok_ms > 0).then_some(s.last_ok_ms)),
                    "last_error_ms": s.and_then(|s| (s.last_error_ms > 0).then_some(s.last_error_ms)),
                    "last_error": s.and_then(|s| s.last_error.clone()),
                })
            })
            .collect();
        json!({
            "enabled": true,
            "console_url": cfg.console_url,
            "rules": rules,
            "channels": channels,
            "history": self.shared.history.lock().iter().cloned().collect::<Vec<_>>(),
            "received": self.shared.received.load(Relaxed),
            "dropped": self.shared.dropped.load(Relaxed),
        })
    }
}

/// `https://hooks.slack.com/services/T/B/secret` -> `https://hooks.slack.com/…`.
fn redact_url(u: &str) -> String {
    match u.split_once("://") {
        Some((scheme, rest)) => {
            let host = rest.split(['/', '?']).next().unwrap_or("");
            format!("{scheme}://{host}/…")
        }
        None => "…".into(),
    }
}

fn ops_snapshot(st: &AppState, shared: &Shared) -> OpsSnapshot {
    let info = st.audit.audit_info();
    let ix = st.audit.index_json();
    let sinks: u64 = st
        .audit
        .sinks_json()
        .as_array()
        .map(|a| {
            a.iter()
                .map(|s| s["failed"].as_u64().unwrap_or(0) + s["dropped"].as_u64().unwrap_or(0))
                .sum()
        })
        .unwrap_or(0);
    let peers_down = crate::cluster::status_for(st.cluster.get())
        .nodes
        .iter()
        .filter(|n| !n.is_self && n.state == "down")
        .map(|n| {
            if n.name.is_empty() {
                n.url.clone()
            } else {
                n.name.clone()
            }
        })
        .collect();
    OpsSnapshot {
        audit_dropped: info["dropped"].as_u64().unwrap_or(0),
        audit_write_errors: info["write_errors"].as_u64().unwrap_or(0),
        index_dropped: ix["dropped"].as_u64().unwrap_or(0)
            + ix["write_errors"].as_u64().unwrap_or(0),
        sink_failed: sinks,
        alert_dropped: shared.dropped.load(Relaxed),
        peers_down,
    }
}

/// Node name and console address for messages.
pub(crate) fn origin(cfg: &AlertConfig, st: Option<&AppState>) -> send::Origin {
    let node = cfg
        .node_name
        .clone()
        .filter(|n| !n.is_empty())
        .or_else(|| st.and_then(|s| s.cluster.get().map(|c| c.node().to_string())))
        .unwrap_or_else(crate::audit::sink::local_hostname);
    send::Origin {
        node,
        console_url: cfg.console_url.clone(),
    }
}

async fn run(
    mut eval: eval::Evaluator,
    mut rx: mpsc::Receiver<Arc<Event>>,
    mut ctl: mpsc::UnboundedReceiver<Ctl>,
    shared: Arc<Shared>,
    state: Weak<AppState>,
    engine: Weak<Engine>,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut ops = OpsSnapshot::default();
    let mut n_tick: u64 = 0;
    let clients: Arc<Mutex<HashMap<String, send::HttpClient>>> =
        Arc::new(Mutex::new(HashMap::new()));
    loop {
        tokio::select! {
            ev = rx.recv() => {
                let Some(ev) = ev else { return };
                shared.received.fetch_add(1, Relaxed);
                let fires = eval.observe(&ev, now_ms());
                dispatch(fires, &shared, &state, &clients);
            }
            c = ctl.recv() => match c {
                None => return,
                Some(Ctl::Reconfigure(cfg)) => {
                    if let Err(e) = cfg.validate() {
                        tracing::error!(error = %e, "alert configuration rejected; keeping the previous one");
                        continue;
                    }
                    let old = std::mem::replace(&mut eval, eval::Evaluator::new(&AlertConfig::default(), None));
                    eval = eval::Evaluator::new(&cfg, Some(old));
                    if let Some(e) = engine.upgrade() {
                        e.wants_events.store(eval.wants_events(), Relaxed);
                    }
                    clients.lock().clear();
                    shared.cfg.store(Arc::new(cfg));
                    *shared.rules.lock() = eval.status();
                }
                Some(Ctl::Sync(reply)) => {
                    let _ = reply.send(());
                }
                Some(Ctl::Test(name, reply)) => {
                    let cfg = shared.cfg.load_full();
                    let Some(ch) = cfg.channels.iter().find(|c| c.name == name).cloned() else {
                        let _ = reply.send(Err(format!("no alert channel named {name:?}")));
                        continue;
                    };
                    let o = origin(&cfg, state.upgrade().as_deref());
                    let shared = shared.clone();
                    let clients = clients.clone();
                    tokio::spawn(async move {
                        let r = deliver_one(&ch, None, &o, &clients, &shared).await;
                        let _ = reply.send(r);
                    });
                }
            },
            _ = tick.tick() => {
                n_tick += 1;
                if n_tick % 5 == 1 && let Some(st) = state.upgrade() {
                    ops = ops_snapshot(&st, &shared);
                }
                let fires = eval.tick(now_ms(), &ops);
                dispatch(fires, &shared, &state, &clients);
                *shared.rules.lock() = eval.status();
            }
        }
    }
}

async fn deliver_one(
    ch: &ChannelConfig,
    f: Option<&Fire>,
    o: &send::Origin,
    clients: &Mutex<HashMap<String, send::HttpClient>>,
    shared: &Shared,
) -> Result<u32, String> {
    let client = {
        let mut m = clients.lock();
        match m.get(&ch.name) {
            Some(c) => c.clone(),
            None => {
                let c = send::client(ch).map_err(|e| e.to_string())?;
                m.insert(ch.name.clone(), c.clone());
                c
            }
        }
    };
    let r = send::deliver(&client, ch, f, o).await;
    let mut stats = shared.channels.lock();
    let s = stats.entry(ch.name.clone()).or_default();
    match &r {
        Ok(_) => {
            s.sent += 1;
            s.last_ok_ms = now_ms();
        }
        Err(e) => {
            s.failed += 1;
            s.last_error_ms = now_ms();
            s.last_error = Some(e.clone());
            tracing::warn!(target: "denali::alert", channel = %ch.name, error = %e, "alert delivery failed");
        }
    }
    r
}

fn dispatch(
    fires: Vec<Fire>,
    shared: &Arc<Shared>,
    state: &Weak<AppState>,
    clients: &Arc<Mutex<HashMap<String, send::HttpClient>>>,
) {
    if fires.is_empty() {
        return;
    }
    let cfg = shared.cfg.load_full();
    let st = state.upgrade();
    let o = origin(&cfg, st.as_deref());
    let now = now_ms();
    for f in fires {
        let muted = shared.mutes.lock().get(&f.rule).is_some_and(|u| *u > now);
        let rule = cfg.rules.iter().find(|r| r.name == f.rule);
        let targets: Vec<ChannelConfig> = cfg
            .channels
            .iter()
            .filter(|c| rule.is_none_or(|r| r.channels.is_empty() || r.channels.contains(&c.name)))
            .filter(|c| f.severity >= c.min_severity)
            .cloned()
            .collect();
        let id = shared.seq.fetch_add(1, Relaxed) + 1;
        let rec = json!({
            "id": id,
            "ts_ms": now,
            "node": o.node,
            "rule": f.rule,
            "kind": f.kind.as_str(),
            "severity": f.severity.as_str(),
            "state": f.state,
            "summary": f.summary,
            "value": f.value,
            "threshold": f.threshold,
            "filter": f.filter,
            "from_ms": f.from_ms,
            "to_ms": f.to_ms,
            "top": f.top,
            "event": f.event,
            "group": f.group,
            "muted": muted,
            "delivery": targets.iter().map(|c| json!({ "channel": c.name, "state": if muted { "muted" } else { "sending" } })).collect::<Vec<_>>(),
        });
        {
            let mut h = shared.history.lock();
            h.push_front(rec.clone());
            h.truncate(cfg.history.max(10));
        }
        tracing::info!(target: "denali::alert", rule = %f.rule, state = ?f.state, value = f.value, muted, "{}", f.summary);
        if let Some(st) = st.clone() {
            let detail = json!({ "rule": f.rule, "state": f.state, "severity": f.severity.as_str(), "summary": f.summary, "muted": muted, "channels": targets.iter().map(|c| c.name.clone()).collect::<Vec<_>>() });
            tokio::spawn(async move { st.audit.record_admin("denali", "alert", detail).await });
        }
        if muted {
            continue;
        }
        for ch in targets {
            let shared = shared.clone();
            let clients = clients.clone();
            let o = o.clone();
            let f = f.clone();
            tokio::spawn(async move {
                let r = deliver_one(&ch, Some(&f), &o, &clients, &shared).await;
                let mut h = shared.history.lock();
                if let Some(rec) = h.iter_mut().find(|x| x["id"] == id)
                    && let Some(d) = rec["delivery"].as_array_mut()
                    && let Some(x) = d.iter_mut().find(|x| x["channel"] == ch.name.as_str())
                {
                    match r {
                        Ok(n) => {
                            x["state"] = json!("sent");
                            x["attempts"] = json!(n);
                        }
                        Err(e) => {
                            x["state"] = json!("failed");
                            x["error"] = json!(e);
                        }
                    }
                }
            });
        }
    }
}
