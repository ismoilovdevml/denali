//! Scheduled reports (`[[alert.report]]`): every 30 s each schedule is checked; a due report is
//! rendered like `GET /api/report` and sent to its channels. The slot each schedule last handled
//! is kept in `denali-report-schedule.json` next to the console overrides, so a restart neither
//! repeats nor (within an hour) misses a report. A slot more than an hour old when first seen
//! (the node was down) is skipped and shown as missed.

use super::report::{Fmt, render};
use crate::alert::send::{FileMsg, HttpClient, client, deliver_file};
use crate::alert::{ReportSchedule, schedule};
use crate::audit::report::Period;
use crate::core::now_ms;
use crate::state::AppState;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

const CATCH_UP_MS: u64 = 3_600_000;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Last {
    /// Slot (ms) last handled: sent, failed or skipped.
    slot_ms: u64,
    ts_ms: u64,
    ok: bool,
    /// "sent", "failed", "missed" or "manual".
    what: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    bytes: usize,
}

#[derive(Default)]
pub struct Reports {
    last: Mutex<HashMap<String, Last>>,
    path: Mutex<Option<PathBuf>>,
    running: Mutex<std::collections::HashSet<String>>,
}

impl Reports {
    /// Load the handled slots (`dir`: where the console overrides live).
    pub fn load(&self, dir: Option<&std::path::Path>) {
        let p = dir.map(|d| d.join("denali-report-schedule.json"));
        if let Some(p) = &p
            && let Ok(t) = std::fs::read_to_string(p)
            && let Ok(m) = serde_json::from_str::<HashMap<String, Last>>(&t)
        {
            *self.last.lock() = m;
        }
        *self.path.lock() = p;
    }

    fn save(&self) {
        let Some(p) = self.path.lock().clone() else {
            return;
        };
        let body = serde_json::to_vec_pretty(&*self.last.lock()).unwrap_or_default();
        let tmp = p.with_extension("json.tmp");
        if let Err(e) = std::fs::write(&tmp, body).and_then(|()| std::fs::rename(&tmp, &p)) {
            tracing::warn!(error = %e, path = %p.display(), "could not save the report schedule state");
        }
    }

    fn set(&self, name: &str, l: Last) {
        self.last.lock().insert(name.to_string(), l);
        self.save();
    }
}

/// Whether this node sends `s` (`node` unset: every node sends its own).
fn mine(st: &AppState, s: &ReportSchedule) -> bool {
    let Some(want) = s.node.as_deref().filter(|n| !n.is_empty()) else {
        return true;
    };
    crate::alert::origin(&st.cfg.load().alert, Some(st)).node == want
}

/// `GET /api/reports/schedules`.
pub fn status(st: &AppState) -> Value {
    let cfg = st.cfg.load();
    let now = now_ms();
    let last = st.reports.last.lock();
    let running = st.reports.running.lock();
    let rows: Vec<Value> = cfg
        .alert
        .reports
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "every": s.every.as_str(),
                "day": s.day,
                "at": s.at,
                "utc_offset": s.utc_offset,
                "period": s.period_key(),
                "format": s.format,
                "host": s.host,
                "source": s.source,
                "channels": s.channels,
                "node": s.node,
                "this_node": mine(st, s),
                "next_ms": schedule::next_slot(s, now).ok(),
                "running": running.contains(&s.name),
                "last": last.get(&s.name),
            })
        })
        .collect();
    json!({ "schedules": rows, "persisted": st.reports.path.lock().is_some() })
}

/// Render `s` and send it to its channels. Ok(bytes) when every channel took it.
pub async fn send(st: &Arc<AppState>, s: &ReportSchedule) -> Result<usize, String> {
    let fmt = if s.format == "xlsx" {
        Fmt::Xlsx
    } else {
        Fmt::Pdf
    };
    let period = Period::parse(s.period_key()).ok_or("bad period")?;
    let r = render(
        st,
        fmt,
        period,
        s.host.as_deref(),
        s.source == "audit",
        s.events,
    )
    .await
    .map_err(|(_, e)| e)?;
    let cfg = st.cfg.load();
    let o = crate::alert::origin(&cfg.alert, Some(st));
    let msg = FileMsg {
        name: &s.name,
        filename: &r.filename,
        content_type: r.content_type,
        body: &r.body,
        summary: &r.summary,
    };
    let mut errors = Vec::new();
    for name in &s.channels {
        let Some(ch) = cfg.alert.channels.iter().find(|c| &c.name == name) else {
            errors.push(format!("{name}: no such channel"));
            continue;
        };
        let c: HttpClient = match client(ch) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("{name}: {e}"));
                continue;
            }
        };
        if let Err(e) = deliver_file(&c, ch, &msg, &o).await {
            errors.push(format!("{name}: {e}"));
        }
    }
    if errors.is_empty() {
        Ok(r.body.len())
    } else {
        Err(errors.join("; "))
    }
}

/// Send `s` now (console button); the schedule itself is not moved.
pub async fn send_now(st: &Arc<AppState>, name: &str) -> Result<Value, String> {
    let s = st
        .cfg
        .load()
        .alert
        .reports
        .iter()
        .find(|r| r.name == name)
        .cloned()
        .ok_or_else(|| format!("no alert.report named {name:?}"))?;
    if !st.reports.running.lock().insert(s.name.clone()) {
        return Err("this report is being sent right now".into());
    }
    let r = send(st, &s).await;
    st.reports.running.lock().remove(&s.name);
    let slot = st.reports.last.lock().get(&s.name).map_or(0, |l| l.slot_ms);
    let l = Last {
        slot_ms: slot,
        ts_ms: now_ms(),
        ok: r.is_ok(),
        what: "manual".into(),
        error: r.as_ref().err().cloned(),
        bytes: *r.as_ref().unwrap_or(&0),
    };
    st.reports.set(&s.name, l.clone());
    match r {
        Ok(_) => Ok(json!(l)),
        Err(e) => Err(e),
    }
}

/// One pass over the schedules.
pub async fn tick(st: &Arc<AppState>, now: u64) {
    let reports = st.cfg.load().alert.reports.clone();
    for s in reports.iter().filter(|s| mine(st, s)) {
        let handled = st.reports.last.lock().get(&s.name).map(|l| l.slot_ms);
        match schedule::due(s, now, handled, CATCH_UP_MS) {
            schedule::Due::No => {}
            schedule::Due::Missed(slot) => {
                tracing::warn!(report = %s.name, slot_ms = slot, "scheduled report missed (the node was not running); waiting for the next one");
                st.reports.set(
                    &s.name,
                    Last {
                        slot_ms: slot,
                        ts_ms: now,
                        ok: false,
                        what: "missed".into(),
                        error: None,
                        bytes: 0,
                    },
                );
            }
            schedule::Due::Send(slot) => {
                if !st.reports.running.lock().insert(s.name.clone()) {
                    continue;
                }
                let r = send(st, s).await;
                st.reports.running.lock().remove(&s.name);
                match &r {
                    Ok(n) => tracing::info!(report = %s.name, bytes = n, "scheduled report sent"),
                    Err(e) => {
                        tracing::warn!(report = %s.name, error = %e, "scheduled report failed")
                    }
                }
                st.reports.set(
                    &s.name,
                    Last {
                        slot_ms: slot,
                        ts_ms: now_ms(),
                        ok: r.is_ok(),
                        what: if r.is_ok() { "sent" } else { "failed" }.into(),
                        error: r.as_ref().err().cloned(),
                        bytes: *r.as_ref().unwrap_or(&0),
                    },
                );
            }
        }
    }
}

/// Background loop (started by `denali run`).
pub async fn run(st: Arc<AppState>) {
    let mut t = tokio::time::interval(std::time::Duration::from_secs(30));
    t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        t.tick().await;
        tick(&st, now_ms()).await;
    }
}
