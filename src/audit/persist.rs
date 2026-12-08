//! Statistics snapshots: the dashboard aggregates are written to a JSON file every
//! `audit.stats_snapshot_secs` (default 60 s) and on shutdown, and loaded at startup, so a restart
//! does not reset the overview.
//!
//! The file is replaced atomically (temp file in the same directory, fsync, rename, fsync of the
//! directory) and carries a format name and version. A file with another version, or one that does
//! not parse, is ignored with a warning (and replaced by the next snapshot).
//!
//! What is kept: totals, categories, status classes, the 10 s / 1 min / 1 h / 1 day series, the top
//! 512 entries of every top-N table, latency histograms (lifetime) and the per-country aggregates
//! (unique client IPs only as 64-bit fingerprints). Not kept: the event ring (the audit log holds the
//! events) and the recent-latency window.

use super::stats::{Stats, StatsSnap};
use crate::core::now_ms;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Weak};
use std::time::Duration;

pub const FORMAT: &str = "denali-stats";
pub const VERSION: u32 = 1;
pub const FILE_NAME: &str = "denali-stats.json";

#[derive(Serialize, Deserialize)]
struct File {
    format: String,
    version: u32,
    saved_ms: u64,
    stats: StatsSnap,
}

/// Write `data` to `path` atomically.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".tmp-{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(data)?;
        f.sync_all()?;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Serialize the current aggregates.
pub fn encode(stats: &Stats) -> Vec<u8> {
    let now = now_ms();
    serde_json::to_vec(&File {
        format: FORMAT.into(),
        version: VERSION,
        saved_ms: now,
        stats: stats.snapshot(now),
    })
    .unwrap_or_default()
}

/// Parse a snapshot file. Err is a user-facing reason.
pub fn decode(data: &[u8]) -> Result<(u64, StatsSnap), String> {
    let v: Value = serde_json::from_slice(data).map_err(|e| format!("not JSON: {e}"))?;
    if v["format"] != FORMAT {
        return Err("not a denali statistics snapshot".into());
    }
    let ver = v["version"].as_u64().unwrap_or(0);
    if ver != VERSION as u64 {
        return Err(format!(
            "snapshot version {ver}, this build reads version {VERSION}"
        ));
    }
    let f: File = serde_json::from_value(v).map_err(|e| format!("bad snapshot: {e}"))?;
    Ok((f.saved_ms, f.stats))
}

#[derive(Default)]
pub struct PersistState {
    pub path: Option<PathBuf>,
    pub interval_secs: u64,
    pub loaded_ms: AtomicU64,
    pub loaded_saved_ms: AtomicU64,
    pub last_saved_ms: AtomicU64,
    pub saves: AtomicU64,
    pub errors: AtomicU64,
    pub last_error: Mutex<Option<String>>,
}

impl PersistState {
    pub fn json(&self) -> Value {
        let ms = |a: &AtomicU64| match a.load(Relaxed) {
            0 => Value::Null,
            v => json!(v),
        };
        json!({
            "enabled": self.path.is_some() && self.interval_secs > 0,
            "path": self.path.as_ref().map(|p| p.display().to_string()),
            "interval_secs": self.interval_secs,
            "loaded_ms": ms(&self.loaded_ms),
            "loaded_snapshot_saved_ms": ms(&self.loaded_saved_ms),
            "last_saved_ms": ms(&self.last_saved_ms),
            "saves": self.saves.load(Relaxed),
            "errors": self.errors.load(Relaxed),
            "last_error": self.last_error.lock().clone(),
        })
    }

    /// Load the snapshot into `stats` (fresh). Missing file = nothing to do.
    pub fn load(&self, stats: &Stats) {
        let Some(p) = &self.path else { return };
        let data = match std::fs::read(p) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                tracing::warn!(path = %p.display(), error = %e, "statistics snapshot unreadable; starting empty");
                *self.last_error.lock() = Some(format!("load: {e}"));
                return;
            }
        };
        match decode(&data) {
            Ok((saved, snap)) => {
                let now = now_ms();
                stats.restore(&snap, now);
                self.loaded_ms.store(now, Relaxed);
                self.loaded_saved_ms.store(saved, Relaxed);
                tracing::info!(path = %p.display(), saved_ms = saved, since_ms = snap.since_ms, "statistics snapshot loaded");
            }
            Err(e) => {
                tracing::warn!(path = %p.display(), error = %e, "statistics snapshot ignored; starting empty");
                *self.last_error.lock() = Some(format!("load: {e}"));
            }
        }
    }

    pub fn save(&self, stats: &Stats) {
        let Some(p) = &self.path else { return };
        match write_atomic(p, &encode(stats)) {
            Ok(()) => {
                self.last_saved_ms.store(now_ms(), Relaxed);
                self.saves.fetch_add(1, Relaxed);
            }
            Err(e) => {
                self.errors.fetch_add(1, Relaxed);
                let first = self
                    .last_error
                    .lock()
                    .replace(format!("save: {e}"))
                    .is_none();
                if first || self.errors.load(Relaxed).is_multiple_of(60) {
                    tracing::warn!(path = %p.display(), error = %e, "statistics snapshot not saved");
                }
            }
        }
    }
}

pub enum Ctl {
    SaveNow(SyncSender<()>),
}

/// Periodic saver. Stops when the auditor (the owner of `stats`) is dropped.
pub fn spawn(state: Arc<PersistState>, stats: Weak<Stats>) -> std::io::Result<SyncSender<Ctl>> {
    let (tx, rx) = sync_channel::<Ctl>(4);
    let every = Duration::from_secs(state.interval_secs.max(1));
    std::thread::Builder::new()
        .name("denali-stats".into())
        .spawn(move || run(state, stats, rx, every))?;
    Ok(tx)
}

fn run(state: Arc<PersistState>, stats: Weak<Stats>, rx: Receiver<Ctl>, every: Duration) {
    loop {
        let ack = match rx.recv_timeout(every) {
            Ok(Ctl::SaveNow(ack)) => Some(ack),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let Some(s) = stats.upgrade() else { return };
        state.save(&s);
        drop(s);
        if let Some(a) = ack {
            let _ = a.send(());
        }
    }
}
