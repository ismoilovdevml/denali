//! Indexed event store (`[audit.index]`, opt-in): a redb file next to the audit log that answers
//! the console's searches over days of events in milliseconds instead of re-reading the log.
//!
//! The JSONL audit log stays the tamper-evident record; this index is a copy that can always be
//! rebuilt from it. When the index file is new (or deleted), it fills itself from the audit log in
//! the background, then follows the live events. The same event arriving from both is stored once.
//!
//! Hot path: [`Index::offer`] is a `try_send` into a bounded queue; a full queue counts a drop and
//! never waits. One thread writes batches, deletes events past `retention_days` and keeps the
//! stored data under `max_mb`.

mod query;
mod store;
#[cfg(test)]
mod tests;

pub use query::{Budget, Run};

use super::EventFilter;
use super::explore::{Facets, Page, Pager};
use crate::core::{Event, now_ms};
use parking_lot::Mutex;
use redb::Database;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};

/// `[audit.index]`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct IndexConfig {
    /// Keep an indexed copy of the logged events for fast console searches. Off by default.
    pub enabled: bool,
    /// Index file. Default: `denali-index.redb` next to the audit log (or in the working directory).
    pub path: Option<String>,
    /// Events older than this many days are deleted. 0 = keep until `max_mb`.
    pub retention_days: u64,
    /// Approximate upper bound for the index file, in MiB; the oldest events go first. About a
    /// third of it holds event data, the rest is B-tree structure (measured 1.8 to 2.9 times the
    /// data). The file keeps its largest size; freed pages are reused. 0 = no size limit.
    pub max_mb: u64,
    /// Events waiting to be written; beyond it they are dropped and counted (the audit log keeps them).
    pub queue_size: usize,
    /// Page cache, MiB.
    pub cache_mb: usize,
    /// Fill a new, empty index from the audit log at startup.
    pub backfill: bool,
}

impl Default for IndexConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: None,
            retention_days: 14,
            max_mb: 2048,
            queue_size: 65_536,
            cache_mb: 64,
            backfill: true,
        }
    }
}

impl IndexConfig {
    pub fn file(&self, audit_path: Option<&str>) -> PathBuf {
        if let Some(p) = self.path.as_deref().filter(|p| !p.is_empty()) {
            return PathBuf::from(p);
        }
        let dir = audit_path
            .filter(|p| !p.is_empty())
            .and_then(|p| Path::new(p).parent().map(Path::to_path_buf))
            .unwrap_or_default();
        dir.join("denali-index.redb")
    }
}

/// Counters shown in `/api/audit` and the console.
#[derive(Default)]
struct Counters {
    written: AtomicU64,
    duplicates: AtomicU64,
    dropped: AtomicU64,
    deleted: AtomicU64,
    write_errors: AtomicU64,
    backfill_read: AtomicU64,
    backfilling: AtomicBool,
    last_error: Mutex<Option<String>>,
}

enum Msg {
    Event(Arc<Event>),
    Flush(SyncSender<()>),
    /// Write what is queued and close the file (the handle is being dropped).
    Stop,
}

/// Handle to the index: share it, offer events to it, query it.
pub struct Index {
    db: Arc<Database>,
    path: PathBuf,
    tx: SyncSender<Msg>,
    n: Arc<Counters>,
    cfg: IndexConfig,
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for Index {
    /// The writer holds the file open; wait for it so the file can be opened again at once.
    fn drop(&mut self) {
        let _ = self.tx.send(Msg::Stop);
        if let Some(h) = self.writer.lock().take() {
            let _ = h.join();
        }
    }
}

const BATCH: usize = 2_000;
const BATCH_WAIT: Duration = Duration::from_millis(250);
const HOUSEKEEP_EVERY: Duration = Duration::from_secs(60);
const DELETE_CHUNK: usize = 10_000;
/// The file grows to 1.8-2.9 times the event data it holds (benchmark: 1M events = 886 MiB of
/// data in a 2,056 MiB file); data is capped at a third of `max_mb` so the file stays near it.
const FILE_PER_DATA: u64 = 3;

impl Index {
    /// Open (or create) the index and start its writer thread. `audit_path` is the audit log for
    /// the backfill; `redactor` is applied to backfilled records like the export does.
    pub fn open(
        cfg: &IndexConfig,
        audit_path: Option<&str>,
        redactor: Option<super::redact::Redactor>,
    ) -> anyhow::Result<Arc<Self>> {
        let path = cfg.file(audit_path);
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)
                .map_err(|e| anyhow::anyhow!("creating {}: {e}", dir.display()))?;
        }
        let db = Database::builder()
            .set_cache_size(cfg.cache_mb.max(4) * 1024 * 1024)
            .create(&path)
            .map_err(|e| anyhow::anyhow!("opening event index {}: {e}", path.display()))?;
        store::init(&db).map_err(|e| anyhow::anyhow!("event index {}: {e}", path.display()))?;
        let db = Arc::new(db);
        let (tx, rx) = sync_channel::<Msg>(cfg.queue_size.max(16));
        let n = Arc::new(Counters::default());
        let backfill = (cfg.backfill && store::meta(&db, "backfilled") == 0)
            .then(|| audit_path.map(PathBuf::from))
            .flatten();
        let w = Writer {
            db: db.clone(),
            n: n.clone(),
            cfg: cfg.clone(),
            backfill,
            redactor,
        };
        let h = std::thread::Builder::new()
            .name("denali-index".into())
            .spawn(move || w.run(rx))?;
        let idx = Arc::new(Self {
            db,
            path: path.clone(),
            tx,
            n,
            cfg: cfg.clone(),
            writer: Mutex::new(Some(h)),
        });
        tracing::info!(path = %path.display(), "event index opened");
        Ok(idx)
    }

    /// Queue an event for indexing. Never blocks.
    pub fn offer(&self, ev: &Arc<Event>) {
        match self.tx.try_send(Msg::Event(ev.clone())) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.n.dropped.fetch_add(1, Relaxed);
            }
        }
    }

    /// Wait until everything queued so far is written (tests, shutdown).
    pub fn flush_blocking(&self) {
        let (tx, rx) = sync_channel(1);
        if self.tx.send(Msg::Flush(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(30));
        }
    }

    /// One page of matching events, newest first, with the total number of matches.
    pub fn page(
        &self,
        f: &EventFilter,
        offset: usize,
        limit: usize,
        budget: Budget,
    ) -> Result<(Page, Run), String> {
        let mut pager = Pager::new(offset, limit, true);
        let want = (offset + limit) as u64;
        let run = query::scan(&self.db, f, budget, Some(want), |ev| {
            pager.offer(ev);
            true
        })
        .map_err(|e| e.to_string())?;
        let mut page = pager.finish();
        page.total = run.matched;
        Ok((page, run))
    }

    /// Feed every matching event to `acc` (facets for the explorer and dossiers).
    pub fn facets(
        &self,
        f: &EventFilter,
        mut acc: Facets,
        budget: Budget,
    ) -> Result<(Facets, Run), String> {
        let run = query::scan(&self.db, f, budget, None, |ev| {
            acc.offer(ev);
            true
        })
        .map_err(|e| e.to_string())?;
        Ok((acc, run))
    }

    /// Every matching event, newest first, until `visit` returns false or the budget runs out.
    pub fn scan(
        &self,
        f: &EventFilter,
        budget: Budget,
        visit: impl FnMut(&Arc<Event>) -> bool,
    ) -> Result<Run, String> {
        query::scan(&self.db, f, budget, None, visit).map_err(|e| e.to_string())
    }

    /// Status for `/api/audit` and the console.
    pub fn status(&self) -> serde_json::Value {
        let (events, oldest, newest) = store::span(&self.db).unwrap_or((0, None, None));
        let n = &self.n;
        serde_json::json!({
            "enabled": true,
            "path": self.path.display().to_string(),
            "events": events,
            "oldest_ms": oldest,
            "newest_ms": newest,
            "stored_bytes": store::meta(&self.db, "bytes"),
            "file_bytes": std::fs::metadata(&self.path).map(|m| m.len()).ok(),
            "max_mb": self.cfg.max_mb,
            "retention_days": self.cfg.retention_days,
            "written": n.written.load(Relaxed),
            "duplicates": n.duplicates.load(Relaxed),
            "dropped": n.dropped.load(Relaxed),
            "deleted": n.deleted.load(Relaxed),
            "write_errors": n.write_errors.load(Relaxed),
            "backfilling": n.backfilling.load(Relaxed),
            "backfill_read": n.backfill_read.load(Relaxed),
            "last_error": n.last_error.lock().clone(),
        })
    }
}

struct Writer {
    db: Arc<Database>,
    n: Arc<Counters>,
    cfg: IndexConfig,
    backfill: Option<PathBuf>,
    redactor: Option<super::redact::Redactor>,
}

impl Writer {
    fn error(&self, what: &str, e: impl std::fmt::Display) {
        self.n.write_errors.fetch_add(1, Relaxed);
        let msg = format!("{what}: {e}");
        tracing::error!(target: "denali::index", "{msg}");
        *self.n.last_error.lock() = Some(msg);
    }

    fn write(&self, batch: &mut Vec<Arc<Event>>) {
        if batch.is_empty() {
            return;
        }
        let refs: Vec<&Event> = batch.iter().map(|e| &**e).collect();
        match store::insert_batch(&self.db, &refs) {
            Ok((added, dup)) => {
                self.n.written.fetch_add(added, Relaxed);
                self.n.duplicates.fetch_add(dup, Relaxed);
            }
            Err(e) => self.error("writing events to the index", e),
        }
        batch.clear();
    }

    /// Delete events past the retention and, oldest first, beyond the size cap.
    fn housekeep(&self) {
        if self.cfg.retention_days > 0 {
            let cutoff =
                now_ms().saturating_sub(self.cfg.retention_days.saturating_mul(86_400_000));
            loop {
                match store::delete_oldest(&self.db, Some(cutoff), DELETE_CHUNK) {
                    Ok(0) => break,
                    Ok(n) => {
                        self.n.deleted.fetch_add(n, Relaxed);
                        if (n as usize) < DELETE_CHUNK {
                            break;
                        }
                    }
                    Err(e) => {
                        self.error("deleting expired events", e);
                        break;
                    }
                }
            }
        }
        if self.cfg.max_mb > 0 {
            let cap = self.cfg.max_mb.saturating_mul(1024 * 1024) / FILE_PER_DATA;
            // Once over the cap, down to 90% of it, so the next rounds have room.
            let target = cap / 10 * 9;
            let mut trimming = store::meta(&self.db, "bytes") > cap;
            while trimming {
                let over = store::meta(&self.db, "bytes").saturating_sub(target);
                let chunk = ((over / 1_000).max(1) as usize).min(DELETE_CHUNK);
                match store::delete_oldest(&self.db, None, chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        self.n.deleted.fetch_add(n, Relaxed);
                    }
                    Err(e) => {
                        self.error("deleting the oldest events (max_mb)", e);
                        break;
                    }
                }
                trimming = store::meta(&self.db, "bytes") > target;
            }
        }
    }

    /// Fill the index from the audit log, writing live events between chunks.
    /// Returns false when a Stop arrived during the backfill.
    fn run_backfill(&self, path: &Path, rx: &Receiver<Msg>) -> bool {
        self.n.backfilling.store(true, Relaxed);
        tracing::info!(target: "denali::index", audit = %path.display(), "filling the event index from the audit log");
        let t0 = Instant::now();
        let since = if self.cfg.retention_days > 0 {
            now_ms().saturating_sub(self.cfg.retention_days.saturating_mul(86_400_000))
        } else {
            0
        };
        let w = super::export::Window {
            filter: EventFilter::default(),
            from_ms: since,
            to_ms: 0,
            redactor: self.redactor.clone(),
        };
        let mut batch: Vec<Arc<Event>> = Vec::with_capacity(BATCH);
        let mut live: Vec<Arc<Event>> = Vec::new();
        let mut flushes: Vec<SyncSender<()>> = Vec::new();
        let mut stop = false;
        let res = super::export::scan_audit_file(path, &w, usize::MAX, |ev| {
            self.n.backfill_read.fetch_add(1, Relaxed);
            batch.push(Arc::new(ev.clone()));
            if batch.len() >= BATCH {
                self.write(&mut batch);
                // Live events keep flowing while the backfill runs.
                while let Ok(m) = rx.try_recv() {
                    match m {
                        Msg::Event(e) => live.push(e),
                        Msg::Flush(t) => flushes.push(t),
                        Msg::Stop => {
                            stop = true;
                            break;
                        }
                    }
                }
                self.write(&mut live);
            }
            !stop
        });
        self.write(&mut batch);
        self.write(&mut live);
        if stop {
            // Not finished: the next start fills the rest (duplicates are skipped).
            self.n.backfilling.store(false, Relaxed);
            for t in flushes {
                let _ = t.send(());
            }
            return false;
        }
        match res {
            Ok((read, sent)) => {
                if let Err(e) = store::set_meta(&self.db, "backfilled", now_ms()) {
                    self.error("event index", e);
                }
                tracing::info!(target: "denali::index", lines = read, events = sent, secs = t0.elapsed().as_secs(), "event index filled from the audit log");
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let _ = store::set_meta(&self.db, "backfilled", now_ms());
            }
            Err(e) => self.error("reading the audit log for the index", e),
        }
        for t in flushes {
            let _ = t.send(());
        }
        self.n.backfilling.store(false, Relaxed);
        self.housekeep();
        true
    }

    fn run(self, rx: Receiver<Msg>) {
        if let Some(p) = self.backfill.clone() {
            if !self.run_backfill(&p, &rx) {
                return;
            }
        } else {
            self.housekeep();
        }
        let mut batch: Vec<Arc<Event>> = Vec::with_capacity(BATCH);
        let mut last_hk = Instant::now();
        loop {
            match rx.recv_timeout(BATCH_WAIT) {
                Ok(Msg::Event(e)) => {
                    batch.push(e);
                    // Take what is already waiting, up to a batch.
                    while batch.len() < BATCH {
                        match rx.try_recv() {
                            Ok(Msg::Event(e)) => batch.push(e),
                            Ok(Msg::Flush(t)) => {
                                self.write(&mut batch);
                                let _ = t.send(());
                            }
                            Ok(Msg::Stop) => {
                                self.write(&mut batch);
                                return;
                            }
                            Err(_) => break,
                        }
                    }
                    self.write(&mut batch);
                }
                Ok(Msg::Flush(t)) => {
                    self.write(&mut batch);
                    let _ = t.send(());
                }
                Ok(Msg::Stop) => {
                    self.write(&mut batch);
                    return;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    self.write(&mut batch);
                    return;
                }
            }
            if last_hk.elapsed() >= HOUSEKEEP_EVERY {
                last_hk = Instant::now();
                self.housekeep();
            }
        }
    }
}
