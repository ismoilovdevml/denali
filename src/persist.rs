//! Small on-disk state of the bot guard: the generated challenge secret and the ban journal.
//!
//! Both live in `bot.state_dir` (default: the audit log's directory; nothing is persisted when
//! neither is set). Files are created with mode 0600 on Unix.
//!
//! * `denali-challenge.key`: 32 random bytes, hex. Written once (create-new), never rewritten.
//! * `denali-bans.jsonl`: append-only journal of `ban` / `unban` records, written by one
//!   background thread fed through a bounded channel (the request path never touches the disk).
//!   On start it is replayed (expired entries dropped) and compacted into a snapshot of the live
//!   bans; it is compacted again whenever it grows past twice the live set (and 10k lines).

use crate::config::Config;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::time::Duration;

pub const SECRET_FILE: &str = "denali-challenge.key";
pub const BANS_FILE: &str = "denali-bans.jsonl";

/// `bot.state_dir`, else the directory of `audit.path`, else None (memory only).
pub fn state_dir(cfg: &Config) -> Option<PathBuf> {
    if !cfg.bot.state_dir.trim().is_empty() {
        return Some(PathBuf::from(cfg.bot.state_dir.trim()));
    }
    let a = cfg.audit.path.as_deref().filter(|p| !p.is_empty())?;
    let parent = Path::new(a).parent().unwrap_or(Path::new(""));
    Some(if parent.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        parent.to_path_buf()
    })
}

fn create_private(path: &Path, new: bool) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true);
    if new {
        o.create_new(true);
    } else {
        o.create(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// Replace `path` atomically with `data`: a 0600 temp file in the same directory (created with that
/// mode, never wider), fsync, rename, fsync the directory. Callers serialize concurrent writers.
pub fn write_private_atomic(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".tmp-{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = create_private(&tmp, true)?;
        f.write_all(data)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(anyhow::anyhow!("{}: {e}", path.display()));
    }
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn open_append(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// Read the challenge secret from `dir`, generating and saving it on first use.
pub fn load_or_create_secret(dir: &Path) -> anyhow::Result<[u8; 32]> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(SECRET_FILE);
    let parse = |text: &str| -> anyhow::Result<[u8; 32]> {
        let raw = hex::decode(text.trim())
            .map_err(|e| anyhow::anyhow!("{}: not hex: {e}", path.display()))?;
        <[u8; 32]>::try_from(raw.as_slice())
            .map_err(|_| anyhow::anyhow!("{}: expected 32 bytes", path.display()))
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(m) = std::fs::metadata(&path)
                    && m.permissions().mode() & 0o077 != 0
                {
                    tracing::warn!(path = %path.display(), "challenge secret is readable by group/others; chmod 600 it");
                }
            }
            return parse(&text);
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(anyhow::anyhow!("{}: {e}", path.display()));
        }
        Err(_) => {}
    }
    let mut secret = [0u8; 32];
    rand::fill(&mut secret);
    match create_private(&path, true) {
        Ok(mut f) => {
            f.write_all(format!("{}\n", hex::encode(secret)).as_bytes())?;
            f.sync_all()?;
            tracing::info!(path = %path.display(), "generated the challenge secret (share it across a cluster)");
            Ok(secret)
        }
        // Another process created it first: use theirs.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            parse(&std::fs::read_to_string(&path)?)
        }
        Err(e) => Err(anyhow::anyhow!("{}: {e}", path.display())),
    }
}

/// One line of the ban journal.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum BanRecord {
    Ban {
        ip: IpAddr,
        created_ms: u64,
        /// 0 = permanent.
        until_ms: u64,
        reason: String,
    },
    Unban {
        ip: IpAddr,
    },
}

/// Read a journal; malformed lines are skipped (a torn last line after a crash is normal).
pub fn read_journal(path: &Path) -> std::io::Result<Vec<BanRecord>> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    let mut bad = 0usize;
    for line in BufReader::new(f).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<BanRecord>(&line) {
            Ok(r) => out.push(r),
            Err(_) => bad += 1,
        }
    }
    if bad > 0 {
        tracing::warn!(path = %path.display(), bad, "skipped malformed ban journal lines");
    }
    Ok(out)
}

/// Replace the journal atomically with `records` (temp file, fsync, rename).
pub fn write_snapshot(path: &Path, records: &[BanRecord]) -> std::io::Result<()> {
    let tmp = path.with_extension("jsonl.tmp");
    {
        let mut w = BufWriter::new(create_private(&tmp, false)?);
        for r in records {
            serde_json::to_writer(&mut w, r)?;
            w.write_all(b"\n")?;
        }
        w.flush()?;
        w.get_ref().sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

enum Msg {
    Rec(BanRecord),
    Flush(std::sync::mpsc::Sender<()>),
}

/// Append-only writer running on its own thread.
pub struct Journal {
    tx: SyncSender<Msg>,
    pub path: PathBuf,
    pub dropped: AtomicU64,
}

const QUEUE: usize = 8192;
const COMPACT_MIN_LINES: usize = 10_000;

impl Journal {
    /// Start the writer. `snapshot` returns the live bans for compaction (None once the owner is gone).
    pub fn start(
        path: PathBuf,
        snapshot: impl Fn() -> Option<Vec<BanRecord>> + Send + 'static,
        lines_now: usize,
    ) -> std::io::Result<Self> {
        let file = open_append(&path)?;
        let (tx, rx) = sync_channel::<Msg>(QUEUE);
        let p = path.clone();
        std::thread::Builder::new()
            .name("denali-bans".into())
            .spawn(move || writer(rx, p, file, snapshot, lines_now))?;
        Ok(Self {
            tx,
            path,
            dropped: AtomicU64::new(0),
        })
    }

    /// Queue a record; never blocks. A full queue drops the record (counted).
    pub fn send(&self, r: BanRecord) {
        match self.tx.try_send(Msg::Rec(r)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Wait (up to 5 s) until everything queued so far is on disk. Not for the request path.
    pub fn flush(&self) -> bool {
        let (ack, done) = std::sync::mpsc::channel();
        if self.tx.send(Msg::Flush(ack)).is_err() {
            return false;
        }
        done.recv_timeout(Duration::from_secs(5)).is_ok()
    }
}

fn writer(
    rx: Receiver<Msg>,
    path: PathBuf,
    file: File,
    snapshot: impl Fn() -> Option<Vec<BanRecord>>,
    mut lines: usize,
) {
    let mut w = BufWriter::new(file);
    let mut acks: Vec<std::sync::mpsc::Sender<()>> = Vec::new();
    while let Ok(first) = rx.recv() {
        let mut next = Some(first);
        // Drain whatever is queued, then write it as one batch.
        while let Some(m) = next.take() {
            match m {
                Msg::Rec(r) => {
                    if serde_json::to_writer(&mut w, &r).is_ok() && w.write_all(b"\n").is_ok() {
                        lines += 1;
                    }
                }
                Msg::Flush(a) => acks.push(a),
            }
            next = rx.try_recv().ok();
        }
        if let Err(e) = w.flush().and_then(|_| w.get_ref().sync_data()) {
            tracing::warn!(path = %path.display(), error = %e, "ban journal write failed");
        }
        if lines > COMPACT_MIN_LINES
            && let Some(live) = snapshot()
            && lines > live.len() * 2
        {
            match write_snapshot(&path, &live).and_then(|_| open_append(&path)) {
                Ok(f) => {
                    w = BufWriter::new(f);
                    lines = live.len();
                }
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "ban journal compaction failed")
                }
            }
        }
        for a in acks.drain(..) {
            let _ = a.send(());
        }
    }
    let _ = w.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "denali-persist-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn secret_is_created_once_private_and_reused() {
        let d = tmp("secret");
        let a = load_or_create_secret(&d).unwrap();
        let b = load_or_create_secret(&d).unwrap();
        assert_eq!(a, b);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(d.join(SECRET_FILE)).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }
        std::fs::write(d.join(SECRET_FILE), "zz").unwrap();
        assert!(load_or_create_secret(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn state_dir_resolution() {
        let mut c = Config::default();
        c.audit.path = Some("/var/lib/denali/audit.jsonl".into());
        assert_eq!(state_dir(&c), Some(PathBuf::from("/var/lib/denali")));
        c.audit.path = Some("audit.jsonl".into());
        assert_eq!(state_dir(&c), Some(PathBuf::from(".")));
        c.bot.state_dir = "/srv/denali".into();
        assert_eq!(state_dir(&c), Some(PathBuf::from("/srv/denali")));
        c.bot.state_dir.clear();
        c.audit.path = None;
        assert_eq!(state_dir(&c), None);
    }

    #[test]
    fn journal_appends_and_compacts() {
        let d = tmp("journal");
        let p = d.join(BANS_FILE);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let j = Journal::start(p.clone(), || Some(Vec::new()), 0).unwrap();
        j.send(BanRecord::Ban {
            ip,
            created_ms: 1,
            until_ms: 2,
            reason: "r".into(),
        });
        j.send(BanRecord::Unban { ip });
        assert!(j.flush());
        let back = read_journal(&p).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[1], BanRecord::Unban { ip });
        // A torn trailing line is skipped.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&p)
            .unwrap()
            .write_all(b"{\"op\":\"ban\",\"ip\"")
            .unwrap();
        assert_eq!(read_journal(&p).unwrap().len(), 2);
        // Past the compaction threshold the file shrinks to the live set (empty here).
        for i in 0..COMPACT_MIN_LINES + 1 {
            j.send(BanRecord::Unban { ip });
            if i % 1000 == 0 {
                assert!(j.flush());
            }
        }
        assert!(j.flush());
        assert_eq!(j.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(read_journal(&p).unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
