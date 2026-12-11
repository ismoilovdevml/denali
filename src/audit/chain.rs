//! Tamper-evident JSONL chain: line format, hashing, the file writer (rotation, resume) and verification.
//!
//! Every line is one JSON object. The writer appends three chain fields to the serialized record:
//!
//! ```text
//! {"id":"…",…,"seq":41,"prev":"<64 hex>","alg":"hmac-sha256","hash":"<64 hex>"}
//! ```
//!
//! `body` is the line without its trailing `,"hash":"…"` member (so it ends in `"alg":"…"}`), and
//!
//! ```text
//! hash = HMAC-SHA256(key, prev || "\n" || body)   when a key is configured   (alg = "hmac-sha256")
//! hash = SHA-256(prev || "\n" || body)            otherwise                    (alg = "sha256")
//! ```
//!
//! `body` contains the record, its `seq` and `prev`, so a change to any byte, a deleted, inserted or
//! reordered line breaks the chain at that point. The first record of a fresh log links to
//! [`GENESIS`]; after rotation the first line of the new file links to the last hash of the old one.
//!
//! Threat model: plain SHA-256 detects accidental corruption and partial edits, but an attacker who can
//! rewrite the whole file can recompute every hash. Only HMAC mode (key kept off the box or at least
//! unreadable to the attacker) resists that. Neither mode can detect removal of the newest records
//! (tail truncation) on its own: anchor the chain head (`seq`, `hash`), which the writer logs every
//! minute, somewhere external and compare.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const ALG_HMAC: &str = "hmac-sha256";
pub const ALG_SHA: &str = "sha256";
/// Length of `,"hash":"` + 64 hex + `"}`.
const HASH_SUFFIX_LEN: usize = 9 + 64 + 2;

/// Chain hasher: HMAC when a key is present, plain SHA-256 otherwise.
#[derive(Clone)]
pub struct Hasher {
    key: Option<Vec<u8>>,
}

impl Hasher {
    pub fn new(key: Option<Vec<u8>>) -> Self {
        Self {
            key: key.filter(|k| !k.is_empty()),
        }
    }
    pub fn alg(&self) -> &'static str {
        if self.key.is_some() {
            ALG_HMAC
        } else {
            ALG_SHA
        }
    }
    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }
    pub fn digest(&self, prev: &str, body: &[u8]) -> String {
        match &self.key {
            Some(k) => {
                let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(k)
                    .expect("HMAC accepts any key length");
                m.update(prev.as_bytes());
                m.update(b"\n");
                m.update(body);
                hex::encode(m.finalize().into_bytes())
            }
            None => {
                let mut h = Sha256::new();
                h.update(prev.as_bytes());
                h.update(b"\n");
                h.update(body);
                hex::encode(h.finalize())
            }
        }
    }
}

/// Current end of the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    /// Sequence number the next record will get.
    pub next_seq: u64,
    /// Hash of the last record (GENESIS for an empty chain).
    pub hash: String,
}

impl Default for Head {
    fn default() -> Self {
        Self {
            next_seq: 0,
            hash: GENESIS.into(),
        }
    }
}

/// Build one chained line (with trailing newline) from a serialized JSON object and advance `head`.
pub fn chain_line(hasher: &Hasher, head: &mut Head, record_json: &[u8]) -> Vec<u8> {
    debug_assert!(record_json.first() == Some(&b'{') && record_json.last() == Some(&b'}'));
    let inner = &record_json[..record_json.len() - 1];
    let mut body = Vec::with_capacity(record_json.len() + 200);
    body.extend_from_slice(inner);
    if inner.len() > 1 {
        body.push(b',');
    }
    body.extend_from_slice(
        format!(
            "\"seq\":{},\"prev\":\"{}\",\"alg\":\"{}\"}}",
            head.next_seq,
            head.hash,
            hasher.alg()
        )
        .as_bytes(),
    );
    let hash = hasher.digest(&head.hash, &body);
    body.pop(); // drop the closing brace, then append the hash member
    body.extend_from_slice(format!(",\"hash\":\"{hash}\"}}\n").as_bytes());
    head.next_seq += 1;
    head.hash = hash;
    body
}

/// Split a stored line into (`body` that was hashed, stored hash). None when the suffix is malformed.
fn split_line(line: &[u8]) -> Option<(Vec<u8>, &str)> {
    if line.len() < HASH_SUFFIX_LEN + 2 {
        return None;
    }
    let (head, suffix) = line.split_at(line.len() - HASH_SUFFIX_LEN);
    if !suffix.starts_with(b",\"hash\":\"") || !suffix.ends_with(b"\"}") {
        return None;
    }
    let hash = std::str::from_utf8(&suffix[9..9 + 64]).ok()?;
    if !hash
        .bytes()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return None;
    }
    let mut body = Vec::with_capacity(head.len() + 1);
    body.extend_from_slice(head);
    body.push(b'}');
    Some((body, hash))
}

/// Parse the chain fields of a line: (seq, hash). Used when resuming.
fn parse_tail(line: &[u8]) -> Option<(u64, String)> {
    let v: serde_json::Value = serde_json::from_slice(line).ok()?;
    let seq = v.get("seq")?.as_u64()?;
    let hash = v.get("hash")?.as_str()?.to_string();
    (hash.len() == 64).then_some((seq, hash))
}

/// Path of rotated file `n` (1 = newest rotated).
pub fn rotated(path: &Path, n: usize) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}

/// Appends chained lines to a file with size-based rotation. Not thread-safe; owned by the writer thread.
pub struct FileSink {
    path: PathBuf,
    max_bytes: u64,
    max_files: usize,
    fsync: bool,
    file: Option<BufWriter<File>>,
    size: u64,
}

impl FileSink {
    /// Opens (creating if needed) and returns the head found on disk.
    pub fn open(
        path: PathBuf,
        max_bytes: u64,
        max_files: usize,
        fsync: bool,
    ) -> std::io::Result<(Self, Head)> {
        let mut s = Self {
            path,
            max_bytes,
            max_files,
            fsync,
            file: None,
            size: 0,
        };
        let head = s.reopen()?;
        Ok((s, head))
    }

    /// (Re)open the active file and read the chain head from its tail (or the newest rotated file).
    fn reopen(&mut self) -> std::io::Result<Head> {
        if let Some(dir) = self.path.parent()
            && !dir.as_os_str().is_empty()
        {
            std::fs::create_dir_all(dir)?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&self.path)?;
        let len = repair_partial_tail(&mut f, &self.path)?;
        let mut head = read_head(&mut f, len)?;
        if head.is_none() && len == 0 {
            let prev = rotated(&self.path, 1);
            if let Ok(mut pf) = File::open(&prev) {
                let plen = pf.metadata()?.len();
                head = read_head(&mut pf, plen)?;
            }
        }
        self.size = len;
        self.file = Some(BufWriter::with_capacity(64 * 1024, f));
        Ok(match head {
            Some((seq, hash)) => Head {
                next_seq: seq + 1,
                hash,
            },
            None if len > 0 => {
                tracing::error!(path = %self.path.display(), "audit log tail is not a chained record; starting a new chain segment");
                Head::default()
            }
            None => Head::default(),
        })
    }

    pub fn write_line(&mut self, line: &[u8]) -> std::io::Result<()> {
        if self.max_bytes > 0 && self.size > 0 && self.size + line.len() as u64 > self.max_bytes {
            self.rotate()?;
        }
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("audit file closed"))?;
        f.write_all(line)?;
        self.size += line.len() as u64;
        Ok(())
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        if let Some(f) = self.file.as_mut() {
            f.flush()?;
            if self.fsync {
                f.get_ref().sync_data()?;
            }
        }
        Ok(())
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        if let Some(mut f) = self.file.take() {
            f.flush()?;
            f.get_ref().sync_data()?;
        }
        if self.max_files == 0 {
            std::fs::remove_file(&self.path)?;
        } else {
            let _ = std::fs::remove_file(rotated(&self.path, self.max_files));
            for i in (1..self.max_files).rev() {
                let from = rotated(&self.path, i);
                if from.exists() {
                    std::fs::rename(&from, rotated(&self.path, i + 1))?;
                }
            }
            std::fs::rename(&self.path, rotated(&self.path, 1))?;
        }
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&self.path)?;
        self.file = Some(BufWriter::with_capacity(64 * 1024, f));
        self.size = 0;
        tracing::info!(path = %self.path.display(), "audit log rotated");
        Ok(())
    }

    /// Drop the handle after an I/O error; the next write reopens and re-reads the head from disk.
    pub fn reset(&mut self) -> std::io::Result<Head> {
        self.file = None;
        self.reopen()
    }
}

/// A crash can leave a half-written last line. It was never a committed record: cut it off so the chain
/// stays verifiable, and say so loudly.
fn repair_partial_tail(f: &mut File, path: &Path) -> std::io::Result<u64> {
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(0);
    }
    let mut last = [0u8; 1];
    f.seek(SeekFrom::Start(len - 1))?;
    f.read_exact(&mut last)?;
    if last[0] == b'\n' {
        return Ok(len);
    }
    let keep = match last_newline(f, len)? {
        Some(pos) => pos + 1,
        None => 0,
    };
    tracing::warn!(path = %path.display(), cut_bytes = len - keep, "audit log ended with a partial line (crash?); truncating it");
    f.set_len(keep)?;
    Ok(keep)
}

/// Byte offset of the last '\n' strictly before `end`.
fn last_newline(f: &mut File, end: u64) -> std::io::Result<Option<u64>> {
    let mut pos = end;
    let mut buf = vec![0u8; 64 * 1024];
    while pos > 0 {
        let start = pos.saturating_sub(buf.len() as u64);
        let n = (pos - start) as usize;
        f.seek(SeekFrom::Start(start))?;
        f.read_exact(&mut buf[..n])?;
        if let Some(i) = memchr_rev(b'\n', &buf[..n]) {
            return Ok(Some(start + i as u64));
        }
        pos = start;
    }
    Ok(None)
}

fn memchr_rev(needle: u8, hay: &[u8]) -> Option<usize> {
    hay.iter().rposition(|&b| b == needle)
}

/// Read the last complete line of a file that ends with '\n' and parse its chain fields.
fn read_head(f: &mut File, len: u64) -> std::io::Result<Option<(u64, String)>> {
    if len == 0 {
        return Ok(None);
    }
    let start = last_newline(f, len - 1)?.map(|p| p + 1).unwrap_or(0);
    let mut line = vec![0u8; (len - 1 - start) as usize];
    f.seek(SeekFrom::Start(start))?;
    f.read_exact(&mut line)?;
    Ok(parse_tail(&line))
}

#[derive(Debug)]
pub struct ChainCheck {
    pub records: u64,
    pub files: Vec<String>,
    pub first_seq: Option<u64>,
    pub last_seq: Option<u64>,
    pub last_hash: Option<String>,
    pub alg: Option<String>,
    pub bad: Option<(String, u64, String)>,
}

/// Files that make up the chain for `path`, oldest first: every `path.N` sibling (highest N first,
/// gaps included so a deleted middle file shows up as a chain break), then `path` itself.
pub fn chain_files(path: &Path) -> Vec<PathBuf> {
    let mut nums: Vec<usize> = Vec::new();
    if let (Some(name), Some(dir)) = (path.file_name().and_then(|n| n.to_str()), path.parent()) {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        let prefix = format!("{name}.");
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if let Some(n) = e
                    .file_name()
                    .to_str()
                    .and_then(|f| f.strip_prefix(&prefix))
                    .and_then(|d| d.parse::<usize>().ok())
                    .filter(|n| *n > 0)
                {
                    nums.push(n);
                }
            }
        }
    }
    nums.sort_unstable_by(|a, b| b.cmp(a));
    let mut files: Vec<PathBuf> = nums.into_iter().map(|n| rotated(path, n)).collect();
    if path.exists() || files.is_empty() {
        files.push(path.to_path_buf());
    }
    files
}

/// Recompute the chain across `files` (oldest first). `key` must be the HMAC key for HMAC chains.
pub fn verify_files(files: &[PathBuf], key: Option<&[u8]>) -> std::io::Result<ChainCheck> {
    let hasher = Hasher::new(key.map(|k| k.to_vec()));
    let mut out = ChainCheck {
        records: 0,
        files: files.iter().map(|p| p.display().to_string()).collect(),
        first_seq: None,
        last_seq: None,
        last_hash: None,
        alg: None,
        bad: None,
    };
    let mut expect: Option<(u64, String)> = None;
    for path in files {
        let name = path.display().to_string();
        let data = std::fs::read(path)?;
        let mut lineno = 0u64;
        let mut rest: &[u8] = &data;
        while !rest.is_empty() {
            lineno += 1;
            let (line, complete) = match rest.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    let l = &rest[..i];
                    rest = &rest[i + 1..];
                    (l, true)
                }
                None => {
                    let l = rest;
                    rest = &[];
                    (l, false)
                }
            };
            let fail = |msg: String| Some((name.clone(), lineno, msg));
            if !complete {
                out.bad = fail("last line has no newline (truncated write or cut file)".into());
                return Ok(out);
            }
            if line.is_empty() {
                out.bad = fail("empty line inside the log".into());
                return Ok(out);
            }
            let v: serde_json::Value = match serde_json::from_slice(line) {
                Ok(v) => v,
                Err(e) => {
                    out.bad = fail(format!(
                        "not a valid JSON record ({e}): modified or truncated"
                    ));
                    return Ok(out);
                }
            };
            let seq = v.get("seq").and_then(|x| x.as_u64());
            let prev = v.get("prev").and_then(|x| x.as_str());
            let alg = v.get("alg").and_then(|x| x.as_str());
            let (Some(seq), Some(prev), Some(alg)) = (seq, prev, alg) else {
                out.bad = fail("record has no seq/prev/alg chain fields".into());
                return Ok(out);
            };
            match alg {
                ALG_HMAC if !hasher.has_key() => {
                    out.bad = fail("record is HMAC-chained: pass the audit key with --key-file <file> (or set DENALI_AUDIT_KEY / DENALI_AUDIT_KEY_FILE)".into());
                    return Ok(out);
                }
                ALG_SHA if hasher.has_key() => {
                    out.bad = fail("record uses plain sha256 while a key was supplied: unauthenticated record in an HMAC chain".into());
                    return Ok(out);
                }
                ALG_HMAC | ALG_SHA => {}
                other => {
                    out.bad = fail(format!("unknown chain algorithm {other:?}"));
                    return Ok(out);
                }
            }
            match &expect {
                None => {
                    if seq == 0 && prev != GENESIS {
                        out.bad = fail("seq 0 does not link to the genesis hash".into());
                        return Ok(out);
                    }
                    out.first_seq = Some(seq);
                }
                Some((eseq, ehash)) => {
                    if seq != *eseq {
                        out.bad = fail(format!(
                            "sequence break: expected seq {eseq}, found {seq} (line deleted, inserted or reordered)"
                        ));
                        return Ok(out);
                    }
                    if prev != ehash {
                        out.bad = fail(format!(
                            "prev does not match the hash of seq {} (chain broken)",
                            eseq - 1
                        ));
                        return Ok(out);
                    }
                }
            }
            let Some((body, stored)) = split_line(line) else {
                out.bad = fail("hash field missing or malformed".into());
                return Ok(out);
            };
            if v.get("hash").and_then(|x| x.as_str()) != Some(stored) {
                out.bad = fail("hash field is not the last member of the record".into());
                return Ok(out);
            }
            let computed = hasher.digest(prev, &body);
            if !ct_eq(computed.as_bytes(), stored.as_bytes()) {
                out.bad = fail(if hasher.has_key() {
                    "hash mismatch: record modified, or wrong key".into()
                } else {
                    "hash mismatch: record modified".into()
                });
                return Ok(out);
            }
            out.records += 1;
            out.last_seq = Some(seq);
            out.last_hash = Some(stored.to_string());
            out.alg = Some(alg.to_string());
            expect = Some((seq + 1, stored.to_string()));
        }
    }
    Ok(out)
}

/// Constant-time byte comparison (length is not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
