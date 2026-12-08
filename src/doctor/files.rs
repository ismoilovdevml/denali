//! File checks: referenced files exist and are readable (by us and by the service account),
//! secret files are not world-readable, writable paths are writable under the systemd sandbox.
//! Read-only: files are opened for reading, nothing is created or modified.

use super::{Level, Report};
use std::path::{Path, PathBuf};

/// The account the service runs as, when it differs from the user running the check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gids: Vec<u32>,
}

/// What we know about the systemd unit, if one is installed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unit {
    pub path: String,
    pub user: Option<String>,
    /// `ProtectSystem=` value (`strict`, `full`, `yes`/`true`).
    pub protect_system: Option<String>,
    pub protect_home: bool,
    /// `ReadWritePaths=` plus `/var/lib/<StateDirectory>` and friends.
    pub writable: Vec<PathBuf>,
}

#[derive(Clone, Debug, Default)]
pub struct Host {
    pub euid: u32,
    pub account: Option<Account>,
    pub unit: Option<Unit>,
}

const UNIT_PATHS: &[&str] = &[
    "/etc/systemd/system/denali.service",
    "/usr/lib/systemd/system/denali.service",
    "/lib/systemd/system/denali.service",
];

impl Host {
    pub fn detect() -> Self {
        let euid = current_euid();
        let unit = UNIT_PATHS
            .iter()
            .find_map(|p| std::fs::read_to_string(p).ok().map(|t| parse_unit(p, &t)));
        let name = unit
            .as_ref()
            .and_then(|u| u.user.clone())
            .unwrap_or_else(|| "denali".into());
        let account = lookup_account(&name).filter(|a| a.uid != euid);
        Self {
            euid,
            account,
            unit,
        }
    }

    /// Who the "can the service read/write this" checks are for.
    fn who(&self) -> String {
        match &self.account {
            Some(a) => format!("the service user {} (uid {})", a.name, a.uid),
            None => format!("the current user (uid {})", self.euid),
        }
    }
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}
#[cfg(not(unix))]
fn current_euid() -> u32 {
    u32::MAX
}

pub fn parse_unit(path: &str, text: &str) -> Unit {
    let mut u = Unit {
        path: path.to_string(),
        ..Default::default()
    };
    for line in text.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "User" if !v.is_empty() => u.user = Some(v.to_string()),
            "ProtectSystem" => u.protect_system = Some(v.to_ascii_lowercase()),
            "ProtectHome" => u.protect_home = matches!(v, "true" | "yes" | "read-only" | "tmpfs"),
            "ReadWritePaths" => u.writable.extend(
                v.split_whitespace()
                    .map(|p| PathBuf::from(p.trim_start_matches(['-', '+']))),
            ),
            "StateDirectory" => u
                .writable
                .extend(v.split_whitespace().map(|d| Path::new("/var/lib").join(d))),
            "LogsDirectory" => u
                .writable
                .extend(v.split_whitespace().map(|d| Path::new("/var/log").join(d))),
            "CacheDirectory" => u.writable.extend(
                v.split_whitespace()
                    .map(|d| Path::new("/var/cache").join(d)),
            ),
            "RuntimeDirectory" => u
                .writable
                .extend(v.split_whitespace().map(|d| Path::new("/run").join(d))),
            _ => {}
        }
    }
    u
}

fn lookup_account(name: &str) -> Option<Account> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    let (uid, gid) = passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 4 && f[0] == name).then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?)))?
    })?;
    let mut gids = vec![gid];
    if let Ok(groups) = std::fs::read_to_string("/etc/group") {
        for l in groups.lines() {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() >= 4
                && f[3].split(',').any(|m| m == name)
                && let Ok(g) = f[2].parse::<u32>()
            {
                gids.push(g);
            }
        }
    }
    Some(Account {
        name: name.to_string(),
        uid,
        gids,
    })
}

#[cfg(unix)]
fn mode_allows(meta: &std::fs::Metadata, a: &Account, bit: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    if a.uid == 0 {
        return true;
    }
    let m = meta.mode();
    if meta.uid() == a.uid {
        m & (bit << 6) != 0
    } else if a.gids.contains(&meta.gid()) {
        m & (bit << 3) != 0
    } else {
        m & bit != 0
    }
}

/// Can `a` reach and read (bit 4) / write (bit 2) `path`, by permission bits?
#[cfg(unix)]
fn account_can(a: &Account, path: &Path, bit: u32) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !mode_allows(&meta, a, bit) {
        return false;
    }
    let mut p = path.parent();
    while let Some(dir) = p {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::metadata(dir) {
            Ok(m) if mode_allows(&m, a, 1) => {}
            _ => return false,
        }
        p = dir.parent();
    }
    true
}
#[cfg(not(unix))]
fn account_can(_: &Account, _: &Path, _: u32) -> bool {
    true
}

#[cfg(unix)]
fn access_ok(path: &Path, mode: libc::c_int) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c` is a valid NUL-terminated path for the duration of the call.
    unsafe { libc::access(c.as_ptr(), mode) == 0 }
}

/// Is `dir` writable (create files in it) by the service account, or by us?
fn dir_writable(host: &Host, dir: &Path) -> bool {
    #[cfg(unix)]
    {
        match &host.account {
            Some(a) => account_can(a, dir, 2) && account_can(a, dir, 1),
            None => access_ok(dir, libc::W_OK | libc::X_OK),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (host, dir);
        true
    }
}

fn file_writable(host: &Host, file: &Path) -> bool {
    #[cfg(unix)]
    {
        match &host.account {
            Some(a) => account_can(a, file, 2),
            None => access_ok(file, libc::W_OK),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (host, file);
        true
    }
}

#[cfg(unix)]
fn mode_of(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}
#[cfg(not(unix))]
fn mode_of(_: &std::fs::Metadata) -> u32 {
    0o600
}

/// What a referenced file is, for the checks that apply.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// Certificates, CA bundles, databases, tables.
    Plain,
    /// Tokens, keys, passwords: also checked for loose permissions.
    Secret,
}

/// Check one referenced file. `missing` is the level when it does not exist or cannot be read
/// (Error when `denali run` would refuse to start). Returns the contents when readable.
pub fn check_file(
    r: &mut Report,
    host: &Host,
    section: &str,
    what: &str,
    path: &str,
    kind: FileKind,
    missing: Level,
) -> Option<Vec<u8>> {
    let p = Path::new(path);
    let meta = match std::fs::metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            r.push(
                missing,
                "file-missing",
                section,
                format!("{what} {path}: no such file"),
                Some("create the file or fix the path in the config"),
            );
            return None;
        }
        Err(e) => {
            r.push(
                missing,
                "file-unreadable",
                section,
                format!("{what} {path}: {e}"),
                Some("make the file and its directories readable by the user Denali runs as"),
            );
            return None;
        }
    };
    if !meta.is_file() {
        r.push(
            missing,
            "file-missing",
            section,
            format!("{what} {path}: not a regular file"),
            Some("point the setting at a file, not a directory"),
        );
        return None;
    }
    let data = match std::fs::read(p) {
        Ok(d) => d,
        Err(e) => {
            r.push(
                missing,
                "file-unreadable",
                section,
                format!("{what} {path}: {e} (as uid {})", host.euid),
                Some("make it readable by the user Denali runs as, e.g. chgrp denali FILE && chmod 640 FILE"),
            );
            return None;
        }
    };
    if kind == FileKind::Secret {
        let mode = mode_of(&meta);
        if mode & 0o004 != 0 {
            r.warn(
                "secret-file-perms",
                section,
                format!("{what} {path} is world-readable (mode {mode:04o})"),
                "chmod 640 FILE (owner root, group denali) or 600 owned by the service user",
            );
        } else if mode & 0o022 != 0 {
            r.warn(
                "secret-file-perms",
                section,
                format!("{what} {path} is writable by group or others (mode {mode:04o})"),
                "chmod 640 FILE: only the owner should be able to change a secret",
            );
        }
    }
    if let Some(a) = &host.account
        && !account_can(a, p, 4)
    {
        r.warn(
            "service-cannot-read",
            section,
            format!("{what} {path}: {} cannot read it", host.who()),
            "chgrp denali FILE && chmod 640 FILE (and make the directories searchable)",
        );
    }
    if let Some(u) = &host.unit
        && u.protect_home
        && ["/home", "/root", "/run/user"]
            .iter()
            .any(|h| p.starts_with(h))
    {
        r.warn(
            "service-cannot-read",
            section,
            format!("{what} {path} is under a home directory, hidden from the service by ProtectHome= in {}", u.path),
            "move the file to /etc/denali or /var/lib/denali",
        );
    }
    Some(data)
}

/// Is `dir` inside the paths the systemd sandbox leaves writable? None = no restriction known.
fn sandbox_blocks(unit: &Unit, dir: &Path) -> Option<String> {
    let ps = unit.protect_system.as_deref()?;
    let ro: &[&str] = match ps {
        "strict" => {
            let allowed = unit.writable.iter().any(|w| dir.starts_with(w))
                || dir.starts_with("/tmp")
                || dir.starts_with("/var/tmp")
                || dir.starts_with("/dev/shm");
            return (!allowed).then(|| {
                format!(
                    "ProtectSystem=strict in {} makes it read-only (writable: {})",
                    unit.path,
                    unit.writable
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            });
        }
        "full" => &["/usr", "/boot", "/efi", "/etc"],
        "yes" | "true" => &["/usr", "/boot", "/efi"],
        _ => return None,
    };
    let hit =
        ro.iter().any(|r| dir.starts_with(r)) && !unit.writable.iter().any(|w| dir.starts_with(w));
    hit.then(|| format!("ProtectSystem={ps} in {} makes it read-only", unit.path))
}

/// A path Denali writes to (`file` may not exist yet; its directory is created when missing).
pub fn check_writable(r: &mut Report, host: &Host, section: &str, what: &str, file: &Path) {
    let dir = match file.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let shown = file.display();
    if let Some(u) = &host.unit
        && dir.is_absolute()
        && let Some(why) = sandbox_blocks(u, &dir)
    {
        r.error(
            "systemd-read-only",
            section,
            format!("{what} {shown}: {why}"),
            "move it under /var/lib/denali, or add its directory to ReadWritePaths= in the unit",
        );
        return;
    }
    if file.exists() {
        if !file_writable(host, file) {
            r.error(
                "path-not-writable",
                section,
                format!("{what} {shown}: not writable by {}", host.who()),
                "chown denali:denali FILE (Denali appends to it)",
            );
            return;
        }
    } else {
        // Nearest existing ancestor must allow creating the rest.
        let mut d = dir.as_path();
        while !d.exists() {
            match d.parent() {
                Some(p) if !p.as_os_str().is_empty() => d = p,
                _ => break,
            }
        }
        if d.exists() && !dir_writable(host, d) {
            r.error(
                "path-not-writable",
                section,
                format!(
                    "{what} {shown}: {} cannot create files in {}",
                    host.who(),
                    d.display()
                ),
                "create the directory and chown it to the service user (install -d -o denali -g denali DIR)",
            );
            return;
        }
    }
    r.ok(
        "path-writable",
        section,
        format!("{what} {shown}: writable by {}", host.who()),
    );
}

/// Free and total bytes of the file system holding `path` (or its nearest existing ancestor).
pub fn disk_space(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut p = path;
        while !p.exists() {
            p = p.parent()?;
        }
        let p = if p.as_os_str().is_empty() {
            Path::new(".")
        } else {
            p
        };
        let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
        // SAFETY: zeroed statvfs is a valid out-parameter; `c` is NUL-terminated.
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
            return None;
        }
        #[allow(clippy::unnecessary_cast)] // the field types differ between platforms
        let (bs, avail, blocks) = (s.f_frsize as u64, s.f_bavail as u64, s.f_blocks as u64);
        Some((avail * bs, blocks * bs))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_parsing_and_sandbox() {
        let u = parse_unit(
            "/etc/systemd/system/denali.service",
            "[Service]\nUser=denali\nProtectSystem=strict\nProtectHome=true\nReadWritePaths=/var/lib/denali -/srv/logs\nStateDirectory=denali\n",
        );
        assert_eq!(u.user.as_deref(), Some("denali"));
        assert!(u.protect_home);
        assert!(sandbox_blocks(&u, Path::new("/var/lib/denali")).is_none());
        assert!(sandbox_blocks(&u, Path::new("/srv/logs/a")).is_none());
        assert!(sandbox_blocks(&u, Path::new("/var/log/denali")).is_some());
        let full = parse_unit("x", "ProtectSystem=full\n");
        assert!(sandbox_blocks(&full, Path::new("/etc/denali")).is_some());
        assert!(sandbox_blocks(&full, Path::new("/var/log")).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn account_permission_bits() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("denali-doctor-perm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("t");
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let stranger = Account {
            name: "nobody-test".into(),
            uid: 4_000_000,
            gids: vec![4_000_000],
        };
        assert!(!account_can(&stranger, &f, 4));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o604)).unwrap();
        assert!(account_can(&stranger, &f, 4));
        assert!(!account_can(&stranger, &f, 2));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
