//! `~/.config/denali/ctl.toml`: the server and token saved by `denali ctl login` (mode 0600).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CtlFile {
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
}

/// `--config`, else `DENALI_CTL_CONFIG`, else `$XDG_CONFIG_HOME/denali/ctl.toml`, else
/// `~/.config/denali/ctl.toml`.
pub fn default_path(flag: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = flag {
        return Some(p.to_path_buf());
    }
    if let Some(p) = std::env::var_os("DENALI_CTL_CONFIG").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(p));
    }
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(x).join("denali").join("ctl.toml"));
    }
    std::env::var_os("HOME").filter(|v| !v.is_empty()).map(|h| {
        PathBuf::from(h)
            .join(".config")
            .join("denali")
            .join("ctl.toml")
    })
}

/// Read the file; a missing file is empty. Warns when others can read it.
pub fn load(path: &Path) -> anyhow::Result<CtlFile> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(CtlFile::default()),
        Err(e) => anyhow::bail!("{}: {e}", path.display()),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = std::fs::metadata(path)
            && m.permissions().mode() & 0o077 != 0
        {
            eprintln!(
                "warning: {} is readable by other users; run chmod 600 on it",
                path.display()
            );
        }
    }
    toml::from_str(&text).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
}

/// Write the file with mode 0600 (directory 0700 when created), atomically.
pub fn save(path: &Path, f: &CtlFile) -> anyhow::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty())
        && !dir.exists()
    {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(dir)
            .map_err(|e| anyhow::anyhow!("{}: {e}", dir.display()))?;
    }
    let text = toml::to_string(f)?;
    crate::persist::write_private_atomic(path, text.trim_end().as_bytes())
}

/// Remove the file. Returns whether it existed.
pub fn remove(path: &Path) -> anyhow::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(anyhow::anyhow!("{}: {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_load_remove_0600() {
        let dir = std::env::temp_dir().join(format!(
            "denali-ctl-cfg-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let p = dir.join("nested").join("ctl.toml");
        assert_eq!(load(&p).unwrap(), CtlFile::default());
        let f = CtlFile {
            server: Some("https://waf.example.com".into()),
            token: Some("dnl_0123456789ab_x".into()),
            ca_file: None,
        };
        save(&p, &f).unwrap();
        assert_eq!(load(&p).unwrap(), f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(p.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        assert!(remove(&p).unwrap());
        assert!(!remove(&p).unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }
}
