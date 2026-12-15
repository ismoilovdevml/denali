//! Signed rule bundles: virtual-patch signatures shipped as data, without a new binary.
//!
//! A bundle is one file (`<name>.bundle`) holding a JSON envelope:
//!
//! ```json
//! {"format": "denali-bundle/1", "key": "<Ed25519 public key, base64>",
//!  "payload": "<the bundle JSON, base64>", "signature": "<Ed25519 signature of the payload bytes, base64>"}
//! ```
//!
//! The payload names the bundle and lists signatures in the same shape as the built-in packs
//! (`SigDef`): `{"name", "version", "published", "description", "signatures": [...]}`. Only
//! bundles signed by a key in `[bundles] trusted_keys` load; anything else (an unknown key, a
//! changed byte, a bad regex, an id that clashes) is refused with the reason on the Rules page,
//! and the WAF keeps running on what it had. Bundle signatures belong to existing packs and are
//! on wherever their pack is on (`detect.packs`, a route's `packs`); their ids start with `vb-`.
//!
//! Bundles live in `[bundles] dir` and are read at start and on every reload. For air-gapped
//! sites the console imports a bundle file carried in on removable media (`POST /api/bundles`):
//! verified, written to the directory, live at once. `denali bundle keygen | sign | verify`
//! makes and checks them.

use super::packs::{PACKS, SIGS, SigDef, compile_one};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const FORMAT: &str = "denali-bundle/1";
const MAX_FILE: usize = 4 * 1024 * 1024;
const MAX_SIGS: usize = 2000;

/// `[bundles]`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct BundleConfig {
    /// Directory of `*.bundle` files (also where console imports are written). Empty = off.
    pub dir: String,
    /// Ed25519 public keys (base64, 32 bytes) whose bundles are accepted.
    pub trusted_keys: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    format: String,
    key: String,
    payload: String,
    signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub published: String,
    #[serde(default)]
    pub description: String,
    pub signatures: Vec<SigDef>,
}

/// One verified bundle.
#[derive(Debug)]
pub struct Bundle {
    pub name: String,
    pub version: String,
    pub published: String,
    pub description: String,
    /// The signing key (base64).
    pub key: String,
    pub file: String,
    /// SHA-256 of the file, for the audit trail.
    pub sha256: String,
    pub signatures: Vec<Arc<SigDef>>,
}

/// What `[bundles] dir` holds: the bundles that loaded and the files that did not.
#[derive(Debug, Default)]
pub struct Loaded {
    pub bundles: Vec<Arc<Bundle>>,
    /// (file, reason)
    pub errors: Vec<(String, String)>,
}

impl Loaded {
    pub fn signatures(&self) -> Vec<Arc<SigDef>> {
        self.bundles
            .iter()
            .flat_map(|b| b.signatures.iter().cloned())
            .collect()
    }

    /// Signature id -> bundle name.
    pub fn origin(&self) -> HashMap<String, String> {
        self.bundles
            .iter()
            .flat_map(|b| b.signatures.iter().map(|s| (s.id.clone(), b.name.clone())))
            .collect()
    }

    pub fn json(&self, cfg: &BundleConfig) -> serde_json::Value {
        serde_json::json!({
            "dir": cfg.dir,
            "trusted_keys": cfg.trusted_keys,
            "bundles": self.bundles.iter().map(|b| serde_json::json!({
                "name": b.name, "version": b.version, "published": b.published,
                "description": b.description, "key": b.key, "file": b.file, "sha256": b.sha256,
                "signatures": b.signatures.iter().map(|s| serde_json::json!({
                    "id": s.id, "pack": s.pack, "cve": s.cve, "description": s.description,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "errors": self.errors.iter().map(|(f, e)| serde_json::json!({ "file": f, "error": e })).collect::<Vec<_>>(),
        })
    }
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !n.starts_with('.')
}

fn decode_key(k: &str) -> Result<Vec<u8>, String> {
    let raw = B64
        .decode(k.trim())
        .map_err(|_| "key is not base64".to_string())?;
    if raw.len() != 32 {
        return Err(format!("key is {} bytes, an Ed25519 key is 32", raw.len()));
    }
    Ok(raw)
}

impl BundleConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        for k in &self.trusted_keys {
            decode_key(k).map_err(|e| anyhow::anyhow!("bundles.trusted_keys {k:?}: {e}"))?;
        }
        if !self.dir.is_empty() && self.trusted_keys.is_empty() {
            anyhow::bail!(
                "bundles.dir is set but bundles.trusted_keys is empty: no bundle could load"
            );
        }
        Ok(())
    }
}

/// Check the envelope's signature against the trusted keys and every signature in it; `taken`
/// are the ids already in use (built-in and other bundles).
pub fn verify(
    cfg: &BundleConfig,
    bytes: &[u8],
    taken: &HashSet<String>,
) -> Result<(Payload, String), String> {
    if bytes.len() > MAX_FILE {
        return Err(format!("larger than {} MiB", MAX_FILE >> 20));
    }
    let env: Envelope =
        serde_json::from_slice(bytes).map_err(|e| format!("not a bundle envelope: {e}"))?;
    if env.format != FORMAT {
        return Err(format!("format {:?}, expected {FORMAT}", env.format));
    }
    let key = decode_key(&env.key)?;
    if !cfg
        .trusted_keys
        .iter()
        .any(|k| decode_key(k).is_ok_and(|t| t == key))
    {
        return Err(format!(
            "signed by {}, which is not in bundles.trusted_keys",
            env.key
        ));
    }
    let payload = B64
        .decode(env.payload.trim())
        .map_err(|_| "payload is not base64".to_string())?;
    let sig = B64
        .decode(env.signature.trim())
        .map_err(|_| "signature is not base64".to_string())?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &key)
        .verify(&payload, &sig)
        .map_err(|_| {
            "bad signature: the bundle was changed or signed with another key".to_string()
        })?;
    let p: Payload = serde_json::from_slice(&payload).map_err(|e| format!("payload: {e}"))?;
    if !valid_name(&p.name) {
        return Err(format!(
            "name {:?}: letters, digits, - _ . (at most 64)",
            p.name
        ));
    }
    if p.signatures.is_empty() || p.signatures.len() > MAX_SIGS {
        return Err(format!(
            "1 to {MAX_SIGS} signatures, not {}",
            p.signatures.len()
        ));
    }
    let mut ids = HashSet::new();
    for s in &p.signatures {
        let ok_id = s.id.starts_with("vb-")
            && s.id.len() <= 64
            && s.id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok_id {
            return Err(format!(
                "{:?}: ids are vb- followed by a-z, 0-9 and -",
                s.id
            ));
        }
        if taken.contains(&s.id) || !ids.insert(s.id.clone()) {
            return Err(format!("{}: id already in use", s.id));
        }
        if !PACKS.iter().any(|d| d.name == s.pack) {
            return Err(format!("{}: unknown pack {:?}", s.id, s.pack));
        }
        if s.description.trim().is_empty() {
            return Err(format!("{}: no description", s.id));
        }
        if s.score == 0 || s.score > crate::detect::rules::CRITICAL {
            return Err(format!(
                "{}: score 1 to {}",
                s.id,
                crate::detect::rules::CRITICAL
            ));
        }
        if s.path.is_none()
            && s.query.is_none()
            && s.param_name.is_none()
            && s.param_value.is_none()
            && s.header.is_none()
        {
            return Err(format!(
                "{}: no condition (path, query, param or header)",
                s.id
            ));
        }
        compile_one(&Arc::new(s.clone()))?;
    }
    Ok((p, env.key))
}

fn builtin_ids() -> HashSet<String> {
    SIGS.iter().map(|s| s.id.to_string()).collect()
}

fn bundle_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "bundle"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Read every `*.bundle` in `dir` (file-name order); refused files are listed in `errors`.
pub fn load_dir(cfg: &BundleConfig) -> Loaded {
    let mut out = Loaded::default();
    if cfg.dir.is_empty() {
        return out;
    }
    let dir = Path::new(&cfg.dir);
    if !dir.is_dir() {
        out.errors
            .push((cfg.dir.clone(), "directory does not exist".into()));
        return out;
    }
    let mut taken = builtin_ids();
    let mut names = HashSet::new();
    for path in bundle_files(dir) {
        let file = path.display().to_string();
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                out.errors.push((file, e.to_string()));
                continue;
            }
        };
        match verify(cfg, &bytes, &taken) {
            Ok((p, key)) => {
                if !names.insert(p.name.clone()) {
                    out.errors.push((
                        file,
                        format!("bundle {:?} is loaded from another file", p.name),
                    ));
                    continue;
                }
                taken.extend(p.signatures.iter().map(|s| s.id.clone()));
                out.bundles.push(Arc::new(Bundle {
                    name: p.name,
                    version: p.version,
                    published: p.published,
                    description: p.description,
                    key,
                    file,
                    sha256: hex::encode(Sha256::digest(&bytes)),
                    signatures: p.signatures.into_iter().map(Arc::new).collect(),
                }));
            }
            Err(e) => {
                tracing::warn!(target: "denali::bundle", file = %file, error = %e, "rule bundle refused");
                out.errors.push((file, e));
            }
        }
    }
    out
}

/// Verify an uploaded bundle and write it to `dir` as `<name>.bundle` (replacing an older
/// version of the same bundle). Returns (name, version, signatures).
pub fn install(
    cfg: &BundleConfig,
    current: &Loaded,
    bytes: &[u8],
) -> Result<(String, String, usize), String> {
    if cfg.dir.is_empty() {
        return Err("bundles.dir is not set".into());
    }
    // Ids of other bundles stay taken; the same bundle's own ids may be reused (a new version).
    let peek: Option<String> = serde_json::from_slice::<Envelope>(bytes)
        .ok()
        .and_then(|e| B64.decode(e.payload.trim()).ok())
        .and_then(|p| serde_json::from_slice::<Payload>(&p).ok())
        .map(|p| p.name);
    let mut taken = builtin_ids();
    for b in &current.bundles {
        if Some(&b.name) != peek.as_ref() {
            taken.extend(b.signatures.iter().map(|s| s.id.clone()));
        }
    }
    let (p, _) = verify(cfg, bytes, &taken)?;
    let dir = Path::new(&cfg.dir);
    let target = dir.join(format!("{}.bundle", p.name));
    let tmp = dir.join(format!(".{}.bundle.tmp", p.name));
    std::fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640));
    }
    // Another file holding the same bundle name would load twice: replace it.
    for b in &current.bundles {
        if b.name == p.name && Path::new(&b.file) != target {
            let _ = std::fs::remove_file(&b.file);
        }
    }
    std::fs::rename(&tmp, &target).map_err(|e| format!("rename to {}: {e}", target.display()))?;
    Ok((p.name, p.version, p.signatures.len()))
}

/// Delete a loaded bundle's file. False when no bundle has that name.
pub fn remove(current: &Loaded, name: &str) -> Result<bool, String> {
    let Some(b) = current.bundles.iter().find(|b| b.name == name) else {
        return Ok(false);
    };
    std::fs::remove_file(&b.file).map_err(|e| format!("delete {}: {e}", b.file))?;
    Ok(true)
}

/// A new signing key: (private key as base64 PKCS#8, public key as base64).
pub fn keygen() -> anyhow::Result<(String, String)> {
    use ring::signature::KeyPair;
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow::anyhow!("key generation failed"))?;
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow::anyhow!("key generation failed"))?;
    Ok((
        B64.encode(pkcs8.as_ref()),
        B64.encode(kp.public_key().as_ref()),
    ))
}

/// Sign a payload (the bundle JSON) with a base64 PKCS#8 private key: the envelope.
pub fn sign(private_key: &str, payload: &[u8]) -> anyhow::Result<String> {
    use ring::signature::KeyPair;
    let p: Payload = serde_json::from_slice(payload)
        .map_err(|e| anyhow::anyhow!("payload is not a bundle: {e}"))?;
    if !valid_name(&p.name) {
        anyhow::bail!("name {:?}: letters, digits, - _ .", p.name);
    }
    let der = B64
        .decode(private_key.trim())
        .map_err(|_| anyhow::anyhow!("private key is not base64"))?;
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(&der)
        .map_err(|_| anyhow::anyhow!("not an Ed25519 PKCS#8 private key"))?;
    let env = Envelope {
        format: FORMAT.into(),
        key: B64.encode(kp.public_key().as_ref()),
        payload: B64.encode(payload),
        signature: B64.encode(kp.sign(payload).as_ref()),
    };
    Ok(serde_json::to_string_pretty(&env)?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn payload(name: &str, id: &str) -> Vec<u8> {
        serde_json::json!({
            "name": name,
            "version": "2026.12.15",
            "published": "2026-12-15",
            "description": "Test bundle",
            "signatures": [{
                "id": id,
                "pack": "web",
                "cve": "CVE-2026-0001",
                "category": "rce",
                "description": "Acme gateway: command in the diag endpoint",
                "method": "POST",
                "path": "/acme/diag$",
                "param_value": "\\b(id|uname|whoami)\\b",
            }],
        })
        .to_string()
        .into_bytes()
    }

    fn dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "denali-bundles-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn signed_bundles_load_and_tampered_ones_do_not() {
        let (sk, pk) = keygen().unwrap();
        let (other_sk, _) = keygen().unwrap();
        let d = dir();
        let cfg = BundleConfig {
            dir: d.display().to_string(),
            trusted_keys: vec![pk.clone()],
        };
        cfg.validate().unwrap();
        let good = sign(&sk, &payload("acme", "vb-acme-001")).unwrap();
        std::fs::write(d.join("acme.bundle"), &good).unwrap();
        // Signed by a key nobody trusts.
        std::fs::write(
            d.join("rogue.bundle"),
            sign(&other_sk, &payload("rogue", "vb-rogue-001")).unwrap(),
        )
        .unwrap();
        // One byte of the payload changed after signing.
        let mut env: serde_json::Value = serde_json::from_str(&good).unwrap();
        let p = String::from_utf8(payload("acme2", "vb-acme-002")).unwrap();
        env["payload"] = B64.encode(p.replace("uname", "unamf")).into();
        std::fs::write(d.join("tampered.bundle"), env.to_string()).unwrap();
        let l = load_dir(&cfg);
        assert_eq!(l.bundles.len(), 1, "{:?}", l.errors);
        assert_eq!(l.bundles[0].name, "acme");
        assert_eq!(l.signatures()[0].id, "vb-acme-001");
        assert_eq!(l.errors.len(), 2);
        // The bundle's signature works wherever its pack is on.
        let mut c = crate::config::Config::default();
        c.detect.packs = vec!["web".into()];
        let e = crate::detect::Engine::for_config_with(&c, &l);
        let hit = |e: &crate::detect::Engine, body: &str| {
            let (m, u) = (http::Method::POST, http::Uri::from_static("/acme/diag"));
            let mut h = http::HeaderMap::new();
            h.insert(
                "content-type",
                "application/x-www-form-urlencoded".parse().unwrap(),
            );
            let v = crate::core::ReqView {
                client_ip: "203.0.113.5".parse().unwrap(),
                method: &m,
                uri: &u,
                path: "/acme/diag",
                query: "",
                headers: &h,
                body: body.as_bytes(),
                body_truncated: false,
                tls: None,
            };
            e.inspect(&v)
                .into_iter()
                .any(|f| f.rule_id == "vb-acme-001")
        };
        assert!(hit(&e, "host=x&cmd=uname"));
        assert!(!hit(&e, "host=x&cmd=ping"));
        let cat = e.catalog();
        let info = cat.iter().find(|r| r.id == "vb-acme-001").unwrap();
        assert_eq!(info.bundle.as_deref(), Some("acme"));
        c.detect.packs = vec!["java".into()];
        assert!(!hit(
            &crate::detect::Engine::for_config_with(&c, &l),
            "cmd=uname"
        ));
        assert!(
            l.errors
                .iter()
                .any(|(_, e)| e.contains("not in bundles.trusted_keys"))
        );
        assert!(l.errors.iter().any(|(_, e)| e.contains("bad signature")));
        // A new version replaces the old one; another bundle may not take its ids.
        let v2 = sign(&sk, &payload("acme", "vb-acme-001")).unwrap();
        assert!(install(&cfg, &l, v2.as_bytes()).is_ok());
        let clash = sign(&sk, &payload("acme-copy", "vb-acme-001")).unwrap();
        assert!(
            install(&cfg, &l, clash.as_bytes())
                .unwrap_err()
                .contains("already in use")
        );
        let builtin = sign(&sk, &payload("x", "vp-web-001")).unwrap();
        assert!(install(&cfg, &l, builtin.as_bytes()).is_err());
        let bad_re = String::from_utf8(payload("re", "vb-re-001"))
            .unwrap()
            .replace("/acme/diag$", "/acme/(diag");
        assert!(install(&cfg, &l, sign(&sk, bad_re.as_bytes()).unwrap().as_bytes()).is_err());
        assert!(remove(&l, "acme").unwrap());
        assert!(load_dir(&cfg).bundles.is_empty());
        let _ = std::fs::remove_dir_all(&d);
        // Config checks.
        assert!(
            BundleConfig {
                dir: "/x".into(),
                trusted_keys: vec![]
            }
            .validate()
            .is_err()
        );
        assert!(
            BundleConfig {
                dir: String::new(),
                trusted_keys: vec!["AAAA".into()]
            }
            .validate()
            .is_err()
        );
    }
}
