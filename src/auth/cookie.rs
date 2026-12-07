//! Cookies: the session cookie, and the short-lived OIDC flow cookie.
//!
//! The flow cookie carries state, nonce, PKCE verifier, provider and return path between the
//! login redirect and the callback. It is sealed with ChaCha20-Poly1305 under a per-process
//! random key: tamper-proof (the "signed" requirement) and also confidential, so the PKCE verifier
//! is not readable from the browser. A restart invalidates in-flight logins only.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead::{CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

pub const SESSION_COOKIE: &str = "denali_session";
pub const FLOW_COOKIE: &str = "denali_oidc";
/// Flow cookie lifetime: the user has this long to finish at the IdP.
pub const FLOW_TTL_SECS: u64 = 600;

/// Value of cookie `name` from a `Cookie` request header.
pub fn get(cookie_header: Option<&str>, name: &str) -> Option<String> {
    cookie_header?
        .split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// `Set-Cookie` for a new session. `SameSite=Strict`: the console never needs it cross-site.
pub fn session_set(sid: &str, max_age: u64, secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
        if secure { "; Secure" } else { "" }
    )
}

pub fn session_clear(secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    )
}

/// `SameSite=Lax` because the IdP sends the browser back with a top-level cross-site GET.
pub fn flow_set(value: &str, secure: bool) -> String {
    format!(
        "{FLOW_COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={FLOW_TTL_SECS}{}",
        if secure { "; Secure" } else { "" }
    )
}

pub fn flow_clear(secure: bool) -> String {
    format!(
        "{FLOW_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    )
}

/// What the flow cookie holds.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowState {
    /// Provider id.
    pub p: String,
    /// OAuth `state`.
    pub s: String,
    /// OIDC `nonce`.
    pub n: String,
    /// PKCE code verifier.
    pub v: String,
    /// Local path to return to after sign-in.
    pub r: String,
    /// Expiry (ms since epoch).
    pub e: u64,
}

pub struct Sealer {
    key: LessSafeKey,
    rng: SystemRandom,
}

const AAD: &[u8] = b"denali-oidc-flow-v1";

impl Sealer {
    pub fn new() -> Self {
        let rng = SystemRandom::new();
        let mut k = [0u8; 32];
        rng.fill(&mut k).expect("system RNG");
        Self::from_key(&k)
    }

    pub fn from_key(k: &[u8; 32]) -> Self {
        Self {
            key: LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, k).expect("32-byte key")),
            rng: SystemRandom::new(),
        }
    }

    pub fn seal(&self, f: &FlowState) -> String {
        let mut nonce = [0u8; NONCE_LEN];
        self.rng.fill(&mut nonce).expect("system RNG");
        let mut buf = serde_json::to_vec(f).expect("serializable");
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(AAD),
                &mut buf,
            )
            .expect("seal");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        URL_SAFE_NO_PAD.encode(out)
    }

    /// Open and check expiry. `None` on any tampering, wrong key or expiry.
    pub fn open(&self, v: &str, now_ms: u64) -> Option<FlowState> {
        if v.len() > 4096 {
            return None;
        }
        let raw = URL_SAFE_NO_PAD.decode(v).ok()?;
        if raw.len() < NONCE_LEN + 16 {
            return None;
        }
        let (n, ct) = raw.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(n).ok()?;
        let mut buf = ct.to_vec();
        let plain = self
            .key
            .open_in_place(nonce, ring::aead::Aad::from(AAD), &mut buf)
            .ok()?;
        let f: FlowState = serde_json::from_slice(plain).ok()?;
        (f.e > now_ms).then_some(f)
    }
}

impl Default for Sealer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow() -> FlowState {
        FlowState {
            p: "kc".into(),
            s: "state".into(),
            n: "nonce".into(),
            v: "verifier".into(),
            r: "/".into(),
            e: 10_000,
        }
    }

    #[test]
    fn seal_open_tamper_expiry() {
        let s = Sealer::new();
        let c = s.seal(&flow());
        assert!(!c.contains("verifier"));
        assert_eq!(s.open(&c, 5_000), Some(flow()));
        assert_eq!(s.open(&c, 10_000), None, "expired");
        // Flip one byte anywhere: rejected.
        let mut raw = URL_SAFE_NO_PAD.decode(&c).unwrap();
        for i in [0, NONCE_LEN + 1, raw.len() - 1] {
            raw[i] ^= 1;
            assert_eq!(
                s.open(&URL_SAFE_NO_PAD.encode(&raw), 5_000),
                None,
                "byte {i}"
            );
            raw[i] ^= 1;
        }
        // Another process (key) cannot open it.
        assert_eq!(Sealer::new().open(&c, 5_000), None);
        assert_eq!(s.open("garbage", 0), None);
        assert_eq!(s.open("", 0), None);
    }

    #[test]
    fn cookie_parsing_and_attributes() {
        let h = Some("a=1; denali_session=abc ; denali_oidc=xyz");
        assert_eq!(get(h, SESSION_COOKIE).as_deref(), Some("abc"));
        assert_eq!(get(h, FLOW_COOKIE).as_deref(), Some("xyz"));
        assert_eq!(get(Some("denali_session="), SESSION_COOKIE), None);
        assert_eq!(get(None, SESSION_COOKIE), None);
        assert_eq!(get(Some("xdenali_session=1"), SESSION_COOKIE), None);
        let s = session_set("sid", 60, true);
        assert!(s.contains("HttpOnly") && s.contains("SameSite=Strict") && s.ends_with("Secure"));
        assert!(!session_set("sid", 60, false).contains("Secure"));
        assert!(flow_set("v", false).contains("SameSite=Lax"));
        assert!(flow_clear(false).contains("Max-Age=0"));
        assert!(session_clear(true).contains("Max-Age=0"));
    }
}
