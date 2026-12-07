//! Web Bot Auth: verification of signed agent requests.
//!
//! Spec: draft-ietf-webbotauth-httpsig-protocol-01 (29 October 2026), built on HTTP Message
//! Signatures (RFC 9421) and Structured Fields (RFC 8941). An agent signs at least `@authority`
//! (or `@target-uri`) and its `Signature-Agent` member with Ed25519; `keyid` is the RFC 8037 JWK
//! thumbprint; the key set (JWKS) is published at the `Signature-Agent` URL.
//!
//! What this module does:
//! * parses `Signature-Input`, `Signature` and `Signature-Agent` (dictionary form and the legacy
//!   bare-string form), rebuilds the RFC 9421 signature base and verifies Ed25519 signatures
//!   (`alg="ed25519"`, `tag="web-bot-auth"`, `created`/`expires` enforced);
//! * fetches key directories only for URLs the operator listed in `bot.verified_agents`, off the
//!   request path (first request unverified, later ones verified from cache, as in Figure 2 of the
//!   draft), with: HTTPS only, public addresses only (resolved once, connected by address, so no
//!   DNS rebinding), no redirects, 5 s wall clock, 64 KiB body, 64 keys, cache 5 min..24 h from
//!   `Cache-Control: max-age`, failures retried after 60 s without evicting cached keys;
//! * rejects the RFC 9421 test keys (draft section 6.8).
//!
//! Not implemented: RSA-PSS / ECDSA keys, `@query-param`, `sf`/`bs`/`tr`/`req` component
//! parameters, the directory-response possession proof (Appendix B) and nonce replay tracking
//! (the draft adds no nonce requirement). Signatures that need them are reported as unverified.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use crate::core::ReqView;

// ---------------------------------------------------------------------------------------------
// RFC 8941 structured fields (the subset HTTP Message Signatures uses)

#[derive(Clone, Debug, PartialEq)]
pub enum Bare {
    Int(i64),
    Str(String),
    Token(String),
    Bytes(Vec<u8>),
    Bool(bool),
}

pub type Params = Vec<(String, Bare)>;

#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub bare: Bare,
    pub params: Params,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Member {
    Item(Item),
    Inner(Vec<Item>, Params),
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
}

impl P<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn sp(&mut self) {
        while self.peek() == Some(b' ') {
            self.i += 1;
        }
    }
    fn ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn key(&mut self) -> Option<String> {
        let start = self.i;
        match self.peek()? {
            b'a'..=b'z' | b'*' => self.i += 1,
            _ => return None,
        }
        while let Some(c) = self.peek() {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-.*".contains(&c) {
                self.i += 1;
            } else {
                break;
            }
        }
        Some(String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
    }
    fn bare(&mut self) -> Option<Bare> {
        match self.peek()? {
            b'"' => {
                self.i += 1;
                let mut out = String::new();
                loop {
                    let c = self.peek()?;
                    self.i += 1;
                    match c {
                        b'\\' => {
                            let n = self.peek()?;
                            if n != b'"' && n != b'\\' {
                                return None;
                            }
                            out.push(n as char);
                            self.i += 1;
                        }
                        b'"' => return Some(Bare::Str(out)),
                        0x20..=0x7e => out.push(c as char),
                        _ => return None,
                    }
                }
            }
            b':' => {
                self.i += 1;
                let start = self.i;
                while self.peek()? != b':' {
                    self.i += 1;
                }
                let b64 = &self.s[start..self.i];
                self.i += 1;
                STANDARD.decode(b64).ok().map(Bare::Bytes)
            }
            b'?' => {
                self.i += 1;
                let v = match self.peek()? {
                    b'1' => true,
                    b'0' => false,
                    _ => return None,
                };
                self.i += 1;
                Some(Bare::Bool(v))
            }
            b'-' | b'0'..=b'9' => {
                let start = self.i;
                self.i += 1;
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.i += 1;
                }
                if self.peek() == Some(b'.') {
                    return None; // decimals are not used by HTTP Message Signatures
                }
                let t = std::str::from_utf8(&self.s[start..self.i]).ok()?;
                if t.trim_start_matches('-').len() > 15 {
                    return None;
                }
                t.parse().ok().map(Bare::Int)
            }
            c if c.is_ascii_alphabetic() || c == b'*' => {
                let start = self.i;
                while let Some(c) = self.peek() {
                    if c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~:/".contains(&c) {
                        self.i += 1;
                    } else {
                        break;
                    }
                }
                Some(Bare::Token(
                    String::from_utf8_lossy(&self.s[start..self.i]).into_owned(),
                ))
            }
            _ => None,
        }
    }
    fn params(&mut self) -> Option<Params> {
        let mut out: Params = Vec::new();
        while self.eat(b';') {
            self.sp();
            let k = self.key()?;
            let v = if self.eat(b'=') {
                self.bare()?
            } else {
                Bare::Bool(true)
            };
            if let Some(e) = out.iter_mut().find(|(n, _)| *n == k) {
                e.1 = v;
            } else {
                out.push((k, v));
            }
        }
        Some(out)
    }
    fn item(&mut self) -> Option<Item> {
        let bare = self.bare()?;
        let params = self.params()?;
        Some(Item { bare, params })
    }
    fn member(&mut self) -> Option<Member> {
        if self.eat(b'(') {
            let mut items = Vec::new();
            loop {
                self.sp();
                if self.eat(b')') {
                    break;
                }
                items.push(self.item()?);
                if !matches!(self.peek(), Some(b' ' | b')')) {
                    return None;
                }
            }
            let params = self.params()?;
            Some(Member::Inner(items, params))
        } else {
            self.item().map(Member::Item)
        }
    }
}

/// Parse an RFC 8941 Dictionary. None on any syntax error.
pub fn parse_dictionary(s: &str) -> Option<Vec<(String, Member)>> {
    let mut p = P {
        s: s.as_bytes(),
        i: 0,
    };
    let mut out: Vec<(String, Member)> = Vec::new();
    p.sp();
    if p.peek().is_none() {
        return Some(out);
    }
    loop {
        let k = p.key()?;
        let m = if p.eat(b'=') {
            p.member()?
        } else {
            Member::Item(Item {
                bare: Bare::Bool(true),
                params: p.params()?,
            })
        };
        if let Some(e) = out.iter_mut().find(|(n, _)| *n == k) {
            e.1 = m;
        } else {
            out.push((k, m));
        }
        p.ows();
        if p.peek().is_none() {
            return Some(out);
        }
        if !p.eat(b',') {
            return None;
        }
        p.ows();
        p.peek()?;
    }
}

/// Parse an RFC 8941 Item (legacy bare-string `Signature-Agent`).
pub fn parse_item(s: &str) -> Option<Item> {
    let mut p = P {
        s: s.trim().as_bytes(),
        i: 0,
    };
    let it = p.item()?;
    p.peek().is_none().then_some(it)
}

fn ser_bare(b: &Bare, out: &mut String) {
    match b {
        Bare::Int(i) => out.push_str(&i.to_string()),
        Bare::Str(s) => {
            out.push('"');
            for c in s.chars() {
                if c == '"' || c == '\\' {
                    out.push('\\');
                }
                out.push(c);
            }
            out.push('"');
        }
        Bare::Token(t) => out.push_str(t),
        Bare::Bytes(b) => {
            out.push(':');
            out.push_str(&STANDARD.encode(b));
            out.push(':');
        }
        Bare::Bool(v) => out.push_str(if *v { "?1" } else { "?0" }),
    }
}

fn ser_params(ps: &Params, out: &mut String) {
    for (k, v) in ps {
        out.push(';');
        out.push_str(k);
        if *v != Bare::Bool(true) {
            out.push('=');
            ser_bare(v, out);
        }
    }
}

fn ser_item(it: &Item, out: &mut String) {
    ser_bare(&it.bare, out);
    ser_params(&it.params, out);
}

fn ser_member(m: &Member, out: &mut String) {
    match m {
        Member::Item(it) => ser_item(it, out),
        Member::Inner(items, ps) => {
            out.push('(');
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                ser_item(it, out);
            }
            out.push(')');
            ser_params(ps, out);
        }
    }
}

fn param<'a>(ps: &'a Params, k: &str) -> Option<&'a Bare> {
    ps.iter().find(|(n, _)| n == k).map(|(_, v)| v)
}

fn param_str<'a>(ps: &'a Params, k: &str) -> Option<&'a str> {
    match param(ps, k)? {
        Bare::Str(s) => Some(s),
        _ => None,
    }
}

fn param_int(ps: &Params, k: &str) -> Option<i64> {
    match param(ps, k)? {
        Bare::Int(i) => Some(*i),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Keys

/// RFC 9421 Appendix B.1.4 test key: never trusted outside tests (draft section 6.8).
const TEST_KEYS_X: &[&str] = &["JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"];

#[derive(Clone, Debug)]
pub struct Jwk {
    /// RFC 8037 / RFC 7638 thumbprint, base64url (what `keyid` carries).
    pub thumbprint: String,
    pub key: VerifyingKey,
    pub nbf: Option<u64>,
    pub exp: Option<u64>,
}

/// JWK thumbprint of an Ed25519 OKP key (RFC 8037 A.3): members in lexicographic order.
pub fn okp_thumbprint(x_b64url: &str) -> String {
    let canon = format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{x_b64url}\"}}");
    URL_SAFE_NO_PAD.encode(Sha256::digest(canon.as_bytes()))
}

pub const MAX_KEYS: usize = 64;
pub const MAX_DIRECTORY_BYTES: usize = 64 * 1024;

/// Parse a JWK Set; keeps the Ed25519 keys. Other key types are skipped.
pub fn parse_jwks(body: &[u8], allow_test_keys: bool) -> Result<Vec<Jwk>, String> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let keys = v
        .get("keys")
        .and_then(|k| k.as_array())
        .ok_or("not a JWK Set (no keys array)")?;
    if keys.len() > MAX_KEYS {
        return Err(format!("{} keys, more than {MAX_KEYS}", keys.len()));
    }
    let mut out = Vec::new();
    for k in keys {
        let s = |n: &str| k.get(n).and_then(|v| v.as_str());
        if s("kty") != Some("OKP") || s("crv") != Some("Ed25519") {
            continue;
        }
        let Some(x) = s("x") else { continue };
        if !allow_test_keys && TEST_KEYS_X.contains(&x) {
            tracing::warn!("web-bot-auth: directory publishes the RFC 9421 test key; ignored");
            continue;
        }
        let Ok(raw) = URL_SAFE_NO_PAD.decode(x) else {
            continue;
        };
        let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) else {
            continue;
        };
        let Ok(key) = VerifyingKey::from_bytes(&arr) else {
            continue;
        };
        out.push(Jwk {
            thumbprint: okp_thumbprint(x),
            key,
            nbf: k.get("nbf").and_then(|v| v.as_u64()),
            exp: k.get("exp").and_then(|v| v.as_u64()),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// URLs

/// Identifier form of a Signature-Agent URL: https only, lower-case host, default port and query
/// dropped, root path empty. None for anything else.
pub fn normalize_agent_url(u: &str) -> Option<String> {
    let uri: http::Uri = u.trim().parse().ok()?;
    if uri.scheme_str()? != "https" {
        return None;
    }
    let host = uri.host()?.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port = match uri.port_u16() {
        Some(443) | None => String::new(),
        Some(p) => format!(":{p}"),
    };
    let path = match uri.path() {
        "/" | "" => "",
        p => p,
    };
    Some(format!("https://{host}{port}{path}"))
}

/// The URL actually fetched: the member value as sent, or the well-known directory when it names
/// only an origin (the form deployed agents send, e.g. `"https://chatgpt.com"`).
fn directory_url(agent: &str) -> Option<(String, u16, String)> {
    let uri: http::Uri = agent.trim().parse().ok()?;
    if uri.scheme_str()? != "https" {
        return None;
    }
    let host = uri.host()?.to_string();
    let port = uri.port_u16().unwrap_or(443);
    let pq = match uri.path_and_query().map(|p| p.as_str()) {
        None | Some("") | Some("/") => "/.well-known/http-message-signatures-directory".to_string(),
        Some(p) => p.to_string(),
    };
    Some((host, port, pq))
}

/// True for globally routable unicast addresses (SSRF guard, draft section 6.7).
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x0064 && s[1] == 0xff9b)
                || s[0] == 0x0100
                || (s[0] & 0xe000) != 0x2000)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Directory cache

struct Entry {
    keys: Option<Arc<Vec<Jwk>>>,
    fresh_until_ms: u64,
    retry_after_ms: u64,
    inflight: bool,
}

/// Bounded cache of key directories, keyed by normalized Signature-Agent URL.
#[derive(Default)]
pub struct KeyCache {
    map: Mutex<HashMap<String, Entry>>,
}

pub const CACHE_CAP: usize = 256;
const MIN_TTL_MS: u64 = 5 * 60 * 1000;
const MAX_TTL_MS: u64 = 24 * 3600 * 1000;
const DEFAULT_TTL_MS: u64 = 3600 * 1000;
const RETRY_MS: u64 = 60 * 1000;

impl KeyCache {
    /// Cached keys (possibly stale) and whether the caller should start a fetch now.
    pub fn get(&self, id: &str, now_ms: u64) -> (Option<Arc<Vec<Jwk>>>, bool) {
        let mut m = self.map.lock();
        if !m.contains_key(id) && m.len() >= CACHE_CAP {
            return (None, false);
        }
        let e = m.entry(id.to_string()).or_insert(Entry {
            keys: None,
            fresh_until_ms: 0,
            retry_after_ms: 0,
            inflight: false,
        });
        let fetch = !e.inflight && now_ms >= e.fresh_until_ms && now_ms >= e.retry_after_ms;
        if fetch {
            e.inflight = true;
        }
        (e.keys.clone(), fetch)
    }

    /// Store a fetch result. A failure keeps the cached keys (an outage must not revoke them).
    pub fn put(&self, id: &str, now_ms: u64, r: Result<(Vec<Jwk>, Option<u64>), String>) {
        let mut m = self.map.lock();
        let Some(e) = m.get_mut(id) else { return };
        e.inflight = false;
        match r {
            Ok((keys, max_age)) => {
                let ttl = max_age
                    .map(|s| s.saturating_mul(1000))
                    .unwrap_or(DEFAULT_TTL_MS)
                    .clamp(MIN_TTL_MS, MAX_TTL_MS);
                e.keys = Some(Arc::new(keys));
                e.fresh_until_ms = now_ms + ttl;
            }
            Err(why) => {
                tracing::warn!(agent = id, error = %why, "web-bot-auth: key directory fetch failed");
                e.retry_after_ms = now_ms + RETRY_MS;
            }
        }
    }

    #[cfg(test)]
    pub fn insert_for_test(&self, id: &str, keys: Vec<Jwk>) {
        self.map.lock().insert(
            id.to_string(),
            Entry {
                keys: Some(Arc::new(keys)),
                fresh_until_ms: u64::MAX,
                retry_after_ms: 0,
                inflight: false,
            },
        );
    }
}

fn max_age(cc: Option<&str>) -> Option<u64> {
    cc?.split(',').find_map(|d| {
        let d = d.trim();
        d.strip_prefix("max-age=")
            .or_else(|| d.strip_prefix("s-maxage="))
            .and_then(|v| v.trim_matches('"').parse().ok())
    })
}

/// Fetch and parse one key directory with every guard of draft section 6.7.
pub async fn fetch_directory(agent: &str) -> Result<(Vec<Jwk>, Option<u64>), String> {
    use http_body_util::{BodyExt, Empty, Limited};
    let (host, port, pq) = directory_url(agent).ok_or("not an https URL")?;
    let work = async {
        let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| format!("resolve: {e}"))?
            .collect();
        // Every address must be public: a name that also points inside is refused outright.
        if addrs.is_empty() || addrs.iter().any(|a| !is_public(a.ip())) {
            return Err(format!("{host} resolves to a non-public address"));
        }
        let tcp = tokio::net::TcpStream::connect(addrs[0])
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| format!("server name: {e}"))?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
            .connect(name, tcp)
            .await
            .map_err(|e| format!("tls: {e}"))?;
        let (mut send, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .map_err(|e| format!("http: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let authority = if port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let req = http::Request::get(pq.as_str())
            .header(http::header::HOST, authority)
            .header(
                http::header::ACCEPT,
                "application/http-message-signatures-directory+json, application/jwk-set+json;q=0.9, application/json;q=0.5",
            )
            .header(
                http::header::USER_AGENT,
                concat!("denali/", env!("CARGO_PKG_VERSION"), " (web-bot-auth verifier)"),
            )
            .body(Empty::<bytes::Bytes>::new())
            .map_err(|e| e.to_string())?;
        let resp = send
            .send_request(req)
            .await
            .map_err(|e| format!("request: {e}"))?;
        // Redirects are not followed (draft section 5.5): anything but 200 is a failure.
        if resp.status() != http::StatusCode::OK {
            return Err(format!("status {}", resp.status()));
        }
        let ttl = max_age(
            resp.headers()
                .get(http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
        );
        let body = Limited::new(resp.into_body(), MAX_DIRECTORY_BYTES)
            .collect()
            .await
            .map_err(|_| format!("body larger than {MAX_DIRECTORY_BYTES} bytes or broken"))?
            .to_bytes();
        Ok((parse_jwks(&body, false)?, ttl))
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), work)
        .await
        .map_err(|_| "timed out after 5 s".to_string())?
}

// ---------------------------------------------------------------------------------------------
// Verification

#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// No (complete) web-bot-auth signature on the request.
    NotSigned,
    /// Signed, but not verifiable here (reason). Never attach identity policy to this.
    Unverified(&'static str),
    /// Keys for this configured agent are being fetched; the request is unverified for now.
    Pending(String),
    /// The signature verifies against the key directory of this (normalized) Signature-Agent URL.
    Verified(String),
}

fn header_lines<'a>(req: &ReqView<'a>, name: &str) -> Vec<&'a str> {
    req.headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect()
}

fn joined(req: &ReqView, name: &str) -> Option<String> {
    let l = header_lines(req, name);
    (!l.is_empty()).then(|| l.iter().map(|s| s.trim()).collect::<Vec<_>>().join(", "))
}

fn authority(req: &ReqView, https: bool) -> String {
    let h = req.host().trim().to_ascii_lowercase();
    let default = if https { ":443" } else { ":80" };
    h.strip_suffix(default).unwrap_or(&h).to_string()
}

/// Value of one covered component (RFC 9421 section 2), or None when unsupported/absent.
fn component(req: &ReqView, https: bool, it: &Item) -> Option<String> {
    let Bare::Str(name) = &it.bare else {
        return None;
    };
    let scheme = if https { "https" } else { "http" };
    let path = if req.path.is_empty() { "/" } else { req.path };
    if name.starts_with('@') {
        if !it.params.is_empty() {
            return None;
        }
        return Some(match name.as_str() {
            "@method" => req.method.as_str().to_string(),
            "@authority" => authority(req, https),
            "@scheme" => scheme.to_string(),
            "@path" => path.to_string(),
            "@query" => format!("?{}", req.query),
            "@target-uri" => {
                let q = if req.query.is_empty() {
                    String::new()
                } else {
                    format!("?{}", req.query)
                };
                format!("{scheme}://{}{path}{q}", authority(req, https))
            }
            "@request-target" => {
                if req.query.is_empty() {
                    path.to_string()
                } else {
                    format!("{path}?{}", req.query)
                }
            }
            _ => return None,
        });
    }
    let raw = joined(req, name)?;
    match it.params.as_slice() {
        [] => Some(raw),
        [(k, Bare::Str(member))] if k == "key" => {
            let dict = parse_dictionary(&raw)?;
            let (_, m) = dict.iter().find(|(n, _)| n == member)?;
            let mut out = String::new();
            ser_member(m, &mut out);
            Some(out)
        }
        _ => None,
    }
}

/// Build the RFC 9421 signature base for one Signature-Input member.
pub fn signature_base(
    req: &ReqView,
    https: bool,
    covered: &[Item],
    sig_params: &Params,
) -> Option<String> {
    let mut out = String::new();
    let mut seen: Vec<String> = Vec::new();
    for it in covered {
        let mut id = String::new();
        ser_item(it, &mut id);
        if seen.contains(&id) {
            return None;
        }
        let v = component(req, https, it)?;
        out.push_str(&id);
        out.push_str(": ");
        out.push_str(&v);
        out.push('\n');
        seen.push(id);
    }
    out.push_str("\"@signature-params\": ");
    ser_member(
        &Member::Inner(covered.to_vec(), sig_params.clone()),
        &mut out,
    );
    Some(out)
}

/// Max accepted clock skew on `created`.
const SKEW_S: i64 = 60;

/// Verify a request. `lookup(agent_id)` returns the cached keys of a configured agent, or tells
/// the caller to fetch them (`Err(true)`), or that the agent is not configured (`Err(false)`).
pub fn verify(
    req: &ReqView,
    https: bool,
    now_s: u64,
    mut lookup: impl FnMut(&str) -> Result<Arc<Vec<Jwk>>, bool>,
) -> Outcome {
    let (Some(sa), Some(si), Some(sig)) = (
        joined(req, "signature-agent"),
        joined(req, "signature-input"),
        joined(req, "signature"),
    ) else {
        return Outcome::NotSigned;
    };
    let Some(inputs) = parse_dictionary(&si) else {
        return Outcome::Unverified("malformed Signature-Input");
    };
    let Some(sigs) = parse_dictionary(&sig) else {
        return Outcome::Unverified("malformed Signature");
    };
    // Dictionary form, or the legacy bare string (draft 5.2.1).
    let legacy = sa.trim_start().starts_with('"');
    let agents: Vec<(String, String)> = if legacy {
        match parse_item(&sa) {
            Some(Item {
                bare: Bare::Str(u),
                params,
            }) if params.is_empty() => vec![(String::new(), u)],
            _ => return Outcome::Unverified("malformed Signature-Agent"),
        }
    } else {
        match parse_dictionary(&sa) {
            Some(d) => d
                .into_iter()
                .filter_map(|(k, m)| match m {
                    Member::Item(Item {
                        bare: Bare::Str(u),
                        params,
                    }) if params.is_empty() => Some((k, u)),
                    _ => None,
                })
                .collect(),
            None => return Outcome::Unverified("malformed Signature-Agent"),
        }
    };
    let mut last: Outcome = Outcome::Unverified("no web-bot-auth signature");
    for (label, m) in &inputs {
        let Member::Inner(covered, params) = m else {
            continue;
        };
        if param_str(params, "tag") != Some("web-bot-auth") {
            continue;
        }
        // Which Signature-Agent member does this signature cover?
        let agent = covered.iter().find_map(|it| {
            let Bare::Str(n) = &it.bare else { return None };
            if n != "signature-agent" {
                return None;
            }
            match (legacy, param_str(&it.params, "key")) {
                (true, None) if it.params.is_empty() => agents.first().map(|a| a.1.clone()),
                (false, Some(k)) => agents.iter().find(|a| a.0 == k).map(|a| a.1.clone()),
                _ => None,
            }
        });
        let Some(agent) = agent else {
            last = Outcome::Unverified("Signature-Agent not covered by the signature");
            continue;
        };
        let names: Vec<&str> = covered
            .iter()
            .filter_map(|it| match &it.bare {
                Bare::Str(s) => Some(s.as_str()),
                _ => None,
            })
            .collect();
        if !names.contains(&"@authority") && !names.contains(&"@target-uri") {
            last = Outcome::Unverified("neither @authority nor @target-uri covered");
            continue;
        }
        let (Some(created), Some(expires), Some(keyid)) = (
            param_int(params, "created"),
            param_int(params, "expires"),
            param_str(params, "keyid"),
        ) else {
            last = Outcome::Unverified("created, expires or keyid missing");
            continue;
        };
        if let Some(alg) = param_str(params, "alg")
            && alg != "ed25519"
        {
            last = Outcome::Unverified("unsupported algorithm");
            continue;
        }
        let now = now_s as i64;
        if expires <= now || created > now + SKEW_S || created > expires {
            last = Outcome::Unverified("signature expired or not yet valid");
            continue;
        }
        let Some(id) = normalize_agent_url(&agent) else {
            last = Outcome::Unverified("Signature-Agent is not an https URL");
            continue;
        };
        let keys = match lookup(&id) {
            Ok(k) => k,
            Err(true) => {
                last = Outcome::Pending(id);
                continue;
            }
            Err(false) => {
                last = Outcome::Unverified("agent not in verified_agents");
                continue;
            }
        };
        let Some(jwk) = keys.iter().find(|k| k.thumbprint == keyid) else {
            last = Outcome::Unverified("keyid not in the agent's key directory");
            continue;
        };
        if jwk.nbf.is_some_and(|t| t > now_s + SKEW_S as u64) || jwk.exp.is_some_and(|t| t <= now_s)
        {
            last = Outcome::Unverified("key outside its validity window");
            continue;
        }
        let Some((
            _,
            Member::Item(Item {
                bare: Bare::Bytes(sig_bytes),
                ..
            }),
        )) = sigs.iter().find(|(n, _)| n == label)
        else {
            last = Outcome::Unverified("no Signature for the label");
            continue;
        };
        let Ok(signature) = Signature::from_slice(sig_bytes) else {
            last = Outcome::Unverified("bad signature length");
            continue;
        };
        let Some(base) = signature_base(req, https, covered, params) else {
            last = Outcome::Unverified("unsupported covered component");
            continue;
        };
        if jwk.key.verify_strict(base.as_bytes(), &signature).is_ok() {
            return Outcome::Verified(id);
        }
        last = Outcome::Unverified("signature does not verify");
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};

    const X: &str = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
    const KID: &str = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";

    fn keys() -> Arc<Vec<Jwk>> {
        let jwks = format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"{KID}","x":"{X}","use":"sig"}}]}}"#
        );
        Arc::new(parse_jwks(jwks.as_bytes(), true).unwrap())
    }

    fn check(headers: &[(&str, &str)], now_s: u64) -> Outcome {
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("example.com"));
        for (k, v) in headers {
            h.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        let uri: Uri = "/foo".parse().unwrap();
        let req = ReqView {
            client_ip: "203.0.113.1".parse().unwrap(),
            method: &Method::GET,
            uri: &uri,
            path: "/foo",
            query: "",
            headers: &h,
            body: b"",
            body_truncated: false,
            tls: None,
        };
        verify(&req, true, now_s, |id| {
            if id == "https://signature-agent.test" {
                Ok(keys())
            } else {
                Err(false)
            }
        })
    }

    /// draft-ietf-webbotauth-httpsig-protocol-01, Appendix E.2.1.
    const E21_INPUT: &str = r#"sig2=("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth""#;
    const E21_SIG: &str = "sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:";

    #[test]
    fn thumbprint_matches_the_draft() {
        assert_eq!(okp_thumbprint(X), KID);
        // The test key is refused unless explicitly allowed.
        let jwks = format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{X}"}}]}}"#);
        assert!(parse_jwks(jwks.as_bytes(), false).unwrap().is_empty());
    }

    #[test]
    fn draft_vector_e21_dictionary_form() {
        let ok = check(
            &[
                ("signature-agent", r#"sig2="https://signature-agent.test""#),
                ("signature-input", E21_INPUT),
                ("signature", E21_SIG),
            ],
            1_800_000_000,
        );
        assert_eq!(ok, Outcome::Verified("https://signature-agent.test".into()));
        // Another authority, a swapped agent URL, a flipped signature bit: all fail.
        let mut h = vec![
            ("signature-agent", r#"sig2="https://signature-agent.test""#),
            ("signature-input", E21_INPUT),
            ("signature", E21_SIG),
            ("host", "other.example"),
        ];
        assert!(matches!(check(&h, 1_800_000_000), Outcome::Unverified(_)));
        h.pop();
        h[0] = ("signature-agent", r#"sig2="https://evil.test""#);
        assert!(matches!(check(&h, 1_800_000_000), Outcome::Unverified(_)));
        h[0] = ("signature-agent", r#"sig2="https://signature-agent.test""#);
        let bad = E21_SIG.replace("CGok", "CGol");
        h[2] = ("signature", &bad);
        assert_eq!(
            check(&h, 1_800_000_000),
            Outcome::Unverified("signature does not verify")
        );
    }

    /// Appendix E.2.2: legacy bare-string Signature-Agent, expires 1735693200.
    #[test]
    fn draft_vector_e22_legacy_form_and_expiry() {
        let h = [
            ("signature-agent", r#""https://signature-agent.test""#),
            (
                "signature-input",
                r#"sig2=("@authority" "signature-agent");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==";tag="web-bot-auth""#,
            ),
            (
                "signature",
                "sig2=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==:",
            ),
        ];
        assert_eq!(
            check(&h, 1_735_690_000),
            Outcome::Verified("https://signature-agent.test".into())
        );
        assert_eq!(
            check(&h, 1_735_693_200),
            Outcome::Unverified("signature expired or not yet valid")
        );
    }

    #[test]
    fn unconfigured_agent_and_unsigned() {
        assert_eq!(check(&[], 1), Outcome::NotSigned);
        let h = [
            ("signature-agent", r#"sig2="https://chatgpt.com""#),
            ("signature-input", E21_INPUT),
            ("signature", E21_SIG),
        ];
        assert_eq!(
            check(&h, 1_800_000_000),
            Outcome::Unverified("agent not in verified_agents")
        );
        // A member under another label is not covered by sig2.
        let h = [
            ("signature-agent", r#"other="https://signature-agent.test""#),
            ("signature-input", E21_INPUT),
            ("signature", E21_SIG),
        ];
        assert_eq!(
            check(&h, 1_800_000_000),
            Outcome::Unverified("Signature-Agent not covered by the signature")
        );
    }

    #[test]
    fn structured_fields_round_trip() {
        let d = parse_dictionary(E21_INPUT).unwrap();
        let mut s = String::new();
        ser_member(&d[0].1, &mut s);
        assert_eq!(format!("sig2={s}"), E21_INPUT);
        assert!(parse_dictionary("a=(\"x\" \"y\";k=1);p=?0, b=:AAA=:, c").is_some());
        assert!(parse_dictionary("a=\"unterminated").is_none());
        assert!(parse_dictionary("A=1").is_none());
        assert!(parse_dictionary("a=1,").is_none());
        assert!(parse_dictionary("a=1.5").is_none());
    }

    #[test]
    fn urls_and_ssrf_guard() {
        assert_eq!(
            normalize_agent_url("https://ChatGPT.com/").as_deref(),
            Some("https://chatgpt.com")
        );
        assert_eq!(
            normalize_agent_url("https://a.test:443/jwks.json?x=1").as_deref(),
            Some("https://a.test/jwks.json")
        );
        assert_eq!(normalize_agent_url("http://a.test"), None);
        assert_eq!(
            directory_url("https://chatgpt.com").unwrap().2,
            "/.well-known/http-message-signatures-directory"
        );
        assert_eq!(directory_url("https://a.test/k.json").unwrap().2, "/k.json");
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        assert_eq!(max_age(Some("public, max-age=86400")), Some(86400));
        assert_eq!(max_age(Some("no-store")), None);
    }

    #[test]
    fn cache_keeps_keys_on_failure_and_dedups_fetches() {
        let c = KeyCache::default();
        let (k, fetch) = c.get("https://a.test", 0);
        assert!(k.is_none() && fetch);
        // In flight: nobody else fetches.
        assert!(!c.get("https://a.test", 1).1);
        c.put("https://a.test", 10, Ok(((*keys()).clone(), Some(10))));
        // max-age 10 s is clamped to 5 min.
        assert!(!c.get("https://a.test", 10 + 299_000).1);
        let (k, fetch) = c.get("https://a.test", 10 + 300_000);
        assert!(k.is_some() && fetch);
        c.put("https://a.test", 400_000, Err("down".into()));
        let (k, fetch) = c.get("https://a.test", 400_001);
        assert!(k.is_some(), "an outage must not evict keys");
        assert!(!fetch, "retry is delayed");
        assert!(c.get("https://a.test", 400_000 + 60_000).1);
    }
}
