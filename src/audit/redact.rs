//! Secret redaction for audit events. Runs in `Auditor::record` before an event reaches the ring, the
//! live feed, the disk log, the SIEM sinks or an export, so the hash chain covers the redacted record
//! (what is written is what is hashed).
//!
//! What is replaced with [`MARK`]:
//! * query parameter values whose name looks like a credential ([`DEFAULT_PARAMS`] plus
//!   `audit.redact_params`), e.g. `token`, `access_token`, `api-key`, `client_secret`, `PHPSESSID`;
//! * anywhere in the query: JWT-looking values (`eyJ….….…`), hex runs of 32+ characters and
//!   base64 / base64url runs of 32+ characters that mix upper case, lower case and digits;
//! * finding evidence taken from such a parameter, header or cookie (`Location` name), and the same
//!   patterns inside any other evidence.
//!
//! * captured request headers whose name looks like a credential, and the same patterns inside
//!   any other header value (`Authorization` and cookie values are masked when captured).
//!
//! Attack evidence in other parameters is kept, so `?token=…&q=1' or 1=1` still shows the injection.

use crate::core::{Event, Location};
use regex::Regex;
use std::borrow::Cow;
use std::sync::OnceLock;

pub const MARK: &str = "[REDACTED]";

/// Parameter names redacted by default. `audit.redact_params` adds to this list.
pub const DEFAULT_PARAMS: &[&str] = &[
    "token",
    "access_token",
    "code",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "passwd",
    "session",
    "sig",
    "signature",
    "auth",
    "jwt",
];

/// Substrings that make any name a secret (`csrftoken`, `client_secret`, `newpassword`, `PHPSESSID`).
const SECRET_SUBSTRINGS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "api_key",
    "jwt",
    "sessid",
    "session",
    "authorization",
    "credential",
    "cookie",
    "private_key",
    "signature",
];

fn patterns() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            // JWT: base64url header starting with {" , payload, optional signature.
            r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*",
            // base64 / base64url / hex runs (percent-encoded + / = included), checked further below.
            r"|(?:[A-Za-z0-9_-]|\+|/|%2[BbFf]){32,}(?:=|%3[Dd]){0,2}",
        ))
        .expect("redaction pattern compiles")
    })
}

/// Denali API tokens (`dnl_<12 hex>_<43 base62>`, see `crate::auth::tokens`): always secret.
fn api_token() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"dnl_[0-9a-f]{8,32}_[0-9A-Za-z]{20,}").expect("token pattern compiles")
    })
}

/// Should this matched run be treated as a secret?
fn looks_secret(m: &str) -> bool {
    if m.contains("dnl_") && api_token().is_match(m) {
        return true;
    }
    if m.starts_with("eyJ") && m.matches('.').count() >= 2 {
        return true;
    }
    let digits = m.bytes().filter(u8::is_ascii_digit).count();
    if digits == 0 {
        return false;
    }
    let hex = m.bytes().all(|b| b.is_ascii_hexdigit());
    if hex {
        return true;
    }
    let upper = m.bytes().any(|b| b.is_ascii_uppercase());
    let lower = m.bytes().any(|b| b.is_ascii_lowercase());
    // Paths such as /usr/share/... are slash-heavy and not secrets.
    let slashes = m.bytes().filter(|b| *b == b'/').count();
    upper && lower && slashes * 8 < m.len()
}

/// Lowercase, percent-decoded (ASCII only), `-`/`.`/space/`+` mapped to `_`, written into `out`.
fn normalize_into(name: &str, out: &mut impl Extend<u8>) {
    let b = name.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = if b[i] == b'%'
            && i + 2 < b.len()
            && b[i + 1].is_ascii_hexdigit()
            && b[i + 2].is_ascii_hexdigit()
        {
            let hv = |x: u8| (x as char).to_digit(16).unwrap_or(0) as u8;
            let v = hv(b[i + 1]) * 16 + hv(b[i + 2]);
            i += 3;
            v
        } else {
            i += 1;
            b[i - 1]
        };
        out.extend(std::iter::once(match c.to_ascii_lowercase() {
            b'-' | b'.' | b' ' | b'+' => b'_',
            c if c.is_ascii() => c,
            _ => b'_',
        }));
    }
}

fn normalize(name: &str) -> String {
    let mut v = Vec::with_capacity(name.len());
    normalize_into(name, &mut v);
    String::from_utf8(v).unwrap_or_default()
}

/// Fixed stack buffer so the per-request name check does not allocate.
struct StackBuf {
    buf: [u8; 96],
    len: usize,
    overflow: bool,
}

impl Extend<u8> for StackBuf {
    fn extend<T: IntoIterator<Item = u8>>(&mut self, iter: T) {
        for b in iter {
            if self.len < self.buf.len() {
                self.buf[self.len] = b;
                self.len += 1;
            } else {
                self.overflow = true;
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Redactor {
    enabled: bool,
    /// Normalized exact names (defaults + configured).
    names: Vec<String>,
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new(true, &[])
    }
}

impl Redactor {
    pub fn new(enabled: bool, extra: &[String]) -> Self {
        let mut names: Vec<String> = DEFAULT_PARAMS.iter().map(|s| normalize(s)).collect();
        for e in extra {
            let n = normalize(e.trim());
            if !n.is_empty() && !names.contains(&n) {
                names.push(n);
            }
        }
        Self { enabled, names }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Every exact name that is redacted (defaults first).
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// True when a parameter, header or cookie with this name holds a credential.
    pub fn is_secret_name(&self, name: &str) -> bool {
        let mut sb = StackBuf {
            buf: [0; 96],
            len: 0,
            overflow: false,
        };
        normalize_into(name, &mut sb);
        let owned;
        let n: &str = if sb.overflow {
            owned = normalize(name);
            &owned
        } else {
            // Only ASCII bytes are written.
            std::str::from_utf8(&sb.buf[..sb.len]).unwrap_or("")
        };
        if n.is_empty() {
            return false;
        }
        if self.names.iter().any(|x| *x == n) {
            return true;
        }
        if SECRET_SUBSTRINGS.iter().any(|s| n.contains(s)) {
            return true;
        }
        // A word of the name (`x_api_key` -> `key`, `oauth_sig` -> `sig`); `code` only as a whole
        // name so `country_code` stays readable.
        n.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty() && *w != "code")
            .any(|w| self.names.iter().any(|x| x == w))
    }

    /// Replace JWTs and long hex / base64 runs in free text.
    pub fn patterns<'a>(&self, s: &'a str) -> Cow<'a, str> {
        if s.len() < 20 {
            return Cow::Borrowed(s);
        }
        let re = patterns();
        let mut out: Option<String> = None;
        let mut last = 0;
        for m in re.find_iter(s) {
            if !looks_secret(m.as_str()) {
                continue;
            }
            let o = out.get_or_insert_with(|| String::with_capacity(s.len()));
            o.push_str(&s[last..m.start()]);
            o.push_str(MARK);
            last = m.end();
        }
        match out {
            Some(mut o) => {
                o.push_str(&s[last..]);
                Cow::Owned(o)
            }
            None => Cow::Borrowed(s),
        }
    }

    /// Redact one `name=value` (or bare) part of a query string.
    fn part<'a>(&self, part: &'a str) -> Cow<'a, str> {
        match part.split_once('=') {
            Some((name, value)) if !value.is_empty() && self.is_secret_name(name) => {
                Cow::Owned(format!("{name}={MARK}"))
            }
            _ => self.patterns(part),
        }
    }

    /// Redact a raw query string (`a=1&token=x`), keeping its shape. Borrows when nothing changes.
    pub fn query<'a>(&self, q: &'a str) -> Cow<'a, str> {
        let mut out: Option<String> = None;
        let mut start = 0;
        for part in q.split('&') {
            let end = start + part.len();
            let r = self.part(part);
            if let Cow::Owned(r) = &r
                && out.is_none()
            {
                let mut o = String::with_capacity(q.len() + 8);
                o.push_str(&q[..start]);
                o.push_str(r);
                out = Some(o);
            } else if let Some(o) = out.as_mut() {
                o.push_str(&r);
            }
            if end < q.len()
                && let Some(o) = out.as_mut()
            {
                o.push('&');
            }
            start = end + 1;
        }
        match out {
            Some(o) => Cow::Owned(o),
            None => Cow::Borrowed(q),
        }
    }

    /// Redact an event in place. Returns true when anything changed.
    pub fn event(&self, ev: &mut Event) -> bool {
        if !self.enabled {
            return false;
        }
        let mut changed = false;
        if let Cow::Owned(q) = self.query(&ev.query) {
            ev.query = q;
            changed = true;
        }
        if let Some(fx) = ev.forensics.as_mut() {
            for (name, value) in fx.headers.iter_mut() {
                // Masked when captured (Authorization keeps its scheme, cookies their names).
                if value.contains(MARK) {
                    continue;
                }
                if self.is_secret_name(name) {
                    *value = MARK.into();
                    changed = true;
                } else if let Cow::Owned(v) = self.patterns(value) {
                    *value = v;
                    changed = true;
                }
            }
        }
        for f in &mut ev.findings {
            if f.evidence.is_empty() || f.evidence == MARK {
                continue;
            }
            let secret_loc = match &f.location {
                Location::Query(n)
                | Location::Body(n)
                | Location::Header(n)
                | Location::Cookie(n) => self.is_secret_name(n),
                Location::Path | Location::Connection => false,
            };
            if secret_loc {
                f.evidence = MARK.into();
                changed = true;
            } else if let Cow::Owned(e) = self.query(&f.evidence) {
                f.evidence = e;
                changed = true;
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let r = Redactor::new(true, &["X-Tenant".into()]);
        for n in [
            "token",
            "access_token",
            "Access-Token",
            "code",
            "api_key",
            "x-api-key",
            "apikey",
            "key",
            "client_secret",
            "password",
            "new_passwd",
            "session",
            "PHPSESSID",
            "sig",
            "X-Amz-Signature",
            "auth",
            "jwt",
            "authorization",
            "csrftoken",
            "access%5Ftoken",
            "x_tenant",
            "user[password]",
        ] {
            assert!(r.is_secret_name(n), "{n} should be secret");
        }
        for n in [
            "q",
            "page",
            "country_code",
            "keyword",
            "monkey",
            "author",
            "design",
            "id",
            "",
        ] {
            assert!(!r.is_secret_name(n), "{n} should be kept");
        }
    }

    #[test]
    fn query_shapes() {
        let r = Redactor::default();
        assert_eq!(r.query("a=1&b=2"), "a=1&b=2");
        assert!(matches!(r.query("a=1&b=2"), Cow::Borrowed(_)));
        assert_eq!(r.query("token=abc&q=x"), "token=[REDACTED]&q=x");
        assert_eq!(r.query("q=x&token=abc"), "q=x&token=[REDACTED]");
        assert_eq!(r.query("q=x&token=&z"), "q=x&token=&z");
        assert_eq!(r.query("a=1&code=xyz&b=2"), "a=1&code=[REDACTED]&b=2");
        assert_eq!(
            r.query("next=/a&id=0123456789abcdef0123456789abcdef"),
            "next=/a&id=[REDACTED]"
        );
        assert_eq!(
            r.query("u=Bearer%20eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc"),
            "u=Bearer%20[REDACTED]"
        );
        let b64 = "dGhpcyBpcyBhIHNlY3JldCBrZXkgdmFsdWUx";
        assert_eq!(r.query(&format!("x={b64}")), "x=[REDACTED]");
        // Long words, paths and attack strings are kept.
        for keep in [
            "q=supercalifragilisticexpialidocious_and_more_words",
            "file=../../../../etc/passwd",
            "q=1' or 1=1--",
            "q=<script>alert(document.cookie)</script>",
            "p=/usr/share/nginx/html/index2024.html/AAAA",
        ] {
            assert_eq!(r.query(keep), keep);
        }
        // Denali API tokens, whatever their letters happen to be (no digits, all lower case...).
        for t in [
            "dnl_0123456789ab_abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq",
            "dnl_0123456789ab_ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQ",
            "dnl_aaaaaaaaaaaa_0123456789012345678901234567890123456789012",
        ] {
            assert_eq!(r.query(&format!("q={t}")), "q=[REDACTED]", "{t}");
            assert_eq!(
                r.query(&format!("next=/x&msg=leaked:{t}")),
                "next=/x&msg=leaked:[REDACTED]"
            );
            assert_eq!(
                r.patterns(&format!("Bearer {t} end")),
                "Bearer [REDACTED] end"
            );
        }
        let off = Redactor::new(false, &[]);
        let mut e = Event {
            id: "x".into(),
            ts_ms: 0,
            client_ip: "192.0.2.1".parse().unwrap(),
            method: "GET".into(),
            host: String::new(),
            path: "/".into(),
            query: "token=abc".into(),
            user_agent: String::new(),
            ja4: None,
            action: crate::core::Action::Allow,
            monitored: false,
            status: 200,
            score: 0,
            findings: vec![],
            waf_us: 0,
            upstream_ms: None,
            bytes_in: 0,
            country: None,
            asn: None,
            as_org: None,
            loc: None,
            service: None,
            forensics: None,
        };
        assert!(!off.event(&mut e));
        assert_eq!(e.query, "token=abc");
        assert!(Redactor::default().event(&mut e));
        assert_eq!(e.query, "token=[REDACTED]");
    }
}
