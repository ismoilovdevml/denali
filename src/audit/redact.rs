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
//! * payment card numbers anywhere (path, query, evidence, headers), whatever the parameter is
//!   called: 13 to 19 digits, optionally grouped by spaces or dashes, with a card network's prefix
//!   (UzCard 8600, Humo 9860, Visa, Mastercard, Mir, UnionPay, Amex, JCB, Discover, Maestro) and a
//!   valid Luhn check digit become `[CARD ****1234]` (PCI DSS 3.3/3.4: no full PAN at rest). Card
//!   verification codes, PINs and one-time codes are caught by name (`cvv`, `pin`, `otp`, ...).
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
    // Payment and identity data (PCI DSS, personal-data law): verification codes, PINs, one-time
    // codes, card fields, national ids. Card numbers themselves are also caught by value.
    "cvv",
    "cvv2",
    "cvc",
    "cvc2",
    "cvn",
    "pin",
    "pincode",
    "pin_code",
    "otp",
    "sms_code",
    "card_number",
    "cardnumber",
    "card_no",
    "pan",
    "pinfl",
    "jshshir",
    "passport",
];

/// Mask card numbers in an event whose other redaction is off.
fn cards_only(ev: &mut Event) -> bool {
    let mut changed = false;
    let mut fix = |s: &mut String| {
        if let Cow::Owned(m) = mask_cards(s) {
            *s = m;
            changed = true;
        }
    };
    fix(&mut ev.path);
    fix(&mut ev.query);
    for f in &mut ev.findings {
        fix(&mut f.evidence);
    }
    if let Some(fx) = ev.forensics.as_mut() {
        for (_, v) in fx.headers.iter_mut() {
            fix(v);
        }
    }
    changed
}

/// Does this digit string look like a card number (network prefix, 13-19 digits, Luhn)?
fn is_card(d: &[u8]) -> bool {
    if !(13..=19).contains(&d.len()) {
        return false;
    }
    let p = |n: usize| -> u32 {
        d[..n]
            .iter()
            .fold(0u32, |a, b| a * 10 + u32::from(b - b'0'))
    };
    let prefix_ok = match d[0] {
        b'4' => true,                                                           // Visa
        b'5' => (50..=59).contains(&p(2)), // Mastercard, Maestro
        b'2' => (2200..=2204).contains(&p(4)) || (2221..=2720).contains(&p(4)), // Mir, Mastercard
        b'3' => (34..=39).contains(&p(2)), // Amex, JCB, Diners
        b'6' => true,                      // Discover, UnionPay, Maestro
        b'8' => p(4) == 8600,              // UzCard
        b'9' => p(4) == 9860,              // Humo
        _ => false,
    };
    if !prefix_ok {
        return false;
    }
    // Luhn: double every second digit from the right.
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, c)| {
            let v = u32::from(c - b'0');
            if i % 2 == 1 {
                let x = v * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                v
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Replace payment card numbers in `s` with `[CARD ****1234]`. Digits may be grouped by single
/// spaces, dashes or `+` (a space in a query). Borrows when there is none.
pub fn mask_cards(s: &str) -> Cow<'_, str> {
    let b = s.as_bytes();
    // Cheap exit: fewer than 13 digits cannot hold a card number.
    if b.iter().filter(|c| c.is_ascii_digit()).count() < 13 {
        return Cow::Borrowed(s);
    }
    let mut out: Option<String> = None;
    let mut last = 0;
    let mut i = 0;
    while i < b.len() {
        // A run starts at a digit not preceded by a letter or digit.
        if !b[i].is_ascii_digit() || (i > 0 && b[i - 1].is_ascii_alphanumeric()) {
            i += 1;
            continue;
        }
        let start = i;
        let mut digits: Vec<u8> = Vec::with_capacity(19);
        let mut j = i;
        let mut end = i;
        while j < b.len() && digits.len() <= 19 {
            if b[j].is_ascii_digit() {
                digits.push(b[j]);
                j += 1;
                end = j;
            } else if matches!(b[j], b' ' | b'-' | b'+')
                && j + 1 < b.len()
                && b[j + 1].is_ascii_digit()
                && j > start
                && b[j - 1].is_ascii_digit()
            {
                j += 1;
            } else {
                break;
            }
        }
        let bounded = end >= b.len() || !b[end].is_ascii_alphanumeric();
        if bounded && is_card(&digits) {
            let o = out.get_or_insert_with(|| String::with_capacity(s.len()));
            o.push_str(&s[last..start]);
            o.push_str("[CARD ****");
            o.push_str(std::str::from_utf8(&digits[digits.len() - 4..]).unwrap_or(""));
            o.push(']');
            last = end;
        }
        i = end.max(i + 1);
    }
    match out {
        Some(mut o) => {
            o.push_str(&s[last..]);
            Cow::Owned(o)
        }
        None => Cow::Borrowed(s),
    }
}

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

    /// Replace card numbers, JWTs and long hex / base64 runs in free text.
    pub fn patterns<'a>(&self, s: &'a str) -> Cow<'a, str> {
        let carded = mask_cards(s);
        if let Cow::Owned(c) = carded {
            return Cow::Owned(self.patterns(&c).into_owned());
        }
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
            // Card numbers are never kept, redaction on or off (PCI DSS).
            return cards_only(ev);
        }
        let mut changed = false;
        // REST paths carry card numbers too (/cards/8600.../balance).
        if let Cow::Owned(p) = mask_cards(&ev.path) {
            ev.path = p;
            changed = true;
        }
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
    fn card_numbers_are_masked_by_value() {
        // UzCard, Humo, Visa test numbers with valid check digits; grouped and plain.
        let m = |s: &str| mask_cards(s).into_owned();
        assert_eq!(
            m("pay?from=8600123412341239&x=1"),
            "pay?from=[CARD ****1239]&x=1"
        );
        assert_eq!(m("9860 1234 5678 9015"), "[CARD ****9015]");
        assert_eq!(m("visa=4111-1111-1111-1111"), "visa=[CARD ****1111]");
        assert_eq!(
            m("/cards/4111111111111111/balance"),
            "/cards/[CARD ****1111]/balance"
        );
        assert_eq!(m("q=4111+1111+1111+1111"), "q=[CARD ****1111]");
        // Not cards: a bad check digit, a millisecond timestamp, an id inside a word, 12 digits.
        assert_eq!(m("8600123412341234"), "8600123412341234");
        assert_eq!(m("ts=1765480000000"), "ts=1765480000000");
        assert_eq!(m("ord4111111111111111x"), "ord4111111111111111x");
        assert_eq!(m("411111111111"), "411111111111");
        // Short text borrows.
        assert!(matches!(mask_cards("hello 123"), Cow::Borrowed(_)));
    }

    #[test]
    fn card_data_is_gone_from_the_event_even_with_redaction_off() {
        let mut ev = crate::audit::host_stats::test_event(
            "10.0.0.1",
            "pay.bank.uz",
            "/p2p/8600123412341239",
            crate::core::Action::Log,
        );
        ev.query = "to=9860123456789015&cvv=123&amount=5000&pinfl=31234567890123".into();
        ev.findings[0].evidence = "card 4111 1111 1111 1111 cvv 123".into();
        let on = Redactor::new(true, &[]);
        let mut a = ev.clone();
        assert!(on.event(&mut a));
        assert_eq!(a.path, "/p2p/[CARD ****1239]");
        assert_eq!(
            a.query,
            "to=[CARD ****9015]&cvv=[REDACTED]&amount=5000&pinfl=[REDACTED]"
        );
        assert!(!a.findings[0].evidence.contains("4111 1111"));
        let off = Redactor::new(false, &[]);
        let mut b = ev.clone();
        assert!(off.event(&mut b));
        assert_eq!(b.path, "/p2p/[CARD ****1239]");
        assert!(
            b.query.contains("[CARD ****9015]") && b.query.contains("cvv=123"),
            "{}",
            b.query
        );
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
