//! Pull inspectable values out of a request: path, query args, form/JSON/multipart/XML bodies,
//! cookies and a few headers. Values are decoded once here (form semantics); deeper decoding
//! happens in `normalize`.

use super::body::{self, BodyType};
use super::normalize::{form_decode, percent_decode};
use crate::core::{Location, ReqView};
use std::borrow::Cow;
use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};

/// Distinct values inspected per request (a repeated value at the same place counts once). Each
/// costs one pass of the analyzers (~0.25 µs for a short value), so the total stays linear and
/// small; past this, `proto-010` is reported instead of silently skipping the rest.
pub const MAX_ITEMS: usize = 8192;
/// Values longer than this are not deduplicated (hashing them is not worth it).
const DEDUP_MAX_LEN: usize = 4096;
/// JSON nesting reported as an anomaly (values past it are still extracted: the scanner is flat).
pub const MAX_JSON_DEPTH: usize = 64;
/// Bytes of an uploaded file inspected at each end: the first and the last 64 KiB. Padding a web
/// shell or a script behind megabytes of image data does not move it out of view.
const MAX_FILE_INSPECT: usize = 64 * 1024;

/// What of a file body is inspected: all of it up to twice `MAX_FILE_INSPECT`, else its head and
/// its tail joined by a newline.
fn file_window(c: &[u8]) -> Cow<'_, str> {
    if c.len() <= 2 * MAX_FILE_INSPECT {
        return String::from_utf8_lossy(c);
    }
    let mut s = String::from_utf8_lossy(&c[..MAX_FILE_INSPECT]).into_owned();
    s.push('\n');
    s.push_str(&String::from_utf8_lossy(&c[c.len() - MAX_FILE_INSPECT..]));
    Cow::Owned(s)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    Path,
    Query,
    /// Raw body content (multipart field, free text, XML): no decoding layer of its own.
    Body,
    /// An `application/x-www-form-urlencoded` body parameter (form-decoded).
    Form,
    /// A JSON body (string values and keys).
    Json,
    Cookie,
    Header,
}

/// What a value is; decides which analyzers run on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Parameter value (query, form, JSON string, multipart field, cookie).
    Value,
    /// Parameter name / JSON key.
    Key,
    Path,
    /// One decoded path segment (REST-style `/items/<payload>`).
    Segment,
    /// Whole XML document.
    Xml,
    /// Uploaded file content (multipart part with a filename).
    File,
    UserAgent,
    Referer,
    /// X-Forwarded-For and friends: client-controlled, often logged.
    Forward,
    /// Free-form custom header (`X-Whatever: ...`): injection analyzers run on it.
    Custom,
    /// Well-known structured header (Accept, Authorization, sec-*, ...): only JNDI / Shellshock.
    OtherHeader,
    /// Host header value.
    Host,
    /// Header that carries a URL or host for routing (X-Forwarded-Host, X-Original-URL,
    /// Forwarded host=, custom X-*-Url): injection analyzers plus SSRF.
    UrlHeader,
    /// URL or IP host embedded in the path (`/proxy/http://...`, `/fetch/169.254.169.254/...`):
    /// SSRF only, the path itself is inspected as `Path`.
    PathUrl,
}

pub struct Item<'a> {
    pub source: Source,
    pub name: Cow<'a, str>,
    pub kind: Kind,
    pub value: Cow<'a, str>,
}

impl Item<'_> {
    pub fn location(&self) -> Location {
        let n = self.name.to_string();
        match self.source {
            Source::Path => Location::Path,
            Source::Query => Location::Query(n),
            Source::Body | Source::Form | Source::Json => Location::Body(n),
            Source::Cookie => Location::Cookie(n),
            Source::Header => Location::Header(n),
        }
    }
}

fn plain_key(k: &str) -> bool {
    k.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' '))
}

/// Extracted values plus whether an inspection limit was hit.
#[derive(Default)]
pub struct Collected<'a> {
    pub items: Vec<Item<'a>>,
    /// Which limit was exceeded (evidence for `proto-010`).
    pub overflow: Option<String>,
    /// (form field, file name) of every multipart file part.
    pub filenames: Vec<(String, String)>,
    /// The body declares a character set the WAF does not read and some servers do (EBCDIC
    /// code pages): evidence for `proto-014`.
    pub charset: Option<String>,
    /// A JSON object repeats a key (after escape decoding): parsers disagree on which value wins
    /// (first, last, error), so an authorization layer and the backend can read different
    /// values. Evidence for `proto-016`.
    pub dup_key: Option<String>,
    /// Keyed (per-process random) hashes of (source, kind, name, value) already collected: bulk
    /// bodies repeat values, and each distinct one is analyzed once.
    seen: HashSet<u64>,
    hasher: RandomState,
}

impl<'a> Collected<'a> {
    fn full(&self) -> bool {
        self.items.len() >= MAX_ITEMS
    }
    fn flag(&mut self, what: String) {
        if self.overflow.is_none() {
            self.overflow = Some(what);
        }
    }
}

fn push<'a>(out: &mut Collected<'a>, item: Item<'a>) -> bool {
    if item.value.len() <= DEDUP_MAX_LEN
        && !out.seen.insert(
            out.hasher
                .hash_one((item.source, item.kind, &item.name, &item.value)),
        )
    {
        return true;
    }
    if out.full() {
        out.flag(format!("more than {MAX_ITEMS} distinct values"));
        return false;
    }
    out.items.push(item);
    true
}

/// `&` followed by what looks like an HTML entity (`&gt;`, `&#39`, `&lt%3B`) is part of the value,
/// not a parameter separator: attackers rely on naive splitting to cut `&lt;svg onload...` apart.
fn entity_follows(rest: &[u8]) -> bool {
    if rest.first() == Some(&b'#') || rest.starts_with(b"%23") {
        return true;
    }
    let n = rest
        .iter()
        .take(11)
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    if !(2..=10).contains(&n) {
        return false;
    }
    let after = &rest[n..];
    after.first() == Some(&b';') || after.starts_with(b"%3b") || after.starts_with(b"%3B")
}

fn split_params(s: &str) -> impl Iterator<Item = &str> {
    let b = s.as_bytes();
    let mut start = 0;
    let mut i = 0;
    std::iter::from_fn(move || {
        while i <= b.len() {
            if i == b.len() {
                if start > b.len() {
                    return None;
                }
                let piece = &s[start..];
                start = b.len() + 1;
                i += 1;
                return Some(piece);
            }
            if b[i] == b'&' && !entity_follows(&b[i + 1..]) {
                let piece = &s[start..i];
                i += 1;
                start = i;
                return Some(piece);
            }
            // Jump to the next '&' (or the end).
            i = memchr::memchr(b'&', &b[i + 1..]).map_or(b.len(), |p| i + 1 + p);
        }
        None
    })
}

fn parse_urlencoded<'a>(s: &'a str, source: Source, out: &mut Collected<'a>) {
    // Raw, unencoded input (`cmd=1 && ls`, `Ex"&"ecute(...)`) is cut apart by `&`; when a piece
    // does not look like a parameter at all, also inspect the whole string as one value.
    let mut malformed = false;
    for pair in split_params(s) {
        if pair.is_empty() {
            malformed |= !s.is_empty();
            continue;
        }
        if !pair.contains('=')
            && pair.bytes().any(|c| {
                !(c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'[' | b']'))
            })
        {
            malformed = true;
        }
        let (k, v) = match pair.find('=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, ""),
        };
        let name = form_decode(k);
        if !plain_key(&name) {
            let key_item = Item {
                source,
                name: name.clone(),
                kind: Kind::Key,
                value: name.clone(),
            };
            if !push(out, key_item) {
                return;
            }
        }
        if v.is_empty() {
            continue;
        }
        if !push(
            out,
            Item {
                source,
                name,
                kind: Kind::Value,
                value: form_decode(v),
            },
        ) {
            return;
        }
    }
    if malformed {
        push(
            out,
            Item {
                source,
                name: Cow::Borrowed(""),
                kind: Kind::Value,
                value: form_decode(s),
            },
        );
    }
}

/// Raw request bytes as text. A raw NUL byte is binary data, not an injected terminator (those
/// arrive encoded: `%00`, `\u0000`, `&#0;`), so it becomes U+FFFD and only decoded NULs count.
fn raw_text(b: &[u8]) -> Cow<'_, str> {
    let s = String::from_utf8_lossy(b);
    if s.contains('\0') {
        Cow::Owned(s.replace('\0', "\u{FFFD}"))
    } else {
        s
    }
}

/// Decode a JSON string body (between the quotes). Borrows when there are no escapes.
fn json_string<'a>(raw: &'a [u8]) -> Cow<'a, str> {
    if raw.contains(&0) {
        // Raw control bytes make it binary data; only escapes are decoded.
        let s = raw_text(raw).into_owned();
        return match json_string(s.as_bytes()) {
            Cow::Owned(o) => Cow::Owned(o),
            Cow::Borrowed(b) => Cow::Owned(b.to_string()),
        };
    }
    if !raw.contains(&b'\\') {
        return match std::str::from_utf8(raw) {
            Ok(s) => Cow::Borrowed(s),
            Err(_) => String::from_utf8_lossy(raw),
        };
    }
    let hex4 = |b: &[u8]| -> Option<u32> {
        if b.len() < 4 {
            return None;
        }
        let s = std::str::from_utf8(&b[..4]).ok()?;
        u32::from_str_radix(s, 16).ok()
    };
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let c = raw[i];
        if c != b'\\' || i + 1 >= raw.len() {
            out.push(c);
            i += 1;
            continue;
        }
        let e = raw[i + 1];
        i += 2;
        let ch = match e {
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'u' => match hex4(&raw[i..]) {
                Some(hi) => {
                    i += 4;
                    if (0xD800..0xDC00).contains(&hi)
                        && raw.get(i) == Some(&b'\\')
                        && raw.get(i + 1) == Some(&b'u')
                        && let Some(lo) = hex4(&raw[i + 2..])
                        && (0xDC00..0xE000).contains(&lo)
                    {
                        i += 6;
                        char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
                            .unwrap_or('\u{FFFD}')
                    } else {
                        char::from_u32(hi).unwrap_or('\u{FFFD}')
                    }
                }
                None => 'u',
            },
            other => other as char,
        };
        let mut buf = [0u8; 4];
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }
    Cow::Owned(match String::from_utf8(out) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    })
}

/// Keys per JSON object compared for duplicates; bulk objects past this are not checked.
const MAX_KEYS_TRACKED: usize = 128;

struct Frame<'a> {
    obj: bool,
    /// Name for values at this level (the nearest key).
    name: Cow<'a, str>,
    keys: Vec<Cow<'a, str>>,
}

/// Streaming JSON value extraction: one linear pass, no DOM. Emits every string value (named by
/// its nearest key, like before) and every unusual key. Lenient: a document cut by the inspect
/// limit yields all complete strings (plus the cut one). Returns false on a syntax error, so the
/// caller can fall back to inspecting the raw text of a malformed (non-truncated) body.
fn scan_json<'a>(b: &'a [u8], truncated: bool, out: &mut Collected<'a>) -> bool {
    let mut stack: Vec<Frame<'a>> = Vec::with_capacity(16);
    let mut expect_key = false;
    let mut done = false;
    let mut ok = true;
    let mut i = 0;
    let n = b.len();
    let name_of = |stack: &Vec<Frame<'a>>| -> Cow<'a, str> {
        stack
            .last()
            .map(|f| f.name.clone())
            .unwrap_or(Cow::Borrowed(""))
    };
    while i < n {
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => {
                i += 1;
                continue;
            }
            _ if done => {
                ok = false;
                break;
            }
            b'{' | b'[' => {
                let name = name_of(&stack);
                stack.push(Frame {
                    obj: c == b'{',
                    name,
                    keys: Vec::new(),
                });
                expect_key = c == b'{';
                if stack.len() > MAX_JSON_DEPTH {
                    out.flag(format!("JSON nested deeper than {MAX_JSON_DEPTH}"));
                }
                i += 1;
            }
            b'}' | b']' => {
                match stack.pop() {
                    Some(f) if f.obj == (c == b'}') => {}
                    _ => {
                        ok = false;
                        break;
                    }
                }
                expect_key = false;
                done = stack.is_empty();
                i += 1;
            }
            b',' => {
                expect_key = matches!(stack.last(), Some(f) if f.obj);
                i += 1;
            }
            b':' => {
                expect_key = false;
                i += 1;
            }
            b'"' => {
                let start = i + 1;
                let mut j = start;
                let end = loop {
                    match memchr::memchr2(b'"', b'\\', &b[j..]) {
                        Some(p) if b[j + p] == b'\\' => j = (j + p + 2).min(n),
                        Some(p) => break Some(j + p),
                        None => break None,
                    }
                };
                let (raw, next) = match end {
                    Some(e) => (&b[start..e], e + 1),
                    None => {
                        ok = truncated;
                        (&b[start.min(n)..], n)
                    }
                };
                let s = json_string(raw);
                if expect_key && matches!(stack.last(), Some(f) if f.obj) {
                    if !plain_key(&s)
                        && !push(
                            out,
                            Item {
                                source: Source::Json,
                                name: s.clone(),
                                kind: Kind::Key,
                                value: s.clone(),
                            },
                        )
                    {
                        return true;
                    }
                    if let Some(top) = stack.last_mut() {
                        if top.keys.len() < MAX_KEYS_TRACKED {
                            if out.dup_key.is_none() && top.keys.contains(&s) {
                                out.dup_key = Some(format!(
                                    "\"{}\" twice in one object",
                                    s.chars().take(64).collect::<String>()
                                ));
                            }
                            top.keys.push(s.clone());
                        }
                        top.name = s;
                    }
                    expect_key = false;
                } else {
                    if !s.is_empty()
                        && !push(
                            out,
                            Item {
                                source: Source::Json,
                                name: name_of(&stack),
                                kind: Kind::Value,
                                value: s,
                            },
                        )
                    {
                        return true;
                    }
                    done = stack.is_empty();
                }
                i = next;
            }
            b'-' | b'0'..=b'9' | b't' | b'f' | b'n' => {
                while i < n && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'-' | b'+' | b'.'))
                {
                    i += 1;
                }
                done = stack.is_empty();
            }
            _ => {
                ok = false;
                break;
            }
        }
    }
    ok && (stack.is_empty() || truncated)
}

fn header_param<'h>(h: &'h str, key: &str) -> Option<&'h str> {
    let lower = h.to_ascii_lowercase();
    let mut search = 0;
    while let Some(pos) = lower[search..].find(key) {
        let at = search + pos;
        let before_ok = at == 0 || matches!(lower.as_bytes()[at - 1], b';' | b' ' | b'\t');
        let after = at + key.len();
        if before_ok && lower.as_bytes().get(after) == Some(&b'=') {
            let rest = &h[after + 1..];
            if let Some(stripped) = rest.strip_prefix('"') {
                return stripped.find('"').map(|e| &stripped[..e]);
            }
            let end = rest.find(';').unwrap_or(rest.len());
            return Some(rest[..end].trim());
        }
        search = at + key.len();
    }
    None
}

fn parse_multipart<'a>(body: &'a [u8], ct: &str, truncated: bool, out: &mut Collected<'a>) {
    let Some(boundary) = header_param(ct, "boundary") else {
        return;
    };
    if boundary.is_empty() {
        return;
    }
    let delim = format!("--{boundary}");
    let finder = memchr::memmem::Finder::new(delim.as_bytes());
    let mut positions: Vec<usize> = finder.find_iter(body).collect();
    // A body cut by the inspect limit has no closing delimiter: inspect the last part as it is.
    if truncated
        && positions
            .last()
            .is_some_and(|&p| p + delim.len() < body.len())
    {
        positions.push(body.len());
    }
    for w in positions.windows(2) {
        let part = &body[w[0] + delim.len()..w[1]];
        let part = part
            .strip_prefix(b"\r\n")
            .or_else(|| part.strip_prefix(b"\n"))
            .unwrap_or(part);
        let (head, content) = match memchr::memmem::find(part, b"\r\n\r\n") {
            Some(i) => (&part[..i], &part[i + 4..]),
            None => match memchr::memmem::find(part, b"\n\n") {
                Some(i) => (&part[..i], &part[i + 2..]),
                None => continue,
            },
        };
        let content = content
            .strip_suffix(b"\r\n")
            .or_else(|| content.strip_suffix(b"\n"))
            .unwrap_or(content);
        let head = String::from_utf8_lossy(head);
        let mut name = String::new();
        let mut filename: Option<String> = None;
        // Every file name the part declares: `filename` and `filename*` (RFC 5987) can differ, and
        // servers disagree on which one wins (Spring, Django, ASP.NET and Go prefer `filename*`),
        // so both are checked.
        let mut all_names: Vec<String> = Vec::new();
        for line in head.lines() {
            if line.to_ascii_lowercase().starts_with("content-disposition") {
                if let Some(n) = header_param(line, "name") {
                    name = n.to_string();
                }
                if let Some(f) = header_param(line, "filename") {
                    all_names.push(f.to_string());
                }
                if let Some(f) = header_param(line, "filename*") {
                    // RFC 5987: charset'lang'percent-encoded
                    let v = f.rsplit('\'').next().unwrap_or(f);
                    all_names.push(
                        String::from_utf8_lossy(&percent_decode(v.as_bytes(), false)).into_owned(),
                    );
                }
            }
        }
        all_names.dedup();
        if let Some(f) = all_names.first() {
            filename = Some(f.clone());
        }
        for extra in all_names.iter().skip(1) {
            out.filenames.push((name.clone(), extra.clone()));
            push(
                out,
                Item {
                    source: Source::Body,
                    name: Cow::Owned(format!("{name}:filename*")),
                    kind: Kind::Value,
                    value: Cow::Owned(extra.clone()),
                },
            );
        }
        if !name.is_empty() && !plain_key(&name) {
            push(
                out,
                Item {
                    source: Source::Body,
                    name: Cow::Owned(name.clone()),
                    kind: Kind::Key,
                    value: Cow::Owned(name.clone()),
                },
            );
        }
        if let Some(f) = &filename {
            out.filenames.push((name.clone(), f.clone()));
        }
        match filename {
            Some(f) => {
                if !f.is_empty() {
                    push(
                        out,
                        Item {
                            source: Source::Body,
                            name: Cow::Owned(format!("{name}:filename")),
                            kind: Kind::Value,
                            value: Cow::Owned(f),
                        },
                    );
                }
                push(
                    out,
                    Item {
                        source: Source::Body,
                        name: Cow::Owned(name),
                        kind: Kind::File,
                        value: file_window(content),
                    },
                );
            }
            None => {
                push(
                    out,
                    Item {
                        source: Source::Body,
                        name: Cow::Owned(name),
                        kind: Kind::Value,
                        value: raw_text(content),
                    },
                );
            }
        }
        if out.full() {
            return;
        }
    }
}

/// The `charset` parameter of a Content-Type (lower case), if any.
fn charset_of(ct_lower: &str) -> Option<&str> {
    header_param(ct_lower, "charset").map(|c| c.trim_matches('"').trim())
}

/// Wide Unicode encodings a server may decode before parsing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Wide {
    U16Le,
    U16Be,
    U32Le,
    U32Be,
}

/// The wide encoding of a body: a byte-order mark, or a `utf-16` / `utf-32` charset (byte order
/// from the zero bytes, as servers that accept it guess the same way).
fn wide_encoding(charset: Option<&str>, b: &[u8]) -> Option<Wide> {
    if b.starts_with(&[0xFF, 0xFE, 0, 0]) {
        return Some(Wide::U32Le);
    }
    if b.starts_with(&[0, 0, 0xFE, 0xFF]) {
        return Some(Wide::U32Be);
    }
    if b.starts_with(&[0xFF, 0xFE]) {
        return Some(Wide::U16Le);
    }
    if b.starts_with(&[0xFE, 0xFF]) {
        return Some(Wide::U16Be);
    }
    let cs = charset?.replace(['_', ' '], "-");
    let zeros_at = |k: usize, step: usize| {
        b.iter()
            .skip(k)
            .step_by(step)
            .take(64)
            .filter(|x| **x == 0)
            .count()
    };
    match cs.as_str() {
        "utf-16le" | "ucs-2le" | "unicodefffe" => Some(Wide::U16Le),
        "utf-16be" | "ucs-2be" => Some(Wide::U16Be),
        "utf-16" | "ucs-2" | "unicode" => Some(if zeros_at(0, 2) > zeros_at(1, 2) {
            Wide::U16Be
        } else {
            Wide::U16Le
        }),
        "utf-32le" => Some(Wide::U32Le),
        "utf-32be" => Some(Wide::U32Be),
        "utf-32" | "ucs-4" => Some(if zeros_at(0, 4) > zeros_at(3, 4) {
            Wide::U32Be
        } else {
            Wide::U32Le
        }),
        _ => None,
    }
}

/// UTF-8 text of a wide-encoded body (invalid units become U+FFFD).
fn transcode(enc: Wide, b: &[u8]) -> String {
    match enc {
        Wide::U16Le | Wide::U16Be => {
            let units: Vec<u16> = b
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| {
                    if enc == Wide::U16Le {
                        u16::from_le_bytes(*c)
                    } else {
                        u16::from_be_bytes(*c)
                    }
                })
                .collect();
            String::from_utf16_lossy(&units)
                .trim_start_matches('\u{feff}')
                .to_string()
        }
        Wide::U32Le | Wide::U32Be => b
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| {
                let v = if enc == Wide::U32Le {
                    u32::from_le_bytes(*c)
                } else {
                    u32::from_be_bytes(*c)
                };
                char::from_u32(v).unwrap_or('\u{fffd}')
            })
            .collect::<String>()
            .trim_start_matches('\u{feff}')
            .to_string(),
    }
}

/// EBCDIC code pages: ASP.NET and some Java stacks decode them, so `ibm037` hides any payload from
/// a WAF reading bytes. No browser or ordinary client sends them.
fn unreadable_charset(cs: &str) -> bool {
    let c = cs.replace(['_', ' '], "-");
    c.contains("ebcdic")
        || [
            "ibm037", "ibm-037", "cp037", "ibm500", "ibm-500", "cp500", "ibm875", "cp875",
            "ibm1026", "ibm-1026", "cp1026", "ibm01140", "ibm1140", "cp1140", "ibm273", "ibm277",
            "ibm278", "ibm280", "ibm284", "ibm285", "ibm290", "ibm297", "ibm420", "ibm423",
            "ibm424", "ibm870", "ibm871", "ibm880", "ibm905", "ibm1047", "cp1047",
        ]
        .contains(&c.as_str())
}

fn parse_body<'a>(req: &ReqView<'_>, body: &'a [u8], truncated: bool, out: &mut Collected<'a>) {
    if body.is_empty() {
        return;
    }
    let ct = req.content_type().to_ascii_lowercase();
    let cs = charset_of(&ct);
    if let Some(enc) = wide_encoding(cs, body) {
        // Read the body as the server will: as text, then parse it like any other.
        let text = transcode(enc, body);
        let mut tmp = Collected::default();
        parse_typed(
            &ct,
            req.content_type(),
            text.as_bytes(),
            truncated,
            &mut tmp,
        );
        for it in tmp.items {
            push(
                out,
                Item {
                    source: it.source,
                    name: Cow::Owned(it.name.into_owned()),
                    kind: it.kind,
                    value: Cow::Owned(it.value.into_owned()),
                },
            );
        }
        out.filenames.extend(tmp.filenames);
        if let Some(o) = tmp.overflow {
            out.flag(o);
        }
        return;
    }
    if let Some(c) = cs.filter(|c| unreadable_charset(c)) {
        out.charset = Some(c.to_string());
    }
    parse_typed(&ct, req.content_type(), body, truncated, out);
}

fn parse_typed<'a>(
    ct: &str,
    ct_raw: &str,
    body: &'a [u8],
    truncated: bool,
    out: &mut Collected<'a>,
) {
    if body.is_empty() {
        return;
    }
    let whole = |out: &mut Collected<'a>| {
        push(
            out,
            Item {
                source: Source::Body,
                name: Cow::Borrowed(""),
                kind: Kind::Value,
                value: raw_text(body),
            },
        );
    };
    match body::body_type(ct, body) {
        BodyType::Form => {
            match std::str::from_utf8(body) {
                Ok(s) if !s.contains('\0') => parse_urlencoded(s, Source::Form, out),
                _ => {
                    // Raw NUL bytes / invalid UTF-8 are binary noise, not a decoded `%00`.
                    let s = raw_text(body).into_owned();
                    let mut tmp = Collected::default();
                    parse_urlencoded(&s, Source::Form, &mut tmp);
                    for it in tmp.items {
                        push(
                            out,
                            Item {
                                source: it.source,
                                name: Cow::Owned(it.name.into_owned()),
                                kind: it.kind,
                                value: Cow::Owned(it.value.into_owned()),
                            },
                        );
                    }
                    if let Some(o) = tmp.overflow {
                        out.flag(o);
                    }
                }
            }
        }
        BodyType::Multipart => parse_multipart(body, ct_raw, truncated, out),
        BodyType::Json => {
            if !scan_json(body, truncated, out) {
                // Malformed JSON: whatever the backend makes of it, inspect the raw text too.
                whole(out);
            }
        }
        BodyType::Xml => {
            let doc = raw_text(body);
            // Sniffed (undeclared) markup may be an HTML fragment or a raw payload such as
            // `<script>...</script>`: inspect the text as a whole value too.
            if !ct.contains("xml") {
                whole(out);
            }
            xml_values(&doc, out);
            push(
                out,
                Item {
                    source: Source::Body,
                    name: Cow::Borrowed("xml"),
                    kind: Kind::Xml,
                    value: doc,
                },
            );
        }
        BodyType::File => {
            // Only look for serialized-object markers and web shells in binary bodies.
            push(
                out,
                Item {
                    source: Source::Body,
                    name: Cow::Borrowed(""),
                    kind: Kind::File,
                    value: file_window(body),
                },
            );
        }
        BodyType::Text => whole(out),
    }
}

/// Text nodes, CDATA and attribute values of an XML/SOAP document (simple, lenient scanner).
fn xml_values(doc: &str, out: &mut Collected<'_>) {
    let b = doc.as_bytes();
    let mut i = 0;
    let mut current = String::new();
    let mut emitted = 0;
    let mut emit = |out: &mut Collected<'_>, name: &str, v: &str| {
        let v = v.trim();
        if v.is_empty() || emitted >= 256 {
            return;
        }
        emitted += 1;
        push(
            out,
            Item {
                source: Source::Body,
                name: Cow::Owned(name.to_string()),
                kind: Kind::Value,
                value: Cow::Owned(v.to_string()),
            },
        );
    };
    while i < b.len() {
        if b[i] != b'<' {
            let end = memchr::memchr(b'<', &b[i..])
                .map(|p| i + p)
                .unwrap_or(b.len());
            emit(out, &current, &doc[i..end]);
            i = end;
            continue;
        }
        let rest = &b[i..];
        if rest.starts_with(b"<![CDATA[") {
            let end = memchr::memmem::find(&rest[9..], b"]]>")
                .map(|p| i + 9 + p)
                .unwrap_or(b.len());
            emit(out, &current, &doc[i + 9..end]);
            i = (end + 3).min(b.len());
            continue;
        }
        let close: &[u8] = if rest.starts_with(b"<!--") {
            b"-->"
        } else if rest.starts_with(b"<?") {
            b"?>"
        } else {
            b">"
        };
        let end = memchr::memmem::find(&rest[1..], close)
            .map(|p| i + 1 + p)
            .unwrap_or(b.len());
        let tag = &doc[i + 1..end];
        i = (end + close.len()).min(b.len());
        if close != b">" || tag.starts_with('!') || tag.starts_with('/') {
            continue;
        }
        // <name attr="v" ...>
        let tb = tag.as_bytes();
        let ne = tb
            .iter()
            .position(|c| c.is_ascii_whitespace() || *c == b'/')
            .unwrap_or(tb.len());
        current = tag[..ne].to_string();
        let mut k = ne;
        while k < tb.len() {
            let Some(eq) = memchr::memchr(b'=', &tb[k..]).map(|p| k + p) else {
                break;
            };
            let an = tag[k..eq].trim();
            let mut v = eq + 1;
            while v < tb.len() && tb[v].is_ascii_whitespace() {
                v += 1;
            }
            if v >= tb.len() {
                break;
            }
            let (vs, ve) = if tb[v] == b'"' || tb[v] == b'\'' {
                let q = tb[v];
                let e = memchr::memchr(q, &tb[v + 1..])
                    .map(|p| v + 1 + p)
                    .unwrap_or(tb.len());
                (v + 1, e)
            } else {
                let e = tb[v..]
                    .iter()
                    .position(|c| c.is_ascii_whitespace())
                    .map(|p| v + p)
                    .unwrap_or(tb.len());
                (v, e)
            };
            if !an.starts_with("xmlns") {
                emit(out, an, &tag[vs..ve]);
            }
            k = (ve + 1).min(tb.len());
        }
    }
}

/// Headers whose values have a fixed grammar (or are handled elsewhere): only JNDI / Shellshock.
fn structured_header(name: &str) -> bool {
    name.starts_with("accept")
        || name.starts_with("content-")
        || name.starts_with("sec-")
        || name.starts_with("if-")
        || name.starts_with("x-amz-")
        || name.starts_with("x-goog-")
        || name.starts_with("x-ms-")
        || name.starts_with("cf-")
        || matches!(
            name,
            "authorization"
                | "proxy-authorization"
                | "cache-control"
                | "pragma"
                | "connection"
                | "keep-alive"
                | "upgrade"
                | "upgrade-insecure-requests"
                | "te"
                | "dnt"
                | "priority"
                | "range"
                | "expect"
                | "traceparent"
                | "tracestate"
                | "baggage"
                | "sentry-trace"
                | "via"
                | "date"
                | "x-request-id"
                | "x-correlation-id"
                | "x-csrf-token"
                | "x-xsrf-token"
                | "x-api-key"
                | "x-requested-with"
                | "x-forwarded-proto"
                | "x-forwarded-port"
                | "purpose"
                | "save-data"
                | "device-memory"
                | "viewport-width"
                | "dpr"
                | "rtt"
                | "downlink"
                | "ect"
        )
}

fn header_kind(name: &str) -> Option<Kind> {
    Some(match name {
        "user-agent" => Kind::UserAgent,
        "referer" | "origin" => Kind::Referer,
        "host" => Kind::Host,
        "x-forwarded-for" | "x-real-ip" | "x-client-ip" | "forwarded" | "true-client-ip"
        | "x-originating-ip" => Kind::Forward,
        "x-forwarded-host" | "x-host" | "x-original-host" | "x-original-url" | "x-rewrite-url"
        | "x-forwarded-server" => Kind::UrlHeader,
        "cookie" | "content-length" | "transfer-encoding" => return None,
        n if structured_header(n) => Kind::OtherHeader,
        n if n.ends_with("-url") || n.ends_with("-uri") || n.ends_with("-host") => Kind::UrlHeader,
        _ => Kind::Custom,
    })
}

/// `host=` parameters of an RFC 7239 `Forwarded` header.
fn forwarded_hosts(v: &str) -> impl Iterator<Item = &str> {
    v.split([';', ',']).filter_map(|p| {
        let (k, val) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("host")
            .then(|| val.trim().trim_matches('"'))
            .filter(|h| !h.is_empty())
    })
}

/// Start of a URL (`http:`, `gopher:` ...) or an IP host in a path segment: everything from there
/// to the end of the path is judged as an SSRF target.
fn path_url_start(seg: &str) -> bool {
    let d = form_decode(seg);
    let d = d.trim_start_matches(['/', '\\']);
    if let Some(c) = d.find(':') {
        let scheme = &d[..c];
        let rest = &d[c + 1..];
        if (2..=16).contains(&scheme.len())
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            && (rest.is_empty() || rest.starts_with(['/', '\\']))
        {
            return true;
        }
    }
    if d.starts_with('[') {
        return d.contains(']');
    }
    // Dotted IPv4 (any radix per part), optional :port.
    let host = match d.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => d,
    };
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && (p.bytes().all(|b| b.is_ascii_digit())
                    || p.strip_prefix("0x")
                        .is_some_and(|x| x.bytes().all(|b| b.is_ascii_hexdigit())))
        })
}

pub fn collect<'a>(req: &ReqView<'a>, body: &'a [u8], truncated: bool) -> Collected<'a> {
    let mut out = Collected {
        items: Vec::with_capacity(16),
        ..Default::default()
    };
    if !req.path.is_empty() && req.path != "/" {
        // Without the leading slash: payloads appended to "/" then start at a token boundary.
        let p = req.path.strip_prefix('/').unwrap_or(req.path);
        out.items.push(Item {
            source: Source::Path,
            name: Cow::Borrowed(""),
            kind: Kind::Path,
            value: Cow::Borrowed(p),
        });
        if p.contains('/') {
            for seg in p.split('/').take(32) {
                let special = seg.bytes().any(|c| {
                    !(c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~'))
                });
                if special && seg.len() > 1 {
                    out.items.push(Item {
                        source: Source::Path,
                        name: Cow::Borrowed(""),
                        kind: Kind::Segment,
                        value: Cow::Borrowed(seg),
                    });
                }
            }
        }
        // First segment that starts a URL or is an IP host: judge the rest of the path as a target.
        let mut off = 0;
        for seg in p.split('/').take(32) {
            if seg.len() > 1 && path_url_start(seg) {
                out.items.push(Item {
                    source: Source::Path,
                    name: Cow::Borrowed(""),
                    kind: Kind::PathUrl,
                    value: Cow::Borrowed(&p[off..]),
                });
                break;
            }
            off += seg.len() + 1;
        }
    }
    if !req.query.is_empty() {
        parse_urlencoded(req.query, Source::Query, &mut out);
    }
    for v in req.headers.get_all("cookie") {
        let Ok(s) = v.to_str() else { continue };
        for c in s.split(';') {
            let c = c.trim();
            if c.is_empty() {
                continue;
            }
            let (k, val) = match c.find('=') {
                Some(i) => (&c[..i], &c[i + 1..]),
                None => ("", c),
            };
            if val.is_empty() {
                continue;
            }
            let value = if val.contains('%') {
                Cow::Owned(
                    String::from_utf8_lossy(&percent_decode(val.as_bytes(), false)).into_owned(),
                )
            } else {
                Cow::Borrowed(val)
            };
            if !push(
                &mut out,
                Item {
                    source: Source::Cookie,
                    name: Cow::Borrowed(k),
                    kind: Kind::Value,
                    value,
                },
            ) {
                break;
            }
        }
    }
    for (name, v) in req.headers.iter() {
        let n = name.as_str();
        let Some(kind) = header_kind(n) else { continue };
        let value = match v.to_str() {
            Ok(s) => Cow::Borrowed(s),
            Err(_) => String::from_utf8_lossy(v.as_bytes()),
        };
        if value.is_empty() {
            continue;
        }
        // A referring URL carries the parameters of the page it came from (a reflected payload
        // often only shows up there): judge them as form-decoded values too.
        if matches!(kind, Kind::Referer | Kind::UrlHeader)
            && let Some((_, q)) = value.split_once('?')
        {
            let q = q.split('#').next().unwrap_or(q).to_string();
            let mut tmp = Collected::default();
            parse_urlencoded(&q, Source::Header, &mut tmp);
            for it in tmp.items {
                if it.kind == Kind::Value {
                    push(
                        &mut out,
                        Item {
                            source: Source::Header,
                            name: Cow::Borrowed(n),
                            kind,
                            value: Cow::Owned(it.value.into_owned()),
                        },
                    );
                }
            }
        }
        if n == "forwarded" {
            let hosts: Vec<String> = forwarded_hosts(&value).map(str::to_string).collect();
            for h in hosts {
                push(
                    &mut out,
                    Item {
                        source: Source::Header,
                        name: Cow::Borrowed(n),
                        kind: Kind::UrlHeader,
                        value: Cow::Owned(h),
                    },
                );
            }
        }
        if !push(
            &mut out,
            Item {
                source: Source::Header,
                name: Cow::Borrowed(n),
                kind,
                value,
            },
        ) {
            break;
        }
    }
    parse_body(req, body, truncated, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entity_aware_split() {
        let v: Vec<_> = split_params("a=1&b=&lt%3Bsvg&gt;x&c=3&d").collect();
        assert_eq!(v, vec!["a=1", "b=&lt%3Bsvg&gt;x", "c=3", "d"]);
        let v: Vec<_> = split_params("q=j&%23X41vascript&x=1&").collect();
        assert_eq!(v, vec!["q=j&%23X41vascript", "x=1", ""]);
    }

    #[test]
    fn xml_text_nodes() {
        let mut out = Collected::default();
        xml_values(
            "<?xml version=\"1.0\"?><a x=\"1' or '1'='1\"><b>hello</b><![CDATA[<script>]]></a>",
            &mut out,
        );
        let v: Vec<_> = out
            .items
            .iter()
            .map(|i| (i.name.to_string(), i.value.to_string()))
            .collect();
        assert!(v.contains(&("x".into(), "1' or '1'='1".into())), "{v:?}");
        assert!(v.contains(&("b".into(), "hello".into())));
        assert!(v.iter().any(|(_, x)| x == "<script>"), "{v:?}");
    }

    fn json(doc: &str, truncated: bool) -> (bool, Vec<(String, String, bool)>, Option<String>) {
        let mut out = Collected::default();
        let ok = scan_json(doc.as_bytes(), truncated, &mut out);
        let v = out
            .items
            .iter()
            .map(|i| (i.name.to_string(), i.value.to_string(), i.kind == Kind::Key))
            .collect();
        (ok, v, out.overflow)
    }

    #[test]
    fn json_duplicate_keys() {
        let dup = |doc: &str| {
            let mut out = Collected::default();
            scan_json(doc.as_bytes(), false, &mut out);
            out.dup_key
        };
        assert!(dup(r#"{"role":"user","role":"admin"}"#).is_some());
        // Escapes decode to the same key.
        assert!(dup(r#"{"role":"user","rol\u0065":"admin"}"#).is_some());
        assert!(dup(r#"{"a":{"id":1},"b":{"id":2}}"#).is_none());
        assert!(dup(r#"[{"id":1},{"id":2}]"#).is_none());
        assert!(dup(r#"{"id":"1","ID":"2"}"#).is_none());
        assert!(dup(r#"{"a":{"x":1,"x":2}}"#).is_some());
    }

    #[test]
    fn json_streaming() {
        let (ok, v, _) = json(
            r#"{"user":{"name":"Ali","tags":["a","b\u0022c"],"$where":"x"},"n":1.5e3,"t":true,"q":"x","q":"' or 1"}"#,
            false,
        );
        assert!(ok);
        let pairs: Vec<(&str, &str)> = v.iter().filter(|x| !x.2).map(|x| (&*x.0, &*x.1)).collect();
        assert_eq!(
            pairs,
            vec![
                ("name", "Ali"),
                ("tags", "a"),
                ("tags", "b\"c"),
                ("$where", "x"),
                ("q", "x"),
                ("q", "' or 1")
            ]
        );
        assert!(v.iter().any(|x| x.2 && x.1 == "$where"));
        // Truncated: complete strings plus the cut one, no error.
        let (ok, v, _) = json(r#"{"a":["one","two","thr"#, true);
        assert!(ok);
        assert_eq!(
            v.iter().map(|x| x.1.as_str()).collect::<Vec<_>>(),
            ["one", "two", "thr"]
        );
        // Malformed (not truncated) is reported, trailing garbage too.
        assert!(!json(r#"{"a":"b""#, false).0);
        assert!(!json(r#"{"a":"b"} ' or 1=1--"#, false).0);
        assert!(!json(r#"{"a":"b"]"#, false).0);
        assert!(json(r#"["a", 1, null, {"b": [true]}]"#, false).0);
        assert!(
            json(&format!("{}{}", "[".repeat(70), "]".repeat(70)), false)
                .2
                .is_some()
        );
        assert!(
            json(&format!("{}{}", "[".repeat(60), "]".repeat(60)), false)
                .2
                .is_none()
        );
    }

    #[test]
    fn path_urls() {
        for s in [
            "http:",
            "gopher:",
            "http%3A%2F%2Fx",
            "169.254.169.254",
            "127.0.0.1:22",
            "[::1]",
            "0x7f.0.0.1",
        ] {
            assert!(path_url_start(s), "{s}");
        }
        for s in [
            "api",
            "v1.2.3.4",
            "10:30",
            "c:",
            "2130706433",
            "urn:isbn:1",
            "1.2.3",
        ] {
            assert!(!path_url_start(s), "{s}");
        }
    }

    #[test]
    fn header_params() {
        assert_eq!(
            header_param("multipart/form-data; boundary=----abc", "boundary"),
            Some("----abc")
        );
        assert_eq!(
            header_param("form-data; name=\"f\"; filename=\"a.php\"", "name"),
            Some("f")
        );
        assert_eq!(
            header_param("form-data; name=\"f\"; filename=\"a.php\"", "filename"),
            Some("a.php")
        );
    }
}
