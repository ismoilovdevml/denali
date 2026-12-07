//! Pull inspectable values out of a request: path, query args, form/JSON/multipart/XML bodies,
//! cookies and a few headers. Values are decoded once here (form semantics); deeper decoding
//! happens in `normalize`.

use super::normalize::{form_decode, percent_decode};
use crate::core::{Location, ReqView};
use std::borrow::Cow;

const MAX_ITEMS: usize = 512;
const MAX_JSON_DEPTH: usize = 20;
const MAX_FILE_INSPECT: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Path,
    Query,
    Body,
    Cookie,
    Header,
}

/// What a value is; decides which analyzers run on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
            Source::Body => Location::Body(n),
            Source::Cookie => Location::Cookie(n),
            Source::Header => Location::Header(n),
        }
    }
}

fn plain_key(k: &str) -> bool {
    k.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' '))
}

fn push<'a>(out: &mut Vec<Item<'a>>, item: Item<'a>) -> bool {
    if out.len() >= MAX_ITEMS {
        return false;
    }
    out.push(item);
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
            i += 1;
        }
        None
    })
}

fn parse_urlencoded<'a>(s: &'a str, source: Source, out: &mut Vec<Item<'a>>) {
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

fn walk_json<'a>(v: &serde_json::Value, name: &str, depth: usize, out: &mut Vec<Item<'a>>) {
    if depth > MAX_JSON_DEPTH || out.len() >= MAX_ITEMS {
        return;
    }
    match v {
        serde_json::Value::String(s) => {
            push(
                out,
                Item {
                    source: Source::Body,
                    name: Cow::Owned(name.to_string()),
                    kind: Kind::Value,
                    value: Cow::Owned(s.clone()),
                },
            );
        }
        serde_json::Value::Array(a) => {
            for x in a {
                walk_json(x, name, depth + 1, out);
            }
        }
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                if !plain_key(k) {
                    push(
                        out,
                        Item {
                            source: Source::Body,
                            name: Cow::Owned(k.clone()),
                            kind: Kind::Key,
                            value: Cow::Owned(k.clone()),
                        },
                    );
                }
                walk_json(x, k, depth + 1, out);
            }
        }
        _ => {}
    }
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

fn parse_multipart<'a>(body: &'a [u8], ct: &str, out: &mut Vec<Item<'a>>) {
    let Some(boundary) = header_param(ct, "boundary") else {
        return;
    };
    if boundary.is_empty() {
        return;
    }
    let delim = format!("--{boundary}");
    let finder = memchr::memmem::Finder::new(delim.as_bytes());
    let positions: Vec<usize> = finder.find_iter(body).collect();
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
        for line in head.lines() {
            if line.to_ascii_lowercase().starts_with("content-disposition") {
                if let Some(n) = header_param(line, "name") {
                    name = n.to_string();
                }
                if let Some(f) = header_param(line, "filename") {
                    filename = Some(f.to_string());
                }
            }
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
                let c = &content[..content.len().min(MAX_FILE_INSPECT)];
                push(
                    out,
                    Item {
                        source: Source::Body,
                        name: Cow::Owned(name),
                        kind: Kind::File,
                        value: String::from_utf8_lossy(c),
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
                        value: String::from_utf8_lossy(content),
                    },
                );
            }
        }
        if out.len() >= MAX_ITEMS {
            return;
        }
    }
}

fn parse_body<'a>(req: &ReqView<'a>, out: &mut Vec<Item<'a>>) {
    let body = req.body;
    if body.is_empty() {
        return;
    }
    let ct = req.content_type().to_ascii_lowercase();
    let first = body
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .copied()
        .unwrap_or(0);
    if ct.contains("x-www-form-urlencoded") {
        if let Ok(s) = std::str::from_utf8(body) {
            parse_urlencoded(s, Source::Body, out);
        } else {
            let s = String::from_utf8_lossy(body).into_owned();
            let mut tmp = Vec::new();
            parse_urlencoded(&s, Source::Body, &mut tmp);
            for it in tmp {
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
        }
        return;
    }
    if ct.contains("multipart/form-data") {
        parse_multipart(body, req.content_type(), out);
        return;
    }
    if ct.contains("json")
        || (ct.is_empty() || ct.starts_with("text/plain")) && (first == b'{' || first == b'[')
    {
        match serde_json::from_slice::<serde_json::Value>(body) {
            Ok(v) => walk_json(&v, "", 0, out),
            Err(_) => {
                push(
                    out,
                    Item {
                        source: Source::Body,
                        name: Cow::Borrowed(""),
                        kind: Kind::Value,
                        value: String::from_utf8_lossy(body),
                    },
                );
            }
        }
        return;
    }
    if ct.contains("xml")
        || first == b'<' && (body.starts_with(b"<?xml") || body.starts_with(b"<!"))
    {
        let doc = String::from_utf8_lossy(body);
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
        return;
    }
    let binary = ct.starts_with("image/")
        || ct.starts_with("audio/")
        || ct.starts_with("video/")
        || ct.starts_with("font/")
        || ct.contains("octet-stream")
        || ct.contains("protobuf")
        || ct.contains("grpc")
        || ct.contains("zip");
    if binary {
        // Only look for serialized-object markers in binary bodies.
        push(
            out,
            Item {
                source: Source::Body,
                name: Cow::Borrowed(""),
                kind: Kind::File,
                value: String::from_utf8_lossy(&body[..body.len().min(MAX_FILE_INSPECT)]),
            },
        );
        return;
    }
    push(
        out,
        Item {
            source: Source::Body,
            name: Cow::Borrowed(""),
            kind: Kind::Value,
            value: String::from_utf8_lossy(body),
        },
    );
}

/// Text nodes, CDATA and attribute values of an XML/SOAP document (simple, lenient scanner).
fn xml_values(doc: &str, out: &mut Vec<Item<'_>>) {
    let b = doc.as_bytes();
    let mut i = 0;
    let mut current = String::new();
    let mut emitted = 0;
    let mut emit = |out: &mut Vec<Item<'_>>, name: &str, v: &str| {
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
                | "origin"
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
        "referer" => Kind::Referer,
        "x-forwarded-for" | "x-forwarded-host" | "x-real-ip" | "x-client-ip" | "forwarded"
        | "true-client-ip" | "x-originating-ip" | "x-host" | "x-original-url" | "x-rewrite-url"
        | "x-forwarded-server" => Kind::Forward,
        "cookie" | "content-length" | "content-type" | "transfer-encoding" | "host" => return None,
        n if structured_header(n) => Kind::OtherHeader,
        _ => Kind::Custom,
    })
}

pub fn collect<'a>(req: &ReqView<'a>) -> Vec<Item<'a>> {
    let mut out: Vec<Item<'a>> = Vec::with_capacity(16);
    if !req.path.is_empty() && req.path != "/" {
        // Without the leading slash: payloads appended to "/" then start at a token boundary.
        let p = req.path.strip_prefix('/').unwrap_or(req.path);
        out.push(Item {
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
                    out.push(Item {
                        source: Source::Path,
                        name: Cow::Borrowed(""),
                        kind: Kind::Segment,
                        value: Cow::Borrowed(seg),
                    });
                }
            }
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
    parse_body(req, &mut out);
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
        let mut out = Vec::new();
        xml_values(
            "<?xml version=\"1.0\"?><a x=\"1' or '1'='1\"><b>hello</b><![CDATA[<script>]]></a>",
            &mut out,
        );
        let v: Vec<_> = out
            .iter()
            .map(|i| (i.name.to_string(), i.value.to_string()))
            .collect();
        assert!(v.contains(&("x".into(), "1' or '1'='1".into())), "{v:?}");
        assert!(v.contains(&("b".into(), "hello".into())));
        assert!(v.iter().any(|(_, x)| x == "<script>"), "{v:?}");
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
