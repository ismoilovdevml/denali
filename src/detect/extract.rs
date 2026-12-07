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
    /// Whole XML document.
    Xml,
    /// Uploaded file content (multipart part with a filename).
    File,
    UserAgent,
    Referer,
    /// X-Forwarded-For and friends: client-controlled, often logged.
    Forward,
    /// Any other header: only JNDI / Shellshock checks.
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

fn parse_urlencoded<'a>(s: &'a str, source: Source, out: &mut Vec<Item<'a>>) {
    for pair in s.split('&') {
        if pair.is_empty() {
            continue;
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
        push(
            out,
            Item {
                source: Source::Body,
                name: Cow::Borrowed("xml"),
                kind: Kind::Xml,
                value: String::from_utf8_lossy(body),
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

fn header_kind(name: &str) -> Option<Kind> {
    Some(match name {
        "user-agent" => Kind::UserAgent,
        "referer" => Kind::Referer,
        "x-forwarded-for" | "x-forwarded-host" | "x-real-ip" | "x-client-ip" | "forwarded"
        | "true-client-ip" | "x-originating-ip" | "x-host" | "x-original-url" | "x-rewrite-url"
        | "x-forwarded-server" => Kind::Forward,
        "cookie" | "content-length" | "content-type" | "transfer-encoding" | "host" => return None,
        _ => Kind::OtherHeader,
    })
}

pub fn collect<'a>(req: &ReqView<'a>) -> Vec<Item<'a>> {
    let mut out: Vec<Item<'a>> = Vec::with_capacity(16);
    if !req.path.is_empty() && req.path != "/" {
        out.push(Item {
            source: Source::Path,
            name: Cow::Borrowed(""),
            kind: Kind::Path,
            value: Cow::Borrowed(req.path),
        });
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
