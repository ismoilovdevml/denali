//! Protocol anomalies (request smuggling hints, duplicate Host, NUL in path) and CRLF injection
//! inside values.

use super::Hit;
use super::rules::Rule;
use crate::core::ReqView;

/// Request-level checks. Returns (rule, header name, evidence).
pub fn check_request(req: &ReqView, out: &mut Vec<(Rule, &'static str, String)>) {
    let h = req.headers;
    let cls: Vec<&http::HeaderValue> = h.get_all("content-length").iter().collect();
    let tes: Vec<&http::HeaderValue> = h.get_all("transfer-encoding").iter().collect();
    if !cls.is_empty() && !tes.is_empty() {
        out.push((
            Rule::ProtoClTe,
            "transfer-encoding",
            "content-length + transfer-encoding".to_string(),
        ));
    }
    if !cls.is_empty() {
        let mut seen: Option<&[u8]> = None;
        for v in &cls {
            let b = v.as_bytes();
            let mut bad = b.is_empty() || !b.iter().all(|c| c.is_ascii_digit());
            if let Some(prev) = seen
                && prev != b
            {
                bad = true;
            }
            seen = Some(b);
            if bad {
                let ev = cls
                    .iter()
                    .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push((
                    Rule::ProtoBadCl,
                    "content-length",
                    crate::core::truncate(&ev, 120),
                ));
                break;
            }
        }
    }
    if tes.len() > 1 {
        out.push((
            Rule::ProtoBadTe,
            "transfer-encoding",
            "multiple transfer-encoding headers".to_string(),
        ));
    } else if let Some(te) = tes.first() {
        let raw = String::from_utf8_lossy(te.as_bytes()).to_string();
        let l = raw.to_ascii_lowercase();
        let codings: Vec<&str> = l.split(',').map(|s| s.trim_matches([' ', '\t'])).collect();
        let known = codings.iter().all(|c| {
            matches!(
                *c,
                "chunked" | "gzip" | "deflate" | "compress" | "identity" | "br" | "x-gzip"
            )
        });
        let chunked_last = codings.last() == Some(&"chunked");
        let chunked_count = codings.iter().filter(|c| **c == "chunked").count();
        if !known
            || !chunked_last
            || chunked_count != 1
            || raw.bytes().any(|c| c < 0x20 && c != b'\t' || c == 0x7f)
        {
            out.push((
                Rule::ProtoBadTe,
                "transfer-encoding",
                crate::core::truncate(&raw, 120),
            ));
        }
    }
    if h.get_all("host").iter().count() > 1 {
        out.push((
            Rule::ProtoMultiHost,
            "host",
            "multiple host headers".to_string(),
        ));
    }
    let p = req.path.as_bytes();
    if p.contains(&0)
        || p.windows(3)
            .any(|w| w[0] == b'%' && w[1] == b'0' && w[2] == b'0')
    {
        out.push((Rule::ProtoNulPath, "", crate::core::truncate(req.path, 120)));
    }
}

const STRICT_HEADERS: &[&str] = &[
    "set-cookie",
    "location",
    "content-type",
    "content-length",
    "transfer-encoding",
    "refresh",
    "x-xss-protection",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "cache-control",
    "connection",
    "host",
    "content-security-policy",
    "x-frame-options",
    "link",
    "cookie",
    "content-disposition",
    "server",
    "x-forwarded-for",
    "x-forwarded-host",
    "authorization",
    "content-encoding",
];
const BODY_HEADERS: &[&str] = &[
    "set-cookie",
    "content-length",
    "transfer-encoding",
    "x-forwarded-for",
    "x-forwarded-host",
];

/// CR/LF followed by a header-like `name:` (or an HTTP status line). `body` relaxes the header list,
/// since multi-line form fields legitimately contain lines like "Location: Tashkent".
pub fn crlf(lower: &str, body: bool, out: &mut Vec<Hit>) {
    let b = lower.as_bytes();
    for p in memchr::memchr2_iter(b'\r', b'\n', b) {
        let mut i = p + 1;
        while i < b.len() && matches!(b[i], b'\r' | b'\n' | b' ' | b'\t') {
            i += 1;
        }
        let ns = i;
        while i < b.len()
            && (b[i].is_ascii_alphanumeric() || b[i] == b'-' || b[i] == b'/' || b[i] == b'.')
        {
            i += 1;
        }
        let name = &lower[ns..i];
        if name.starts_with("http/1.") && i < b.len() && b[i] == b' ' {
            out.push(Hit {
                rule: Rule::ProtoCrlf,
                start: p,
                end: (i + 24).min(b.len()),
            });
            return;
        }
        let mut j = i;
        while j < b.len() && b[j] == b' ' {
            j += 1;
        }
        if j < b.len() && b[j] == b':' {
            let list = if body { BODY_HEADERS } else { STRICT_HEADERS };
            if list.contains(&name) || !body && name.starts_with("x-") && name.len() > 3 {
                out.push(Hit {
                    rule: Rule::ProtoCrlf,
                    start: p,
                    end: (j + 32).min(b.len()),
                });
                return;
            }
        }
    }
}
