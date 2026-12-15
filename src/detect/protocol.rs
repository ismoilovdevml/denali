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
    for host in h.get_all("host") {
        // RFC 3986 reg-name / IP-literal plus port: anything else (quotes, angle brackets, `$`, `{`,
        // `%`, `@`, `/`, spaces, control bytes) is an injection attempt or a malformed client.
        if let Some(bad) = host.as_bytes().iter().find(|c| {
            !(c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b':' | b'[' | b']'))
        }) {
            out.push((
                Rule::ProtoBadHost,
                "host",
                format!(
                    "{:?} in {}",
                    *bad as char,
                    crate::core::truncate(&String::from_utf8_lossy(host.as_bytes()), 100)
                ),
            ));
            break;
        }
    }
    // `GET http://a/ HTTP/1.1` with `Host: b`, or an HTTP/2 :authority with another Host header:
    // servers disagree on which one wins.
    if let (Some(auth), Some(host)) = (
        req.uri.authority(),
        h.get("host").and_then(|v| v.to_str().ok()),
    ) {
        let norm = |s: &str| {
            let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
            s.strip_suffix(":80")
                .or_else(|| s.strip_suffix(":443"))
                .map(str::to_string)
                .unwrap_or(s)
        };
        let a = norm(auth.as_str().rsplit('@').next().unwrap_or(""));
        if a != norm(host) {
            out.push((
                Rule::ProtoAuthority,
                "host",
                crate::core::truncate(&format!("{} vs Host {host}", auth.as_str()), 120),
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
    // `/..;/` and `/.;/`: Java servers strip the `;...` and then resolve the dot segment, which is
    // how path-based access rules in front of them are walked around. No real link has them.
    {
        let lower = crate::net::path::percent_decode(req.path).to_ascii_lowercase();
        if lower
            .replace('\\', "/")
            .split('/')
            .any(|seg| matches!(seg.split(';').next(), Some(".." | ".")) && seg.contains(';'))
        {
            out.push((
                Rule::ProtoDotSegmentParam,
                "",
                crate::core::truncate(req.path, 120),
            ));
        }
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
/// Positions right after a line break: CR/LF, plus "best-fit" characters whose low byte is CR/LF
/// (U+560D 嘍, U+560A 嘊 ...), which some stacks truncate to a single byte.
fn breaks(lower: &str) -> Vec<(usize, usize, bool)> {
    let mut v = Vec::new();
    if lower.is_ascii() {
        for p in memchr::memchr2_iter(b'\r', b'\n', lower.as_bytes()) {
            v.push((p, p + 1, false));
        }
        return v;
    }
    for (p, c) in lower.char_indices() {
        let cp = c as u32;
        if c == '\r' || c == '\n' {
            v.push((p, p + 1, false));
        } else if cp > 0xff && matches!(cp & 0xff, 0x0a | 0x0d) {
            v.push((p, p + c.len_utf8(), true));
        }
    }
    v
}

/// `headers`: report header/status lines (proto-001); off for raw multi-line bodies, where only
/// mail-protocol commands are judged.
pub fn crlf(lower: &str, body: bool, headers: bool, out: &mut Vec<Hit>) {
    let b = lower.as_bytes();
    let first_text = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    for (p, after, best_fit) in breaks(lower) {
        let mut i = after;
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
        if headers && name.starts_with("http/1.") && i < b.len() && b[i] == b' ' {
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
        if headers && j < b.len() && b[j] == b':' {
            let list = if body && !best_fit {
                BODY_HEADERS
            } else {
                STRICT_HEADERS
            };
            if list.contains(&name)
                || !body && !best_fit && name.starts_with("x-") && name.len() > 3
            {
                out.push(Hit {
                    rule: Rule::ProtoCrlf,
                    start: p,
                    end: (j + 32).min(b.len()),
                });
                return;
            }
        }
        if !best_fit && mail_line(&lower[ns..], p < first_text, body) {
            out.push(Hit {
                rule: Rule::MailInjection,
                start: p,
                end: (ns + 40).min(b.len()),
            });
            return;
        }
    }
}

const IMAP_VERBS: &[&str] = &[
    "capability",
    "login",
    "logout",
    "select",
    "examine",
    "fetch",
    "store",
    "search",
    "list",
    "lsub",
    "status",
    "append",
    "copy",
    "uid",
    "noop",
    "authenticate",
    "create",
    "delete",
    "rename",
    "subscribe",
    "expunge",
    "close",
    "check",
    "starttls",
];
const BARE_VERBS: &[&str] = &[
    "quit",
    "data",
    "rset",
    "noop",
    "starttls",
    "capability",
    "logout",
    ".",
];

/// IMAP/SMTP command (or mail header, outside bodies) on the line that starts at `line`.
/// `leading`: the line break is at the very start of the value (only whitespace before it).
fn mail_line(line: &str, leading: bool, body: bool) -> bool {
    let line = line.split(['\r', '\n']).next().unwrap_or("").trim_end();
    let mut cut = line.len().min(200);
    while !line.is_char_boundary(cut) {
        cut -= 1;
    }
    let line = &line[..cut];
    if line.is_empty() {
        return false;
    }
    let mut words = line.split_ascii_whitespace();
    let first = words.next().unwrap_or("");
    // Tagged IMAP command: "a1 fetch 1:* body[]", "v100 capability".
    let tagged = first.len() <= 6
        && first
            .bytes()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        && first.bytes().skip(1).all(|c| c.is_ascii_alphanumeric())
        && first.bytes().any(|c| c.is_ascii_digit());
    if tagged && words.next().is_some_and(|v| IMAP_VERBS.contains(&v)) {
        return true;
    }
    let squeezed: String = line.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
    if squeezed.starts_with("rcpt to:") || squeezed.starts_with("mail from:") {
        return true;
    }
    // A lone SMTP verb right after an injected line break at the start of the value.
    if leading && BARE_VERBS.contains(&squeezed.as_str()) {
        return true;
    }
    if !body {
        for h in ["bcc:", "cc:", "to:", "from:", "reply-to:", "subject:"] {
            // Injected recipients carry an address; "To: John" in a note does not.
            if squeezed.starts_with(h) && squeezed[h.len()..].contains('@') {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(uri: &str, host: &str) -> Vec<Rule> {
        let m = http::Method::GET;
        let u: http::Uri = uri.parse().unwrap();
        let mut h = http::HeaderMap::new();
        h.insert("host", host.parse().unwrap());
        let req = ReqView {
            client_ip: "203.0.113.1".parse().unwrap(),
            method: &m,
            uri: &u,
            path: u.path(),
            query: u.query().unwrap_or(""),
            headers: &h,
            body: b"",
            body_truncated: false,
            tls: None,
        };
        let mut out = Vec::new();
        check_request(&req, &mut out);
        out.into_iter().map(|x| x.0).collect()
    }

    #[test]
    fn target_authority_against_host() {
        assert!(rules("http://internal.example/admin", "app.test").contains(&Rule::ProtoAuthority));
        assert!(!rules("http://app.test:80/x", "APP.test").contains(&Rule::ProtoAuthority));
        assert!(!rules("https://app.test/x", "app.test:443").contains(&Rule::ProtoAuthority));
        assert!(
            !rules("/x", "app.test").contains(&Rule::ProtoAuthority),
            "origin form"
        );
    }
}
