//! Request-path canonicalisation for policy matching (custom rules, trap paths, detection).
//!
//! Attackers dodge path rules with spellings that the upstream treats as the same resource:
//! `//admin`, `/./admin`, `/x/../admin`, `/%61dmin`, `/x%5c..%5cadmin`. Every policy check must
//! match against [`normalize_path`] instead of the raw request target.

use std::borrow::Cow;

/// Canonical form of a raw (still percent-encoded) request path:
///
/// - percent-decoded once (invalid escapes are kept literally, invalid UTF-8 is replaced);
/// - `\` treated as `/` (IIS and some Java containers do this);
/// - path parameters removed from every segment (`/admin;x=1/users` -> `/admin/users`,
///   `/..;/admin` -> `/admin`): Tomcat, Jetty, Spring and other Java servers strip them before
///   routing, so a rule on `/admin*` must see the same path;
/// - empty segments (`//`) and `.` segments dropped;
/// - `..` resolved against the previous segment, never above the root;
/// - always starts with `/`; a trailing slash is kept.
///
/// Case is preserved: compare case-insensitively where the policy asks for it.
/// Double encoding (`%252e`) is decoded only once, like the upstream would.
pub fn normalize_path(raw: &str) -> Cow<'_, str> {
    if is_canonical(raw) {
        return Cow::Borrowed(raw);
    }
    let decoded = percent_decode(raw);
    let s = decoded.replace('\\', "/");
    let mut out: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        let seg = seg.split(';').next().unwrap_or("");
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            x => out.push(x),
        }
    }
    let mut r = String::with_capacity(s.len() + 1);
    for seg in &out {
        r.push('/');
        r.push_str(seg);
    }
    let dir = s.ends_with('/') || s.ends_with("/.") || s.ends_with("/..") || s == "." || s == "..";
    if r.is_empty() || (dir && !r.ends_with('/')) {
        r.push('/');
    }
    Cow::Owned(r)
}

/// True when [`normalize_path`] would return the input unchanged (the common case: no allocation).
fn is_canonical(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.first() != Some(&b'/') {
        return false;
    }
    if b.iter().any(|c| matches!(*c, b'%' | b'\\' | b';')) {
        return false;
    }
    // Any `//`, `/.` + (`/` | `.` | end) means a segment to drop or resolve.
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'/' {
            match b.get(i + 1) {
                Some(b'/') => return false,
                Some(b'.') => match b.get(i + 2) {
                    None | Some(b'/') => return false,
                    Some(b'.') if matches!(b.get(i + 3), None | Some(b'/')) => return false,
                    _ => {}
                },
                _ => {}
            }
        }
        i += 1;
    }
    true
}

/// Single-pass percent decoding; invalid escapes are kept as-is, invalid UTF-8 is replaced.
pub fn percent_decode(s: &str) -> Cow<'_, str> {
    let b = s.as_bytes();
    if !b.contains(&b'%') {
        return Cow::Borrowed(s);
    }
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2]))
        {
            out.push(h * 16 + l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_paths_borrow() {
        for p in [
            "/",
            "/admin",
            "/a/b.c/d",
            "/a/.well-known/x",
            "/a/..b",
            "/a/b/",
        ] {
            assert!(matches!(normalize_path(p), Cow::Borrowed(_)), "{p}");
            assert_eq!(normalize_path(p), p);
        }
    }

    #[test]
    fn bypass_spellings() {
        let cases = [
            ("//admin", "/admin"),
            ("/./admin", "/admin"),
            ("/x/../admin", "/admin"),
            ("/x/y/../../admin", "/admin"),
            ("/../../admin", "/admin"),
            ("/%2e/admin", "/admin"),
            ("/x%2f..%2fadmin", "/admin"),
            ("/x%5c..%5cadmin", "/admin"),
            ("/x\\..\\admin", "/admin"),
            ("/%61dmin", "/admin"),
            ("///admin/./panel", "/admin/panel"),
            ("/admin/", "/admin/"),
            ("/admin/.", "/admin/"),
            ("/admin/x/..", "/admin/"),
            ("", "/"),
            ("admin", "/admin"),
            ("/a%zz", "/a%zz"),
            ("/a%2", "/a%2"),
            ("/%252e%252e/x", "/%2e%2e/x"),
            ("/ADMIN", "/ADMIN"),
            // Path parameters (Tomcat, Jetty, Spring strip them before routing).
            ("/admin;x=1/users", "/admin/users"),
            ("/actuator;a/heapdump", "/actuator/heapdump"),
            ("/public/..;/admin", "/admin"),
            ("/login;jsessionid=ABC123", "/login"),
            ("/a%3bb/c", "/a/c"),
        ];
        for (raw, want) in cases {
            assert_eq!(normalize_path(raw), want, "{raw}");
        }
    }

    #[test]
    fn decode() {
        assert_eq!(percent_decode("/a%20b"), "/a b");
        assert_eq!(percent_decode("/a%2"), "/a%2");
        assert_eq!(percent_decode("%2e%2E/"), "../");
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(percent_decode("%ff"), "\u{fffd}");
    }
}
