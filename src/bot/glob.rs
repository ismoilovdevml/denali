//! Path normalisation and case-insensitive glob sets used by rate limits, traps and challenge paths.
//!
//! Glob syntax: `*` matches any run of bytes (including `/`), `?` matches one byte.
//! Matching is ASCII case-insensitive so `/Login` cannot dodge a `/login*` limit.

use std::borrow::Cow;
use std::collections::HashSet;

/// Normalise a raw request path for policy matching: percent-decode, lowercase ASCII,
/// collapse `//`, drop `/./` and resolve `/../`. Returns the input unchanged (borrowed) when
/// nothing needs doing, which is the common case.
pub fn normalize_path(raw: &str) -> Cow<'_, str> {
    let b = raw.as_bytes();
    let needs = b
        .iter()
        .any(|c| matches!(*c, b'%' | b'\\' | b';') || c.is_ascii_uppercase())
        || raw.contains("//")
        || raw.contains("/./")
        || raw.contains("/..")
        || raw.ends_with("/.");
    if !needs {
        return Cow::Borrowed(raw);
    }
    // Percent-decode (single pass; double-encoding is left for the detection engine).
    let mut dec: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2]))
        {
            dec.push(h << 4 | l);
            i += 3;
            continue;
        }
        dec.push(b[i]);
        i += 1;
    }
    let s = String::from_utf8_lossy(&dec)
        .to_ascii_lowercase()
        .replace('\\', "/");
    // Segment walk.
    let mut out: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        // Path parameters (`;jsessionid=…`, `..;`): Java servers strip them before routing.
        let seg = seg.split(';').next().unwrap_or("");
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            x => out.push(x),
        }
    }
    let mut r = String::with_capacity(s.len());
    for seg in &out {
        r.push('/');
        r.push_str(seg);
    }
    if r.is_empty() || (s.ends_with('/') && !r.ends_with('/')) {
        r.push('/');
    }
    Cow::Owned(r)
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// ASCII case-insensitive glob match. Iterative with single-star backtracking: O(n*m) worst case.
pub fn glob_match(pat: &str, s: &str) -> bool {
    let (p, s) = (pat.as_bytes(), s.as_bytes());
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&s[si])) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = pi;
            mark = si;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// A compiled set of globs, split into exact / prefix / general for speed.
#[derive(Debug, Default, Clone)]
pub struct GlobSet {
    exact: HashSet<String>,
    prefixes: Vec<String>,
    globs: Vec<String>,
}

impl GlobSet {
    pub fn new<S: AsRef<str>>(patterns: impl IntoIterator<Item = S>) -> Self {
        let mut g = GlobSet::default();
        for p in patterns {
            let p = p.as_ref().trim().to_ascii_lowercase();
            if p.is_empty() {
                continue;
            }
            let wild = p.bytes().filter(|c| *c == b'*' || *c == b'?').count();
            if wild == 0 {
                g.exact.insert(p);
            } else if wild == 1 && p.ends_with('*') {
                g.prefixes.push(p[..p.len() - 1].to_string());
            } else {
                g.globs.push(p);
            }
        }
        g
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.prefixes.is_empty() && self.globs.is_empty()
    }

    /// `path` must already be normalised (lowercase).
    pub fn matches(&self, path: &str) -> bool {
        self.exact.contains(path)
            || self.prefixes.iter().any(|p| path.starts_with(p.as_str()))
            || self.globs.iter().any(|g| glob_match(g, path))
    }
}

/// True for a same-site relative URL we are willing to redirect to: `/` + printable ASCII,
/// no `//` or `/\` (protocol-relative), no backslashes, no control characters.
pub fn is_safe_redirect(r: &str) -> bool {
    let b = r.as_bytes();
    !b.is_empty()
        && b.len() <= 2048
        && b[0] == b'/'
        && b.get(1) != Some(&b'/')
        && !b.contains(&b'\\')
        && b.iter().all(|c| (0x21..=0x7e).contains(c))
}

/// Decode `%XX` escapes (no `+` handling: the challenge script uses encodeURIComponent).
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Value of a query parameter (raw query without `?`), percent-decoded.
pub fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == key).then(|| percent_decode(v))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_parameters_do_not_dodge_path_limits() {
        assert_eq!(normalize_path("/api/login;jsessionid=1"), "/api/login");
        assert_eq!(normalize_path("/static/..;/api/login"), "/api/login");
        assert_eq!(normalize_path("/api;x/login"), "/api/login");
    }

    #[test]
    fn globs() {
        assert!(glob_match("/login*", "/login"));
        assert!(glob_match("/login*", "/LOGIN/x"));
        assert!(!glob_match("/login*", "/x/login"));
        assert!(glob_match("/*/.env", "/a/b/.env"));
        assert!(glob_match("/a?c", "/abc"));
        assert!(!glob_match("/a?c", "/ac"));
        assert!(glob_match("*", ""));
        assert!(glob_match("/api/*/token", "/api/v1/oauth/token"));
        assert!(!glob_match("/api/*/token", "/api/v1/oauth/tokens"));
    }

    #[test]
    fn globset_kinds() {
        let g = GlobSet::new(["/.env", "/.git/*", "/*/.env", "/wp-config.php.*"]);
        assert!(g.matches("/.env"));
        assert!(g.matches("/.git/config"));
        assert!(g.matches("/laravel/.env"));
        assert!(g.matches("/wp-config.php.bak"));
        assert!(!g.matches("/environment"));
        assert!(!g.matches("/"));
    }

    #[test]
    fn normalisation() {
        assert_eq!(normalize_path("/a/b"), "/a/b");
        assert!(matches!(normalize_path("/a/b"), Cow::Borrowed(_)));
        assert_eq!(normalize_path("/%2eenv"), "/.env");
        assert_eq!(normalize_path("/LOGIN"), "/login");
        assert_eq!(normalize_path("//login"), "/login");
        assert_eq!(normalize_path("/x/../login"), "/login");
        assert_eq!(normalize_path("/./.git/config"), "/.git/config");
        assert_eq!(normalize_path("/../../.env"), "/.env");
        assert_eq!(normalize_path("/a/"), "/a/");
        assert_eq!(normalize_path("/%"), "/%");
        assert_eq!(normalize_path("/%4"), "/%4");
        assert_eq!(normalize_path("\\.env"), "/.env");
    }

    #[test]
    fn redirects() {
        for ok in ["/", "/a?b=c", "/x/y#z", "/%2F%2Fevil.com"] {
            assert!(is_safe_redirect(ok), "{ok}");
        }
        for bad in [
            "",
            "//evil.com",
            "/\\evil.com",
            "https://evil.com",
            "evil.com",
            "/a b",
            "/a\r\nSet-Cookie:x",
            "\\\\evil",
            "/é",
        ] {
            assert!(!is_safe_redirect(bad), "{bad:?}");
        }
    }

    #[test]
    fn query_params() {
        assert_eq!(
            query_param("c=1.2&n=42&r=%2Fa%3Fb%3D1", "r").as_deref(),
            Some("/a?b=1")
        );
        assert_eq!(query_param("c=1", "n"), None);
        assert_eq!(percent_decode("%zz%41%"), "%zzA%");
    }
}
