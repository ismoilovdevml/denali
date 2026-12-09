//! Local file inclusion / path traversal: `../` in all its encodings (already decoded by
//! `normalize`), sensitive OS files, and stream wrappers.

use super::rules::Rule;
use super::{Hit, gate};
use aho_corasick::{AhoCorasick, MatchKind};
use std::borrow::Cow;
use std::sync::LazyLock;

/// One pass over the value for each list instead of one `find` per entry.
static ABSOLUTE_AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostFirst)
        .build(ABSOLUTE)
        .expect("lfi absolute")
});
static WRAPPERS_AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostFirst)
        .build(WRAPPERS)
        .expect("lfi wrappers")
});

/// Targets that make even a single `../` an attack.
const SENSITIVE: &[&str] = &[
    "etc/",
    "proc/",
    "windows/",
    "winnt/",
    "win.ini",
    "boot.ini",
    "system.ini",
    "system32",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "authorized_keys",
    ".ssh/",
    ".bash_history",
    ".htpasswd",
    ".htaccess",
    "web-inf",
    "meta-inf",
    "wp-config",
    ".env",
    ".git/",
    "var/log",
    "var/www",
    "inetpub",
    "root/",
    "boot/",
    "config.php",
    "database.yml",
    "settings.py",
    "application.properties",
    "appsettings.json",
    ".aws/",
    ".kube/",
    ".docker/",
    "usr/local/",
    "home/",
    "bin/",
];

/// Files sensitive enough to flag even without traversal.
const ABSOLUTE: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/master.passwd",
    "/etc/security/passwd",
    "/etc/sudoers",
    "/proc/self/",
    "/proc/1/",
    "/proc/version",
    "/proc/net/",
    "/win.ini",
    "/boot.ini",
    "windows/system32/config/sam",
    "windows/repair/sam",
    "/.ssh/id_rsa",
    "/.ssh/id_ed25519",
    "/.ssh/authorized_keys",
    "/web-inf/web.xml",
    "/.bash_history",
    "/.aws/credentials",
    "/var/log/apache2/access.log",
    "/var/log/httpd/access_log",
    "/var/log/nginx/access.log",
    "/.htpasswd",
    "system32/drivers/etc/hosts",
];

const WRAPPERS: &[&str] = &[
    "php://",
    "zip://",
    "phar://",
    "expect://",
    "data://",
    "glob://",
    "compress.zlib://",
    "compress.bzip2://",
    "jar:file:",
    "rar://",
    "ogg://",
    "ssh2.shell://",
    "ssh2.exec://",
];

/// Gate literals for `ABSOLUTE`: the longest piece of each entry without `/`, `\\` or `.`.
/// `canonical` only rewrites or drops those three bytes, so such a piece of a match in the
/// canonical text occurs verbatim in the lowercase value the engine's prefilter reads.
pub(crate) fn absolute_gate() -> Vec<String> {
    let mut v: Vec<String> = ABSOLUTE
        .iter()
        .map(|a| {
            a.split(['/', '\\', '.'])
                .max_by_key(|piece| piece.len())
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

fn canonical(lower: &str) -> Cow<'_, str> {
    let lb = lower.as_bytes();
    if memchr::memchr(b'\\', lb).is_none()
        && memchr::memmem::find(lb, b"//").is_none()
        && memchr::memmem::find(lb, b"/./").is_none()
    {
        return Cow::Borrowed(lower);
    }
    // Byte-level: only ASCII '/', '\\' and '.' change, so UTF-8 stays valid.
    let mut out: Vec<u8> = Vec::with_capacity(lb.len());
    let mut i = 0;
    while i < lb.len() {
        let c = lb[i];
        if c != b'/' && c != b'\\' {
            let next = memchr::memchr2(b'/', b'\\', &lb[i..]).map_or(lb.len(), |p| i + p);
            out.extend_from_slice(&lb[i..next]);
            i = next;
            continue;
        }
        // Keep "://" of URLs/wrappers intact while collapsing other slash runs.
        let colon = i > 0 && lb[i - 1] == b':';
        let mut j = i;
        while j < lb.len() && (lb[j] == b'/' || lb[j] == b'\\') {
            j += 1;
        }
        if colon {
            out.extend(std::iter::repeat_n(b'/', j - i));
        } else {
            out.push(b'/');
        }
        i = j;
        // Drop "./" segments right after a slash.
        while lb.get(i) == Some(&b'.') && matches!(lb.get(i + 1), Some(b'/') | Some(b'\\')) {
            i += 2;
            while i < lb.len() && (lb[i] == b'/' || lb[i] == b'\\') {
                i += 1;
            }
        }
    }
    Cow::Owned(
        String::from_utf8(out)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
    )
}

/// Count `..` path segments (`../`, `..;/`, `..../`, trailing `/..`).
fn traversals(s: &str) -> (usize, usize) {
    let b = s.as_bytes();
    let mut count = 0;
    let mut first = usize::MAX;
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'.' && b[i + 1] == b'.' {
            let start = i;
            let mut j = i;
            while j < b.len() && b[j] == b'.' {
                j += 1;
            }
            if j < b.len() && b[j] == b';' {
                j += 1;
            }
            let seg_start = start == 0
                || b[start - 1] == b'/'
                || b[start - 1] == b'='
                || b[start - 1] == b' '
                || b[start - 1] == b':';
            if (j < b.len() && b[j] == b'/' || j == b.len() && start > 0 && b[start - 1] == b'/')
                && (seg_start || j - start > 2)
            {
                count += 1;
                first = first.min(start);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    (count, first)
}

/// `gates`: the engine's `gate::*` bits for `lower`.
pub fn scan(lower: &str, gates: u64, out: &mut Vec<Hit>) {
    let s = canonical(lower);
    if s.contains("..") {
        // Judge each path-like token on its own: separate "../x" mentions in a long text do not add
        // up. Only tokens around a ".." are looked at (one pass over the value).
        let sb = s.as_bytes();
        let delim = |c: u8| c.is_ascii_whitespace() || matches!(c, b'"' | b'\'' | b'<' | b'>');
        let mut best: Option<(Rule, usize)> = None;
        let mut next_from = 0;
        for p in memchr::memmem::find_iter(sb, b"..") {
            if p < next_from {
                continue;
            }
            let here = sb[..p].iter().rposition(|&c| delim(c)).map_or(0, |q| q + 1);
            let end = sb[p..]
                .iter()
                .position(|&c| delim(c))
                .map_or(sb.len(), |q| p + q);
            next_from = end;
            let tok = &s[here..end];
            let (n, first) = traversals(tok);
            if n == 0 {
                continue;
            }
            let sensitive = SENSITIVE.iter().any(|t| tok[first..].contains(t));
            // `/..;/` (Tomcat/Jetty path-parameter traversal) never occurs in a legitimate path.
            let rule = if sensitive {
                Rule::LfiTraversalSensitive
            } else if n >= 3 || tok.contains("/..;/") {
                Rule::LfiDeepTraversal
            } else if n == 2 {
                Rule::LfiTraversal
            } else {
                Rule::LfiTraversalAny
            };
            let rank = |r: Rule| r.def().score;
            if best.is_none_or(|(b, _)| rank(rule) > rank(b)) {
                best = Some((rule, here + first));
            }
        }
        if let Some((rule, at)) = best {
            out.push(Hit {
                rule,
                start: at.min(lower.len()),
                end: (at + 64).min(lower.len()),
            });
        }
    }
    // UNC path to an administrative share (\\\\host\\c$\\...) or a registry hive.
    let sb = s.as_bytes();
    let admin_share = memchr::memchr_iter(b'$', sb)
        .find(|&i| {
            i >= 2
                && sb[i - 2] == b'/'
                && sb[i - 1].is_ascii_alphabetic()
                && sb.get(i + 1) == Some(&b'/')
        })
        .map(|i| i - 2);
    if let Some(p) = admin_share.or_else(|| s.find("ntuser.dat")) {
        out.push(Hit {
            rule: Rule::LfiUncShare,
            start: p.min(lower.len()),
            end: (p + 40).min(lower.len()),
        });
    }
    if gates & gate::LFI_ABSOLUTE != 0
        && let Some(m) = ABSOLUTE_AC.find(&*s)
    {
        out.push(Hit {
            rule: Rule::LfiSensitiveFile,
            start: m.start().min(lower.len()),
            end: m.end().min(lower.len()),
        });
    }
    let t = s.trim_start();
    if t.starts_with("etc/passwd")
        || t.starts_with("etc/shadow")
        || t.starts_with("win.ini")
        || t.starts_with("boot.ini")
        || t.starts_with("c:/windows/win.ini")
    {
        out.push(Hit {
            rule: Rule::LfiSensitiveFile,
            start: 0,
            end: lower.len().min(24),
        });
    }
    // `file://` is everywhere in desktop apps (`file:///vscode/resources/x.svg`): only a system
    // location, a drive root or a traversal makes it an inclusion attempt.
    if let Some(p) = s.find("file:/") {
        let path = s[p + 6..].trim_start_matches('/');
        let system = [
            "etc/", "proc/", "dev/", "root/", "home/", "var/", "usr/", "sys/", "tmp/", "boot",
            "windows", "winnt", "inetpub", "users/",
        ]
        .iter()
        .any(|d| path.starts_with(d))
            || path.as_bytes().get(1) == Some(&b':')
            || path.contains("..")
            || SENSITIVE.iter().any(|t| path.contains(t));
        if system {
            out.push(Hit {
                rule: Rule::LfiWrapper,
                start: p.min(lower.len()),
                end: (p + 30).min(lower.len()),
            });
        }
    }
    if s.contains(':')
        && let Some(m) = WRAPPERS_AC.find(&*s)
    {
        out.push(Hit {
            rule: Rule::LfiWrapper,
            start: m.start().min(lower.len()),
            end: (m.end() + 24).min(lower.len()),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(s: &str) -> Vec<&'static str> {
        let mut out = Vec::new();
        let lower = s.to_ascii_lowercase();
        scan(&lower, super::super::test_gates(&lower), &mut out);
        out.iter().map(|h| h.rule.id()).collect()
    }

    #[test]
    fn cases() {
        assert_eq!(ids("../../../etc/passwd"), vec!["lfi-001", "lfi-003"]);
        assert_eq!(ids("....//....//....//etc/hosts"), vec!["lfi-001"]);
        assert_eq!(
            ids("..\\..\\..\\windows\\win.ini"),
            vec!["lfi-001", "lfi-003"]
        );
        assert_eq!(
            ids("php://filter/convert.base64-encode/resource=index.php"),
            vec!["lfi-004"]
        );
        assert_eq!(ids("../../../../"), vec!["lfi-002"]);
        assert_eq!(ids("../images/logo.png"), vec!["lfi-006"]);
        assert_eq!(
            ids("/tmui/login.jsp/..;/tmui/locallb/x.jsp"),
            vec!["lfi-002"]
        );
        assert!(ids("file:///vscode/resources/letterpress-dark.svg").is_empty());
        assert!(ids("file:///proc/self/environ").contains(&"lfi-004"));
        assert!(ids("version 1.2..3").is_empty());
        assert!(ids("wait... what").is_empty());
    }
}
