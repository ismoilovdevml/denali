//! Local file inclusion / path traversal: `../` in all its encodings (already decoded by
//! `normalize`), sensitive OS files, and stream wrappers.

use super::Hit;
use super::rules::Rule;
use std::borrow::Cow;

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
    "file://",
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

fn canonical(lower: &str) -> Cow<'_, str> {
    if !lower.contains('\\') && !lower.contains("//") && !lower.contains("/./") {
        return Cow::Borrowed(lower);
    }
    let mut s = lower.replace('\\', "/");
    // Keep "://" of URLs/wrappers intact while collapsing other slash runs.
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'/' {
            let colon = i > 0 && b[i - 1] == b':';
            let mut j = i;
            while j < b.len() && b[j] == b'/' {
                j += 1;
            }
            if colon {
                out.push_str(&s[i..j]);
            } else {
                out.push('/');
            }
            i = j;
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    while out.contains("/./") {
        out = out.replace("/./", "/");
    }
    s = out;
    Cow::Owned(s)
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

pub fn scan(lower: &str, out: &mut Vec<Hit>) {
    let s = canonical(lower);
    if s.contains("..") {
        // Judge each path-like token on its own: separate "../x" mentions in a long text do not add up.
        let mut best: Option<(Rule, usize)> = None;
        let mut off = 0;
        for tok in s.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>')) {
            let here = off;
            off += tok.len() + 1;
            if !tok.contains("..") {
                continue;
            }
            let (n, first) = traversals(tok);
            if n == 0 {
                continue;
            }
            let sensitive = SENSITIVE.iter().any(|t| tok[first..].contains(t));
            let rule = if sensitive {
                Rule::LfiTraversalSensitive
            } else if n >= 3 {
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
    let admin_share = sb
        .windows(4)
        .position(|w| w[0] == b'/' && w[1].is_ascii_alphabetic() && w[2] == b'$' && w[3] == b'/');
    if let Some(p) = admin_share.or_else(|| s.find("ntuser.dat")) {
        out.push(Hit {
            rule: Rule::LfiUncShare,
            start: p.min(lower.len()),
            end: (p + 40).min(lower.len()),
        });
    }
    for a in ABSOLUTE {
        if let Some(p) = s.find(a) {
            out.push(Hit {
                rule: Rule::LfiSensitiveFile,
                start: p.min(lower.len()),
                end: (p + a.len()).min(lower.len()),
            });
            break;
        }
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
    if s.contains(':') {
        for w in WRAPPERS {
            if let Some(p) = s.find(w) {
                out.push(Hit {
                    rule: Rule::LfiWrapper,
                    start: p.min(lower.len()),
                    end: (p + w.len() + 24).min(lower.len()),
                });
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(s: &str) -> Vec<&'static str> {
        let mut out = Vec::new();
        scan(&s.to_ascii_lowercase(), &mut out);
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
        assert!(ids("version 1.2..3").is_empty());
        assert!(ids("wait... what").is_empty());
    }
}
