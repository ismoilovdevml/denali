//! Server-side request forgery: only values that *are* URLs (or bare hosts) are judged, so prose
//! that mentions "localhost" never matches. Hosts are decoded the way resolvers do it
//! (decimal / hex / octal / short IPv4 forms, IPv4-mapped IPv6, wildcard DNS like nip.io).

use super::Hit;
use super::rules::Rule;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HostClass {
    Metadata,
    Loopback,
    Private,
    Public,
}

const METADATA_PATHS: &[&str] = &[
    "/latest/meta-data",
    "/latest/user-data",
    "/latest/api/token",
    "/latest/dynamic/instance-identity",
    "/computemetadata/v1",
    "/metadata/instance?api-version",
    "/metadata/identity/oauth2",
    "/openstack/latest/meta_data",
    "/metadata/v1/",
    "/opc/v1/instance",
    "/opc/v2/instance",
];

const BAD_SCHEMES: &[&str] = &[
    "gopher",
    "dict",
    "ldap",
    "ldaps",
    "ldapi",
    "tftp",
    "netdoc",
    "jar",
    "sftp+internal",
];

/// inet_aton-style parsing: 1..4 parts, each decimal, octal (leading 0) or hex (0x).
fn parse_ipv4_loose(h: &str) -> Option<Ipv4Addr> {
    if h.is_empty() || h.len() > 40 {
        return None;
    }
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut vals = Vec::with_capacity(4);
    for p in &parts {
        let v = if let Some(x) = p.strip_prefix("0x") {
            if x.is_empty() {
                0
            } else {
                u64::from_str_radix(x, 16).ok()?
            }
        } else if p.len() > 1 && p.starts_with('0') {
            u64::from_str_radix(&p[1..], 8).ok()?
        } else {
            p.parse::<u64>().ok()?
        };
        vals.push(v);
    }
    let n = vals.len();
    let mut addr: u64 = 0;
    for (i, v) in vals.iter().enumerate() {
        if i < n - 1 {
            if *v > 255 {
                return None;
            }
            addr |= v << (8 * (3 - i));
        } else {
            let bits = 8 * (4 - i);
            if bits < 64 && *v >= (1u64 << bits) {
                return None;
            }
            addr |= v;
        }
    }
    Some(Ipv4Addr::from(addr as u32))
}

fn classify_v4(ip: Ipv4Addr) -> HostClass {
    let o = ip.octets();
    if o[0] == 169 && o[1] == 254
        || ip == Ipv4Addr::new(100, 100, 100, 200)
        || ip == Ipv4Addr::new(192, 0, 0, 192)
    {
        HostClass::Metadata
    } else if o[0] == 127 || o[0] == 0 {
        HostClass::Loopback
    } else if o[0] == 10
        || o[0] == 172 && (16..32).contains(&o[1])
        || o[0] == 192 && o[1] == 168
        || o[0] == 100 && (64..128).contains(&o[1])
    {
        HostClass::Private
    } else {
        HostClass::Public
    }
}

fn classify_v6(ip: Ipv6Addr) -> HostClass {
    if let Some(v4) = ip.to_ipv4_mapped().or_else(|| {
        ip.to_ipv4().filter(|_| {
            ip.segments()[..6].iter().all(|s| *s == 0) && !ip.is_loopback() && !ip.is_unspecified()
        })
    }) {
        return classify_v4(v4);
    }
    let seg = ip.segments();
    if ip.is_loopback() || ip.is_unspecified() {
        HostClass::Loopback
    } else if seg[0] == 0xfd00 && seg[1] == 0x0ec2 {
        HostClass::Metadata
    } else if seg[0] & 0xfe00 == 0xfc00 || seg[0] & 0xffc0 == 0xfe80 {
        HostClass::Private
    } else {
        HostClass::Public
    }
}

pub fn classify_host(host: &str) -> HostClass {
    let h = host.trim_end_matches('.');
    if h.is_empty() {
        return HostClass::Public;
    }
    if let Some(inner) = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        let inner = inner.split('%').next().unwrap_or(inner);
        return inner
            .parse::<Ipv6Addr>()
            .map(classify_v6)
            .unwrap_or(HostClass::Public);
    }
    if let Some(ip) = parse_ipv4_loose(h) {
        return classify_v4(ip);
    }
    match h {
        "localhost"
        | "localhost.localdomain"
        | "ip6-localhost"
        | "ip6-loopback"
        | "localtest.me"
        | "lvh.me"
        | "vcap.me"
        | "lacolhost.com"
        | "127.0.0.1.xip.io" => return HostClass::Loopback,
        "metadata.google.internal"
        | "metadata"
        | "metadata.goog"
        | "instance-data"
        | "instance-data.ec2.internal" => {
            return HostClass::Metadata;
        }
        _ => {}
    }
    if h.ends_with(".localhost") || h.ends_with(".localtest.me") || h.ends_with(".lvh.me") {
        return HostClass::Loopback;
    }
    // Wildcard DNS services that resolve an embedded IP: 127.0.0.1.nip.io, 10-0-0-1.sslip.io
    for suffix in [".nip.io", ".sslip.io", ".xip.io", ".nip.direct"] {
        if let Some(prefix) = h.strip_suffix(suffix) {
            let labels: Vec<&str> = prefix.split('.').collect();
            let cand = if labels.len() >= 4 {
                labels[labels.len() - 4..].join(".")
            } else {
                labels.last().unwrap_or(&"").replace('-', ".")
            };
            if let Some(ip) = parse_ipv4_loose(&cand) {
                return classify_v4(ip);
            }
        }
    }
    HostClass::Public
}

/// Parse `scheme://[userinfo@]host[:port]/...` (or `//host`); returns (scheme, host, end of authority).
fn split_url(s: &str) -> Option<(&str, &str, usize)> {
    let (scheme, rest_at) = if s.starts_with("//") {
        ("", 2)
    } else {
        let p = s.find("://")?;
        let scheme = &s[..p];
        if scheme.is_empty()
            || scheme.len() > 16
            || !scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        {
            return None;
        }
        (scheme, p + 3)
    };
    let rest = &s[rest_at..];
    let auth_end = rest.find(['/', '?', '#', '\\', ' ']).unwrap_or(rest.len());
    let auth = &rest[..auth_end];
    let hostport = auth.rsplit('@').next().unwrap_or(auth);
    let host = if hostport.starts_with('[') {
        match hostport.find(']') {
            Some(e) => &hostport[..=e],
            None => hostport,
        }
    } else {
        match hostport.rfind(':') {
            Some(c) if hostport[c + 1..].bytes().all(|b| b.is_ascii_digit()) => &hostport[..c],
            _ => hostport,
        }
    };
    Some((scheme, host, rest_at + auth_end))
}

/// Loopback written the obvious way (`localhost`, `127.0.0.1`, `[::1]`, `0.0.0.0`): developers paste
/// these all the time, unlike `2130706433` or `0x7f.1`, which only show up in SSRF attempts.
fn plain_loopback(host: &str) -> bool {
    let h = host.trim_end_matches('.');
    if matches!(
        h,
        "localhost"
            | "localhost.localdomain"
            | "ip6-localhost"
            | "ip6-loopback"
            | "[::1]"
            | "0.0.0.0"
    ) {
        return true;
    }
    let parts: Vec<&str> = h.split('.').collect();
    parts.len() == 4
        && parts[0] == "127"
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
        })
}

/// Port of `[scheme:]//[user@]host:port` / `host:port` text up to the end of the authority.
fn port_in(auth: &str) -> Option<u16> {
    let a = auth.rsplit("//").next().unwrap_or(auth);
    let hp = a.rsplit('@').next().unwrap_or(a);
    let tail = if hp.starts_with('[') {
        hp.split(']').nth(1)?
    } else {
        hp
    };
    tail.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
}

/// Internal services that are SSRF targets, not web apps a developer would link to.
fn service_port(p: u16) -> bool {
    matches!(
        p,
        21 | 22
            | 23
            | 25
            | 110
            | 111
            | 135
            | 139
            | 143
            | 445
            | 1433
            | 1521
            | 2049
            | 2375
            | 2376
            | 2379
            | 3306
            | 4369
            | 5432
            | 5984
            | 6379
            | 6443
            | 7001
            | 8500
            | 9042
            | 9092
            | 9200
            | 9300
            | 10250
            | 10255
            | 11211
            | 15672
            | 27017
            | 50070
    )
}

fn host_rule(host: &str, auth: &str, obfuscated: bool) -> Option<Rule> {
    let c = classify_host(host);
    // `user@host` tricks are evasion, not a pasted dev URL.
    let userinfo = auth.rsplit("//").next().unwrap_or(auth).contains('@');
    if c == HostClass::Loopback
        && plain_loopback(host)
        && !userinfo
        && !obfuscated
        && !port_in(auth).is_some_and(service_port)
    {
        return Some(Rule::SsrfPlainLoopback);
    }
    class_rule(c)
}

fn class_rule(c: HostClass) -> Option<Rule> {
    match c {
        HostClass::Metadata => Some(Rule::SsrfMetadata),
        HostClass::Loopback => Some(Rule::SsrfLoopback),
        HostClass::Private => Some(Rule::SsrfPrivate),
        HostClass::Public => None,
    }
}

/// `obfuscated`: the value contained look-alike characters folded to ASCII (e.g. circled digits).
pub fn scan(lower: &str, paranoia: u8, obfuscated: bool, out: &mut Vec<Hit>) {
    let t = lower.trim();
    let off = lower.len() - lower.trim_start().len();
    for p in METADATA_PATHS {
        if let Some(i) = t.find(p) {
            out.push(Hit {
                rule: Rule::SsrfMetadata,
                start: off + i,
                end: off + i + p.len(),
            });
            return;
        }
    }
    if t.starts_with("jar:") && t.contains("!/") {
        out.push(Hit {
            rule: Rule::SsrfScheme,
            start: off,
            end: off + t.len().min(48),
        });
        return;
    }
    if let Some((scheme, host, end)) = split_url(t) {
        if BAD_SCHEMES.contains(&scheme) {
            out.push(Hit {
                rule: Rule::SsrfScheme,
                start: off,
                end: off + end,
            });
            return;
        }
        if let Some(r) = host_rule(host, &t[..end], obfuscated) {
            out.push(Hit {
                rule: r,
                start: off,
                end: off + end,
            });
            return;
        }
        // Parser differentials: `http://evil#@169.254.169.254/`, `http://evil?@127.0.0.1/` - some
        // clients take the host after the last '@' of the whole prefix.
        let head = &t[..t[end..].find('/').map(|i| end + i).unwrap_or(t.len())];
        if let Some(at) = head.rfind('@')
            && head[..at].contains(['#', '?', '\\'])
        {
            let alt = &head[at + 1..];
            let alt = match alt.rfind(':') {
                Some(c)
                    if !alt.starts_with('[')
                        && alt[c + 1..].bytes().all(|b| b.is_ascii_digit()) =>
                {
                    &alt[..c]
                }
                _ => alt,
            };
            if let Some(r) = host_rule(alt, &head[at..], obfuscated) {
                out.push(Hit {
                    rule: r,
                    start: off,
                    end: off + head.len(),
                });
                return;
            }
        }
    } else if !t.contains(' ') && t.len() <= 255 {
        // Bare host[:port][/path]: only metadata / loopback, and only real IP or reserved names.
        let host_end = t.find(['/', '?', '#']).unwrap_or(t.len());
        let hp = &t[..host_end];
        let host = if hp.starts_with('[') {
            hp.find(']').map(|e| &hp[..=e]).unwrap_or(hp)
        } else {
            match hp.rfind(':') {
                Some(c) if hp[c + 1..].bytes().all(|b| b.is_ascii_digit()) => &hp[..c],
                _ => hp,
            }
        };
        let dotted = host.split('.').count() == 4
            && host
                .split('.')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        let named = matches!(
            host,
            "localhost" | "metadata.google.internal" | "instance-data"
        ) || host.starts_with('[');
        if (dotted || named)
            && matches!(
                classify_host(host),
                HostClass::Metadata | HostClass::Loopback
            )
            && let Some(rule) = host_rule(host, hp, obfuscated)
        {
            out.push(Hit {
                rule,
                start: off,
                end: off + host_end,
            });
            return;
        }
    }
    if paranoia >= 2 {
        let mut from = 0;
        while let Some(p) = t[from..].find("://") {
            let at = from + p;
            from = at + 3;
            if at == 0 {
                continue;
            }
            let start = t[..at]
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.'))
                .map(|i| i + 1)
                .unwrap_or(0);
            if start == 0 {
                continue;
            }
            if let Some((_, host, end)) = split_url(&t[start..])
                && classify_host(host) != HostClass::Public
            {
                out.push(Hit {
                    rule: Rule::SsrfEmbedded,
                    start: off + start,
                    end: off + start + end,
                });
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(classify_host("2130706433"), HostClass::Loopback);
        assert_eq!(classify_host("0x7f000001"), HostClass::Loopback);
        assert_eq!(classify_host("0177.0.0.1"), HostClass::Loopback);
        assert_eq!(classify_host("127.1"), HostClass::Loopback);
        assert_eq!(classify_host("0"), HostClass::Loopback);
        assert_eq!(classify_host("[::1]"), HostClass::Loopback);
        assert_eq!(
            classify_host("[::ffff:169.254.169.254]"),
            HostClass::Metadata
        );
        assert_eq!(classify_host("169.254.169.254"), HostClass::Metadata);
        assert_eq!(classify_host("2852039166"), HostClass::Metadata);
        assert_eq!(classify_host("10.0.0.5"), HostClass::Private);
        assert_eq!(classify_host("127.0.0.1.nip.io"), HostClass::Loopback);
        assert_eq!(classify_host("example.com"), HostClass::Public);
        assert_eq!(classify_host("8.8.8.8"), HostClass::Public);
        assert_eq!(classify_host("1.2"), HostClass::Public);
    }

    fn ids(s: &str) -> Vec<&'static str> {
        let mut out = Vec::new();
        scan(&s.to_ascii_lowercase(), 1, false, &mut out);
        out.iter().map(|h| h.rule.id()).collect()
    }

    #[test]
    fn urls() {
        assert_eq!(
            ids("http://169.254.169.254/latest/meta-data/"),
            vec!["ssrf-001"]
        );
        assert_eq!(ids("http://google.com@127.0.0.1:8080/"), vec!["ssrf-002"]);
        assert_eq!(ids("gopher://127.0.0.1:6379/_INFO"), vec!["ssrf-003"]);
        assert_eq!(ids("https://www.example.com/path?x=1"), Vec::<&str>::new());
        assert_eq!(ids("I run it on localhost all day"), Vec::<&str>::new());
        assert_eq!(ids("2130706433"), Vec::<&str>::new());
        assert_eq!(ids("127.0.0.1"), vec!["ssrf-006"]);
        assert_eq!(ids("http://localhost:3000/dashboard"), vec!["ssrf-006"]);
        assert_eq!(ids("http://127.0.0.1:6379/"), vec!["ssrf-002"]);
        assert_eq!(ids("http://0x7f000001/"), vec!["ssrf-002"]);
    }
}
