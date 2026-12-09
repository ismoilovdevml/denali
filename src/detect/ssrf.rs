//! Server-side request forgery: only values that *are* URLs (or bare hosts) are judged, so prose
//! that mentions "localhost" never matches. Hosts are decoded the way resolvers do it
//! (decimal / hex / octal / short IPv4 forms, IPv4-mapped IPv6, wildcard DNS like nip.io).

use super::rules::Rule;
use super::{Hit, gate};
use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HostClass {
    Metadata,
    Loopback,
    Private,
    Public,
}

pub(crate) const METADATA_PATHS: &[&str] = &[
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
    // Wildcard DNS services that resolve an embedded IP: 127.0.0.1.nip.io, app-10-0-0-1.sslip.io,
    // 7f000001.nip.io (hex), --1.sslip.io (IPv6 with dashes).
    for suffix in [
        ".nip.io",
        ".sslip.io",
        ".xip.io",
        ".nip.direct",
        ".traefik.me",
    ] {
        if let Some(prefix) = h.strip_suffix(suffix)
            && let Some(c) = wildcard_dns(prefix)
        {
            return c;
        }
    }
    HostClass::Public
}

fn wildcard_dns(prefix: &str) -> Option<HostClass> {
    let labels: Vec<&str> = prefix.split('.').collect();
    if labels.len() >= 4
        && let Some(ip) = parse_ipv4_loose(&labels[labels.len() - 4..].join("."))
    {
        return Some(classify_v4(ip));
    }
    let last = *labels.last()?;
    if last.contains("--") {
        let v6 = last.replace('-', ":");
        let v6 = v6.rsplit_once("::").map(|(a, b)| {
            // Drop a leading name part: "app-" + "--1" -> "::1".
            let a = a
                .rsplit(':')
                .take_while(|x| x.bytes().all(|c| c.is_ascii_hexdigit()))
                .collect::<Vec<_>>();
            let a: Vec<&str> = a.into_iter().rev().collect();
            format!("{}::{b}", a.join(":"))
        })?;
        if let Ok(ip) = v6.parse::<Ipv6Addr>() {
            return Some(classify_v6(ip));
        }
    }
    let parts: Vec<&str> = last.split('-').collect();
    if parts.len() >= 4
        && let Some(ip) = parse_ipv4_loose(&parts[parts.len() - 4..].join("."))
    {
        return Some(classify_v4(ip));
    }
    let tail = parts.last()?;
    if tail.len() == 8
        && tail.bytes().all(|c| c.is_ascii_hexdigit())
        && let Ok(v) = u32::from_str_radix(tail, 16)
    {
        return Some(classify_v4(Ipv4Addr::from(v)));
    }
    None
}

/// Schemes WHATWG URL parsers treat as "special": any mix of `/` and `\` (or none) may follow the
/// colon and the authority still starts there (`http:\\127.0.0.1`, `http:/127.0.0.1`).
const SPECIAL: &[&str] = &["http", "https", "ws", "wss", "ftp"];

/// Rewrite the scheme separator of a special-scheme URL to `://`.
fn canon_url(t: &str) -> Cow<'_, str> {
    let Some(c) = t.find(':') else {
        return Cow::Borrowed(t);
    };
    if !SPECIAL.contains(&&t[..c]) {
        return Cow::Borrowed(t);
    }
    let rest = &t[c + 1..];
    let n = rest
        .bytes()
        .take_while(|&b| b == b'/' || b == b'\\')
        .count();
    if &rest[..n] == "//" {
        return Cow::Borrowed(t);
    }
    let after = &rest[n..];
    if n == 0 && !after.starts_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '[') {
        return Cow::Borrowed(t);
    }
    Cow::Owned(format!("{}://{after}", &t[..c]))
}

/// Parse `scheme://[userinfo@]host[:port]/...` (or `//host`); returns (scheme, host, end of authority).
fn split_url(s: &str) -> Option<(&str, &str, usize)> {
    let (scheme, rest_at) = if s.starts_with("//") {
        ("", 2)
    } else {
        let p = memchr::memmem::find(s.as_bytes(), b"://")?;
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

/// Endpoints of admin consoles and internal services: a loopback URL that names one is an SSRF
/// probe even on a dev-looking port.
const INTERNAL_PATHS: &[&str] = &[
    "/admin",
    "/server-status",
    "/server-info",
    "/actuator",
    "/manager/",
    "/console",
    "/jolokia",
    "/debug/",
    "/_cluster",
    "/_cat/",
    "/_nodes",
    "/containers/",
    "/phpmyadmin",
    "/.env",
    "/env",
    "/api/v1/namespaces",
    "/v2/keys",
    "/computemetadata",
];

/// How the URL was found: a parameter value (strict) or a routing header such as Referer (dev
/// hosts and intranet addresses are normal there).
#[derive(Clone, Copy)]
struct Ctx {
    header: bool,
    obfuscated: bool,
    /// Bare `host[:port]` without a scheme: `localhost` in a settings field is not a URL fetch.
    bare: bool,
}

/// `auth`: text up to the end of the authority; `path`: what follows it.
fn host_rule(host: &str, auth: &str, path: &str, ctx: Ctx) -> Option<Rule> {
    let c = classify_host(host);
    // `user@host` tricks are evasion, not a pasted dev URL.
    let userinfo = auth.rsplit("//").next().unwrap_or(auth).contains('@');
    if c == HostClass::Loopback && plain_loopback(host) && !userinfo && !ctx.obfuscated {
        let port = port_in(auth);
        if (ctx.header || ctx.bare) && !port.is_some_and(service_port) {
            return Some(Rule::SsrfPlainLoopback);
        }
        // Developers paste `http://localhost:3000/...`; the web server on the box itself (default
        // port), an internal service port or an admin endpoint is a target.
        let default_port = port.is_none_or(|p| p == 80 || p == 443);
        let internal = INTERNAL_PATHS.iter().any(|p| path.starts_with(p));
        if !default_port && !internal && !port.is_some_and(service_port) {
            return Some(Rule::SsrfPlainLoopback);
        }
        return Some(Rule::SsrfLoopback);
    }
    if ctx.header && c == HostClass::Private {
        return None;
    }
    class_rule(c)
}

/// `http://127.0.0.1@evil.example/`: an internal address as the userinfo is a parser-confusion
/// probe (validators and fetchers disagree on which side is the host).
fn userinfo_rule(auth: &str) -> Option<Rule> {
    let a = auth.rsplit("//").next().unwrap_or(auth);
    let (ui, _) = a.rsplit_once('@')?;
    let user = ui.split(':').next().unwrap_or(ui);
    let ipish = user.starts_with('[')
        || user
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b'x')
        || matches!(
            user,
            "localhost" | "metadata.google.internal" | "instance-data"
        );
    if !ipish || user.is_empty() {
        return None;
    }
    match classify_host(user) {
        HostClass::Public => None,
        HostClass::Metadata => Some(Rule::SsrfMetadata),
        HostClass::Private => Some(Rule::SsrfPrivate),
        HostClass::Loopback => Some(Rule::SsrfLoopback),
    }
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
/// `header`: the value is a routing/URL header (Referer, X-Forwarded-Host ...), where intranet and
/// dev hosts are legitimate: private and plain-loopback targets are not reported at paranoia 1.
/// `gates`: the engine's `gate::*` bits for `lower`.
pub fn scan(
    lower: &str,
    paranoia: u8,
    obfuscated: bool,
    header: bool,
    gates: u64,
    out: &mut Vec<Hit>,
) {
    let ctx = Ctx {
        header: header && paranoia < 2,
        obfuscated,
        bare: false,
    };
    let trimmed = lower.trim();
    let off = lower.len() - lower.trim_start().len();
    // Offsets below index the canonical form; they are clamped by the engine.
    let canon = canon_url(trimmed);
    let t: &str = &canon;
    // The gate was computed on `lower`; a rewritten scheme prefix may create a path, so it only
    // rules the search out when the text is unchanged (the paths contain no whitespace).
    let metadata = gates & gate::SSRF_METADATA != 0 || matches!(canon, Cow::Owned(_));
    for p in METADATA_PATHS.iter().filter(|_| metadata) {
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
        if let Some(r) = host_rule(host, &t[..end], &t[end..], ctx) {
            out.push(Hit {
                rule: r,
                start: off,
                end: off + end,
            });
            return;
        }
        if let Some(r) = userinfo_rule(&t[..end]) {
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
            if let Some(r) = host_rule(
                alt,
                &head[at..],
                &t[head.len()..],
                Ctx {
                    header: false,
                    ..ctx
                },
            ) {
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
            && let Some(rule) = host_rule(host, hp, &t[host_end..], Ctx { bare: true, ..ctx })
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
        while let Some(p) = memchr::memmem::find(&t.as_bytes()[from..], b"://") {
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
        assert_eq!(classify_host("app-127-0-0-1.nip.io"), HostClass::Loopback);
        assert_eq!(classify_host("10-0-0-1.sslip.io"), HostClass::Private);
        assert_eq!(classify_host("7f000001.nip.io"), HostClass::Loopback);
        assert_eq!(classify_host("a9fea9fe.nip.io"), HostClass::Metadata);
        assert_eq!(classify_host("--1.sslip.io"), HostClass::Loopback);
        assert_eq!(classify_host("example.nip.io"), HostClass::Public);
        assert_eq!(classify_host("example.com"), HostClass::Public);
        assert_eq!(classify_host("8.8.8.8"), HostClass::Public);
        assert_eq!(classify_host("1.2"), HostClass::Public);
    }

    fn ids(s: &str) -> Vec<&'static str> {
        let mut out = Vec::new();
        let lower = s.to_ascii_lowercase();
        scan(
            &lower,
            1,
            false,
            false,
            super::super::test_gates(&lower),
            &mut out,
        );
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
        assert_eq!(ids("http://localhost/"), vec!["ssrf-002"]);
        assert_eq!(ids("http://localhost:8080/admin"), vec!["ssrf-002"]);
        assert_eq!(ids("http://127.0.0.1@evil.example/"), vec!["ssrf-002"]);
        assert_eq!(ids("http:\\\\127.0.0.1\\x"), vec!["ssrf-002"]);
        assert_eq!(ids("http:/169.254.169.254/"), vec!["ssrf-001"]);
        assert_eq!(ids("https://user@example.com/"), Vec::<&str>::new());
        assert_eq!(ids("http://127.0.0.1:6379/"), vec!["ssrf-002"]);
        assert_eq!(ids("http://0x7f000001/"), vec!["ssrf-002"]);
    }
}
