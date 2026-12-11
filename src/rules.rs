//! User-defined rules and IP access lists.
//!
//! ```toml
//! [access]
//! allow = ["10.0.0.0/8"]      # skip all checks
//! deny  = ["203.0.113.0/24"]  # always block
//!
//! [[rule]]
//! id = "admin-internal-only"
//! action = "block"            # allow | log | challenge | block
//! paths = ["/admin*"]
//! not_ips = ["10.0.0.0/8"]
//! case_insensitive = true     # paths / path_regex ignore case (IIS, Windows upstreams)
//! ```
//! Every condition present in a rule must match (AND). Lists inside one condition are OR.
//! `paths` and `path_regex` see the normalised path ([`crate::net::path::normalize_path`]):
//! decoded, `//`, `/./`, `/x/../` and backslashes resolved, so spelling variants cannot bypass.

use crate::core::{Action, Category, Finding, Location, ReqView, truncate};
use crate::geo::GeoInfo;
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessConfig {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleConfig {
    pub id: String,
    pub description: String,
    pub action: Option<Action>,
    /// Added to the anomaly score when the rule matches.
    pub score: u32,
    pub enabled: Option<bool>,
    pub methods: Vec<String>,
    pub hosts: Vec<String>,
    /// Glob patterns on the normalised path; `*` matches any run of characters.
    pub paths: Vec<String>,
    /// Match `paths` and `path_regex` ignoring ASCII case.
    pub case_insensitive: bool,
    pub path_regex: Option<String>,
    pub query_regex: Option<String>,
    pub user_agent_regex: Option<String>,
    /// Header name -> regex on its value. A missing header does not match.
    pub headers: BTreeMap<String, String>,
    pub ips: Vec<String>,
    pub not_ips: Vec<String>,
    pub ja4: Vec<String>,
    /// ISO country codes (needs [geoip]); unknown country never matches.
    pub countries: Vec<String>,
    /// Autonomous system numbers (needs [geoip] asn_db).
    pub asns: Vec<u32>,
    /// Threat feeds (`[[intel.feed]]` names) that must list the client IP; any one matches.
    pub feeds: Vec<String>,
    /// Exceptions: the rule does not match these methods, hosts, paths (globs), known countries,
    /// ASNs or feeds. A request whose country (or ASN) is unknown never matches `not_countries`
    /// (`not_asns`): "admin from outside UZ" must not catch internal clients without a location.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_methods: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_hosts: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_paths: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_countries: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_asns: Vec<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_feeds: Vec<String>,
    /// Headers that must be absent (e.g. a POST without `origin` and `referer`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub headers_missing: Vec<String>,
    /// Staged rollout: until this time (Unix ms) the rule's block or challenge applies only to
    /// `staged_percent` of clients (chosen by IP, so a client sees the same outcome every time);
    /// for the others the match is only logged, with score 0. Afterwards the rule applies fully.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staged_until_ms: Option<u64>,
    /// Share of clients (0-100) the action applies to while staged; 0 = log only.
    #[serde(skip_serializing_if = "is_zero")]
    pub staged_percent: u8,
}

fn is_zero(v: &u8) -> bool {
    *v == 0
}

struct Rule {
    id: String,
    description: String,
    action: Option<Action>,
    score: u32,
    methods: Vec<String>,
    hosts: Vec<String>,
    paths: Vec<Regex>,
    path_regex: Option<Regex>,
    query_regex: Option<Regex>,
    ua_regex: Option<Regex>,
    headers: Vec<(String, Regex)>,
    ips: Vec<IpNet>,
    not_ips: Vec<IpNet>,
    ja4: Vec<String>,
    countries: Vec<String>,
    asns: Vec<u32>,
    feeds: Vec<String>,
    not_methods: Vec<String>,
    not_hosts: Vec<String>,
    not_paths: Vec<Regex>,
    not_countries: Vec<String>,
    not_asns: Vec<u32>,
    not_feeds: Vec<String>,
    headers_missing: Vec<String>,
    staged_until_ms: Option<u64>,
    staged_percent: u8,
}

/// A rule's host entry: exact, or a pattern with `*` (see [`crate::config::host_glob_matches`]).
fn host_entry_matches(entry: &str, host: &str) -> bool {
    if entry.contains('*') {
        crate::config::host_glob_matches(entry, host)
    } else {
        entry == host
    }
}

/// Stable 0-99 bucket of a client for a rule's staged rollout.
pub fn rollout_bucket(rule: &str, ip: IpAddr) -> u8 {
    // FNV-1a over the rule id and the address: stable across restarts and nodes.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let octets: Vec<u8> = match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    for b in rule.bytes().chain(octets) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h % 100) as u8
}

#[derive(Debug, Default)]
pub struct RuleOutcome {
    /// Client is on the allow list or matched an `allow` rule: skip every other check.
    pub bypass: bool,
    pub action: Option<Action>,
    pub findings: Vec<Finding>,
}

#[derive(Default)]
pub struct RuleSet {
    allow: Vec<IpNet>,
    deny: Vec<IpNet>,
    rules: Vec<Rule>,
}

#[derive(Serialize)]
pub struct RuleSummary {
    pub id: String,
    pub description: String,
    pub action: Option<Action>,
    pub score: u32,
}

pub fn parse_nets(list: &[String]) -> anyhow::Result<Vec<IpNet>> {
    list.iter()
        .map(|s| {
            let s = s.trim();
            if let Ok(n) = s.parse::<IpNet>() {
                Ok(n)
            } else {
                let ip: IpAddr = s
                    .parse()
                    .map_err(|_| anyhow::anyhow!("bad IP/CIDR {s:?}"))?;
                Ok(IpNet::from(ip))
            }
        })
        .collect()
}

fn glob_to_regex(glob: &str, case_insensitive: bool) -> anyhow::Result<Regex> {
    let mut re = String::from(if case_insensitive { "(?i)^" } else { "^" });
    for part in glob.split('*').enumerate() {
        if part.0 > 0 {
            re.push_str(".*");
        }
        re.push_str(&regex::escape(part.1));
    }
    re.push('$');
    Ok(Regex::new(&re)?)
}

fn opt_re(s: &Option<String>, id: &str, field: &str) -> anyhow::Result<Option<Regex>> {
    opt_re_ci(s, id, field, false)
}

fn opt_re_ci(
    s: &Option<String>,
    id: &str,
    field: &str,
    case_insensitive: bool,
) -> anyhow::Result<Option<Regex>> {
    s.as_deref()
        .map(|p| {
            regex::RegexBuilder::new(p)
                .case_insensitive(case_insensitive)
                .build()
                .map_err(|e| anyhow::anyhow!("rule {id}: {field}: {e}"))
        })
        .transpose()
}

impl RuleSet {
    pub fn compile(rules: &[RuleConfig], access: &AccessConfig) -> anyhow::Result<Self> {
        let mut out = RuleSet {
            allow: parse_nets(&access.allow)?,
            deny: parse_nets(&access.deny)?,
            rules: Vec::new(),
        };
        for (i, r) in rules.iter().enumerate() {
            if r.enabled == Some(false) {
                continue;
            }
            let id = if r.id.is_empty() {
                format!("custom-{}", i + 1)
            } else {
                r.id.clone()
            };
            if r.action.is_none() && r.score == 0 {
                anyhow::bail!("rule {id}: set an action or a score");
            }
            out.rules.push(Rule {
                description: r.description.clone(),
                action: r.action,
                score: r.score,
                methods: r.methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
                hosts: r
                    .hosts
                    .iter()
                    .map(|h| crate::net::host::normalized_host(h))
                    .collect(),
                paths: r
                    .paths
                    .iter()
                    .map(|g| glob_to_regex(g, r.case_insensitive))
                    .collect::<anyhow::Result<_>>()?,
                path_regex: opt_re_ci(&r.path_regex, &id, "path_regex", r.case_insensitive)?,
                query_regex: opt_re(&r.query_regex, &id, "query_regex")?,
                ua_regex: opt_re(&r.user_agent_regex, &id, "user_agent_regex")?,
                headers: r
                    .headers
                    .iter()
                    .map(|(k, v)| {
                        Regex::new(v)
                            .map(|re| (k.to_ascii_lowercase(), re))
                            .map_err(|e| anyhow::anyhow!("rule {id}: header {k}: {e}"))
                    })
                    .collect::<anyhow::Result<_>>()?,
                ips: parse_nets(&r.ips)?,
                not_ips: parse_nets(&r.not_ips)?,
                ja4: r.ja4.clone(),
                countries: r.countries.iter().map(|c| c.to_ascii_uppercase()).collect(),
                asns: r.asns.clone(),
                feeds: r.feeds.iter().map(|f| f.to_ascii_lowercase()).collect(),
                not_methods: r
                    .not_methods
                    .iter()
                    .map(|m| m.to_ascii_uppercase())
                    .collect(),
                not_hosts: r
                    .not_hosts
                    .iter()
                    .map(|h| crate::net::host::normalized_host(h))
                    .collect(),
                not_paths: r
                    .not_paths
                    .iter()
                    .map(|g| glob_to_regex(g, r.case_insensitive))
                    .collect::<anyhow::Result<_>>()?,
                not_countries: r
                    .not_countries
                    .iter()
                    .map(|c| c.to_ascii_uppercase())
                    .collect(),
                not_asns: r.not_asns.clone(),
                not_feeds: r.not_feeds.iter().map(|f| f.to_ascii_lowercase()).collect(),
                headers_missing: r
                    .headers_missing
                    .iter()
                    .map(|h| h.to_ascii_lowercase())
                    .collect(),
                staged_until_ms: r.staged_until_ms,
                staged_percent: r.staged_percent.min(100),
                id,
            });
        }
        Ok(out)
    }

    pub fn summaries(&self) -> Vec<RuleSummary> {
        self.rules
            .iter()
            .map(|r| RuleSummary {
                id: r.id.clone(),
                description: r.description.clone(),
                action: r.action,
                score: r.score,
            })
            .collect()
    }

    /// `path` must be the normalised path ([`crate::net::path::normalize_path`] of `req.path`).
    /// Uses only the request line, headers, IP and geo: callable before the body is read
    /// (with an empty `req.body`).
    pub fn evaluate(&self, req: &ReqView, decoded_path: &str, geo: &GeoInfo) -> RuleOutcome {
        let mut out = RuleOutcome::default();
        let ip = req.client_ip;
        if self.allow.iter().any(|n| n.contains(&ip)) {
            out.bypass = true;
            return out;
        }
        if self.deny.iter().any(|n| n.contains(&ip)) {
            out.action = Some(Action::Block);
            out.findings.push(Finding {
                rule_id: "access-deny".into(),
                category: Category::IpReputation,
                score: 0,
                location: Location::Connection,
                evidence: ip.to_string(),
                message: "client IP is on the deny list".into(),
            });
            return out;
        }
        for r in &self.rules {
            if !r.matches(req, decoded_path, geo) {
                continue;
            }
            if r.action == Some(Action::Allow) {
                out.bypass = true;
                out.findings.clear();
                out.action = None;
                return out;
            }
            // Staged: outside the rollout share the match is only recorded.
            let held = r.staged_until_ms.is_some_and(|u| crate::core::now_ms() < u)
                && rollout_bucket(&r.id, ip) >= r.staged_percent;
            let msg = if r.description.is_empty() {
                "custom rule matched"
            } else {
                r.description.as_str()
            };
            out.findings.push(Finding {
                rule_id: r.id.clone(),
                category: Category::Custom,
                score: if held { 0 } else { r.score },
                location: Location::Path,
                evidence: truncate(decoded_path, 120),
                message: if held {
                    format!("[staged, logged only] {msg}")
                } else {
                    msg.to_string()
                },
            });
            if let Some(a) = r.action {
                let a = if held { a.min(Action::Log) } else { a };
                out.action = Some(out.action.map_or(a, |cur| cur.max(a)));
            }
        }
        out
    }
}

impl Rule {
    fn matches(&self, req: &ReqView, path: &str, geo: &GeoInfo) -> bool {
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m == req.method.as_str()) {
            return false;
        }
        if self.not_methods.iter().any(|m| m == req.method.as_str()) {
            return false;
        }
        if !self.hosts.is_empty() || !self.not_hosts.is_empty() {
            let host = crate::net::host::normalized_host(req.host());
            if !self.hosts.is_empty() && !self.hosts.iter().any(|e| host_entry_matches(e, &host)) {
                return false;
            }
            if self.not_hosts.iter().any(|e| host_entry_matches(e, &host)) {
                return false;
            }
        }
        if !self.paths.is_empty() && !self.paths.iter().any(|p| p.is_match(path)) {
            return false;
        }
        if self.not_paths.iter().any(|p| p.is_match(path)) {
            return false;
        }
        if self.headers_missing.iter().any(|h| req.header(h).is_some()) {
            return false;
        }
        if let Some(re) = &self.path_regex
            && !re.is_match(path)
        {
            return false;
        }
        if let Some(re) = &self.query_regex
            && !re.is_match(req.query)
        {
            return false;
        }
        if let Some(re) = &self.ua_regex
            && !re.is_match(req.user_agent())
        {
            return false;
        }
        for (name, re) in &self.headers {
            match req.header(name) {
                Some(v) if re.is_match(v) => {}
                _ => return false,
            }
        }
        let ip = req.client_ip;
        if !self.ips.is_empty() && !self.ips.iter().any(|n| n.contains(&ip)) {
            return false;
        }
        if self.not_ips.iter().any(|n| n.contains(&ip)) {
            return false;
        }
        if !self.countries.is_empty() {
            match &geo.country {
                Some(c) if self.countries.contains(c) => {}
                _ => return false,
            }
        }
        if !self.not_countries.is_empty() {
            match &geo.country {
                Some(c) if !self.not_countries.contains(c) => {}
                _ => return false,
            }
        }
        if !self.not_asns.is_empty() {
            match geo.asn {
                Some(a) if !self.not_asns.contains(&a) => {}
                _ => return false,
            }
        }
        if geo
            .intel
            .iter()
            .any(|t| self.not_feeds.iter().any(|f| f.eq_ignore_ascii_case(t)))
        {
            return false;
        }
        if !self.feeds.is_empty()
            && !geo
                .intel
                .iter()
                .any(|t| self.feeds.iter().any(|f| f.eq_ignore_ascii_case(t)))
        {
            return false;
        }
        if !self.asns.is_empty() {
            match geo.asn {
                Some(a) if self.asns.contains(&a) => {}
                _ => return false,
            }
        }
        if !self.ja4.is_empty() {
            match req.ja4() {
                Some(j) if self.ja4.iter().any(|x| x == j) => {}
                _ => return false,
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view<'a>(
        ip: &str,
        m: &'a http::Method,
        uri: &'a http::Uri,
        h: &'a http::HeaderMap,
    ) -> ReqView<'a> {
        ReqView {
            client_ip: ip.parse().unwrap(),
            method: m,
            uri,
            path: uri.path(),
            query: uri.query().unwrap_or(""),
            headers: h,
            body: b"",
            body_truncated: false,
            tls: None,
        }
    }

    #[test]
    fn admin_only_internal() {
        let cfg: Vec<RuleConfig> = toml::from_str::<toml::Table>(
            r#"
            [[rule]]
            id = "admin"
            action = "block"
            paths = ["/admin*"]
            not_ips = ["10.0.0.0/8"]
            "#,
        )
        .unwrap()["rule"]
            .clone()
            .try_into()
            .unwrap();
        let rs = RuleSet::compile(&cfg, &AccessConfig::default()).unwrap();
        let m = http::Method::GET;
        let u: http::Uri = "/admin/users".parse().unwrap();
        let h = http::HeaderMap::new();
        let out = rs.evaluate(
            &view("8.8.8.8", &m, &u, &h),
            "/admin/users",
            &GeoInfo::default(),
        );
        assert_eq!(out.action, Some(Action::Block));
        let out = rs.evaluate(
            &view("10.1.2.3", &m, &u, &h),
            "/admin/users",
            &GeoInfo::default(),
        );
        assert_eq!(out.action, None);
    }

    #[test]
    fn exceptions_narrow_a_rule() {
        let cfg: Vec<RuleConfig> = toml::from_str::<toml::Table>(
            r#"
            [[rule]]
            id = "admin-abroad"
            action = "block"
            paths = ["/admin*", "/bitrix/admin*"]
            not_paths = ["/admin/health"]
            not_countries = ["uz"]
            not_hosts = ["stage-*"]
            not_methods = ["options"]
            [[rule]]
            id = "post-no-origin"
            action = "log"
            methods = ["POST"]
            hosts = ["*.example.uz"]
            headers_missing = ["Origin", "referer"]
            "#,
        )
        .unwrap()["rule"]
            .clone()
            .try_into()
            .unwrap();
        let rs = RuleSet::compile(&cfg, &AccessConfig::default()).unwrap();
        let geo = |cc: Option<&str>| GeoInfo {
            country: cc.map(str::to_string),
            ..Default::default()
        };
        let run =
            |method: &str, host: &str, path: &str, cc: Option<&str>, hdrs: &[(&str, &str)]| {
                let m: http::Method = method.parse().unwrap();
                let u: http::Uri = path.parse().unwrap();
                let mut h = http::HeaderMap::new();
                h.insert("host", host.parse().unwrap());
                for (k, v) in hdrs {
                    h.insert(
                        http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                        v.parse().unwrap(),
                    );
                }
                rs.evaluate(&view("8.8.8.8", &m, &u, &h), path, &geo(cc))
                    .action
            };
        assert_eq!(
            run("GET", "app.example.uz", "/admin/users", Some("DE"), &[]),
            Some(Action::Block)
        );
        assert_eq!(
            run("GET", "app.example.uz", "/bitrix/admin/", Some("DE"), &[]),
            Some(Action::Block)
        );
        // Each exception lifts it.
        assert_eq!(
            run("GET", "app.example.uz", "/admin/users", Some("UZ"), &[]),
            None
        );
        assert_eq!(
            run("GET", "app.example.uz", "/admin/users", None, &[]),
            None,
            "unknown country is not 'outside UZ'"
        );
        assert_eq!(
            run("GET", "app.example.uz", "/admin/health", Some("DE"), &[]),
            None
        );
        assert_eq!(
            run(
                "GET",
                "stage-app.example.uz",
                "/admin/users",
                Some("DE"),
                &[]
            ),
            None
        );
        assert_eq!(
            run("OPTIONS", "app.example.uz", "/admin/users", Some("DE"), &[]),
            None
        );
        // headers_missing and host patterns.
        assert_eq!(
            run("POST", "pay.example.uz", "/api/transfer", Some("UZ"), &[]),
            Some(Action::Log)
        );
        assert_eq!(
            run(
                "POST",
                "pay.example.uz",
                "/api/transfer",
                Some("UZ"),
                &[("origin", "https://pay.example.uz")]
            ),
            None
        );
        assert_eq!(
            run("POST", "example.uz", "/api/transfer", Some("UZ"), &[]),
            None,
            "*.example.uz is subdomains only"
        );
    }

    #[test]
    fn country_and_asn_conditions() {
        let cfg: Vec<RuleConfig> = toml::from_str::<toml::Table>(
            "[[rule]]\nid = \"geo\"\naction = \"challenge\"\ncountries = [\"xx\"]\nasns = [64500]\n",
        )
        .unwrap()["rule"]
            .clone()
            .try_into()
            .unwrap();
        let rs = RuleSet::compile(&cfg, &AccessConfig::default()).unwrap();
        let m = http::Method::GET;
        let u: http::Uri = "/".parse().unwrap();
        let h = http::HeaderMap::new();
        let hit = GeoInfo {
            country: Some("XX".into()),
            asn: Some(64500),
            as_org: None,
            loc: None,
            intel: vec![],
        };
        let wrong_asn = GeoInfo {
            country: Some("XX".into()),
            asn: Some(1),
            as_org: None,
            loc: None,
            intel: vec![],
        };
        assert_eq!(
            rs.evaluate(&view("8.8.8.8", &m, &u, &h), "/", &hit).action,
            Some(Action::Challenge)
        );
        assert_eq!(
            rs.evaluate(&view("8.8.8.8", &m, &u, &h), "/", &wrong_asn)
                .action,
            None
        );
        assert_eq!(
            rs.evaluate(&view("8.8.8.8", &m, &u, &h), "/", &GeoInfo::default())
                .action,
            None
        );
    }

    fn compile(toml_rules: &str) -> RuleSet {
        let cfg: Vec<RuleConfig> = toml::from_str::<toml::Table>(toml_rules).unwrap()["rule"]
            .clone()
            .try_into()
            .unwrap();
        RuleSet::compile(&cfg, &AccessConfig::default()).unwrap()
    }

    fn hit(rs: &RuleSet, raw_path: &str) -> bool {
        let m = http::Method::GET;
        let u: http::Uri = "/".parse().unwrap();
        let h = http::HeaderMap::new();
        let norm = crate::net::path::normalize_path(raw_path);
        rs.evaluate(&view("8.8.8.8", &m, &u, &h), &norm, &GeoInfo::default())
            .action
            .is_some()
    }

    #[test]
    fn normalised_paths_cannot_bypass() {
        let rs = compile("[[rule]]\nid = \"a\"\naction = \"block\"\npaths = [\"/admin*\"]\n");
        for p in [
            "//admin",
            "/./admin",
            "/x/../admin",
            "/%61dmin",
            "/x%5c..%5cadmin",
        ] {
            assert!(hit(&rs, p), "{p}");
        }
        assert!(!hit(&rs, "/ADMIN"), "case-sensitive by default");
        let rs = compile(
            "[[rule]]\nid = \"a\"\naction = \"block\"\npaths = [\"/admin*\"]\ncase_insensitive = true\n[[rule]]\nid = \"b\"\naction = \"block\"\npath_regex = \"^/secret$\"\ncase_insensitive = true\n",
        );
        assert!(hit(&rs, "/ADMIN/x"));
        assert!(hit(&rs, "/SeCrEt"));
    }

    #[test]
    fn ipv6_host_condition() {
        let rs = compile("[[rule]]\nid = \"h\"\naction = \"block\"\nhosts = [\"::1\"]\n");
        let m = http::Method::GET;
        let u: http::Uri = "/".parse().unwrap();
        let mut h = http::HeaderMap::new();
        h.insert("host", "[::1]:8080".parse().unwrap());
        assert_eq!(
            rs.evaluate(&view("8.8.8.8", &m, &u, &h), "/", &GeoInfo::default())
                .action,
            Some(Action::Block)
        );
    }

    #[test]
    fn access_lists() {
        let rs = RuleSet::compile(
            &[],
            &AccessConfig {
                allow: vec!["192.168.0.0/16".into()],
                deny: vec!["203.0.113.7".into()],
            },
        )
        .unwrap();
        let m = http::Method::GET;
        let u: http::Uri = "/".parse().unwrap();
        let h = http::HeaderMap::new();
        assert!(
            rs.evaluate(&view("192.168.1.1", &m, &u, &h), "/", &GeoInfo::default())
                .bypass
        );
        assert_eq!(
            rs.evaluate(&view("203.0.113.7", &m, &u, &h), "/", &GeoInfo::default())
                .action,
            Some(Action::Block)
        );
    }

    #[test]
    fn staged_rollout_applies_to_a_stable_share_of_clients() {
        let mk = |until: Option<u64>, pct: u8| {
            RuleSet::compile(
                &[RuleConfig {
                    id: "new-block".into(),
                    action: Some(Action::Block),
                    score: 5,
                    paths: vec!["/x".into()],
                    staged_until_ms: until,
                    staged_percent: pct,
                    ..Default::default()
                }],
                &AccessConfig::default(),
            )
            .unwrap()
        };
        let m = http::Method::GET;
        let u: http::Uri = "/x".parse().unwrap();
        let h = http::HeaderMap::new();
        let geo = GeoInfo::default();
        let later = crate::core::now_ms() + 3_600_000;
        let run = |rs: &RuleSet, ip: &str| rs.evaluate(&view(ip, &m, &u, &h), "/x", &geo);
        // 0 %: every client is only logged, score 0, marked staged.
        let rs = mk(Some(later), 0);
        for i in 0..50 {
            let o = run(&rs, &format!("198.51.100.{i}"));
            assert_eq!(o.action, Some(Action::Log));
            assert_eq!(o.findings[0].score, 0);
            assert!(o.findings[0].message.starts_with("[staged"));
        }
        // 30 %: about 30 of 1000 clients in 100 are blocked, and the same ones every time.
        let rs = mk(Some(later), 30);
        let blocked: Vec<String> = (0..1000)
            .map(|i| format!("10.{}.{}.1", i / 250, i % 250))
            .filter(|ip| run(&rs, ip).action == Some(Action::Block))
            .collect();
        assert!((200..400).contains(&blocked.len()), "{}", blocked.len());
        for ip in &blocked {
            assert_eq!(run(&rs, ip).action, Some(Action::Block));
            assert!(rollout_bucket("new-block", ip.parse().unwrap()) < 30);
        }
        // Stage over (or never staged): everyone.
        for rs in [mk(Some(1), 0), mk(None, 0)] {
            let o = run(&rs, "198.51.100.1");
            assert_eq!(o.action, Some(Action::Block));
            assert_eq!(o.findings[0].score, 5);
        }
    }
}
