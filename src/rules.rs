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
//! ```
//! Every condition present in a rule must match (AND). Lists inside one condition are OR.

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
    /// Glob patterns on the decoded path; `*` matches any run of characters.
    pub paths: Vec<String>,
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

fn glob_to_regex(glob: &str) -> anyhow::Result<Regex> {
    let mut re = String::from("^");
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
    s.as_deref()
        .map(|p| Regex::new(p).map_err(|e| anyhow::anyhow!("rule {id}: {field}: {e}")))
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
                hosts: r.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
                paths: r
                    .paths
                    .iter()
                    .map(|g| glob_to_regex(g))
                    .collect::<anyhow::Result<_>>()?,
                path_regex: opt_re(&r.path_regex, &id, "path_regex")?,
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
            out.findings.push(Finding {
                rule_id: r.id.clone(),
                category: Category::Custom,
                score: r.score,
                location: Location::Path,
                evidence: truncate(decoded_path, 120),
                message: if r.description.is_empty() {
                    "custom rule matched".into()
                } else {
                    r.description.clone()
                },
            });
            if let Some(a) = r.action {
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
        if !self.hosts.is_empty() {
            let host = req
                .host()
                .split(':')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if !self.hosts.contains(&host) {
                return false;
            }
        }
        if !self.paths.is_empty() && !self.paths.iter().any(|p| p.is_match(path)) {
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
        };
        let wrong_asn = GeoInfo {
            country: Some("XX".into()),
            asn: Some(1),
            as_org: None,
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
}
