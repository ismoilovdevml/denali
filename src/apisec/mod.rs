//! API protection (`[api]`): GraphQL query limits and OpenAPI positive security.
//!
//! * `[[api.graphql]]`: on the configured paths, every GraphQL document (GET `?query=`, a JSON
//!   body `{"query": ...}` or a batch `[{...}, ...]`, or `application/graphql`) is measured: nesting
//!   depth, aliases, batch size, document size, and introspection (`__schema`, `__type`). Strings,
//!   block strings and comments are skipped, so a brace inside a string does not count.
//! * `[[api.schema]]`: an OpenAPI 3 document (JSON) for some hosts. A request to a path the
//!   document does not describe is `api-unknown-endpoint`; a described path with a method the
//!   document does not list is `api-wrong-method`. `OPTIONS` (CORS preflight) and `HEAD` on a `GET`
//!   path always pass. Each has its own action (default `log`: see what would break first).
//!
//! Findings are category `protocol` with these rule ids, so they are searchable, can be excepted
//! per path like any rule, and count towards the anomaly score of `score`.

pub mod discovery;

use crate::core::{Action, Category, Finding, Location, ReqView};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `[api]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ApiConfig {
    #[serde(rename = "graphql")]
    pub graphql: Vec<GraphqlConfig>,
    #[serde(rename = "schema")]
    pub schemas: Vec<SchemaConfig>,
    /// Build the API catalog (method + route template per host) from the traffic.
    pub discovery: bool,
    /// Endpoints tracked at most; further ones are counted as `(other)`.
    pub discovery_capacity: usize,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            graphql: Vec::new(),
            schemas: Vec::new(),
            discovery: true,
            discovery_capacity: 5000,
        }
    }
}

/// `[[api.graphql]]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct GraphqlConfig {
    /// Path globs of the GraphQL endpoint.
    pub paths: Vec<String>,
    /// Only on these hosts (exact or `*.example.com`); empty = every host.
    pub hosts: Vec<String>,
    pub max_depth: u32,
    pub max_aliases: u32,
    /// Operations in one batched request (a JSON array).
    pub max_batch: u32,
    /// Largest document, bytes.
    pub max_query_bytes: usize,
    /// Allow introspection (`__schema`, `__type`). Turn off in production.
    pub introspection: bool,
    /// What a violation does: "log", "challenge" or "block".
    pub action: Action,
    /// Anomaly score added per violation.
    pub score: u32,
}

impl Default for GraphqlConfig {
    fn default() -> Self {
        Self {
            paths: vec!["/graphql".into()],
            hosts: Vec::new(),
            max_depth: 10,
            max_aliases: 30,
            max_batch: 10,
            max_query_bytes: 16_384,
            introspection: true,
            action: Action::Block,
            score: 0,
        }
    }
}

/// `[[api.schema]]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SchemaConfig {
    /// Hosts the document describes (exact or `*.example.com`); empty = every host.
    pub hosts: Vec<String>,
    /// OpenAPI 3 document, JSON (convert YAML with `yq -o=json`).
    pub file: String,
    /// Prefix of every path (default: the path of the document's first `servers` URL).
    pub base_path: Option<String>,
    /// Only paths under these globs are checked (default: everything under `base_path`).
    pub paths: Vec<String>,
    /// Paths never checked (health checks, docs).
    pub exempt: Vec<String>,
    pub unknown_endpoint: Action,
    pub wrong_method: Action,
}

impl Default for SchemaConfig {
    fn default() -> Self {
        Self {
            hosts: Vec::new(),
            file: String::new(),
            base_path: None,
            paths: Vec::new(),
            exempt: Vec::new(),
            unknown_endpoint: Action::Log,
            wrong_method: Action::Log,
        }
    }
}

struct Graphql {
    paths: Vec<Regex>,
    hosts: Vec<String>,
    cfg: GraphqlConfig,
}

/// One operation of a schema: path template, its regex and methods.
pub struct SchemaRoute {
    pub template: String,
    re: Regex,
    pub methods: Vec<String>,
}

impl SchemaRoute {
    pub fn matches(&self, path: &str) -> bool {
        self.re.is_match(path)
    }
}

pub struct Schema {
    pub hosts: Vec<String>,
    pub base: String,
    pub file: String,
    scope: Vec<Regex>,
    exempt: Vec<Regex>,
    pub routes: Vec<SchemaRoute>,
    cfg: SchemaConfig,
}

/// Compiled `[api]`.
#[derive(Default)]
pub struct ApiSec {
    graphql: Vec<Graphql>,
    pub schemas: Vec<Schema>,
}

fn glob(g: &str) -> anyhow::Result<Regex> {
    let mut re = String::from("^");
    for c in g.chars() {
        match c {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    re.push('$');
    Ok(Regex::new(&re)?)
}

fn host_ok(hosts: &[String], host: &str) -> bool {
    hosts.is_empty()
        || hosts
            .iter()
            .any(|h| crate::audit::host_stats::host_matches(h, host))
}

const METHODS: &[&str] = &[
    "get", "put", "post", "delete", "patch", "head", "options", "trace",
];

/// Path templates with their methods, and the path of the first server URL.
pub type Routes = (Vec<(String, Vec<String>)>, Option<String>);

/// Routes of an OpenAPI 3 (or Swagger 2) JSON document, and the path of its first server URL.
pub fn openapi_routes(doc: &serde_json::Value) -> anyhow::Result<Routes> {
    let paths = doc["paths"]
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("no \"paths\" object (is it an OpenAPI document?)"))?;
    let mut out = Vec::new();
    for (p, ops) in paths {
        let methods: Vec<String> = ops
            .as_object()
            .map(|m| {
                m.keys()
                    .filter(|k| METHODS.contains(&k.as_str()))
                    .map(|k| k.to_ascii_uppercase())
                    .collect()
            })
            .unwrap_or_default();
        out.push((p.clone(), methods));
    }
    let server = doc["servers"][0]["url"].as_str().map(|u| {
        // "https://api.example.com/v1" -> "/v1"; "/v1" stays.
        let rest = u
            .split_once("://")
            .map_or(u, |(_, r)| r.split_once('/').map_or("", |(_, p)| p));
        let p = if u.contains("://") {
            format!("/{rest}")
        } else {
            u.to_string()
        };
        p.trim_end_matches('/').to_string()
    });
    // Swagger 2: basePath.
    let server = server.or_else(|| {
        doc["basePath"]
            .as_str()
            .map(|b| b.trim_end_matches('/').to_string())
    });
    Ok((out, server.filter(|s| !s.is_empty())))
}

fn template_regex(base: &str, t: &str) -> anyhow::Result<Regex> {
    let mut re = String::from("^");
    re.push_str(&regex::escape(base));
    let mut rest = t;
    while let Some(i) = rest.find('{') {
        re.push_str(&regex::escape(&rest[..i]));
        let j = rest[i..]
            .find('}')
            .map(|j| i + j)
            .ok_or_else(|| anyhow::anyhow!("unclosed {{ in {t}"))?;
        re.push_str("[^/]+");
        rest = &rest[j + 1..];
    }
    re.push_str(&regex::escape(rest));
    re.push_str("/?$");
    Ok(Regex::new(&re)?)
}

impl ApiSec {
    pub fn compile(cfg: &ApiConfig) -> anyhow::Result<Self> {
        let mut out = ApiSec::default();
        for g in &cfg.graphql {
            out.graphql.push(Graphql {
                paths: g
                    .paths
                    .iter()
                    .map(|p| glob(p))
                    .collect::<anyhow::Result<_>>()?,
                hosts: g.hosts.clone(),
                cfg: g.clone(),
            });
        }
        for s in &cfg.schemas {
            let text = std::fs::read_to_string(&s.file)
                .map_err(|e| anyhow::anyhow!("api.schema {}: {e}", s.file))?;
            let doc: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
                anyhow::anyhow!(
                    "api.schema {}: not JSON ({e}); convert YAML with `yq -o=json`",
                    s.file
                )
            })?;
            let (routes, server) =
                openapi_routes(&doc).map_err(|e| anyhow::anyhow!("api.schema {}: {e}", s.file))?;
            let base = s
                .base_path
                .clone()
                .or(server)
                .unwrap_or_default()
                .trim_end_matches('/')
                .to_string();
            let mut compiled = Vec::new();
            for (t, methods) in routes {
                compiled.push(SchemaRoute {
                    re: template_regex(&base, &t)?,
                    template: format!("{base}{t}"),
                    methods,
                });
            }
            let scope = if s.paths.is_empty() {
                vec![glob(&format!(
                    "{}*",
                    if base.is_empty() { "/" } else { &base }
                ))?]
            } else {
                s.paths
                    .iter()
                    .map(|p| glob(p))
                    .collect::<anyhow::Result<_>>()?
            };
            out.schemas.push(Schema {
                hosts: s.hosts.clone(),
                base,
                file: s.file.clone(),
                scope,
                exempt: s
                    .exempt
                    .iter()
                    .map(|p| glob(p))
                    .collect::<anyhow::Result<_>>()?,
                routes: compiled,
                cfg: s.clone(),
            });
        }
        Ok(out)
    }

    pub fn is_empty(&self) -> bool {
        self.graphql.is_empty() && self.schemas.is_empty()
    }

    /// The schema describing this host and path, if any (for discovery: shadow / documented).
    pub fn schema_for(&self, host: &str, path: &str) -> Option<&Schema> {
        self.schemas
            .iter()
            .find(|s| host_ok(&s.hosts, host) && s.scope.iter().any(|r| r.is_match(path)))
    }

    /// Findings and the strongest action of the API checks for a request. `path` is normalised.
    pub fn check(&self, req: &ReqView, path: &str) -> (Vec<Finding>, Option<Action>) {
        let mut f = Vec::new();
        let mut action: Option<Action> = None;
        let mut act = |a: Action| action = Some(action.map_or(a, |c| c.max(a)));
        let host = req.host();
        for g in &self.graphql {
            if !host_ok(&g.hosts, host) || !g.paths.iter().any(|r| r.is_match(path)) {
                continue;
            }
            let found = graphql_findings(req, &g.cfg);
            if !found.is_empty() {
                act(g.cfg.action);
                f.extend(found);
            }
        }
        if let Some(s) = self.schema_for(host, path)
            && !s.exempt.iter().any(|r| r.is_match(path))
        {
            let m = req.method.as_str();
            match s.routes.iter().find(|r| r.re.is_match(path)) {
                None => {
                    f.push(finding(
                        "api-unknown-endpoint",
                        path,
                        format!("{} {path} is not in the API schema {}", m, s.file),
                        0,
                    ));
                    act(s.cfg.unknown_endpoint);
                }
                Some(r) => {
                    let ok = m == "OPTIONS"
                        || r.methods.iter().any(|x| x == m)
                        || (m == "HEAD" && r.methods.iter().any(|x| x == "GET"));
                    if !ok {
                        f.push(finding(
                            "api-wrong-method",
                            m,
                            format!(
                                "{m} is not allowed on {} (schema: {})",
                                r.template,
                                r.methods.join(", ")
                            ),
                            0,
                        ));
                        act(s.cfg.wrong_method);
                    }
                }
            }
        }
        (f, action)
    }
}

fn finding(id: &str, evidence: &str, message: String, score: u32) -> Finding {
    Finding {
        rule_id: id.into(),
        category: Category::Protocol,
        score,
        location: Location::Path,
        evidence: crate::core::truncate(evidence, 160),
        message,
    }
}

/// GraphQL documents of a request: (documents, batch size).
fn documents(req: &ReqView) -> (Vec<String>, usize) {
    let mut docs = Vec::new();
    if let Some(q) = crate::bot::glob::query_param(req.query, "query") {
        docs.push(q);
    }
    let ct = req.content_type().to_ascii_lowercase();
    if ct.starts_with("application/graphql") {
        docs.push(String::from_utf8_lossy(req.body).into_owned());
        return (docs, 1);
    }
    if !req.body.is_empty()
        && let Ok(v) = serde_json::from_slice::<serde_json::Value>(req.body)
    {
        match v {
            serde_json::Value::Array(a) => {
                let n = a.len();
                docs.extend(
                    a.iter()
                        .filter_map(|x| x["query"].as_str().map(str::to_string)),
                );
                return (docs, n);
            }
            v => {
                if let Some(q) = v["query"].as_str() {
                    docs.push(q.to_string());
                }
            }
        }
    }
    let n = docs.len().max(1);
    (docs, n)
}

/// Shape of a GraphQL document: (max depth, aliases, introspection).
pub fn measure(doc: &str) -> (u32, u32, bool) {
    let b = doc.as_bytes();
    let (mut depth, mut max_depth, mut parens, mut aliases) = (0i32, 0i32, 0i32, 0u32);
    let mut introspection = false;
    let mut i = 0;
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    while i < b.len() {
        let c = b[i];
        if c == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'"' {
            if b[i..].starts_with(b"\"\"\"") {
                i += 3;
                while i + 2 < b.len() && !b[i..].starts_with(b"\"\"\"") {
                    i += 1;
                }
                i += 3;
            } else {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
            }
            continue;
        }
        match c {
            b'{' => {
                depth += 1;
                max_depth = max_depth.max(depth);
            }
            b'}' => depth -= 1,
            b'(' => parens += 1,
            b')' => parens -= 1,
            _ if ident(c) && (i == 0 || !ident(b[i - 1])) => {
                let s = i;
                while i < b.len() && ident(b[i]) {
                    i += 1;
                }
                let word = &doc[s..i];
                if word == "__schema" || word == "__type" {
                    introspection = true;
                }
                // `alias: field` in a selection set (not `arg: value` inside parentheses).
                let mut j = i;
                while j < b.len()
                    && (b[j] == b' '
                        || b[j] == b'\t'
                        || b[j] == b'\n'
                        || b[j] == b'\r'
                        || b[j] == b',')
                {
                    j += 1;
                }
                if parens == 0 && depth > 0 && j < b.len() && b[j] == b':' {
                    aliases += 1;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    (max_depth.max(0) as u32, aliases, introspection)
}

fn graphql_findings(req: &ReqView, cfg: &GraphqlConfig) -> Vec<Finding> {
    let (docs, batch) = documents(req);
    let mut f = Vec::new();
    let mut push = |id: &str, ev: String, msg: String| f.push(finding(id, &ev, msg, cfg.score));
    if batch as u32 > cfg.max_batch {
        push(
            "graphql-batch",
            batch.to_string(),
            format!(
                "{batch} operations in one request (max_batch {})",
                cfg.max_batch
            ),
        );
    }
    for d in &docs {
        if d.len() > cfg.max_query_bytes {
            push(
                "graphql-size",
                d.len().to_string(),
                format!(
                    "document of {} bytes (max_query_bytes {})",
                    d.len(),
                    cfg.max_query_bytes
                ),
            );
            continue;
        }
        let (depth, aliases, intro) = measure(d);
        if depth > cfg.max_depth {
            push(
                "graphql-depth",
                depth.to_string(),
                format!("nesting depth {depth} (max_depth {})", cfg.max_depth),
            );
        }
        if aliases > cfg.max_aliases {
            push(
                "graphql-aliases",
                aliases.to_string(),
                format!("{aliases} aliases (max_aliases {})", cfg.max_aliases),
            );
        }
        if intro && !cfg.introspection {
            push(
                "graphql-introspection",
                "__schema".into(),
                "introspection query while introspection is off".into(),
            );
        }
    }
    f
}

/// Methods per route template of a schema, for the console.
pub fn schema_json(s: &Schema) -> serde_json::Value {
    let routes: BTreeMap<&str, &Vec<String>> = s
        .routes
        .iter()
        .map(|r| (r.template.as_str(), &r.methods))
        .collect();
    serde_json::json!({ "file": s.file, "hosts": s.hosts, "base": s.base, "routes": routes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_graphql_documents() {
        assert_eq!(measure("{ a { b { c } } }").0, 3);
        assert_eq!(
            measure("query Q($id: ID!) { user(id: $id) { name } }").1,
            0,
            "arguments and variables are not aliases"
        );
        assert_eq!(
            measure("{ a1: user(id: 1) { name } a2: user(id: 2) { name } }").1,
            2
        );
        assert_eq!(
            measure(r#"{ a(s: "{{{{ x: y") { b } }"#).0,
            2,
            "braces in strings do not count"
        );
        assert_eq!(
            measure("{ a # { { {\n { b } }").0,
            2,
            "comments do not count"
        );
        assert!(measure("{ __schema { types { name } } }").2);
        assert!(!measure("{ __typename }").2);
        assert_eq!(measure("\"\"\" { { { \"\"\" { a }").0, 1, "block strings");
    }

    fn view<'a>(
        m: &'a http::Method,
        u: &'a http::Uri,
        q: &'a str,
        h: &'a http::HeaderMap,
        body: &'a [u8],
        path: &'a str,
    ) -> ReqView<'a> {
        ReqView {
            client_ip: "192.0.2.1".parse().unwrap(),
            method: m,
            uri: u,
            path,
            query: q,
            headers: h,
            body,
            body_truncated: false,
            tls: None,
        }
    }

    #[test]
    fn graphql_limits_and_batches() {
        let api = ApiSec::compile(&ApiConfig {
            graphql: vec![GraphqlConfig {
                max_depth: 3,
                max_aliases: 2,
                max_batch: 2,
                introspection: false,
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
        let m = http::Method::POST;
        let u: http::Uri = "/graphql".parse().unwrap();
        let mut h = http::HeaderMap::new();
        h.insert("content-type", "application/json".parse().unwrap());
        let ids = |body: &str| {
            let (f, a) = api.check(
                &view(&m, &u, "", &h, body.as_bytes(), "/graphql"),
                "/graphql",
            );
            (f.into_iter().map(|x| x.rule_id).collect::<Vec<_>>(), a)
        };
        assert_eq!(ids(r#"{"query":"{ a { b } }"}"#), (vec![], None));
        assert_eq!(
            ids(r#"{"query":"{ a { b { c { d } } } }"}"#),
            (vec!["graphql-depth".to_string()], Some(Action::Block))
        );
        assert_eq!(
            ids(r#"{"query":"{ x:a y:a z:a }"}"#).0,
            vec!["graphql-aliases"]
        );
        assert_eq!(
            ids(r#"{"query":"{ __schema { types { name } } }"}"#).0,
            vec!["graphql-introspection"]
        );
        assert_eq!(
            ids(r#"[{"query":"{a}"},{"query":"{a}"},{"query":"{a}"}]"#).0,
            vec!["graphql-batch"]
        );
        // GET with ?query=; other paths are not GraphQL.
        let g = http::Method::GET;
        let (f, _) = api.check(
            &view(
                &g,
                &u,
                "query=%7B__schema%7Btypes%7Bname%7D%7D%7D",
                &h,
                b"",
                "/graphql",
            ),
            "/graphql",
        );
        assert_eq!(f[0].rule_id, "graphql-introspection");
        let (f, _) = api.check(
            &view(
                &m,
                &u,
                "",
                &h,
                br#"{"query":"{ __schema { a } }"}"#,
                "/other",
            ),
            "/other",
        );
        assert!(f.is_empty());
    }

    #[test]
    fn openapi_unknown_endpoints_and_methods() {
        let dir = std::env::temp_dir().join(format!(
            "denali-oas-{}-{}",
            std::process::id(),
            crate::core::new_event_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("openapi.json");
        std::fs::write(&file, r#"{"openapi":"3.0.0","servers":[{"url":"https://api.example.com/v1"}],
          "paths":{"/users":{"get":{},"post":{}},"/users/{id}":{"get":{},"delete":{},"parameters":[]},"/health":{"get":{}}}}"#).unwrap();
        let api = ApiSec::compile(&ApiConfig {
            schemas: vec![SchemaConfig {
                hosts: vec!["api.example.com".into()],
                file: file.to_string_lossy().into(),
                wrong_method: Action::Block,
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(api.schemas[0].base, "/v1");
        let mut h = http::HeaderMap::new();
        h.insert("host", "api.example.com".parse().unwrap());
        let run = |m: &str, p: &str| {
            let m = http::Method::from_bytes(m.as_bytes()).unwrap();
            let u: http::Uri = p.parse().unwrap();
            let (f, a) = api.check(&view(&m, &u, "", &h, b"", p), p);
            (f.into_iter().map(|x| x.rule_id).collect::<Vec<_>>(), a)
        };
        assert_eq!(run("GET", "/v1/users"), (vec![], None));
        assert_eq!(run("GET", "/v1/users/42/"), (vec![], None));
        assert_eq!(
            run("HEAD", "/v1/users/42"),
            (vec![], None),
            "HEAD on a GET path"
        );
        assert_eq!(
            run("OPTIONS", "/v1/users"),
            (vec![], None),
            "CORS preflight"
        );
        assert_eq!(
            run("PUT", "/v1/users/42"),
            (vec!["api-wrong-method".to_string()], Some(Action::Block))
        );
        assert_eq!(
            run("GET", "/v1/admin/export"),
            (vec!["api-unknown-endpoint".to_string()], Some(Action::Log))
        );
        assert_eq!(
            run("GET", "/v1/users/42/orders"),
            (vec!["api-unknown-endpoint".to_string()], Some(Action::Log)),
            "{{id}} is one segment"
        );
        assert_eq!(
            run("GET", "/static/app.js"),
            (vec![], None),
            "outside the base path"
        );
        let mut other = http::HeaderMap::new();
        other.insert("host", "www.example.com".parse().unwrap());
        let g = http::Method::GET;
        let u: http::Uri = "/v1/admin".parse().unwrap();
        assert!(
            api.check(&view(&g, &u, "", &other, b"", "/v1/admin"), "/v1/admin")
                .0
                .is_empty(),
            "other host"
        );
        let bad = dir.join("bad.json");
        std::fs::write(&bad, "openapi: 3.0.0").unwrap();
        let e = ApiSec::compile(&ApiConfig {
            schemas: vec![SchemaConfig {
                file: bad.to_string_lossy().into(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .err()
        .unwrap()
        .to_string();
        assert!(e.contains("yq"), "{e}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
