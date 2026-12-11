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
//!   With `validate_requests` (default on) the operation's parameters and request body are checked
//!   too: required query and path parameters and their schemas (`api-invalid-param`), a required
//!   body (`api-missing-body`), a media type the operation does not take
//!   (`api-wrong-content-type`), and a JSON or form body against its schema (`api-invalid-body`,
//!   see [`validate`]); these share `invalid_request`.
//!
//! Findings are category `protocol` with these rule ids, so they are searchable, can be excepted
//! per path like any rule, and count towards the anomaly score of `score`.

pub mod discovery;
pub mod validate;

use crate::core::{Action, Category, DecodedBody, Finding, Location, ReqView};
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
    /// OpenAPI 3 (or Swagger 2) document, JSON or YAML.
    pub file: String,
    /// Prefix of every path (default: the path of the document's first `servers` URL).
    pub base_path: Option<String>,
    /// Only paths under these globs are checked (default: everything under `base_path`).
    pub paths: Vec<String>,
    /// Paths never checked (health checks, docs).
    pub exempt: Vec<String>,
    pub unknown_endpoint: Action,
    pub wrong_method: Action,
    /// Check parameters and request bodies against the operation's schemas.
    pub validate_requests: bool,
    /// Action for a request whose parameters or body break the schema.
    pub invalid_request: Action,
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
            validate_requests: true,
            invalid_request: Action::Log,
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
    /// Names of the `{params}` in the template, in the order of the regex captures.
    path_names: Vec<String>,
    /// Parameters and body per method (upper case).
    ops: BTreeMap<String, Op>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParamIn {
    Query,
    Path,
}

struct Param {
    name: String,
    loc: ParamIn,
    required: bool,
    schema: serde_json::Value,
    /// `style: form, explode: false` (or Swagger 2 `collectionFormat: csv`): `a,b,c`.
    csv: bool,
}

/// (media type, its schema) pairs of a request body.
type Media = Vec<(String, Option<serde_json::Value>)>;

#[derive(Default)]
struct Op {
    params: Vec<Param>,
    /// requestBody: required, and the media types it takes.
    body: Option<(bool, Media)>,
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
    doc: validate::Doc,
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

/// The regex of a path template (one capture per `{param}`) and the parameter names.
/// An OpenAPI document in JSON or YAML (within parsing budgets: no includes, bounded nesting,
/// aliases and size, so a hostile file cannot exhaust memory at load).
pub fn parse_document(text: &str) -> Result<serde_json::Value, String> {
    if text.trim_start().starts_with('{') {
        return serde_json::from_str(text).map_err(|e| format!("not valid JSON: {e}"));
    }
    let options = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_depth: 128,
            max_documents: 1,
            max_aliases: 10_000,
            max_nodes: 1_000_000,
            max_total_scalar_bytes: 64 << 20,
        },
    };
    serde_saphyr::from_str_with_options::<serde_json::Value>(text, options)
        .map_err(|e| format!("not valid JSON or YAML: {e}"))
}

fn template_regex(base: &str, t: &str) -> anyhow::Result<(Regex, Vec<String>)> {
    let mut re = String::from("^");
    re.push_str(&regex::escape(base));
    let mut names = Vec::new();
    let mut rest = t;
    while let Some(i) = rest.find('{') {
        re.push_str(&regex::escape(&rest[..i]));
        let j = rest[i..]
            .find('}')
            .map(|j| i + j)
            .ok_or_else(|| anyhow::anyhow!("unclosed {{ in {t}"))?;
        names.push(rest[i + 1..j].to_string());
        re.push_str("([^/]+)");
        rest = &rest[j + 1..];
    }
    re.push_str(&regex::escape(rest));
    re.push_str("/?$");
    Ok((Regex::new(&re)?, names))
}

/// Parameters (path and query) and request body of every operation of a path item.
fn operations(doc: &validate::Doc, item: &serde_json::Value) -> BTreeMap<String, Op> {
    let consumes = |op: &serde_json::Value| -> Vec<String> {
        op["consumes"]
            .as_array()
            .or_else(|| doc.root["consumes"].as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_else(|| vec!["application/json".to_string()])
    };
    let mut out = BTreeMap::new();
    let Some(m) = item.as_object() else {
        return out;
    };
    for (method, op) in m.iter().filter(|(k, _)| METHODS.contains(&k.as_str())) {
        let mut o = Op::default();
        // Operation parameters override path-item ones with the same name and location.
        let mut all: Vec<&serde_json::Value> = Vec::new();
        for list in [&item["parameters"], &op["parameters"]] {
            for p in list.as_array().into_iter().flatten() {
                let p = doc.resolve(p);
                let key = (p["name"].as_str(), p["in"].as_str());
                all.retain(|q| (q["name"].as_str(), q["in"].as_str()) != key);
                all.push(p);
            }
        }
        for p in all {
            let name = p["name"].as_str().unwrap_or("").to_string();
            match p["in"].as_str() {
                Some(loc @ ("query" | "path")) => {
                    // OpenAPI 3: `schema`; Swagger 2: type, format, enum ... on the parameter.
                    let schema = match p.get("schema") {
                        Some(s) => s.clone(),
                        None if p.get("type").is_some() => p.clone(),
                        None => continue,
                    };
                    o.params.push(Param {
                        name,
                        loc: if loc == "path" {
                            ParamIn::Path
                        } else {
                            ParamIn::Query
                        },
                        required: loc == "path" || p["required"].as_bool() == Some(true),
                        schema,
                        csv: p["explode"].as_bool() == Some(false)
                            || matches!(p["collectionFormat"].as_str(), Some("csv")),
                    });
                }
                // Swagger 2 body parameter.
                Some("body") => {
                    let schema = p.get("schema").cloned();
                    o.body = Some((
                        p["required"].as_bool() == Some(true),
                        consumes(op)
                            .into_iter()
                            .map(|c| (c, schema.clone()))
                            .collect(),
                    ));
                }
                _ => {}
            }
        }
        let rb = doc.resolve(&op["requestBody"]);
        if let Some(content) = rb["content"].as_object() {
            o.body = Some((
                rb["required"].as_bool() == Some(true),
                content
                    .iter()
                    .map(|(k, v)| (k.to_ascii_lowercase(), v.get("schema").cloned()))
                    .collect(),
            ));
        }
        out.insert(method.to_ascii_uppercase(), o);
    }
    out
}

/// `name=value` pairs of a query string or form body, decoded (`+` is a space).
fn pairs(s: &str) -> Vec<(String, String)> {
    let dec = |x: &str| crate::net::path::percent_decode(&x.replace('+', " ")).into_owned();
    s.split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) => (dec(k), dec(v)),
            None => (dec(kv), String::new()),
        })
        .collect()
}

/// The schema of a media type that `ct` (the request's Content-Type) selects: exact, then
/// `type/*`, then `*/*`. `None` = the operation does not take this media type.
fn media<'a>(
    list: &'a [(String, Option<serde_json::Value>)],
    ct: &str,
) -> Option<&'a (String, Option<serde_json::Value>)> {
    let ct = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let major = ct.split('/').next().unwrap_or("");
    list.iter()
        .find(|(k, _)| *k == ct)
        .or_else(|| {
            list.iter()
                .find(|(k, _)| k.strip_suffix("/*").is_some_and(|m| m == major))
        })
        .or_else(|| list.iter().find(|(k, _)| k == "*/*"))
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
            let doc =
                parse_document(&text).map_err(|e| anyhow::anyhow!("api.schema {}: {e}", s.file))?;
            let (routes, server) =
                openapi_routes(&doc).map_err(|e| anyhow::anyhow!("api.schema {}: {e}", s.file))?;
            let base = s
                .base_path
                .clone()
                .or(server)
                .unwrap_or_default()
                .trim_end_matches('/')
                .to_string();
            let vdoc = validate::Doc::new(doc);
            let mut compiled = Vec::new();
            for (t, methods) in routes {
                let (re, path_names) = template_regex(&base, &t)?;
                let ops = if s.validate_requests {
                    operations(&vdoc, &vdoc.root["paths"][&t])
                } else {
                    BTreeMap::new()
                };
                compiled.push(SchemaRoute {
                    re,
                    template: format!("{base}{t}"),
                    methods,
                    path_names,
                    ops,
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
                doc: vdoc,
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
    pub fn check(
        &self,
        req: &ReqView,
        body: &DecodedBody,
        path: &str,
    ) -> (Vec<Finding>, Option<Action>) {
        let mut f = Vec::new();
        let mut action: Option<Action> = None;
        let mut act = |a: Action| action = Some(action.map_or(a, |c| c.max(a)));
        let host = req.host();
        for g in &self.graphql {
            if !host_ok(&g.hosts, host) || !g.paths.iter().any(|r| r.is_match(path)) {
                continue;
            }
            let found = graphql_findings(req, body, &g.cfg);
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
                    } else if let Some(op) = r.ops.get(m) {
                        let bad = request_findings(s, r, op, req, body, path);
                        if !bad.is_empty() {
                            act(s.cfg.invalid_request);
                            f.extend(bad);
                        }
                    }
                }
            }
        }
        (f, action)
    }
}

/// Parameters and body of a request against its operation.
fn request_findings(
    s: &Schema,
    r: &SchemaRoute,
    op: &Op,
    req: &ReqView,
    dbody: &DecodedBody,
    path: &str,
) -> Vec<Finding> {
    use serde_json::Value;
    let mut out = Vec::new();
    let m = req.method.as_str();
    let what = |x: &str| format!("{m} {}: {x}", r.template);
    // Path parameters from the template captures.
    let caps: Vec<(String, String)> =
        r.re.captures(path)
            .map(|c| {
                r.path_names
                    .iter()
                    .zip(c.iter().skip(1))
                    .filter_map(|(n, v)| v.map(|v| (n.clone(), v.as_str().to_string())))
                    .collect()
            })
            .unwrap_or_default();
    let query = pairs(req.query);
    for p in &op.params {
        let raw: Vec<&str> = match p.loc {
            ParamIn::Path => caps
                .iter()
                .filter(|(n, _)| *n == p.name)
                .map(|(_, v)| v.as_str())
                .collect(),
            ParamIn::Query => query
                .iter()
                .filter(|(n, _)| *n == p.name || n.strip_suffix("[]") == Some(&p.name))
                .map(|(_, v)| v.as_str())
                .collect(),
        };
        let loc = if p.loc == ParamIn::Path {
            "path"
        } else {
            "query"
        };
        if raw.is_empty() {
            if p.required {
                out.push(finding(
                    "api-invalid-param",
                    &p.name,
                    what(&format!("missing required {loc} parameter {:?}", p.name)),
                    0,
                ));
            }
            continue;
        }
        let sch = s.doc.resolve(&p.schema);
        let value = if sch["type"] == "array" {
            let items = &sch["items"];
            let parts: Vec<&str> = if p.csv {
                raw.iter().flat_map(|v| v.split(',')).collect()
            } else {
                raw.clone()
            };
            Value::Array(
                parts
                    .iter()
                    .map(|v| validate::coerce(&s.doc, items, v))
                    .collect(),
            )
        } else {
            validate::coerce(&s.doc, &p.schema, raw[0])
        };
        if let Some(e) = s.doc.validate(&p.schema, &value).first() {
            out.push(finding(
                "api-invalid-param",
                &format!("{}={}", p.name, raw.join(",")),
                what(&format!(
                    "{loc} parameter {:?} {}",
                    p.name,
                    e.trim_start_matches("/: ")
                )),
                0,
            ));
        }
    }
    let Some((required, types)) = &op.body else {
        return out;
    };
    if dbody.bytes.is_empty() {
        if *required {
            out.push(finding(
                "api-missing-body",
                m,
                what("the request body is required"),
                0,
            ));
        }
        return out;
    }
    let ct = req
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let Some((mt, schema)) = media(types, ct) else {
        out.push(finding(
            "api-wrong-content-type",
            ct,
            what(&format!(
                "Content-Type {:?} is not accepted (schema: {})",
                ct,
                types
                    .iter()
                    .map(|t| t.0.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            0,
        ));
        return out;
    };
    let Some(schema) = schema else { return out };
    // Larger than the inspection limit, or compressed in a way that cannot be undone: the body
    // cannot be checked, which is itself worth knowing (padding past the limit to dodge it).
    if !dbody.complete() {
        out.push(finding(
            "api-unchecked-body",
            &format!("{} bytes", dbody.bytes.len()),
            what(if dbody.undecodable {
                "the body's Content-Encoding could not be undone, so it was not checked"
            } else {
                "the body is larger than the inspection limit, so it was not checked"
            }),
            0,
        ));
        return out;
    }
    let body = if mt.contains("json") || ct.to_ascii_lowercase().contains("json") {
        match dbody.json() {
            Some(v) => v.clone(),
            None => {
                let e = serde_json::from_slice::<Value>(&dbody.bytes)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                out.push(finding(
                    "api-invalid-body",
                    &String::from_utf8_lossy(&dbody.bytes[..dbody.bytes.len().min(80)]),
                    what(&format!("the body is not valid JSON ({e})")),
                    0,
                ));
                return out;
            }
        }
    } else if mt == "application/x-www-form-urlencoded" {
        // Form fields as an object, typed by the property schemas.
        let sch = s.doc.resolve(schema);
        let mut obj = serde_json::Map::new();
        for (k, v) in pairs(&String::from_utf8_lossy(&dbody.bytes)) {
            let ps = sch["properties"].get(&k).map(|x| s.doc.resolve(x));
            match ps {
                Some(ps) if ps["type"] == "array" => {
                    let item = validate::coerce(&s.doc, &ps["items"], &v);
                    if let Value::Array(a) = obj.entry(k).or_insert_with(|| Value::Array(vec![])) {
                        a.push(item);
                    }
                }
                Some(ps) => {
                    obj.insert(k, validate::coerce(&s.doc, ps, &v));
                }
                None => {
                    obj.insert(k, Value::String(v));
                }
            }
        }
        Value::Object(obj)
    } else {
        return out;
    };
    let errs = s.doc.validate(schema, &body);
    if !errs.is_empty() {
        out.push(finding(
            "api-invalid-body",
            &errs.join("; "),
            what(&format!("the body does not match the schema: {}", errs[0])),
            0,
        ));
    }
    out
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
fn documents(req: &ReqView, body: &DecodedBody) -> (Vec<String>, usize) {
    let mut docs = Vec::new();
    if let Some(q) = crate::bot::glob::query_param(req.query, "query") {
        docs.push(q);
    }
    let ct = req.content_type().to_ascii_lowercase();
    if ct.starts_with("application/graphql") {
        docs.push(String::from_utf8_lossy(&body.bytes).into_owned());
        return (docs, 1);
    }
    if let Some(v) = body.json() {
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

/// Depth reported for a document whose fragments spread each other in a cycle (or nest past
/// [`MAX_FRAGMENT_NESTING`]): no finite limit holds for it.
pub const UNBOUNDED: u32 = u32::MAX;
const MAX_FRAGMENT_NESTING: usize = 256;

/// One operation or fragment of a document.
#[derive(Default)]
struct GqlDef {
    /// Fragment name (None for an operation).
    fragment: Option<String>,
    depth: u32,
    aliases: u32,
    /// Fragment spreads: (name, selection depth where it is spread).
    spreads: Vec<(String, u32)>,
}

/// Shape of a GraphQL document: (max depth, aliases, introspection), with named fragments
/// expanded where they are spread: `{ a { ...F } } fragment F on T { b { c } }` is depth 3, and
/// aliases inside a fragment count once per spread. A fragment cycle is [`UNBOUNDED`].
pub fn measure(doc: &str) -> (u32, u32, bool) {
    let b = doc.as_bytes();
    let (mut depth, mut parens) = (0i32, 0i32);
    let mut introspection = false;
    let mut defs: Vec<GqlDef> = Vec::new();
    let mut pending_fragment: Option<String> = None;
    let mut expect_fragment_name = false;
    let mut i = 0;
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let skip_ws = |mut j: usize| {
        while j < b.len() && matches!(b[j], b' ' | b'\t' | b'\n' | b'\r' | b',') {
            j += 1;
        }
        j
    };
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
        if b[i..].starts_with(b"...") {
            // `...Name` spreads a fragment; `... on T` and `... @dir` are inline fragments.
            let j = skip_ws(i + 3);
            let mut k = j;
            while k < b.len() && ident(b[k]) {
                k += 1;
            }
            let name = &doc[j..k];
            if depth > 0 && !name.is_empty() && name != "on" {
                if let Some(d) = defs.last_mut() {
                    d.spreads.push((name.to_string(), depth.max(0) as u32));
                }
                i = k;
            } else {
                i += 3;
            }
            continue;
        }
        match c {
            b'{' => {
                if depth == 0 {
                    defs.push(GqlDef {
                        fragment: pending_fragment.take(),
                        ..Default::default()
                    });
                }
                depth += 1;
                if let Some(d) = defs.last_mut() {
                    d.depth = d.depth.max(depth.max(0) as u32);
                }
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
                if depth == 0 {
                    if expect_fragment_name {
                        pending_fragment = Some(word.to_string());
                        expect_fragment_name = false;
                    } else if word == "fragment" {
                        expect_fragment_name = true;
                    }
                    continue;
                }
                // `alias: field` in a selection set (not `arg: value` inside parentheses).
                let j = skip_ws(i);
                if parens == 0
                    && j < b.len()
                    && b[j] == b':'
                    && let Some(d) = defs.last_mut()
                {
                    d.aliases += 1;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    let frags: std::collections::HashMap<&str, usize> = defs
        .iter()
        .enumerate()
        .filter_map(|(n, d)| d.fragment.as_deref().map(|f| (f, n)))
        .collect();
    // (expanded depth, expanded aliases) per definition; None while being expanded (a cycle).
    let mut memo: Vec<Option<Option<(u32, u32)>>> = vec![None; defs.len()];
    fn expand(
        n: usize,
        defs: &[GqlDef],
        frags: &std::collections::HashMap<&str, usize>,
        memo: &mut Vec<Option<Option<(u32, u32)>>>,
        nesting: usize,
    ) -> (u32, u32) {
        match memo[n] {
            Some(Some(v)) => return v,
            // A cycle: reported once, as unbounded depth.
            Some(None) => return (UNBOUNDED, 0),
            None => {}
        }
        if nesting > MAX_FRAGMENT_NESTING {
            return (UNBOUNDED, 0);
        }
        memo[n] = Some(None);
        let d = &defs[n];
        let (mut depth, mut aliases) = (d.depth, d.aliases);
        // Saturating arithmetic keeps an unbounded part unbounded.
        for (name, at) in &d.spreads {
            // An unknown fragment: the server rejects the document; nothing to add.
            let Some(&f) = frags.get(name.as_str()) else {
                continue;
            };
            let (fd, fa) = expand(f, defs, frags, memo, nesting + 1);
            // The fragment's own selection set merges into the one it is spread in.
            depth = depth.max(at.saturating_add(fd.saturating_sub(1)));
            aliases = aliases.saturating_add(fa);
        }
        memo[n] = Some(Some((depth, aliases)));
        (depth, aliases)
    }
    let (mut max_depth, mut aliases) = (0u32, 0u32);
    for n in 0..defs.len() {
        if defs[n].fragment.is_none() {
            let (d, a) = expand(n, &defs, &frags, &mut memo, 0);
            max_depth = max_depth.max(d);
            aliases = aliases.saturating_add(a);
        }
    }
    (max_depth, aliases, introspection)
}

fn graphql_findings(req: &ReqView, body: &DecodedBody, cfg: &GraphqlConfig) -> Vec<Finding> {
    let (docs, batch) = documents(req, body);
    let mut f = Vec::new();
    let mut push = |id: &str, ev: String, msg: String| f.push(finding(id, &ev, msg, cfg.score));
    // A JSON body the limits cannot see (too large, compressed beyond repair, not JSON): it would
    // otherwise pass every limit unmeasured.
    let ct = req.content_type().to_ascii_lowercase();
    if !body.bytes.is_empty()
        && (ct.contains("json") || ct.starts_with("application/graphql"))
        && (!body.complete() || (ct.contains("json") && body.json().is_none()))
    {
        push(
            "graphql-unreadable",
            format!("{} bytes", body.bytes.len()),
            if body.complete() {
                "the GraphQL request body is not valid JSON".into()
            } else {
                "the GraphQL request body could not be read whole (too large or undecodable), so its limits were not checked".into()
            },
        );
    }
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
        if depth == UNBOUNDED {
            push(
                "graphql-depth",
                "fragment cycle".into(),
                "fragments spread each other in a cycle: unbounded nesting".into(),
            );
        } else if depth > cfg.max_depth {
            push(
                "graphql-depth",
                depth.to_string(),
                format!(
                    "nesting depth {depth} with fragments expanded (max_depth {})",
                    cfg.max_depth
                ),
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

    impl ApiSec {
        /// `check` with the body as sent (no Content-Encoding).
        fn check_plain(&self, req: &ReqView, path: &str) -> (Vec<Finding>, Option<Action>) {
            self.check(req, &DecodedBody::plain(req.body, req.body_truncated), path)
        }
    }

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
        // Named fragments are expanded where they are spread.
        let chain = "{ a { ...F1 } } fragment F1 on T { b { ...F2 } } fragment F2 on T { c { ...F3 } } \
                     fragment F3 on T { d { e } }";
        assert_eq!(
            measure(chain).0,
            5,
            "a b c d e nested through three fragments"
        );
        assert_eq!(
            measure("query Q { ...F } fragment F on Query { a { b } }").0,
            2
        );
        assert_eq!(
            measure("{ a { ... on T { b { c } } } }").0,
            4,
            "inline fragments nest literally"
        );
        assert_eq!(measure("{ a { ... @include(if: true) { b } } }").0, 3);
        // Aliases count once per spread (amplification).
        assert_eq!(
            measure("{ x { ...F } y { ...F } z { ...F } } fragment F on T { a1: f a2: f }").1,
            6
        );
        // Cycles and runaway chains are unbounded.
        assert_eq!(
            measure("{ ...A } fragment A on T { a { ...B } } fragment B on T { b { ...A } }").0,
            UNBOUNDED
        );
        assert_eq!(measure("{ ...A } fragment A on T { ...A }").0, UNBOUNDED);
        let mut long = String::from("{ ...F0 } ");
        for n in 0..400 {
            long.push_str(&format!("fragment F{n} on T {{ x {{ ...F{} }} }} ", n + 1));
        }
        assert_eq!(measure(&long).0, UNBOUNDED);
        // An unknown fragment adds nothing (the server rejects it).
        assert_eq!(measure("{ a { ...Missing } }").0, 2);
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
            let (f, a) = api.check_plain(
                &view(&m, &u, "", &h, body.as_bytes(), "/graphql"),
                "/graphql",
            );
            (f.into_iter().map(|x| x.rule_id).collect::<Vec<_>>(), a)
        };
        assert_eq!(ids(r#"{"query":"{ a { b } }"}"#), (vec![], None));
        // Depth hidden in named fragments (literal depth 2) and a fragment cycle.
        assert_eq!(
            ids(r#"{"query":"{ a { ...F } } fragment F on T { b { c { d } } }"}"#),
            (vec!["graphql-depth".to_string()], Some(Action::Block))
        );
        assert_eq!(
            ids(r#"{"query":"{ ...A } fragment A on T { a { ...B } } fragment B on T { ...A }"}"#)
                .0,
            vec!["graphql-depth"]
        );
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
        let (f, _) = api.check_plain(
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
        let (f, _) = api.check_plain(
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
            let (f, a) = api.check_plain(&view(&m, &u, "", &h, b"", p), p);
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
            api.check_plain(&view(&g, &u, "", &other, b"", "/v1/admin"), "/v1/admin")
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
        assert!(e.contains("paths"), "YAML without paths: {e}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn openapi_documents_in_yaml() {
        let yaml = r#"
openapi: 3.0.3
servers:
  - url: /api
components:
  schemas:
    Order:
      type: object
      required: [sku, qty]
      properties:
        sku: { type: string }
        qty: { type: integer, minimum: 1 }
paths:
  /orders:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/Order'
"#;
        let doc = parse_document(yaml).unwrap();
        assert_eq!(
            doc["paths"]["/orders"]["post"]["requestBody"]["required"],
            true
        );
        assert_eq!(
            doc["components"]["schemas"]["Order"]["properties"]["qty"]["minimum"],
            1
        );
        // JSON still works, and junk is refused with a reason.
        assert!(parse_document(r#"{"openapi":"3.0.0","paths":{}}"#).is_ok());
        assert!(parse_document("{ not json").unwrap_err().contains("JSON"));
        // An alias bomb ("billion laughs") is stopped by the budget, not expanded.
        let mut bomb = String::from("a: &a [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 1..12 {
            let p = (b'a' + i - 1) as char;
            let c = (b'a' + i) as char;
            bomb.push_str(&format!(
                "{c}: &{c} [*{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}]\n"
            ));
        }
        assert!(parse_document(&bomb).is_err(), "alias bomb accepted");
    }

    #[test]
    fn openapi_parameters_and_bodies_are_validated() {
        let dir = std::env::temp_dir().join(format!(
            "denali-oas-v-{}-{}",
            std::process::id(),
            crate::core::new_event_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("openapi.json");
        std::fs::write(&file, r##"{"openapi":"3.0.3","servers":[{"url":"/api"}],
          "components":{
            "schemas":{"Order":{"type":"object","required":["sku","qty"],"additionalProperties":false,
              "properties":{"sku":{"type":"string","maxLength":12},"qty":{"type":"integer","minimum":1},"gift":{"type":"boolean"}}}},
            "parameters":{"Limit":{"name":"limit","in":"query","schema":{"type":"integer","maximum":100}}},
            "requestBodies":{"Order":{"required":true,"content":{
              "application/json":{"schema":{"$ref":"#/components/schemas/Order"}},
              "application/x-www-form-urlencoded":{"schema":{"$ref":"#/components/schemas/Order"}}}}}},
          "paths":{
            "/orders":{"get":{"parameters":[{"$ref":"#/components/parameters/Limit"},
                {"name":"status","in":"query","required":true,"schema":{"type":"string","enum":["open","paid"]}},
                {"name":"ids","in":"query","explode":false,"schema":{"type":"array","items":{"type":"integer"}}}]},
              "post":{"requestBody":{"$ref":"#/components/requestBodies/Order"}}},
            "/orders/{id}":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer","format":"int64"}}],
              "get":{},"put":{"requestBody":{"content":{"application/json":{"schema":{"type":"object"}}}}}}}}"##).unwrap();
        let swagger = dir.join("swagger.json");
        std::fs::write(&swagger, r##"{"swagger":"2.0","basePath":"/v2","consumes":["application/json"],
          "definitions":{"Pet":{"type":"object","required":["name"],"properties":{"name":{"type":"string"}}}},
          "paths":{"/pets":{"post":{"parameters":[{"in":"body","name":"body","required":true,"schema":{"$ref":"#/definitions/Pet"}}]},
            "get":{"parameters":[{"in":"query","name":"page","type":"integer","minimum":1}]}}}}"##).unwrap();
        let api = ApiSec::compile(&ApiConfig {
            schemas: vec![
                SchemaConfig {
                    hosts: vec!["shop.example.com".into()],
                    file: file.to_string_lossy().into(),
                    invalid_request: Action::Block,
                    ..Default::default()
                },
                SchemaConfig {
                    hosts: vec!["pets.example.com".into()],
                    file: swagger.to_string_lossy().into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        })
        .unwrap();
        let run = |host: &str, m: &str, uri: &str, ct: &str, body: &str| {
            let mut h = http::HeaderMap::new();
            h.insert("host", host.parse().unwrap());
            if !ct.is_empty() {
                h.insert("content-type", ct.parse().unwrap());
            }
            let m = http::Method::from_bytes(m.as_bytes()).unwrap();
            let u: http::Uri = uri.parse().unwrap();
            let path = u.path().to_string();
            let (f, a) = api.check_plain(
                &view(&m, &u, u.query().unwrap_or(""), &h, body.as_bytes(), &path),
                &path,
            );
            (
                f.iter().map(|x| x.rule_id.clone()).collect::<Vec<_>>(),
                f.first().map(|x| x.message.clone()).unwrap_or_default(),
                a,
            )
        };
        let shop =
            |m: &str, uri: &str, ct: &str, body: &str| run("shop.example.com", m, uri, ct, body);
        let ok =
            |r: (Vec<String>, String, Option<Action>)| assert!(r.0.is_empty(), "{:?} {}", r.0, r.1);
        // Valid requests.
        ok(shop(
            "GET",
            "/api/orders?status=open&limit=10&ids=1,2,3",
            "",
            "",
        ));
        ok(shop(
            "POST",
            "/api/orders",
            "application/json; charset=utf-8",
            r#"{"sku":"A-1","qty":2}"#,
        ));
        ok(shop(
            "POST",
            "/api/orders",
            "application/x-www-form-urlencoded",
            "sku=A-1&qty=3&gift=true",
        ));
        ok(shop("GET", "/api/orders/42", "", ""));
        ok(shop("PUT", "/api/orders/42", "application/json", "{}"));
        // Parameters.
        let r = shop("GET", "/api/orders?limit=10", "", "");
        assert_eq!(r.0, ["api-invalid-param"]);
        assert!(
            r.1.contains("missing required query parameter \"status\""),
            "{}",
            r.1
        );
        assert_eq!(r.2, Some(Action::Block));
        let r = shop("GET", "/api/orders?status=gone", "", "");
        assert!(
            r.1.contains("\"gone\" is not one of the allowed values"),
            "{}",
            r.1
        );
        let r = shop("GET", "/api/orders?status=open&limit=500", "", "");
        assert!(
            r.1.contains("query parameter \"limit\" must be at most 100"),
            "{}",
            r.1
        );
        let r = shop("GET", "/api/orders?status=open&ids=1,x", "", "");
        assert!(r.1.contains("/1: expected integer, got string"), "{}", r.1);
        let r = shop("GET", "/api/orders/abc", "", "");
        assert!(
            r.1.contains("path parameter \"id\" expected integer"),
            "{}",
            r.1
        );
        // Bodies.
        let r = shop("POST", "/api/orders", "application/json", "");
        assert_eq!(r.0, ["api-missing-body"]);
        let r = shop("POST", "/api/orders", "text/plain", "hello");
        assert_eq!(r.0, ["api-wrong-content-type"]);
        let r = shop("POST", "/api/orders", "application/json", "{\"sku\":");
        assert!(r.1.contains("not valid JSON"), "{}", r.1);
        let r = shop(
            "POST",
            "/api/orders",
            "application/json",
            r#"{"sku":"A-1","qty":0,"role":"admin"}"#,
        );
        assert_eq!(r.0, ["api-invalid-body"]);
        assert!(r.1.contains("/qty: must be at least 1"), "{}", r.1);
        let r = shop(
            "POST",
            "/api/orders",
            "application/x-www-form-urlencoded",
            "sku=A-1&qty=two",
        );
        assert!(
            r.1.contains("/qty: expected integer, got string"),
            "{}",
            r.1
        );
        // Swagger 2: body parameter, top-level query parameter schema, default action log.
        let pets =
            |m: &str, uri: &str, ct: &str, body: &str| run("pets.example.com", m, uri, ct, body);
        ok(pets(
            "POST",
            "/v2/pets",
            "application/json",
            r#"{"name":"rex"}"#,
        ));
        let r = pets("POST", "/v2/pets", "application/json", r#"{"nick":"rex"}"#);
        assert_eq!(
            (r.0.clone(), r.2),
            (vec!["api-invalid-body".to_string()], Some(Action::Log))
        );
        let r = pets("GET", "/v2/pets?page=0", "", "");
        assert!(r.1.contains("must be at least 1"), "{}", r.1);
        // validate_requests = false: only endpoints and methods.
        let api2 = ApiSec::compile(&ApiConfig {
            schemas: vec![SchemaConfig {
                file: file.to_string_lossy().into(),
                validate_requests: false,
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
        let g = http::Method::GET;
        let u: http::Uri = "/api/orders".parse().unwrap();
        let h = http::HeaderMap::new();
        assert!(
            api2.check_plain(&view(&g, &u, "", &h, b"", "/api/orders"), "/api/orders")
                .0
                .is_empty()
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
