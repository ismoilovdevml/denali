//! A JSON Schema validator for OpenAPI request bodies and parameters: the subset OpenAPI 3.0 / 3.1
//! and Swagger 2 documents use. `$ref`s are resolved inside the same document (`#/components/...`,
//! `#/definitions/...`). Unknown keywords and formats are ignored (a schema never fails because of
//! something this validator does not know), so the check errs on the side of letting requests by.

use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;

/// Errors kept per request (the first one goes into the finding).
const MAX_ERRORS: usize = 3;
/// Nesting of schemas followed (refs, combinators, properties).
const MAX_DEPTH: usize = 64;
/// Schema/value pairs checked per request.
const MAX_STEPS: usize = 200_000;

/// The document (for `$ref`) and the compiled `pattern`s of every schema in it.
pub struct Doc {
    pub root: Value,
    patterns: HashMap<String, Regex>,
}

impl Doc {
    pub fn new(root: Value) -> Self {
        let mut patterns = HashMap::new();
        collect_patterns(&root, &mut patterns, 0);
        Self { root, patterns }
    }

    /// Follow `$ref` chains (local refs only).
    pub fn resolve<'a>(&'a self, mut s: &'a Value) -> &'a Value {
        for _ in 0..16 {
            let Some(r) = s.get("$ref").and_then(Value::as_str) else {
                return s;
            };
            let Some(ptr) = r.strip_prefix('#') else {
                return &Value::Null;
            };
            match self.root.pointer(ptr) {
                Some(t) => s = t,
                None => return &Value::Null,
            }
        }
        s
    }

    /// Validate `v` against `schema`. Errors are `"<json pointer>: <problem>"`.
    pub fn validate(&self, schema: &Value, v: &Value) -> Vec<String> {
        let mut c = Ctx {
            doc: self,
            errors: Vec::new(),
            steps: 0,
        };
        c.check(schema, v, &mut String::new(), 0);
        c.errors
    }
}

fn collect_patterns(v: &Value, out: &mut HashMap<String, Regex>, depth: usize) {
    if depth > 200 || out.len() > 10_000 {
        return;
    }
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k == "pattern"
                    && let Some(p) = x.as_str()
                    && !out.contains_key(p)
                {
                    match regex::RegexBuilder::new(p).size_limit(1 << 20).build() {
                        Ok(r) => {
                            out.insert(p.to_string(), r);
                        }
                        Err(e) => {
                            tracing::warn!(pattern = p, error = %e, "api.schema: pattern ignored")
                        }
                    }
                }
                collect_patterns(x, out, depth + 1);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect_patterns(x, out, depth + 1)),
        _ => {}
    }
}

struct Ctx<'a> {
    doc: &'a Doc,
    errors: Vec<String>,
    steps: usize,
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn is_type(v: &Value, t: &str) -> bool {
    match t {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "string" => v.is_string(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        "number" => v.is_number(),
        "integer" => match v {
            Value::Number(n) => {
                n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.fract() == 0.0)
            }
            _ => false,
        },
        _ => true,
    }
}

fn pointer_push(p: &mut String, seg: &str) -> usize {
    let len = p.len();
    p.push('/');
    p.push_str(&seg.replace('~', "~0").replace('/', "~1"));
    len
}

fn short(v: &Value) -> String {
    crate::core::truncate(&v.to_string(), 40)
}

impl Ctx<'_> {
    fn err(&mut self, at: &str, msg: String) {
        if self.errors.len() < MAX_ERRORS {
            let at = if at.is_empty() { "/" } else { at };
            self.errors.push(format!("{at}: {msg}"));
        }
    }

    fn full(&self) -> bool {
        self.errors.len() >= MAX_ERRORS || self.steps > MAX_STEPS
    }

    /// Whether `v` matches `schema`, without recording errors (for anyOf / oneOf / not).
    fn matches(&mut self, schema: &Value, v: &Value, depth: usize) -> bool {
        let saved = std::mem::take(&mut self.errors);
        self.check(schema, v, &mut String::new(), depth);
        let ok = self.errors.is_empty();
        self.errors = saved;
        ok
    }

    fn check(&mut self, schema: &Value, v: &Value, at: &mut String, depth: usize) {
        self.steps += 1;
        if depth > MAX_DEPTH || self.full() {
            return;
        }
        let s = self.doc.resolve(schema);
        let Some(m) = s.as_object() else {
            // `true` / `{}` / unresolved ref: anything goes; `false`: nothing.
            if s == &Value::Bool(false) {
                self.err(at, "no value is allowed here".into());
            }
            return;
        };
        // Type (3.0 `nullable`, 3.1 type arrays).
        if v.is_null() && m.get("nullable").and_then(Value::as_bool) == Some(true) {
            return;
        }
        match m.get("type") {
            Some(Value::String(t)) if !is_type(v, t) => {
                self.err(at, format!("expected {t}, got {}", type_name(v)));
                return;
            }
            Some(Value::Array(ts))
                if !ts.iter().filter_map(Value::as_str).any(|t| is_type(v, t)) =>
            {
                let want: Vec<&str> = ts.iter().filter_map(Value::as_str).collect();
                self.err(
                    at,
                    format!("expected {}, got {}", want.join(" or "), type_name(v)),
                );
                return;
            }
            _ => {}
        }
        if let Some(e) = m.get("enum").and_then(Value::as_array)
            && !e.iter().any(|x| x == v)
        {
            self.err(at, format!("{} is not one of the allowed values", short(v)));
        }
        if let Some(c) = m.get("const")
            && c != v
        {
            self.err(at, format!("must be {}", short(c)));
        }
        match v {
            Value::String(s) => self.string(m, s, at),
            Value::Number(_) => self.number(m, v, at),
            Value::Array(a) => self.array(m, a, at, depth),
            Value::Object(o) => self.object(m, o, at, depth),
            _ => {}
        }
        // Combinators.
        if let Some(all) = m.get("allOf").and_then(Value::as_array) {
            for x in all {
                self.check(x, v, at, depth + 1);
            }
        }
        if let Some(any) = m.get("anyOf").and_then(Value::as_array)
            && !any.iter().any(|x| self.matches(x, v, depth + 1))
        {
            self.err(at, "matches none of the anyOf schemas".into());
        }
        if let Some(one) = m.get("oneOf").and_then(Value::as_array) {
            let n = one.iter().filter(|x| self.matches(x, v, depth + 1)).count();
            if n != 1 {
                self.err(
                    at,
                    format!("matches {n} of the oneOf schemas (needs exactly 1)"),
                );
            }
        }
        if let Some(not) = m.get("not")
            && self.matches(not, v, depth + 1)
        {
            self.err(at, "matches a schema it must not match".into());
        }
    }

    fn string(&mut self, m: &serde_json::Map<String, Value>, s: &str, at: &str) {
        let n = s.chars().count() as u64;
        if let Some(min) = m.get("minLength").and_then(Value::as_u64)
            && n < min
        {
            self.err(at, format!("shorter than {min} characters"));
        }
        if let Some(max) = m.get("maxLength").and_then(Value::as_u64)
            && n > max
        {
            self.err(at, format!("longer than {max} characters ({n})"));
        }
        if let Some(p) = m.get("pattern").and_then(Value::as_str)
            && let Some(r) = self.doc.patterns.get(p)
            && !r.is_match(s)
        {
            self.err(
                at,
                format!(
                    "does not match the pattern {}",
                    crate::core::truncate(p, 60)
                ),
            );
        }
        if let Some(f) = m.get("format").and_then(Value::as_str)
            && !format_ok(f, s)
        {
            self.err(at, format!("is not a valid {f}"));
        }
    }

    fn number(&mut self, m: &serde_json::Map<String, Value>, v: &Value, at: &str) {
        let Some(x) = v.as_f64() else { return };
        let get = |k: &str| m.get(k).and_then(Value::as_f64);
        // 3.0: exclusiveMinimum is a boolean on minimum; 3.1: a number.
        let excl = |k: &str| m.get(k).and_then(Value::as_bool).unwrap_or(false);
        if let Some(min) = get("minimum") {
            if excl("exclusiveMinimum") && x <= min {
                self.err(at, format!("must be greater than {min}"));
            } else if x < min {
                self.err(at, format!("must be at least {min}"));
            }
        }
        if let Some(min) = get("exclusiveMinimum")
            && x <= min
        {
            self.err(at, format!("must be greater than {min}"));
        }
        if let Some(max) = get("maximum") {
            if excl("exclusiveMaximum") && x >= max {
                self.err(at, format!("must be less than {max}"));
            } else if x > max {
                self.err(at, format!("must be at most {max}"));
            }
        }
        if let Some(max) = get("exclusiveMaximum")
            && x >= max
        {
            self.err(at, format!("must be less than {max}"));
        }
        if let Some(d) = get("multipleOf")
            && d > 0.0
            && ((x / d).round() * d - x).abs() > 1e-9 * x.abs().max(1.0)
        {
            self.err(at, format!("must be a multiple of {d}"));
        }
        match m.get("format").and_then(Value::as_str) {
            Some("int32") if !(f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&x) => {
                self.err(at, "out of the int32 range".into());
            }
            Some("int64") if v.as_i64().is_none() && v.as_u64().is_none() && x.fract() == 0.0 => {
                self.err(at, "out of the int64 range".into());
            }
            _ => {}
        }
    }

    fn array(
        &mut self,
        m: &serde_json::Map<String, Value>,
        a: &[Value],
        at: &mut String,
        depth: usize,
    ) {
        let n = a.len() as u64;
        if let Some(min) = m.get("minItems").and_then(Value::as_u64)
            && n < min
        {
            self.err(at, format!("fewer than {min} items"));
        }
        if let Some(max) = m.get("maxItems").and_then(Value::as_u64)
            && n > max
        {
            self.err(at, format!("more than {max} items ({n})"));
        }
        if m.get("uniqueItems").and_then(Value::as_bool) == Some(true) && a.len() <= 1000 {
            for (i, x) in a.iter().enumerate() {
                if a[..i].contains(x) {
                    self.err(at, format!("item {i} is a duplicate"));
                    break;
                }
            }
        }
        if let Some(items) = m.get("items").filter(|i| i.is_object() || i.is_boolean()) {
            for (i, x) in a.iter().enumerate() {
                if self.full() {
                    break;
                }
                let len = pointer_push(at, &i.to_string());
                self.check(items, x, at, depth + 1);
                at.truncate(len);
            }
        }
    }

    fn object(
        &mut self,
        m: &serde_json::Map<String, Value>,
        o: &serde_json::Map<String, Value>,
        at: &mut String,
        depth: usize,
    ) {
        let props = m.get("properties").and_then(Value::as_object);
        if let Some(req) = m.get("required").and_then(Value::as_array) {
            for k in req.iter().filter_map(Value::as_str) {
                if o.contains_key(k) {
                    continue;
                }
                // A readOnly property is sent by the server, never in a request.
                let read_only = props
                    .and_then(|p| p.get(k))
                    .map(|p| self.doc.resolve(p))
                    .and_then(|p| p.get("readOnly"))
                    .and_then(Value::as_bool)
                    == Some(true);
                if !read_only {
                    self.err(at, format!("missing required property {k:?}"));
                }
            }
        }
        let n = o.len() as u64;
        if let Some(min) = m.get("minProperties").and_then(Value::as_u64)
            && n < min
        {
            self.err(at, format!("fewer than {min} properties"));
        }
        if let Some(max) = m.get("maxProperties").and_then(Value::as_u64)
            && n > max
        {
            self.err(at, format!("more than {max} properties"));
        }
        let extra = m.get("additionalProperties");
        for (k, x) in o {
            if self.full() {
                break;
            }
            match props.and_then(|p| p.get(k)) {
                Some(ps) => {
                    let len = pointer_push(at, k);
                    self.check(ps, x, at, depth + 1);
                    at.truncate(len);
                }
                None => match extra {
                    Some(Value::Bool(false)) => {
                        let len = pointer_push(at, k);
                        self.err(
                            at,
                            "property is not allowed (additionalProperties: false)".into(),
                        );
                        at.truncate(len);
                    }
                    Some(e) if e.is_object() => {
                        let len = pointer_push(at, k);
                        self.check(e, x, at, depth + 1);
                        at.truncate(len);
                    }
                    _ => {}
                },
            }
        }
    }
}

/// Formats worth checking at the edge; unknown ones pass.
fn format_ok(f: &str, s: &str) -> bool {
    match f {
        "uuid" => {
            s.len() == 36
                && s.char_indices().all(|(i, c)| {
                    if [8, 13, 18, 23].contains(&i) {
                        c == '-'
                    } else {
                        c.is_ascii_hexdigit()
                    }
                })
        }
        "date" => date_ok(s),
        "date-time" => {
            let (d, t) = match s.split_once(['T', 't', ' ']) {
                Some(x) => x,
                None => return false,
            };
            date_ok(d)
                && t.len() >= 8
                && t.as_bytes()[2] == b':'
                && t.as_bytes()[5] == b':'
                && t[..2].parse::<u8>().is_ok_and(|h| h < 24)
                && t[3..5].parse::<u8>().is_ok_and(|m| m < 60)
                && t[6..8].parse::<u8>().is_ok_and(|x| x <= 60)
                && {
                    let z = &t[8..];
                    let z = z
                        .strip_prefix('.')
                        .map(|r| r.trim_start_matches(|c: char| c.is_ascii_digit()))
                        .unwrap_or(z);
                    z.eq_ignore_ascii_case("z")
                        || (z.len() == 6
                            && (z.starts_with('+') || z.starts_with('-'))
                            && z.as_bytes()[3] == b':')
                }
        }
        "email" => s.split_once('@').is_some_and(|(l, d)| {
            !l.is_empty()
                && d.contains('.')
                && !d.starts_with('.')
                && !s.contains(char::is_whitespace)
        }),
        "ipv4" => s.parse::<std::net::Ipv4Addr>().is_ok(),
        "ipv6" => s.parse::<std::net::Ipv6Addr>().is_ok(),
        "uri" => s.split_once(':').is_some_and(|(sch, _)| {
            !sch.is_empty()
                && sch
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        }),
        _ => true,
    }
}

fn date_ok(d: &str) -> bool {
    let b = d.as_bytes();
    d.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && d[..4].parse::<u16>().is_ok()
        && d[5..7].parse::<u8>().is_ok_and(|m| (1..=12).contains(&m))
        && d[8..10].parse::<u8>().is_ok_and(|x| (1..=31).contains(&x))
}

/// A parameter value (always text in a URL) as the JSON value its schema expects.
pub fn coerce(doc: &Doc, schema: &Value, raw: &str) -> Value {
    let s = doc.resolve(schema);
    let types: Vec<&str> = match s.get("type") {
        Some(Value::String(t)) => vec![t.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    for t in types {
        match t {
            "integer" => {
                if let Ok(i) = raw.parse::<i64>() {
                    return Value::from(i);
                }
            }
            "number" => {
                if let Ok(f) = raw.parse::<f64>()
                    && let Some(n) = serde_json::Number::from_f64(f)
                {
                    return Value::Number(n);
                }
            }
            "boolean" => match raw {
                "true" => return Value::Bool(true),
                "false" => return Value::Bool(false),
                _ => {}
            },
            "null" if raw.is_empty() => return Value::Null,
            _ => {}
        }
    }
    Value::String(raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc() -> Doc {
        Doc::new(json!({
            "components": { "schemas": {
                "Item": {
                    "type": "object",
                    "required": ["sku", "qty"],
                    "additionalProperties": false,
                    "properties": {
                        "sku": { "type": "string", "pattern": "^[A-Z]{3}-[0-9]{4}$" },
                        "qty": { "type": "integer", "minimum": 1, "maximum": 100 },
                        "note": { "type": "string", "maxLength": 10, "nullable": true },
                        "id": { "type": "string", "format": "uuid", "readOnly": true }
                    }
                },
                "Order": {
                    "type": "object",
                    "required": ["items", "id"],
                    "properties": {
                        "id": { "$ref": "#/components/schemas/Item/properties/id" },
                        "items": { "type": "array", "minItems": 1, "maxItems": 3, "items": { "$ref": "#/components/schemas/Item" } },
                        "pay": { "oneOf": [
                            { "type": "object", "required": ["card"], "properties": { "card": { "type": "string" } } },
                            { "type": "object", "required": ["iban"], "properties": { "iban": { "type": "string" } } }
                        ] },
                        "when": { "type": "string", "format": "date-time" },
                        "kind": { "enum": ["a", "b"] },
                        "ratio": { "type": "number", "exclusiveMinimum": 0 },
                        "tag": { "type": ["string", "null"] }
                    }
                }
            } }
        }))
    }

    fn errs(v: Value) -> Vec<String> {
        let d = doc();
        let s = json!({ "$ref": "#/components/schemas/Order" });
        d.validate(&s, &v)
    }

    #[test]
    fn valid_documents_pass() {
        assert!(
            errs(json!({ "items": [{ "sku": "ABC-1234", "qty": 2, "note": null }] })).is_empty()
        );
        assert!(
            errs(json!({
                "items": [{ "sku": "ABC-1234", "qty": 100 }],
                "pay": { "card": "4111" },
                "when": "2026-12-11T10:00:00.123+05:00",
                "kind": "b",
                "ratio": 0.5,
                "tag": null,
                "unknown_field_on_order": true
            }))
            .is_empty()
        );
    }

    #[test]
    fn violations_are_reported_with_a_pointer() {
        let one = |v: Value| errs(v).first().cloned().unwrap_or_default();
        assert_eq!(one(json!({})), "/: missing required property \"items\"");
        assert_eq!(one(json!({ "items": [] })), "/items: fewer than 1 items");
        assert_eq!(
            one(json!({ "items": "x" })),
            "/items: expected array, got string"
        );
        assert_eq!(
            one(json!({ "items": [{ "sku": "ABC-1234", "qty": "2" }] })),
            "/items/0/qty: expected integer, got string"
        );
        assert_eq!(
            one(json!({ "items": [{ "sku": "ABC-1234", "qty": 0 }] })),
            "/items/0/qty: must be at least 1"
        );
        assert!(
            one(json!({ "items": [{ "sku": "abc", "qty": 1 }] }))
                .starts_with("/items/0/sku: does not match the pattern")
        );
        assert_eq!(
            one(json!({ "items": [{ "sku": "ABC-1234", "qty": 1, "admin": true }] })),
            "/items/0/admin: property is not allowed (additionalProperties: false)"
        );
        assert_eq!(
            one(json!({ "items": [{ "sku": "ABC-1234", "qty": 1, "note": "far too long" }] })),
            "/items/0/note: longer than 10 characters (12)"
        );
        assert_eq!(
            one(
                json!({ "items": [{ "sku": "ABC-1234", "qty": 1 }], "pay": { "card": "1", "iban": "2" } })
            ),
            "/pay: matches 2 of the oneOf schemas (needs exactly 1)"
        );
        assert_eq!(
            one(json!({ "items": [{ "sku": "ABC-1234", "qty": 1 }], "when": "yesterday" })),
            "/when: is not a valid date-time"
        );
        assert_eq!(
            one(json!({ "items": [{ "sku": "ABC-1234", "qty": 1 }], "kind": "c" })),
            "/kind: \"c\" is not one of the allowed values"
        );
        assert_eq!(
            one(json!({ "items": [{ "sku": "ABC-1234", "qty": 1 }], "ratio": 0 })),
            "/ratio: must be greater than 0"
        );
        assert_eq!(
            one(json!({ "items": [{ "sku": "ABC-1234", "qty": 1 }], "tag": 5 })),
            "/tag: expected string or null, got integer"
        );
        // Errors are capped.
        let many = errs(json!({ "items": [{}, {}, {}] }));
        assert_eq!(many.len(), MAX_ERRORS);
    }

    #[test]
    fn hostile_schemas_and_values_are_bounded() {
        // A self-referencing schema and a deeply nested value end without overflowing.
        let d = Doc::new(
            json!({ "definitions": { "N": { "type": "object", "properties": { "n": { "$ref": "#/definitions/N" } } } } }),
        );
        let mut v = json!({});
        for _ in 0..500 {
            v = json!({ "n": v });
        }
        let _ = d.validate(&json!({ "$ref": "#/definitions/N" }), &v);
        // A ref loop.
        let d = Doc::new(
            json!({ "definitions": { "A": { "$ref": "#/definitions/B" }, "B": { "$ref": "#/definitions/A" } } }),
        );
        assert!(
            d.validate(&json!({ "$ref": "#/definitions/A" }), &json!(1))
                .is_empty()
        );
    }

    #[test]
    fn parameters_are_coerced() {
        let d = doc();
        assert_eq!(coerce(&d, &json!({ "type": "integer" }), "42"), json!(42));
        assert_eq!(coerce(&d, &json!({ "type": "integer" }), "4x"), json!("4x"));
        assert_eq!(
            coerce(&d, &json!({ "type": "boolean" }), "true"),
            json!(true)
        );
        assert_eq!(coerce(&d, &json!({ "type": "number" }), "1.5"), json!(1.5));
        assert!(format_ok("uuid", "123e4567-e89b-12d3-a456-426614174000"));
        assert!(!format_ok("uuid", "123e4567e89b12d3a456426614174000"));
        assert!(format_ok("date", "2026-02-28") && !format_ok("date", "2026-13-01"));
        assert!(format_ok("email", "a@b.co") && !format_ok("email", "a b@c.d"));
    }
}
