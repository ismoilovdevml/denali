//! Config keys that no struct reads: typos (`upstrem`), keys in the wrong section, removed
//! settings. Loading stays lenient (old files keep working); `check` reports them and `run`
//! logs them as warnings.

use crate::config::Config;
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownKey {
    /// Dotted path as written, e.g. `server.upstrem` or `rule.0.ida`.
    pub path: String,
    /// Top-level section (`server`, `rule`, ...); empty for a top-level key.
    pub section: String,
    pub key: String,
    pub suggestion: Option<String>,
}

impl UnknownKey {
    pub fn message(&self) -> String {
        let mut m = format!("unknown key `{}`: Denali ignores it", self.path);
        if let Some(s) = &self.suggestion {
            m.push_str(&format!(" (did you mean `{s}`?)"));
        }
        m
    }
}

fn segments(p: &serde_ignored::Path, out: &mut Vec<String>) {
    use serde_ignored::Path;
    match p {
        Path::Root => {}
        Path::Seq { parent, index } => {
            segments(parent, out);
            out.push(index.to_string());
        }
        Path::Map { parent, key } => {
            segments(parent, out);
            out.push(key.clone());
        }
        Path::Some { parent }
        | Path::NewtypeStruct { parent }
        | Path::NewtypeVariant { parent } => segments(parent, out),
    }
}

/// Unknown keys in a config text. A file that does not parse yields what was seen before the error.
pub fn unknown_keys(text: &str) -> Vec<UnknownKey> {
    let Ok(de) = toml::Deserializer::parse(text) else {
        return Vec::new();
    };
    let mut found: Vec<Vec<String>> = Vec::new();
    let parsed: Result<Config, _> = serde_ignored::deserialize(de, |p| {
        let mut s = Vec::new();
        segments(&p, &mut s);
        found.push(s);
    });
    // The schema: every field of the parsed config (defaults filled in) as JSON.
    let schema = serde_json::to_value(parsed.unwrap_or_default()).unwrap_or(Value::Null);
    found.sort();
    found.dedup();
    found
        .into_iter()
        .filter(|s| !s.is_empty())
        .map(|segs| {
            let key = segs.last().cloned().unwrap_or_default();
            let parent = &segs[..segs.len() - 1];
            let known = known_keys(&schema, parent);
            UnknownKey {
                path: segs.join("."),
                section: if segs.len() > 1 {
                    segs[0].clone()
                } else {
                    String::new()
                },
                suggestion: suggest(&key, known.iter().map(|s| s.as_str())),
                key,
            }
        })
        .collect()
}

/// Keys of the table at `path` in the serialized config.
fn known_keys(schema: &Value, path: &[String]) -> Vec<String> {
    let mut v = schema;
    for seg in path {
        v = match v {
            Value::Object(m) => match m.get(seg) {
                Some(x) => x,
                None => return Vec::new(),
            },
            Value::Array(a) => match seg
                .parse::<usize>()
                .ok()
                .and_then(|i| a.get(i))
                .or(a.first())
            {
                Some(x) => x,
                None => return Vec::new(),
            },
            _ => return Vec::new(),
        };
    }
    match v {
        Value::Object(m) => m.keys().cloned().collect(),
        _ => Vec::new(),
    }
}

/// Closest candidate by edit distance, if it is close enough to be the intended key.
pub fn suggest<'a>(key: &str, candidates: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let k = key.to_ascii_lowercase();
    let limit = (k.chars().count() / 3).max(2);
    candidates
        .into_iter()
        .filter(|c| *c != key)
        .map(|c| (levenshtein(&k, &c.to_ascii_lowercase()), c))
        .filter(|(d, _)| *d <= limit)
        .min_by_key(|(d, _)| *d)
        .map(|(_, c)| c.to_string())
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let sub = prev[j] + usize::from(ca != cb);
            cur[j + 1] = sub.min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// "unknown field `isuer`, expected one of `id`, `issuer`, ..." (serde's deny_unknown_fields
/// message) -> " (did you mean `issuer`?)".
pub fn suggestion_for_serde_error(msg: &str) -> Option<String> {
    let rest = msg.split("unknown field `").nth(1)?;
    let (field, rest) = rest.split_once('`')?;
    let expected = rest.split("expected").nth(1)?;
    let candidates: Vec<&str> = expected
        .split('`')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, s)| s)
        .collect();
    suggest(field, candidates)
}

/// `[auth.oidc]` / `[auth.ldap]` entries go through an untagged one-or-many helper, so a typo
/// inside them only says "did not match any variant". Re-parse each entry alone to get the real
/// error (with the field name and a suggestion).
pub fn explain_auth_error(text: &str) -> Option<String> {
    let table: toml::Table = toml::from_str(text).ok()?;
    let auth = table.get("auth")?.as_table()?;
    for kind in ["oidc", "ldap"] {
        let Some(v) = auth.get(kind) else { continue };
        let items: Vec<toml::Value> = match v {
            toml::Value::Array(a) => a.clone(),
            other => vec![other.clone()],
        };
        for (i, item) in items.into_iter().enumerate() {
            let err = match kind {
                "oidc" => item
                    .try_into::<crate::auth::config::OidcConfig>()
                    .err()
                    .map(|e| e.to_string()),
                _ => item
                    .try_into::<crate::auth::config::LdapConfig>()
                    .err()
                    .map(|e| e.to_string()),
            };
            if let Some(e) = err {
                let e = e.trim().to_string();
                let hint = suggestion_for_serde_error(&e)
                    .map(|s| format!(" (did you mean `{s}`?)"))
                    .unwrap_or_default();
                return Some(format!("auth.{kind} entry {}: {e}{hint}", i + 1));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distance() {
        assert_eq!(levenshtein("upstrem", "upstream"), 1);
        assert_eq!(levenshtein("", "abc"), 3);
        assert_eq!(levenshtein("kitten", "sitting"), 3);
    }

    #[test]
    fn typo_with_suggestion() {
        let k = unknown_keys(
            "[server]\nupstream = \"http://a:1\"\nupstrem = \"x\"\n[waf]\nblock_treshold = 7\n[[rule]]\nid = \"r\"\nscore = 5\npths = [\"/x\"]\n[nonsense]\nx = 1\n",
        );
        let paths: Vec<&str> = k.iter().map(|k| k.path.as_str()).collect();
        // Sorted by path.
        assert_eq!(
            paths,
            vec![
                "nonsense",
                "rule.0.pths",
                "server.upstrem",
                "waf.block_treshold"
            ]
        );
        assert_eq!(k[0].suggestion, None);
        assert_eq!(k[0].section, "");
        assert_eq!(k[1].suggestion.as_deref(), Some("paths"));
        assert_eq!(k[2].suggestion.as_deref(), Some("upstream"));
        assert_eq!(k[2].section, "server");
        assert_eq!(k[3].suggestion.as_deref(), Some("block_threshold"));
        assert!(k[2].message().contains("did you mean `upstream`"));
    }

    #[test]
    fn clean_config_has_none() {
        let text =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/denali.example.toml"))
                .unwrap();
        assert_eq!(unknown_keys(&text), vec![]);
    }

    #[test]
    fn auth_typo_is_explained() {
        let text = "[server]\nupstream = \"http://a:1\"\n[auth]\npublic_url = \"https://w.example.com\"\n[[auth.oidc]]\nid = \"kc\"\nisuer = \"https://idp.example.com\"\nclient_id = \"c\"\n";
        let e = explain_auth_error(text).unwrap();
        assert!(e.contains("auth.oidc entry 1"), "{e}");
        assert!(e.contains("isuer"), "{e}");
        assert!(e.contains("did you mean `issuer`"), "{e}");
    }
}
