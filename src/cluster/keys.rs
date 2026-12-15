//! Mapping between the console overrides / ban table and replicated keys.
//!
//! | key              | value                                                        |
//! |------------------|--------------------------------------------------------------|
//! | `ban/<ip>`       | `{created_ms, until_ms, reason, persist}`; persist = console ban |
//! | `ov/<field>`     | a top-level `Overrides` field (e.g. `mode`)                  |
//! | `bot/<field>`    | a `BotOverrides` field (e.g. `challenge_all` = under attack) |
//! | `ai/<name>`      | per-crawler AI policy (`BotOverrides::ai_crawlers`)          |
//! | `rule/<id>`      | `{pos, rule}`: a console rule; `pos` orders rules            |
//! | `hostmode/<host>`| per-host mode (`Overrides::host_modes`)                      |
//! | `excl/<id>`      | a console detection exception (`Overrides::exclusions`)      |
//! | `ato/<ep>/<kind>/<value>` | `{until_ms, count}`: a login-attack block (`crate::ato`) |
//!
//! Fields are discovered through serde, so fields added to `Overrides` / `BotOverrides` later are
//! replicated without changes here. `null` is a delete (tombstone).

use super::hlc::Hlc;
use super::store::{Change, Store};
use crate::admin::overrides::{Overrides, SavedBan};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const BAN: &str = "ban/";
pub const OV: &str = "ov/";
pub const BOT: &str = "bot/";
pub const AI: &str = "ai/";
pub const RULE: &str = "rule/";
pub const HOSTMODE: &str = "hostmode/";
pub const EXCL: &str = "excl/";
/// `tok/<id>`: an API token record without the per-node usage fields (`crate::auth::tokens`).
pub const TOK: &str = "tok/";
/// `usr/<name>`: a local console user (`crate::auth::local`), password hash included.
pub const USR: &str = "usr/";
/// `ato/<endpoint>/<kind>/<value>`: a login-attack block (account, IP or JA4) on an endpoint.
pub const ATO: &str = "ato/";

pub fn ato_key(endpoint: &str, kind: &str, value: &str) -> String {
    format!("{ATO}{endpoint}/{kind}/{value}")
}

/// (endpoint, kind, value) of an `ato/` key.
pub fn parse_ato_key(key: &str) -> Option<(&str, &str, &str)> {
    let mut it = key.strip_prefix(ATO)?.splitn(3, '/');
    let (ep, kind, value) = (it.next()?, it.next()?, it.next()?);
    (!ep.is_empty() && matches!(kind, "account" | "ip" | "ja4") && !value.is_empty())
        .then_some((ep, kind, value))
}

/// (until_ms, count) of an `ato/` value; None for a lift (tombstone).
pub fn parse_ato_value(v: &Value) -> Option<(u64, u32)> {
    Some((
        v.get("until_ms")?.as_u64()?,
        v.get("count").and_then(Value::as_u64).unwrap_or(0) as u32,
    ))
}

const OV_SKIP: &[&str] = &[
    "version",
    "updated_ms",
    "bot",
    "rules",
    "bans",
    "host_modes",
    "exclusions",
];

/// Top-level map fields of `Overrides` replicated one entry per key: (field, key prefix).
const MAPS: &[(&str, &str)] = &[("host_modes", HOSTMODE), ("exclusions", EXCL)];
const MAX_KEY: usize = 256;

pub fn ban_key(ip: IpAddr) -> String {
    format!("{BAN}{ip}")
}

pub fn ban_value(created_ms: u64, until_ms: u64, reason: &str, persist: bool) -> Value {
    json!({ "created_ms": created_ms, "until_ms": until_ms, "reason": reason, "persist": persist })
}

/// A live ban from a store entry (None for tombstones and malformed values).
pub fn parse_ban(key: &str, value: &Value) -> Option<(SavedBan, bool)> {
    let ip: IpAddr = key.strip_prefix(BAN)?.parse().ok()?;
    let o = value.as_object()?;
    Some((
        SavedBan {
            ip,
            created_ms: o.get("created_ms")?.as_u64()?,
            until_ms: o.get("until_ms")?.as_u64()?,
            reason: o.get("reason")?.as_str()?.to_string(),
        },
        o.get("persist").and_then(Value::as_bool).unwrap_or(false),
    ))
}

/// Keys that mirror the console overrides file (a console ban is one; an automatic ban is not).
pub fn in_override_space(key: &str, value: &Value) -> bool {
    if key.starts_with(BAN) {
        return value.get("persist").and_then(Value::as_bool) == Some(true);
    }
    [OV, BOT, AI, RULE, HOSTMODE, EXCL]
        .iter()
        .any(|p| key.starts_with(p))
}

/// The part of a value compared when diffing (a rule's position is bookkeeping, not content).
fn content<'a>(key: &str, value: &'a Value) -> &'a Value {
    if key.starts_with(RULE) {
        value.get("rule").unwrap_or(&Value::Null)
    } else {
        value
    }
}

/// What the store should hold for these overrides: key -> content, deleted keys absent.
pub fn desired(ov: &Overrides) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    let j = serde_json::to_value(ov).unwrap_or(Value::Null);
    if let Some(o) = j.as_object() {
        for (f, v) in o {
            if !OV_SKIP.contains(&f.as_str()) && !v.is_null() {
                out.insert(format!("{OV}{f}"), v.clone());
            }
        }
        if let Some(b) = o.get("bot").and_then(Value::as_object) {
            for (f, v) in b {
                if f == "ai_crawlers" {
                    for (name, a) in v.as_object().into_iter().flatten() {
                        out.insert(format!("{AI}{name}"), a.clone());
                    }
                } else if !v.is_null() {
                    out.insert(format!("{BOT}{f}"), v.clone());
                }
            }
        }
        for (field, prefix) in MAPS {
            for (k, v) in o
                .get(*field)
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                out.insert(format!("{prefix}{k}"), v.clone());
            }
        }
    }
    for r in &ov.rules {
        out.insert(
            format!("{RULE}{}", r.id),
            serde_json::to_value(r).unwrap_or(Value::Null),
        );
    }
    for b in &ov.bans {
        out.insert(
            ban_key(b.ip),
            ban_value(b.created_ms, b.until_ms, &b.reason, true),
        );
    }
    out
}

/// Changes that make the store match `ov` (used once at start-up to fold the local file in).
/// `stamp` issues the clock value per change.
pub fn diff(ov: &Overrides, store: &Store, mut stamp: impl FnMut() -> Hlc) -> Vec<Change> {
    let want = desired(ov);
    let mut out = Vec::new();
    for (k, c) in &want {
        let cur = store.get(k);
        if cur.map(|e| content(k, &e.value)) == Some(c) {
            continue;
        }
        let hlc = stamp();
        let value = if k.starts_with(RULE) {
            // Keep the position of a rule that already exists so editing it does not move it.
            let pos = cur
                .filter(|e| !e.value.is_null())
                .and_then(|e| e.value.get("pos").cloned())
                .unwrap_or_else(|| serde_json::to_value(&hlc).unwrap_or(Value::Null));
            json!({ "pos": pos, "rule": c })
        } else {
            c.clone()
        };
        out.push(Change {
            key: k.clone(),
            value,
            hlc,
        });
    }
    for (k, e) in store.iter() {
        if !e.value.is_null() && in_override_space(k, &e.value) && !want.contains_key(k) {
            out.push(Change {
                key: k.clone(),
                value: Value::Null,
                hlc: stamp(),
            });
        }
    }
    out
}

/// Changes for a local edit of the overrides from `prev` to `next`: only keys the edit changed,
/// and only when the store does not already hold the new content (a remote change being applied
/// through `AppState::update_overrides` is therefore not sent back out). Keys the edit did not
/// touch are left alone even if the store is ahead of `prev`, so a remote change that is merged
/// but not yet applied locally is never reverted.
pub fn diff_edit(
    prev: &Overrides,
    next: &Overrides,
    store: &Store,
    mut stamp: impl FnMut() -> Hlc,
) -> Vec<Change> {
    let a = desired(prev);
    let b = desired(next);
    let keys: std::collections::BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    let mut out = Vec::new();
    for k in keys {
        let want = b.get(k);
        if a.get(k) == want {
            continue;
        }
        let cur = store.get(k).filter(|e| !e.value.is_null());
        if cur.map(|e| content(k, &e.value)) == want {
            continue;
        }
        let hlc = stamp();
        let value = match want {
            None => Value::Null,
            Some(c) if k.starts_with(RULE) => {
                let pos = cur
                    .and_then(|e| e.value.get("pos").cloned())
                    .unwrap_or_else(|| serde_json::to_value(&hlc).unwrap_or(Value::Null));
                json!({ "pos": pos, "rule": c })
            }
            Some(c) => c.clone(),
        };
        out.push(Change {
            key: k.clone(),
            value,
            hlc,
        });
    }
    out
}

/// Rewrite `ov` from the store: replicated keys win, fields the store never saw are kept.
pub fn rebuild(store: &Store, ov: &mut Overrides, now_ms: u64) -> anyhow::Result<()> {
    let mut j = serde_json::to_value(&*ov)?;
    let top = j
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("overrides are not an object"))?;
    let mut bot = top
        .get("bot")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut ai = Map::new();
    let mut rules: Vec<(Hlc, String, Value)> = Vec::new();
    let mut bans: Vec<SavedBan> = Vec::new();
    let mut maps: Vec<(Map<String, Value>, bool)> = vec![(Map::new(), false); MAPS.len()];
    for (k, e) in store.iter() {
        let live = !e.value.is_null();
        if let Some((i, name)) = MAPS
            .iter()
            .enumerate()
            .find_map(|(i, (_, p))| k.strip_prefix(p).map(|n| (i, n)))
        {
            maps[i].1 = true;
            if live {
                maps[i].0.insert(name.to_string(), e.value.clone());
            }
        } else if let Some(f) = k.strip_prefix(OV) {
            if OV_SKIP.contains(&f) {
                continue;
            }
            if live {
                top.insert(f.to_string(), e.value.clone());
            } else {
                top.remove(f);
            }
        } else if let Some(f) = k.strip_prefix(BOT) {
            if f == "ai_crawlers" {
                continue;
            }
            if live {
                bot.insert(f.to_string(), e.value.clone());
            } else {
                bot.remove(f);
            }
        } else if let Some(name) = k.strip_prefix(AI) {
            if live {
                ai.insert(name.to_string(), e.value.clone());
            }
        } else if let Some(id) = k.strip_prefix(RULE) {
            if live {
                let pos = e
                    .value
                    .get("pos")
                    .and_then(|p| serde_json::from_value::<Hlc>(p.clone()).ok())
                    .unwrap_or_else(|| Hlc::new(0, 0, ""));
                rules.push((pos, id.to_string(), e.value["rule"].clone()));
            }
        } else if live
            && let Some((b, true)) = parse_ban(k, &e.value)
            && (b.until_ms == 0 || b.until_ms > now_ms)
        {
            bans.push(b);
        }
    }
    // A store that has never seen an AI key keeps the local map (first start of a new node).
    let ai_seen = store.iter().any(|(k, _)| k.starts_with(AI));
    if ai_seen {
        bot.insert("ai_crawlers".into(), Value::Object(ai));
    }
    top.insert("bot".into(), Value::Object(bot));
    // Like the AI map: a store that has never seen one of these keys keeps the local map.
    for ((field, _), (m, seen)) in MAPS.iter().zip(maps) {
        if seen {
            top.insert(field.to_string(), Value::Object(m));
        }
    }
    rules.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    let rules_seen = store.iter().any(|(k, _)| k.starts_with(RULE));
    if rules_seen {
        top.insert(
            "rules".into(),
            Value::Array(rules.into_iter().map(|r| r.2).collect()),
        );
    }
    bans.sort_by_key(|b| b.ip);
    let bans_seen = store
        .iter()
        .any(|(k, e)| k.starts_with(BAN) && (e.value.is_null() || in_override_space(k, &e.value)));
    if bans_seen {
        top.insert("bans".into(), serde_json::to_value(&bans)?);
    }
    let next: Overrides = serde_json::from_value(j)?;
    *ov = next;
    Ok(())
}

/// Shape checks on a change received from a peer.
pub fn validate(c: &Change) -> Result<(), String> {
    if c.key.is_empty() || c.key.len() > MAX_KEY {
        return Err(format!("key length {} out of range", c.key.len()));
    }
    if c.key.starts_with(BAN) {
        if c.key[BAN.len()..].parse::<IpAddr>().is_err() {
            return Err(format!("{}: not an IP address", c.key));
        }
        if !c.value.is_null() && parse_ban(&c.key, &c.value).is_none() {
            return Err(format!("{}: malformed ban", c.key));
        }
        return Ok(());
    }
    if let Some(id) = c.key.strip_prefix(RULE) {
        if c.value.is_null() {
            return Ok(());
        }
        let r: crate::rules::RuleConfig = serde_json::from_value(c.value["rule"].clone())
            .map_err(|e| format!("{}: {e}", c.key))?;
        if r.id != id {
            return Err(format!(
                "{}: rule id {} does not match the key",
                c.key, r.id
            ));
        }
        return Ok(());
    }
    if let Some(h) = c.key.strip_prefix(HOSTMODE) {
        crate::config::normalize_host_glob(h).map_err(|e| format!("{}: {e}", c.key))?;
        if !c.value.is_null() {
            serde_json::from_value::<crate::core::Mode>(c.value.clone())
                .map_err(|e| format!("{}: {e}", c.key))?;
        }
        return Ok(());
    }
    if c.key.strip_prefix(EXCL).is_some_and(|id| !id.is_empty()) {
        if !c.value.is_null() {
            serde_json::from_value::<crate::detect::Exclusion>(c.value.clone())
                .map_err(|e| format!("{}: {e}", c.key))?;
        }
        return Ok(());
    }
    if [OV, BOT, AI].iter().any(|p| c.key.starts_with(p)) {
        return Ok(());
    }
    if let Some(id) = c.key.strip_prefix(TOK) {
        return crate::auth::tokens::validate_replicated(id, &c.value);
    }
    if let Some(name) = c.key.strip_prefix(USR) {
        return crate::auth::local::validate_replicated(name, &c.value);
    }
    if c.key.starts_with(ATO) {
        if parse_ato_key(&c.key).is_none() {
            return Err(format!("{}: malformed login-attack key", c.key));
        }
        if !c.value.is_null() && parse_ato_value(&c.value).is_none() {
            return Err(format!("{}: malformed login-attack block", c.key));
        }
        return Ok(());
    }
    Err(format!("{}: unknown key space", c.key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::overrides::BotOverrides;
    use crate::core::{Action, Mode};
    use crate::rules::RuleConfig;

    fn stamper(node: &str) -> impl FnMut() -> Hlc + '_ {
        let mut n = 0;
        move || {
            n += 1;
            Hlc::new(1000 + n, 0, node)
        }
    }

    fn sample() -> Overrides {
        Overrides {
            mode: Some(Mode::Monitor),
            bot: BotOverrides {
                challenge_all: Some(true),
                ai_crawlers: [("GPTBot".to_string(), Action::Block)].into(),
                ..Default::default()
            },
            rules: vec![RuleConfig {
                id: "r1".into(),
                action: Some(Action::Block),
                countries: vec!["XX".into()],
                ..Default::default()
            }],
            bans: vec![SavedBan {
                ip: "192.0.2.7".parse().unwrap(),
                created_ms: 1,
                until_ms: 0,
                reason: "manual".into(),
            }],
            host_modes: [("app.example.com".to_string(), Mode::Block)].into(),
            exclusions: [(
                "ex-1".to_string(),
                crate::detect::Exclusion {
                    paths: vec!["/api/x".into()],
                    rules: vec!["sqli-001".into()],
                    hosts: vec!["app.example.com".into()],
                    ..Default::default()
                },
            )]
            .into(),
            ..Default::default()
        }
    }

    #[test]
    fn diff_then_rebuild_round_trips_and_is_idempotent() {
        let ov = sample();
        let mut store = Store::default();
        for c in diff(&ov, &store, stamper("a")) {
            assert!(validate(&c).is_ok(), "{c:?}");
            store.merge(c);
        }
        assert!(store.get("ov/mode").is_some());
        assert!(store.get("bot/challenge_all").is_some());
        assert!(store.get("ai/GPTBot").is_some());
        assert!(store.get("rule/r1").is_some());
        assert!(store.get("ban/192.0.2.7").is_some());
        assert_eq!(
            store.get("hostmode/app.example.com").unwrap().value,
            "block"
        );
        assert!(store.get("excl/ex-1").is_some());
        assert!(store.get("ov/host_modes").is_none() && store.get("ov/exclusions").is_none());
        assert!(diff(&ov, &store, stamper("a")).is_empty());

        let mut other = Overrides::default();
        rebuild(&store, &mut other, 5).unwrap();
        assert_eq!(other.mode, ov.mode);
        assert_eq!(other.bot, ov.bot);
        assert_eq!(other.rules.len(), 1);
        assert_eq!(other.bans, ov.bans);
        assert_eq!(other.host_modes, ov.host_modes);
        assert_eq!(other.exclusions, ov.exclusions);
        assert!(diff(&other, &store, stamper("a")).is_empty());
    }

    #[test]
    fn host_modes_replicate_per_host() {
        // Two nodes set the mode of different hosts at the same time: both survive.
        let mut store = Store::default();
        let base = Overrides::default();
        let mut a = base.clone();
        a.host_modes.insert("a.example.com".into(), Mode::Block);
        let mut b = base.clone();
        b.host_modes.insert("b.example.com".into(), Mode::Monitor);
        for c in diff_edit(&base, &a, &store, stamper("a")) {
            store.merge(c);
        }
        for c in diff_edit(&base, &b, &Store::default(), stamper("b")) {
            store.merge(c);
        }
        let mut merged = base.clone();
        rebuild(&store, &mut merged, 5).unwrap();
        assert_eq!(merged.host_modes.len(), 2);
        // A reset is a tombstone for that host only.
        let mut reset = merged.clone();
        reset.host_modes.remove("a.example.com");
        // (A later clock than the writes above, so the tombstone wins.)
        let ch = diff_edit(&merged, &reset, &store, || Hlc::new(5000, 0, "a"));
        assert_eq!(ch.len(), 1);
        assert_eq!(
            (ch[0].key.as_str(), &ch[0].value),
            ("hostmode/a.example.com", &Value::Null)
        );
        store.merge(ch[0].clone());
        rebuild(&store, &mut merged, 5).unwrap();
        assert_eq!(
            merged.host_modes.keys().collect::<Vec<_>>(),
            vec!["b.example.com"]
        );
    }

    #[test]
    fn removals_become_tombstones_and_automatic_bans_are_left_alone() {
        let ov = sample();
        let mut store = Store::default();
        for c in diff(&ov, &store, stamper("a")) {
            store.merge(c);
        }
        store.merge(Change {
            key: "ban/198.51.100.1".into(),
            value: ban_value(1, 0, "trap", false),
            hlc: Hlc::new(2000, 0, "b"),
        });
        let cleared = Overrides::default();
        let ch = diff(&cleared, &store, stamper("a"));
        assert!(ch.iter().all(|c| c.value.is_null()));
        let keys: Vec<&str> = ch.iter().map(|c| c.key.as_str()).collect();
        assert!(keys.contains(&"ov/mode") && keys.contains(&"ban/192.0.2.7"));
        assert!(!keys.contains(&"ban/198.51.100.1"));
    }

    #[test]
    fn edits_send_only_what_changed_and_never_echo_remote_state() {
        let mut store = Store::default();
        let prev = Overrides::default();
        // A remote change merged into the store but not yet applied to the local overrides.
        store.merge(Change {
            key: "bot/challenge_all".into(),
            value: json!(true),
            hlc: Hlc::new(500, 0, "b"),
        });
        let mut next = prev.clone();
        next.mode = Some(Mode::Monitor);
        let ch = diff_edit(&prev, &next, &store, stamper("a"));
        assert_eq!(ch.len(), 1, "{ch:?}");
        assert_eq!(ch[0].key, "ov/mode");
        store.merge(ch[0].clone());
        // Applying the store locally (what a remote apply does) produces no outgoing change.
        let mut rebuilt = next.clone();
        rebuild(&store, &mut rebuilt, 5).unwrap();
        assert_eq!(rebuilt.bot.challenge_all, Some(true));
        assert!(diff_edit(&next, &rebuilt, &store, stamper("a")).is_empty());
        // Removing a console ban is a tombstone.
        let banned = sample();
        for c in diff(&banned, &store, stamper("a")) {
            store.merge(c);
        }
        let mut unbanned = banned.clone();
        unbanned.bans.clear();
        let ch = diff_edit(&banned, &unbanned, &store, stamper("a"));
        assert_eq!(ch.len(), 1);
        assert_eq!(
            (ch[0].key.as_str(), &ch[0].value),
            ("ban/192.0.2.7", &Value::Null)
        );
    }

    #[test]
    fn validate_rejects_garbage() {
        let bad = |k: &str, v: Value| Change {
            key: k.into(),
            value: v,
            hlc: Hlc::new(1, 0, "x"),
        };
        assert!(validate(&bad("ban/not-an-ip", Value::Null)).is_err());
        assert!(validate(&bad("ban/10.0.0.1", json!({"x": 1}))).is_err());
        assert!(validate(&bad("etc/passwd", json!(1))).is_err());
        assert!(validate(&bad("rule/a", json!({"rule": {"id": "b"}}))).is_err());
        assert!(validate(&bad("ban/10.0.0.1", Value::Null)).is_ok());
        assert!(validate(&bad("hostmode/a.example.com", json!("off"))).is_err());
        assert!(validate(&bad("hostmode/a b", json!("block"))).is_err());
        assert!(validate(&bad("hostmode/a.example.com", json!("monitor"))).is_ok());
        assert!(validate(&bad("excl/x", json!({"paths": "not-a-list"}))).is_err());
        assert!(validate(&bad("excl/", Value::Null)).is_err());
        assert!(validate(&bad("excl/x", json!({"paths": ["/a"], "rules": ["xss-*"]}))).is_ok());
    }
}
