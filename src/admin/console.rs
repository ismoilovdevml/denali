//! Endpoints behind the web console screens: posture/system facts, geography, bot policy,
//! runtime rules (create, delete, dry run, TOML), request inspection and console overrides.
//! Every mutation goes through `AppState::update_overrides`, so it is validated, persisted
//! atomically and applied in one step.

use super::http_util::*;
use super::overrides::SavedBan;
use crate::core::{Action, Event, ReqView, TlsInfo, now_ms};
use crate::geo::GeoInfo;
use crate::rules::{AccessConfig, RuleConfig, RuleSet};
use crate::state::AppState;
use http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

// ------------------------------------------------------------------------------------------
// System facts and protection posture

/// Resident memory of this process in bytes (Linux; None elsewhere).
pub fn rss_bytes() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmRSS:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

/// Shown on the TLS posture item when TLS ends at a trusted proxy in front of Denali.
const TLS_UPSTREAM_NOTE: &str = "Not scored: TLS ends at a trusted proxy in front of Denali, which is a correct setup. JA4 TLS fingerprints need TLS on Denali itself, so they are not available.";

/// Checklist of defences that are really switched on, weighted to a 0-100 score.
///
/// TLS terminated by a trusted proxy (seen as `X-Forwarded-Proto: https` from a
/// `server.trusted_proxies` address) is reported as such and left out of the score.
pub fn posture(st: &AppState) -> Value {
    let cfg = st.cfg.load();
    let b = &cfg.bot;
    let d = &cfg.detect;
    let hmac = st.audit.audit_info()["alg"] == "hmac-sha256";
    let geo = st.geo.load().enabled();
    let mode_block = st.mode() == crate::core::Mode::Block;
    let tls_upstream = cfg.tls.is_none()
        && !cfg.server.trusted_proxies.is_empty()
        && st.upstream_tls_seen_ms().is_some();
    let items: Vec<(&str, String, bool, u32, &str)> = vec![
        (
            "mode",
            if mode_block {
                "Blocking mode".into()
            } else {
                "Monitor mode: nothing is blocked".into()
            },
            mode_block,
            20,
            "Switch to Block in Settings once the rules are tuned.",
        ),
        (
            "detect",
            format!("Attack detection, paranoia {}", d.paranoia),
            d.enabled,
            20,
            "Set [detect] enabled = true.",
        ),
        (
            "bot",
            "Bot and AI-agent defence".into(),
            b.enabled,
            10,
            "Set [bot] enabled = true.",
        ),
        (
            "rate",
            "Rate limits".into(),
            b.enabled && b.rate_limit_enabled,
            10,
            "Turn on rate limits in AI Bot Shield.",
        ),
        (
            "trap",
            "Trap paths ban scanners".into(),
            b.enabled && b.trap_enabled,
            5,
            "Turn on trap paths in AI Bot Shield.",
        ),
        (
            "scanner",
            "Scanner detection".into(),
            b.enabled && b.scanner_enabled && b.block_scanner_agents,
            5,
            "Turn on scanner behaviour and attack-tool detection.",
        ),
        (
            "challenge",
            "Proof-of-work challenge".into(),
            b.enabled && b.challenge_enabled,
            5,
            "Turn on the proof-of-work challenge in AI Bot Shield.",
        ),
        (
            "ai",
            format!("AI crawler policy: {}", b.ai_default_action.as_str()),
            b.enabled && b.ai_default_action != Action::Allow,
            5,
            "Choose log, challenge or block as the default AI policy.",
        ),
        (
            "audit",
            if hmac {
                "Tamper-evident audit log (HMAC)".into()
            } else {
                "Audit log without HMAC key".into()
            },
            hmac,
            10,
            "Set [audit] hmac_key_file so the log chain cannot be rewritten.",
        ),
        (
            "geoip",
            "GeoIP (country and ASN)".into(),
            geo,
            5,
            "Add [geoip] country_db / asn_db to denali.toml.",
        ),
        if tls_upstream {
            (
                "tls",
                "TLS terminated upstream (trusted proxy)".into(),
                true,
                0,
                "",
            )
        } else {
            (
                "tls",
                "TLS on the listener".into(),
                cfg.tls.is_some(),
                5,
                "Add [tls], or terminate TLS in a proxy listed in server.trusted_proxies that sends X-Forwarded-Proto: https.",
            )
        },
    ];
    let total: u32 = items.iter().map(|i| i.3).sum();
    let got: u32 = items.iter().filter(|i| i.2).map(|i| i.3).sum();
    json!({
        "score": (got * 100 + total / 2) / total.max(1),
        "items": items.iter().map(|(k, label, ok, w, hint)| {
            let mut v = json!({
                "key": k, "label": label, "ok": ok, "weight": w, "hint": if *ok { "" } else { *hint },
            });
            if *k == "tls" && tls_upstream {
                v["excluded"] = json!(true);
                v["note"] = json!(TLS_UPSTREAM_NOTE);
            }
            v
        }).collect::<Vec<_>>(),
    })
}

pub fn system(st: &AppState) -> Value {
    let cfg = st.cfg.load();
    let a = &cfg.admin;
    let edge = match (a.edge_lat, a.edge_lon) {
        (Some(lat), Some(lon))
            if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) =>
        {
            json!({ "lat": lat, "lon": lon, "name": a.edge_name.clone().unwrap_or_else(|| "edge".into()) })
        }
        _ => Value::Null,
    };
    let geo = st.geo.load();
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": st.started.elapsed().as_secs(),
        "rss_bytes": rss_bytes(),
        "tls": cfg.tls.is_some(),
        "tls_upstream": cfg.tls.is_none() && !cfg.server.trusted_proxies.is_empty() && st.upstream_tls_seen_ms().is_some(),
        "geoip": geo.enabled(),
        "geoip_source": geo.source,
        "edge": edge,
        "under_attack": cfg.bot.enabled && cfg.bot.challenge_all && cfg.bot.challenge_enabled,
        "bot_enabled": cfg.bot.enabled,
        "challenge_enabled": cfg.bot.challenge_enabled,
        "custom_rules": cfg.rules.len(),
        "cluster": {
            "enabled": st.cluster().is_some(),
            "node": st.cluster().map(|c| c.node().to_string()),
            "live_nodes": st.cluster().map(|c| c.live_nodes()).unwrap_or(1),
        },
        "posture": posture(st),
    })
}

// ------------------------------------------------------------------------------------------
// Bot shield

fn layer(
    key: &str,
    name: &str,
    desc: &str,
    on: Option<bool>,
    caught: u64,
    caught_label: &str,
) -> Value {
    json!({ "key": key, "name": name, "desc": desc, "on": on, "caught": caught, "caught_label": caught_label })
}

pub fn bot(st: &AppState) -> Value {
    let cfg = st.cfg.load();
    let b = &cfg.bot;
    let s = st.bot.stats();
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let ai_total: u64 = s["ai_crawlers"]
        .as_object()
        .map(|m| m.values().map(n).sum())
        .unwrap_or(0);
    let automation =
        n(&s["suspicion"]["low"]) + n(&s["suspicion"]["challenge"]) + n(&s["suspicion"]["block"]);
    let scanners = n(&s["scanner_agents"]) + n(&s["trap_hits"]) + n(&s["scanner_bans"]);
    let stats = st.audit.stats();
    let total = n(&stats["totals"]["requests"]);
    // Service clients skip the heuristics, so they are never in `automation`.
    let service = n(&stats["totals"]["service_requests"]);
    let prompt = stats["categories"]["prompt_injection"]
        .as_u64()
        .unwrap_or(0);
    let ov = st.overrides.lock().bot.clone();
    let mut agents: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    if let Some(m) = s["ai_crawlers"].as_object() {
        for (name, c) in m {
            seen.insert(name.to_ascii_lowercase());
            let explicit = b
                .ai_crawlers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|x| *x.1);
            agents.push(json!({
                "name": name, "requests": n(c),
                "policy": explicit.unwrap_or(b.ai_default_action), "explicit": explicit.is_some(),
                "console": ov.ai_crawlers.keys().any(|k| k.eq_ignore_ascii_case(name)),
            }));
        }
    }
    for (name, a) in &b.ai_crawlers {
        if seen.insert(name.to_ascii_lowercase()) {
            agents.push(json!({
                "name": name, "requests": 0, "policy": a, "explicit": true,
                "console": ov.ai_crawlers.keys().any(|k| k.eq_ignore_ascii_case(name)),
            }));
        }
    }
    let llm_paths = cfg.detect.llm_paths.len();
    json!({
        "enabled": b.enabled,
        "stats": s,
        "classes": {
            "total": total,
            "ai": ai_total,
            "automation": automation,
            "scanners": scanners,
            "service": service,
            "other": total.saturating_sub(ai_total + automation + scanners + service),
        },
        "service_clients": {
            "configured": b.service_clients.len(),
            "top": stats["service_clients"]["top"],
        },
        "ai_default_action": b.ai_default_action,
        "challenge_all": b.challenge_all,
        "challenge_enabled": b.challenge_enabled,
        "agents": agents,
        "known_agents": crate::bot::agents::AI_AGENTS,
        "layers": [
            layer("heuristics_enabled", "Headless and automation heuristics",
                "Scores HTTP libraries, headless browsers and inconsistent browser claims; challenges or blocks at the configured thresholds.",
                Some(b.heuristics_enabled), automation, "suspicious clients"),
            layer("ja4", "TLS fingerprint (JA4)",
                "Matches the TLS ClientHello against known non-browser stacks. Part of the heuristics; needs TLS on the listener.",
                None, n(&s["ja4_tool_matches"]), "tool fingerprints"),
            layer("challenge_enabled", "Proof-of-work challenge",
                "An interstitial page makes the browser solve a small hash puzzle before it gets a pass cookie.",
                Some(b.challenge_enabled), n(&s["challenges"]["issued"]), "challenges issued"),
            layer("trap_enabled", "Trap paths",
                "Paths only scanners ask for (/.env, /.git, backups). A hit blocks and bans the client.",
                Some(b.trap_enabled), n(&s["trap_hits"]), "trap hits"),
            layer("scanner_enabled", "Scanner behaviour",
                "Many 401/403/404 answers on many distinct paths in a short window ban the client.",
                Some(b.scanner_enabled), n(&s["scanner_bans"]), "scanner bans"),
            layer("block_scanner_agents", "Attack-tool user agents",
                "Self-declared tools such as sqlmap, nikto and nuclei get a critical finding.",
                Some(b.block_scanner_agents), n(&s["scanner_agents"]), "tool requests"),
            layer("rate_limit_enabled", "Rate limits",
                "Token buckets per client and stricter limits on login paths; answers 429 and bans repeat offenders.",
                Some(b.rate_limit_enabled), n(&s["rate_limited"]), "requests limited"),
            layer("prompt", "Prompt-injection firewall",
                if llm_paths == 0 { "Off: list the paths that front an LLM in [detect] llm_paths." } else { "Checks request bodies on the configured LLM paths for prompt-injection patterns." },
                None, prompt, "findings"),
        ],
        "llm_paths": cfg.detect.llm_paths,
    })
}

const LAYER_KEYS: &[&str] = &[
    "heuristics_enabled",
    "challenge_enabled",
    "trap_enabled",
    "scanner_enabled",
    "block_scanner_agents",
    "rate_limit_enabled",
];

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct BotPolicy {
    challenge_all: Option<bool>,
    ai_default_action: Option<Action>,
    /// `{ "name": "GPTBot", "action": "block" }`; action null = back to the default policy.
    agent: Option<AgentPolicy>,
    layer: Option<LayerToggle>,
}

#[derive(Deserialize)]
pub struct AgentPolicy {
    name: String,
    action: Option<Action>,
}

#[derive(Deserialize)]
pub struct LayerToggle {
    key: String,
    on: bool,
}

pub async fn bot_policy(st: &Arc<AppState>, req: Request<Incoming>, actor: &str) -> Resp {
    let p: BotPolicy = match read_json(req).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let mut detail = serde_json::Map::new();
    if let Some(a) = &p.agent {
        let known = crate::bot::agents::AI_AGENTS
            .iter()
            .any(|k| k.eq_ignore_ascii_case(a.name.trim()))
            || st
                .cfg
                .load()
                .bot
                .ai_extra_agents
                .iter()
                .any(|k| k.eq_ignore_ascii_case(a.name.trim()));
        if !known {
            return err(StatusCode::BAD_REQUEST, "unknown AI agent name");
        }
        detail.insert(
            "agent".into(),
            json!({ "name": a.name.trim(), "action": a.action }),
        );
    }
    if let Some(l) = &p.layer {
        if !LAYER_KEYS.contains(&l.key.as_str()) {
            return err(StatusCode::BAD_REQUEST, "unknown layer");
        }
        detail.insert("layer".into(), json!({ "key": l.key, "on": l.on }));
    }
    if let Some(v) = p.challenge_all {
        detail.insert("challenge_all".into(), json!(v));
    }
    if let Some(v) = p.ai_default_action {
        detail.insert("ai_default_action".into(), json!(v));
    }
    if detail.is_empty() {
        return err(StatusCode::BAD_REQUEST, "nothing to change");
    }
    let r = st.update_overrides(|o| {
        let b = &mut o.bot;
        if let Some(v) = p.challenge_all {
            b.challenge_all = Some(v);
        }
        if let Some(v) = p.ai_default_action {
            b.ai_default_action = Some(v);
        }
        if let Some(a) = &p.agent {
            let name = crate::bot::agents::AI_AGENTS
                .iter()
                .find(|k| k.eq_ignore_ascii_case(a.name.trim()))
                .map(|k| k.to_string())
                .unwrap_or_else(|| a.name.trim().to_string());
            b.ai_crawlers.retain(|k, _| !k.eq_ignore_ascii_case(&name));
            if let Some(act) = a.action {
                b.ai_crawlers.insert(name, act);
            }
        }
        if let Some(l) = &p.layer {
            let slot = match l.key.as_str() {
                "heuristics_enabled" => &mut b.heuristics_enabled,
                "challenge_enabled" => &mut b.challenge_enabled,
                "trap_enabled" => &mut b.trap_enabled,
                "scanner_enabled" => &mut b.scanner_enabled,
                "block_scanner_agents" => &mut b.block_scanner_agents,
                _ => &mut b.rate_limit_enabled,
            };
            *slot = Some(l.on);
        }
    });
    match r {
        Ok(()) => {
            st.audit
                .record_admin(actor, "bot_policy", Value::Object(detail))
                .await;
            json_ok(&bot(st))
        }
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("could not save: {e}"),
        ),
    }
}

// ------------------------------------------------------------------------------------------
// Rules

/// TOML for one rule, `[[rule]]` block with only the fields that are set.
pub fn rule_toml(r: &RuleConfig) -> String {
    let v = serde_json::to_value(r).unwrap_or(Value::Null);
    let mut out = String::from("[[rule]]\n");
    let order = [
        "id",
        "description",
        "action",
        "score",
        "enabled",
        "methods",
        "hosts",
        "paths",
        "path_regex",
        "query_regex",
        "user_agent_regex",
        "headers",
        "ips",
        "not_ips",
        "ja4",
        "countries",
        "asns",
    ];
    for k in order {
        let Some(x) = v.get(k) else { continue };
        let empty = x.is_null()
            || x.as_array().is_some_and(|a| a.is_empty())
            || x.as_object().is_some_and(|o| o.is_empty())
            || x.as_str() == Some("")
            || (k == "score" && x.as_u64() == Some(0));
        if empty {
            continue;
        }
        if let Ok(tv) = toml::Value::try_from(x.clone()) {
            out.push_str(&format!("{k} = {tv}\n"));
        }
    }
    out
}

fn has_condition(r: &RuleConfig) -> bool {
    !(r.methods.is_empty()
        && r.hosts.is_empty()
        && r.paths.is_empty()
        && r.path_regex.as_deref().unwrap_or("").is_empty()
        && r.query_regex.as_deref().unwrap_or("").is_empty()
        && r.user_agent_regex.as_deref().unwrap_or("").is_empty()
        && r.headers.is_empty()
        && r.ips.is_empty()
        && r.not_ips.is_empty()
        && r.ja4.is_empty()
        && r.countries.is_empty()
        && r.asns.is_empty())
}

/// Normalise a draft from the console and check it compiles. Returns a user-facing error.
fn clean_rule(mut r: RuleConfig) -> Result<RuleConfig, String> {
    r.id = r.id.trim().to_string();
    r.description = crate::core::truncate(r.description.trim(), 300);
    let empty_to_none = |o: &mut Option<String>| {
        if o.as_deref().is_some_and(|s| s.trim().is_empty()) {
            *o = None;
        }
    };
    empty_to_none(&mut r.path_regex);
    empty_to_none(&mut r.query_regex);
    empty_to_none(&mut r.user_agent_regex);
    for l in [
        &mut r.methods,
        &mut r.hosts,
        &mut r.paths,
        &mut r.ips,
        &mut r.not_ips,
        &mut r.ja4,
    ] {
        l.iter_mut().for_each(|s| *s = s.trim().to_string());
        l.retain(|s| !s.is_empty());
    }
    r.countries = r
        .countries
        .iter()
        .map(|c| c.trim().to_ascii_uppercase())
        .filter(|c| !c.is_empty())
        .collect();
    if r.countries
        .iter()
        .any(|c| c.len() != 2 || !c.bytes().all(|b| b.is_ascii_uppercase()))
    {
        return Err("countries must be two-letter ISO codes".into());
    }
    if !has_condition(&r) {
        return Err(
            "add at least one condition (a rule without conditions would match every request)"
                .into(),
        );
    }
    if r.action.is_none() && r.score == 0 {
        return Err("choose an action or a score".into());
    }
    RuleSet::compile(std::slice::from_ref(&r), &AccessConfig::default())
        .map_err(|e| e.to_string())?;
    Ok(r)
}

pub fn rules(st: &AppState) -> Value {
    let cfg = st.cfg.load();
    let console: HashSet<String> = st
        .overrides
        .lock()
        .rules
        .iter()
        .map(|r| r.id.clone())
        .collect();
    let custom: Vec<Value> = cfg
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let id = if r.id.is_empty() {
                format!("custom-{}", i + 1)
            } else {
                r.id.clone()
            };
            json!({
                "id": id,
                "priority": i + 1,
                "source": if console.contains(&r.id) { "console" } else { "file" },
                "enabled": r.enabled != Some(false),
                "rule": r,
                "toml": rule_toml(r),
                "hits": st.audit.rule_hits(&id),
            })
        })
        .collect();
    let b = &cfg.bot;
    json!({
        "detect": st.detect.load().catalog(),
        "detect_config": cfg.detect,
        "custom": custom,
        "rate_limits": {
            "enabled": b.enabled && b.rate_limit_enabled,
            "global": { "rps": b.rate_rps, "burst": b.rate_burst },
            "paths": b.path_limits.iter().map(|l| {
                let mut v = json!(l);
                v["limited"] = json!(st.bot.path_limited(&l.path));
                v
            }).collect::<Vec<_>>(),
            "path_exempt_networks": b.path_limit_exempt_networks,
            "mode": st.mode(),
            "ban_after": b.rate_ban_after,
            "ban_secs": b.rate_ban_secs,
            "limited": st.bot.stats()["rate_limited"],
            "bans": st.bot.stats()["rate_limit_bans"],
        },
        "waf": cfg.waf,
        "geoip": st.geo.load().enabled(),
    })
}

#[derive(Deserialize)]
pub struct RuleBody {
    rule: RuleConfig,
}

pub async fn create_rule(st: &Arc<AppState>, req: Request<Incoming>, actor: &str) -> Resp {
    let b: RuleBody = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let r = match clean_rule(b.rule) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e),
    };
    if r.id.is_empty()
        || r.id.len() > 64
        || !r
            .id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return err(
            StatusCode::BAD_REQUEST,
            "rule id: 1-64 characters, letters, digits, - _ .",
        );
    }
    if st.cfg.load().rules.iter().any(|x| x.id == r.id) {
        return err(StatusCode::CONFLICT, "a rule with this id already exists");
    }
    let detail = json!({ "id": r.id, "toml": rule_toml(&r) });
    match st.update_overrides(|o| o.rules.push(r)) {
        Ok(()) => {
            st.audit.record_admin(actor, "rule_create", detail).await;
            json_ok(&rules(st))
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

/// `PUT /api/rules/{id}`: replace a console rule in place (same id, same position).
pub async fn update_rule(
    st: &Arc<AppState>,
    id: &str,
    req: Request<Incoming>,
    actor: &str,
) -> Resp {
    let b: RuleBody = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if !st.overrides.lock().rules.iter().any(|r| r.id == id) {
        return err(
            StatusCode::NOT_FOUND,
            "only rules created in the console can be edited here; edit denali.toml for the others",
        );
    }
    let mut rule = b.rule;
    if rule.id.trim().is_empty() {
        rule.id = id.to_string();
    }
    if rule.id.trim() != id {
        return err(
            StatusCode::BAD_REQUEST,
            "the rule id cannot change; duplicate the rule to make one with a new id",
        );
    }
    let r = match clean_rule(rule) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e),
    };
    let before = st
        .overrides
        .lock()
        .rules
        .iter()
        .find(|x| x.id == id)
        .map(rule_toml)
        .unwrap_or_default();
    let detail = json!({ "id": r.id, "before": before, "toml": rule_toml(&r) });
    let mut found = false;
    let res = st.update_overrides(|o| {
        if let Some(slot) = o.rules.iter_mut().find(|x| x.id == r.id) {
            *slot = r;
            found = true;
        }
    });
    match res {
        Ok(()) if found => {
            st.audit.record_admin(actor, "rule_update", detail).await;
            json_ok(&rules(st))
        }
        Ok(()) => err(StatusCode::NOT_FOUND, "the rule was deleted meanwhile"),
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

pub async fn delete_rule(st: &Arc<AppState>, id: &str, actor: &str) -> Resp {
    if !st.overrides.lock().rules.iter().any(|r| r.id == id) {
        return err(
            StatusCode::NOT_FOUND,
            "only rules created in the console can be deleted here; edit denali.toml for the others",
        );
    }
    match st.update_overrides(|o| o.rules.retain(|r| r.id != id)) {
        Ok(()) => {
            st.audit
                .record_admin(actor, "rule_delete", json!({ "id": id }))
                .await;
            json_ok(&rules(st))
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

pub async fn toml_preview(req: Request<Incoming>) -> Resp {
    let b: RuleBody = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    // Show what would be saved (normalised) when the draft is valid, else the draft as typed.
    let r = clean_rule(b.rule.clone()).unwrap_or(b.rule);
    json_ok(&json!({ "toml": rule_toml(&r) }))
}

/// Rebuild a request view from a stored event (path, query, method, host, UA, JA4, IP, geo).
fn with_event_view<T>(ev: &Event, f: impl FnOnce(&ReqView, &str, &GeoInfo) -> T) -> T {
    let method = http::Method::from_bytes(ev.method.as_bytes()).unwrap_or(http::Method::GET);
    let pq = if ev.query.is_empty() {
        ev.path.clone()
    } else {
        format!("{}?{}", ev.path, ev.query)
    };
    let uri: http::Uri = pq.parse().unwrap_or_else(|_| http::Uri::from_static("/"));
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(&ev.host) {
        headers.insert(http::header::HOST, v);
    }
    if let Ok(v) = HeaderValue::from_str(&ev.user_agent) {
        headers.insert(http::header::USER_AGENT, v);
    }
    let tls = ev.ja4.as_ref().map(|j| TlsInfo {
        ja4: Some(j.clone()),
        sni: None,
        alpn: None,
    });
    let view = ReqView {
        client_ip: ev.client_ip,
        method: &method,
        uri: &uri,
        path: &ev.path,
        query: &ev.query,
        headers: &headers,
        body: &[],
        body_truncated: false,
        tls: tls.as_ref(),
    };
    let geo = GeoInfo {
        country: ev.country.clone(),
        asn: ev.asn,
        as_org: ev.as_org.clone(),
    };
    let norm = crate::net::path::normalize_path(&ev.path);
    f(&view, &norm, &geo)
}

/// Run a draft rule against the events in memory: how many it matches and how many of those
/// were allowed (i.e. would change outcome).
pub fn dry_run_events(rule: &RuleConfig, events: &[Arc<Event>]) -> anyhow::Result<Value> {
    let mut r = rule.clone();
    r.enabled = Some(true);
    let set = RuleSet::compile(std::slice::from_ref(&r), &AccessConfig::default())?;
    let mut matched = 0u64;
    let mut allowed = 0u64;
    let mut ips: HashSet<IpAddr> = HashSet::new();
    let mut samples = Vec::new();
    for ev in events {
        let hit = with_event_view(ev, |v, d, g| {
            let o = set.evaluate(v, d, g);
            o.action.is_some() || !o.findings.is_empty()
        });
        if hit {
            matched += 1;
            ips.insert(ev.client_ip);
            if ev.action == Action::Allow {
                allowed += 1;
            }
            if samples.len() < 20 {
                samples.push(json!({
                    "id": ev.id, "ts_ms": ev.ts_ms, "client_ip": ev.client_ip, "country": ev.country,
                    "method": ev.method, "path": ev.path, "query": ev.query, "action": ev.action,
                }));
            }
        }
    }
    Ok(json!({
        "scanned": events.len(),
        "from_ms": events.last().map(|e| e.ts_ms),
        "to_ms": events.first().map(|e| e.ts_ms),
        "matched": matched,
        "previously_allowed": allowed,
        "unique_ips": ips.len(),
        "samples": samples,
    }))
}

pub async fn dry_run(st: &Arc<AppState>, req: Request<Incoming>) -> Resp {
    let b: RuleBody = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let mut rule = b.rule;
    if rule.id.trim().is_empty() {
        rule.id = "draft".into();
    }
    let rule = match clean_rule(rule) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e),
    };
    let events = st.audit.ring_events();
    let r = tokio::task::spawn_blocking(move || dry_run_events(&rule, &events)).await;
    match r {
        Ok(Ok(v)) => json_ok(&v),
        Ok(Err(e)) => err(StatusCode::BAD_REQUEST, &e.to_string()),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

// ------------------------------------------------------------------------------------------
// Test a request against the real engine

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct InspectBody {
    method: String,
    url: String,
    /// Raw header lines, `Name: value` per line.
    headers: String,
    body: String,
    client_ip: Option<String>,
}

pub async fn inspect(st: &Arc<AppState>, req: Request<Incoming>) -> Resp {
    let b: InspectBody = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let method = match http::Method::from_bytes(
        if b.method.trim().is_empty() {
            "GET"
        } else {
            b.method.trim()
        }
        .to_ascii_uppercase()
        .as_bytes(),
    ) {
        Ok(m) => m,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid method"),
    };
    let url = b.url.trim();
    let uri: http::Uri = match if url.is_empty() { "/" } else { url }.parse() {
        Ok(u) => u,
        Err(_) => {
            return err(
                StatusCode::BAD_REQUEST,
                "invalid URL: use a path like /search?q=1 or a full http:// URL (encode spaces as %20)",
            );
        }
    };
    let mut headers = HeaderMap::new();
    for line in b.headers.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Some((k, v)) = line.split_once(':') else {
            return err(
                StatusCode::BAD_REQUEST,
                &format!(
                    "header line without ':': {}",
                    crate::core::truncate(line, 60)
                ),
            );
        };
        match (
            HeaderName::from_bytes(k.trim().as_bytes()),
            HeaderValue::from_str(v.trim()),
        ) {
            (Ok(k), Ok(v)) => {
                headers.append(k, v);
            }
            _ => return err(StatusCode::BAD_REQUEST, "invalid header name or value"),
        }
    }
    if let Some(a) = uri.authority()
        && !headers.contains_key(http::header::HOST)
        && let Ok(v) = HeaderValue::from_str(a.as_str())
    {
        headers.insert(http::header::HOST, v);
    }
    let client_ip: IpAddr = match b
        .client_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => "192.0.2.10".parse().unwrap(),
        Some(s) => match s.parse() {
            Ok(ip) => ip,
            Err(_) => return err(StatusCode::BAD_REQUEST, "invalid client IP"),
        },
    };
    let st2 = st.clone();
    let r = tokio::task::spawn_blocking(move || {
        let path = uri.path().to_string();
        let query = uri.query().unwrap_or("").to_string();
        let cfg = st2.cfg.load();
        let limit = b.body.len().min(cfg.server.inspect_body_bytes);
        let view = ReqView {
            client_ip,
            method: &method,
            uri: &uri,
            path: &path,
            query: &query,
            headers: &headers,
            body: &b.body.as_bytes()[..limit],
            body_truncated: limit < b.body.len(),
            tls: None,
        };
        let geo = st2.geo.load().lookup(client_ip);
        // Same path normalisation and the same decision as the proxy.
        let norm = crate::net::path::normalize_path(&path);
        let t = std::time::Instant::now();
        let ro = st2.rules.load().evaluate(&view, &norm, &geo);
        let mut findings = ro.findings;
        if !ro.bypass && ro.action != Some(Action::Block) {
            findings.extend(st2.detect.load().inspect(&view));
        }
        let us = t.elapsed().as_micros() as u64;
        let (action, score) = crate::proxy::decide(&findings, ro.bypass, ro.action, &cfg.waf);
        json!({
            "action": action,
            "mode": st2.mode(),
            "score": score,
            "block_threshold": cfg.waf.block_threshold,
            "log_threshold": cfg.waf.log_threshold,
            "bypass": ro.bypass,
            "findings": findings,
            "inspect_us": us,
            "client_ip": client_ip,
            "country": geo.country,
            "note": "Custom rules and the detection engine only; bot checks (rate limits, challenges, fingerprints) depend on live client state and are not run here.",
        })
    })
    .await;
    match r {
        Ok(v) => json_ok(&v),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

// ------------------------------------------------------------------------------------------
// Bans and overrides

pub fn persist_ban(st: &AppState, ip: IpAddr, secs: u64, reason: &str) -> anyhow::Result<()> {
    let now = now_ms();
    st.update_overrides(|o| {
        o.bans
            .retain(|b| b.ip != ip && (b.until_ms == 0 || b.until_ms > now));
        o.bans.push(SavedBan {
            ip,
            created_ms: now,
            until_ms: if secs == 0 { 0 } else { now + secs * 1000 },
            reason: reason.to_string(),
        });
    })
}

pub fn forget_ban(st: &AppState, ip: IpAddr) -> anyhow::Result<()> {
    if !st.overrides.lock().bans.iter().any(|b| b.ip == ip) {
        return Ok(());
    }
    st.update_overrides(|o| o.bans.retain(|b| b.ip != ip))
}

pub fn overrides_json(st: &AppState) -> Value {
    let o = st.overrides.lock().clone();
    json!({
        "path": st.overrides_path.as_ref().map(|p| p.display().to_string()),
        "persisted": st.overrides_path.is_some(),
        "empty": o.is_empty(),
        "overrides": o,
    })
}

pub async fn clear_overrides(st: &Arc<AppState>, section: &str, actor: &str) -> Resp {
    if !["all", "mode", "bot", "rules", "bans"].contains(&section) {
        return err(
            StatusCode::BAD_REQUEST,
            "section must be all, mode, bot, rules or bans",
        );
    }
    let lifted: Vec<IpAddr> = if section == "all" || section == "bans" {
        st.overrides.lock().bans.iter().map(|b| b.ip).collect()
    } else {
        Vec::new()
    };
    let r = st.update_overrides(|o| match section {
        "mode" => o.mode = None,
        "bot" => o.bot = Default::default(),
        "rules" => o.rules.clear(),
        "bans" => o.bans.clear(),
        _ => {
            let v = o.version;
            *o = Default::default();
            o.version = v;
        }
    });
    match r {
        Ok(()) => {
            for ip in lifted {
                st.unban(&ip);
            }
            st.audit
                .record_admin(actor, "overrides_clear", json!({ "section": section }))
                .await;
            json_ok(&overrides_json(st))
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_has_only_set_fields_and_parses_back() {
        let r = RuleConfig {
            id: "block-xx".into(),
            description: "Block \"XX\"".into(),
            action: Some(Action::Block),
            paths: vec!["/admin*".into()],
            countries: vec!["XX".into()],
            asns: vec![64496],
            ..Default::default()
        };
        let t = rule_toml(&r);
        assert!(t.starts_with("[[rule]]\nid = \"block-xx\"\n"), "{t}");
        assert!(!t.contains("methods"));
        let parsed: crate::config::Config =
            toml::from_str(&format!("[server]\nupstream = \"http://x\"\n{t}")).unwrap();
        assert_eq!(parsed.rules[0].countries, vec!["XX"]);
        assert_eq!(parsed.rules[0].asns, vec![64496]);
        assert_eq!(parsed.rules[0].description, "Block \"XX\"");
    }

    #[test]
    fn clean_rule_rejects_unconditional_and_bad_regex() {
        let r = RuleConfig {
            id: "x".into(),
            action: Some(Action::Block),
            ..Default::default()
        };
        assert!(clean_rule(r).unwrap_err().contains("condition"));
        let r = RuleConfig {
            id: "x".into(),
            action: Some(Action::Block),
            path_regex: Some("(".into()),
            ..Default::default()
        };
        assert!(clean_rule(r).is_err());
        let r = RuleConfig {
            id: "x".into(),
            action: Some(Action::Block),
            countries: vec!["usa".into()],
            ..Default::default()
        };
        assert!(clean_rule(r).is_err());
        let r = RuleConfig {
            id: "x".into(),
            action: Some(Action::Log),
            countries: vec![" de ".into()],
            ..Default::default()
        };
        assert_eq!(clean_rule(r).unwrap().countries, vec!["DE"]);
    }
}
