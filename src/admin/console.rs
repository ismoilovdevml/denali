//! Endpoints behind the web console screens: posture/system facts, geography, bot policy,
//! runtime rules (create, delete, dry run, TOML), request inspection and console overrides.
//! Every mutation goes through `AppState::update_overrides`, so it is validated, persisted
//! atomically and applied in one step.

use super::http_util::*;
use super::overrides::SavedBan;
use crate::core::{Action, Event, ReqView, TlsInfo, now_ms};
use crate::detect::Exclusion;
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
    let (h_tracked, h_cap, h_capped) = st.audit.host_fill().unwrap_or((0, 0, false));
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
        // Not scored: a full host table loses per-host detail, not protection.
        (
            "hosts",
            if h_cap == 0 {
                "Per-host statistics are off (audit.host_capacity = 0)".to_string()
            } else if h_capped {
                format!(
                    "Host table full ({h_tracked} of {h_cap}): further hosts are counted as (other)"
                )
            } else {
                format!("Per-host statistics: {h_tracked} of {h_cap} hosts")
            },
            !h_capped,
            0,
            "Raise [audit] host_capacity (about 80 KB per host) and reload.",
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
        "under_attack": cfg.bot.enabled && cfg.bot.under_attack() && cfg.bot.challenge_enabled,
        "under_attack_until_ms": (cfg.bot.under_attack() && cfg.bot.challenge_all_until_ms > 0).then_some(cfg.bot.challenge_all_until_ms),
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
    // Console values of this screen that replace denali.toml values (badges + "reset to file").
    let drift: Vec<Value> = st
        .overrides
        .lock()
        .drift(&st.base_cfg.load())
        .into_iter()
        .filter(|d| {
            d["key"]
                .as_str()
                .is_some_and(|k| k.starts_with("bot.") || k.starts_with("ai/"))
        })
        .collect();
    json!({
        "drift": drift,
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
        "challenge_all": b.under_attack(),
        "challenge_all_until_ms": (b.under_attack() && b.challenge_all_until_ms > 0).then_some(b.challenge_all_until_ms),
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
    /// With `challenge_all: true`: switch it off again after this many minutes (0 = stay on).
    minutes: Option<u64>,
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
        if v && let Some(m) = p.minutes.filter(|m| *m > 0) {
            if m > 7 * 24 * 60 {
                return err(StatusCode::BAD_REQUEST, "minutes: at most 7 days");
            }
            detail.insert("minutes".into(), json!(m));
        }
    }
    let until = match (p.challenge_all, p.minutes) {
        (Some(true), Some(m)) if m > 0 => Some(crate::core::now_ms() + m * 60_000),
        _ => None,
    };
    if let Some(v) = p.ai_default_action {
        detail.insert("ai_default_action".into(), json!(v));
    }
    if detail.is_empty() {
        return err(StatusCode::BAD_REQUEST, "nothing to change");
    }
    let r = st.update_overrides_by(actor, "bot policy", |o| {
        let b = &mut o.bot;
        if let Some(v) = p.challenge_all {
            b.challenge_all = Some(v);
            b.challenge_all_until_ms = until;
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
            st.schedule_under_attack_end();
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
                "staged_until_ms": r.staged_until_ms.filter(|u| *u > crate::core::now_ms()),
            })
        })
        .collect();
    let b = &cfg.bot;
    json!({
        "detect": st.detect.load().catalog(),
        "detect_config": cfg.detect,
        "packs": crate::detect::packs::PACKS.iter().map(|p| {
            let ids: Vec<&str> = crate::detect::packs::SIGS
                .iter()
                .filter(|s| s.pack == p.name)
                .map(|s| s.id)
                .collect();
            json!({
                "name": p.name,
                "description": p.description,
                "enabled": crate::detect::packs::pack_on(&cfg.detect.packs, p.name),
                "signatures": ids.len(),
                "hits": ids.iter().map(|id| st.audit.rule_hits(id)).sum::<u64>(),
                "console": st.overrides.lock().packs.get(p.name),
            })
        }).collect::<Vec<_>>(),
        "route_packs": cfg.routes.iter().filter_map(|r| r.packs.as_ref().map(|p| json!({
            "hosts": r.hosts,
            "packs": p,
        }))).collect::<Vec<_>>(),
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
            "store": st.bot.dist().map(|d| d.status()),
            "bans": st.bot.stats()["rate_limit_bans"],
        },
        "waf": cfg.waf,
        "geoip": st.geo.load().enabled(),
        "exclusions": exclusions_json(st),
    })
}

#[derive(Deserialize)]
pub struct RuleBody {
    rule: RuleConfig,
    /// Staged rollout: hours (1-720) the rule applies only to `rule.staged_percent` of clients.
    #[serde(default)]
    stage_hours: Option<u64>,
}

/// Apply `stage_hours` to a rule from the console.
fn stage(r: &mut RuleConfig, hours: Option<u64>) -> Result<(), String> {
    if r.staged_percent > 100 {
        return Err("staged_percent must be 0 to 100".into());
    }
    match hours {
        Some(0) => r.staged_until_ms = None,
        Some(h) if h <= 720 => r.staged_until_ms = Some(crate::core::now_ms() + h * 3_600_000),
        Some(_) => return Err("stage_hours must be 1 to 720 (30 days)".into()),
        None => {}
    }
    Ok(())
}

pub async fn create_rule(st: &Arc<AppState>, req: Request<Incoming>, actor: &str) -> Resp {
    let sc = super::scope::of(&req);
    let b: RuleBody = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let mut r = match clean_rule(b.rule) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e),
    };
    if let Err(e) = stage(&mut r, b.stage_hours) {
        return err(StatusCode::BAD_REQUEST, &e);
    }
    if let Some(sc) = &sc
        && let Err(e) = super::scope::check_hosts(sc, "rule", &r.hosts)
    {
        return err(StatusCode::FORBIDDEN, &e);
    }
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
    match st.update_overrides_by(actor, "rule created", |o| o.rules.push(r)) {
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
    let sc = super::scope::of(&req);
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
    let mut r = match clean_rule(rule) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e),
    };
    if b.stage_hours.is_none() {
        // An edit without stage_hours keeps the rule's rollout (end it with promote).
        if let Some(old) = st.overrides.lock().rules.iter().find(|x| x.id == id) {
            r.staged_until_ms = old.staged_until_ms;
            r.staged_percent = old.staged_percent;
        }
    }
    if let Err(e) = stage(&mut r, b.stage_hours) {
        return err(StatusCode::BAD_REQUEST, &e);
    }
    if let Some(sc) = &sc
        && let Err(e) = super::scope::check_hosts(sc, "rule", &r.hosts)
    {
        return err(StatusCode::FORBIDDEN, &e);
    }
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
    let res = st.update_overrides_by(actor, "rule edited", |o| {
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
    match st.update_overrides_by(actor, "rule deleted", |o| o.rules.retain(|r| r.id != id)) {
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
        loc: ev.loc.clone(),
        intel: ev
            .forensics
            .as_ref()
            .map(|f| {
                f.intel
                    .iter()
                    .map(|s| std::sync::Arc::from(s.as_str()))
                    .collect()
            })
            .unwrap_or_default(),
    };
    let norm = crate::net::path::normalize_path(&ev.path);
    f(&view, &norm, &geo)
}

/// Run a draft rule against the events in memory: how many it matches, how many of those were
/// allowed, and how many forwarded requests the rule would stop (`outcome_changes`: block and
/// challenge stop every one; a score rule those whose score would reach `block_threshold`) or
/// flagged requests an allow rule would let through (`would_let_through`).
pub fn dry_run_events(
    rule: &RuleConfig,
    events: &[Arc<Event>],
    block_threshold: u32,
) -> anyhow::Result<Value> {
    let mut r = rule.clone();
    r.enabled = Some(true);
    let set = RuleSet::compile(std::slice::from_ref(&r), &AccessConfig::default())?;
    let mut matched = 0u64;
    let mut allowed = 0u64;
    let mut changes = 0u64;
    let mut let_through = 0u64;
    let mut ips: HashSet<IpAddr> = HashSet::new();
    let mut samples = Vec::new();
    for ev in events {
        let hit = with_event_view(ev, |v, d, g| {
            let o = set.evaluate(v, d, g);
            // An allow rule matches as `bypass`, without an action or finding.
            o.bypass || o.action.is_some() || !o.findings.is_empty()
        });
        if hit {
            matched += 1;
            ips.insert(ev.client_ip);
            if ev.action == Action::Allow {
                allowed += 1;
            }
            // Forwarded and not a would-block (monitor) event.
            let forwarded =
                ev.action == Action::Allow || (ev.action == Action::Log && !ev.monitored);
            changes += u64::from(
                forwarded
                    && match r.action {
                        Some(Action::Block | Action::Challenge) => true,
                        Some(_) => false,
                        None => ev.score.saturating_add(r.score) >= block_threshold,
                    },
            );
            let_through += u64::from(r.action == Some(Action::Allow) && !forwarded);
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
        "outcome_changes": changes,
        "would_let_through": let_through,
        "unique_ips": ips.len(),
        "samples": samples,
    }))
}

pub async fn dry_run(st: &Arc<AppState>, req: Request<Incoming>) -> Resp {
    let sc = super::scope::of(&req);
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
    let events = super::scope::visible(st.audit.ring_events(), sc.as_deref());
    let threshold = st.cfg.load().waf.block_threshold;
    let r = tokio::task::spawn_blocking(move || dry_run_events(&rule, &events, threshold)).await;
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
        let mut geo = st2.geo.load().lookup(client_ip);
        geo.intel = st2.intel.set.load().lookup(client_ip);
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
        let host = headers
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok())
            .or_else(|| uri.host())
            .unwrap_or("");
        json!({
            "action": action,
            "mode": st2.mode_for(&cfg, host),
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
// Enforcement mode: global, per host, per route

/// `GET /api/mode`: the global mode (file, console, running), every explicit per-host / per-route
/// mode, and the hosts seen in recent traffic with the mode each one runs in and why.
pub fn mode_json(st: &AppState) -> Value {
    use crate::config::ModeSource;
    let cfg = st.cfg.load();
    let file = st.base_cfg.load();
    let ov = st.overrides.lock().clone();
    let global = st.mode();
    let mut explicit: Vec<Value> = cfg
        .waf
        .host_mode
        .iter()
        .map(|(p, m)| {
            json!({
                "kind": "host", "pattern": p, "mode": m,
                "source": if ov.host_modes.contains_key(p) { "console" } else { "file" },
                "file": file.waf.host_mode.get(p),
            })
        })
        .collect();
    for (i, r) in cfg.routes.iter().enumerate() {
        if let Some(m) = r.mode {
            explicit.push(json!({
                "kind": "route", "route": i, "pattern": r.hosts.join(", "), "hosts": r.hosts,
                "mode": m, "source": "file", "file": m,
            }));
        }
    }
    // Hosts seen: the events in memory (with what they did) plus the top hosts since start.
    #[derive(Default)]
    struct Seen {
        events: u64,
        would_block: u64,
        blocked: u64,
    }
    let mut seen: std::collections::BTreeMap<String, Seen> = Default::default();
    let ring = st.audit.ring_events();
    for ev in &ring {
        let h = crate::net::host::normalized_host(&ev.host);
        if h.is_empty() {
            continue;
        }
        let s = seen.entry(h).or_default();
        s.events += 1;
        if ev.monitored {
            s.would_block += 1;
        } else if matches!(ev.action, Action::Block | Action::Challenge) {
            s.blocked += 1;
        }
    }
    if let Some(top) = st.audit.stats()["top"]["hosts"].as_array() {
        for t in top {
            if let Some(k) = t["key"].as_str() {
                let h = crate::net::host::normalized_host(k);
                if !h.is_empty() {
                    seen.entry(h).or_default();
                }
            }
        }
    }
    let mut hosts: Vec<(String, Seen)> = seen.into_iter().collect();
    hosts.sort_by(|a, b| b.1.events.cmp(&a.1.events).then_with(|| a.0.cmp(&b.0)));
    hosts.truncate(500);
    let hosts: Vec<Value> = hosts
        .into_iter()
        .map(|(h, s)| {
            let (mode, source, pattern) = match cfg.mode_override(&h) {
                Some((m, ModeSource::Host(p))) => (m, "host", Some(p)),
                Some((m, ModeSource::Route(i))) => {
                    (m, "route", Some(cfg.routes[i].hosts.join(", ")))
                }
                None => (global, "global", None),
            };
            json!({
                "host": h, "mode": mode, "source": source, "pattern": pattern,
                "events": s.events, "would_block": s.would_block, "blocked": s.blocked,
            })
        })
        .collect();
    json!({
        "mode": global,
        "file_mode": file.waf.mode,
        "console_mode": ov.mode,
        "explicit": explicit,
        "hosts": hosts,
        "events_scanned": ring.len(),
    })
}

#[derive(Deserialize)]
pub struct ModeBody {
    /// null with `host` = drop the console mode of that host (back to the file / global mode).
    mode: Option<crate::core::Mode>,
    /// Host pattern (exact or `*.example.com`); absent = the global mode.
    #[serde(default)]
    host: Option<String>,
}

/// `PUT /api/mode` `{mode}` (global) or `{mode, host}` (one host pattern; mode null = reset).
/// Setting the global mode to what `denali.toml` says drops the console value instead of
/// pinning it, so a later edit of the file takes effect.
pub async fn set_mode(st: &Arc<AppState>, req: Request<Incoming>, actor: &str) -> Resp {
    let sc = super::scope::of(&req);
    let b: ModeBody = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let host = match b.host.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
        None => None,
        Some(h) => match crate::config::normalize_host_glob(h) {
            Ok(h) => Some(h),
            Err(e) => return err(StatusCode::BAD_REQUEST, &e),
        },
    };
    if let Some(sc) = &sc
        && let Err(e) = super::scope::check_hosts(sc, "mode", host.as_slice())
    {
        return err(StatusCode::FORBIDDEN, &e);
    }
    let detail;
    let r = match (&host, b.mode) {
        (None, None) => return err(StatusCode::BAD_REQUEST, "mode must be block or monitor"),
        (None, Some(m)) => {
            detail = json!({ "from": st.mode(), "to": m });
            let file = st.base_cfg.load().waf.mode;
            st.update_overrides_by(actor, "mode", |o| o.mode = (m != file).then_some(m))
        }
        (Some(h), m) => {
            let cfg = st.cfg.load();
            detail = json!({ "host": h, "from": st.mode_for(&cfg, h), "to": m });
            st.update_overrides_by(actor, "mode", |o| match m {
                Some(m) => {
                    o.host_modes.insert(h.clone(), m);
                }
                None => {
                    o.host_modes.remove(h);
                }
            })
        }
    };
    if let Err(e) = r {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("could not save: {e}"),
        );
    }
    st.audit.record_admin(actor, "mode", detail).await;
    json_ok(&mode_json(st))
}

// ------------------------------------------------------------------------------------------
// Detection exceptions (`[[detect.exclusion]]` made in the console)

/// TOML for one exclusion, to copy into denali.toml.
pub fn exclusion_toml(x: &Exclusion) -> String {
    let mut out = String::from("[[detect.exclusion]]\n");
    let fields: [(&str, &Vec<String>); 4] = [
        ("paths", &x.paths),
        ("rules", &x.rules),
        ("hosts", &x.hosts),
        ("locations", &x.locations),
    ];
    for (k, v) in fields {
        if !v.is_empty()
            && let Ok(tv) = toml::Value::try_from(v.clone())
        {
            out.push_str(&format!("{k} = {tv}\n"));
        }
    }
    if !x.description.is_empty() {
        out.push_str(&format!(
            "description = {}\n",
            toml::Value::String(x.description.clone())
        ));
    }
    out
}

/// Normalise a draft exception and check it. Returns a user-facing error.
fn clean_exclusion(mut x: Exclusion) -> Result<Exclusion, String> {
    for l in [&mut x.paths, &mut x.rules, &mut x.locations] {
        l.iter_mut().for_each(|s| *s = s.trim().to_string());
        l.retain(|s| !s.is_empty());
    }
    x.rules.iter_mut().for_each(|r| *r = r.to_ascii_lowercase());
    x.description = crate::core::truncate(x.description.trim(), 300);
    if x.paths.is_empty() || x.paths.iter().any(|p| !p.starts_with(['/', '*'])) {
        return Err("paths: at least one glob starting with '/' or '*'".into());
    }
    if x.paths.iter().any(|p| p.trim_matches('*').is_empty()) {
        return Err("paths: a bare * would cover every path; name the path".into());
    }
    if x.rules.is_empty() {
        return Err("rules: name the detection rule(s) to skip, e.g. sqli-001".into());
    }
    if x.rules.iter().any(|r| r.trim_matches('*').is_empty()) {
        return Err(
            "rules: a bare * would switch off all detection; use an allow rule for that".into(),
        );
    }
    let hosts: Result<Vec<String>, String> = x
        .hosts
        .iter()
        .map(|h| h.trim())
        .filter(|h| !h.is_empty())
        .map(crate::config::normalize_host_pattern)
        .collect();
    x.hosts = hosts?;
    for l in &x.locations {
        let kind = l.split_once(':').map_or(l.as_str(), |(k, _)| k);
        if !["path", "query", "args", "body", "header", "cookie"]
            .contains(&kind.to_ascii_lowercase().as_str())
        {
            return Err(format!(
                "locations: {l:?}; use path, query:NAME, body:NAME, header:NAME or cookie:NAME"
            ));
        }
    }
    let m = crate::detect::ExclusionMatcher::new(&x);
    if m.rule_ids().is_empty() {
        return Err(format!(
            "rules: {} match no detection rule (custom rules and bot checks cannot be excluded here; edit or narrow the rule instead)",
            x.rules.join(", ")
        ));
    }
    Ok(x)
}

#[derive(Deserialize)]
pub struct ExclusionBody {
    #[serde(default)]
    id: String,
    exclusion: Exclusion,
}

/// Run a draft exception against the events in memory: findings it would drop, and requests
/// whose outcome would change (scored without the dropped findings).
pub fn dry_run_exclusion(
    x: &Exclusion,
    events: &[Arc<Event>],
    waf: &crate::config::WafConfig,
) -> Value {
    let m = crate::detect::ExclusionMatcher::new(x);
    let (mut matched, mut dropped, mut now_pass) = (0u64, 0u64, 0u64);
    let mut ips: HashSet<IpAddr> = HashSet::new();
    let mut samples = Vec::new();
    for ev in events {
        let keep: Vec<crate::core::Finding> = ev
            .findings
            .iter()
            .filter(|f| !m.drops(&ev.host, &ev.path, &f.rule_id, &f.location))
            .cloned()
            .collect();
        let n = (ev.findings.len() - keep.len()) as u64;
        if n == 0 {
            continue;
        }
        matched += 1;
        dropped += n;
        ips.insert(ev.client_ip);
        let (before, _) = crate::proxy::decide(&ev.findings, false, None, waf);
        let (after, score) = crate::proxy::decide(&keep, false, None, waf);
        let passes = matches!(before, Action::Block | Action::Challenge)
            && !matches!(after, Action::Block | Action::Challenge);
        now_pass += u64::from(passes);
        if samples.len() < 20 {
            samples.push(json!({
                "id": ev.id, "ts_ms": ev.ts_ms, "client_ip": ev.client_ip, "method": ev.method,
                "host": ev.host, "path": ev.path, "query": ev.query, "action": ev.action,
                "monitored": ev.monitored, "score_after": score, "passes": passes,
            }));
        }
    }
    json!({
        "scanned": events.len(),
        "from_ms": events.last().map(|e| e.ts_ms),
        "to_ms": events.first().map(|e| e.ts_ms),
        "matched": matched,
        "findings_dropped": dropped,
        "would_pass": now_pass,
        "unique_ips": ips.len(),
        "rule_ids": m.rule_ids(),
        "samples": samples,
        "toml": exclusion_toml(x),
        "note": "Scored again without the dropped findings; custom rules, bans and bot checks are not replayed.",
    })
}

pub async fn exclusion_dry_run(st: &Arc<AppState>, req: Request<Incoming>) -> Resp {
    let sc = super::scope::of(&req);
    let b: ExclusionBody = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let x = match clean_exclusion(b.exclusion) {
        Ok(x) => x,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e),
    };
    let events = super::scope::visible(st.audit.ring_events(), sc.as_deref());
    let waf = st.cfg.load().waf.clone();
    match tokio::task::spawn_blocking(move || dry_run_exclusion(&x, &events, &waf)).await {
        Ok(v) => json_ok(&v),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// `POST /api/exclusions`: add a console exception (id optional, generated when empty).
pub async fn create_exclusion(st: &Arc<AppState>, req: Request<Incoming>, actor: &str) -> Resp {
    let sc = super::scope::of(&req);
    let b: ExclusionBody = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let x = match clean_exclusion(b.exclusion) {
        Ok(x) => x,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e),
    };
    let id = match b.id.trim() {
        "" => format!("ex-{:08x}", rand::random::<u32>()),
        s => s.to_string(),
    };
    if let Some(sc) = &sc {
        let old = st
            .overrides
            .lock()
            .exclusions
            .get(&id)
            .map(|o| o.hosts.clone());
        let r = super::scope::check_hosts(sc, "exception", &x.hosts)
            .and_then(|()| old.map_or(Ok(()), |h| super::scope::check_hosts(sc, "exception", &h)));
        if let Err(e) = r {
            return err(StatusCode::FORBIDDEN, &e);
        }
    }
    if id.len() > 64
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return err(
            StatusCode::BAD_REQUEST,
            "exception id: 1-64 characters, letters, digits, - _ .",
        );
    }
    if st.overrides.lock().exclusions.contains_key(&id) {
        return err(
            StatusCode::CONFLICT,
            "an exception with this id already exists",
        );
    }
    let detail = json!({ "id": id, "toml": exclusion_toml(&x) });
    match st.update_overrides_by(actor, "exception created", |o| {
        o.exclusions.insert(id.clone(), x);
    }) {
        Ok(()) => {
            st.audit
                .record_admin(actor, "exclusion_create", detail)
                .await;
            json_ok(&rules(st))
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

pub async fn delete_exclusion(st: &Arc<AppState>, id: &str, actor: &str) -> Resp {
    if !st.overrides.lock().exclusions.contains_key(id) {
        return err(
            StatusCode::NOT_FOUND,
            "only exceptions made in the console can be deleted here; edit denali.toml for the others",
        );
    }
    match st.update_overrides_by(actor, "exception deleted", |o| {
        o.exclusions.remove(id);
    }) {
        Ok(()) => {
            st.audit
                .record_admin(actor, "exclusion_delete", json!({ "id": id }))
                .await;
            json_ok(&rules(st))
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// File and console exceptions for the rules screen.
fn exclusions_json(st: &AppState) -> Vec<Value> {
    let file = st.base_cfg.load();
    let ov = st.overrides.lock();
    let row = |id: Option<&str>, x: &Exclusion| {
        json!({
            "id": id, "source": if id.is_some() { "console" } else { "file" },
            "exclusion": x, "toml": exclusion_toml(x),
        })
    };
    file.detect
        .exclusion
        .iter()
        .map(|x| row(None, x))
        .chain(ov.exclusions.iter().map(|(id, x)| row(Some(id), x)))
        .collect()
}

// ------------------------------------------------------------------------------------------
// Bans and overrides

pub fn persist_ban(st: &AppState, ip: IpAddr, secs: u64, reason: &str) -> anyhow::Result<()> {
    let now = now_ms();
    st.update_overrides_by("console", "ban saved", |o| {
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
    st.update_overrides_by("console", "ban lifted", |o| o.bans.retain(|b| b.ip != ip))
}

/// `GET /api/overrides`: the console layer, plus `drift`: every value it sets in place of a
/// `denali.toml` value, with both values (see `Overrides::drift`).
pub fn overrides_json(st: &AppState) -> Value {
    let o = st.overrides.lock().clone();
    let drift = o.drift(&st.base_cfg.load());
    json!({
        "path": st.overrides_path.as_ref().map(|p| p.display().to_string()),
        "persisted": st.overrides_path.is_some(),
        "empty": o.is_empty(),
        "drift": drift,
        "overrides": o,
    })
}

/// `DELETE /api/overrides?key=K`: reset one console value to the file's (see
/// `Overrides::reset` for the keys).
pub async fn reset_override(st: &Arc<AppState>, key: &str, actor: &str) -> Resp {
    let mut found = false;
    let r = st.update_overrides_by(actor, "reset to file", |o| found = o.reset(key));
    match r {
        Ok(()) if found => {
            st.audit
                .record_admin(actor, "overrides_reset", json!({ "key": key }))
                .await;
            json_ok(&overrides_json(st))
        }
        Ok(()) => err(StatusCode::NOT_FOUND, "the console does not set this value"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

pub async fn clear_overrides(st: &Arc<AppState>, section: &str, actor: &str) -> Resp {
    const SECTIONS: &[&str] = &[
        "all",
        "mode",
        "host_modes",
        "bot",
        "rules",
        "exclusions",
        "bans",
    ];
    if !SECTIONS.contains(&section) {
        return err(
            StatusCode::BAD_REQUEST,
            "section must be all, mode, host_modes, bot, rules, exclusions or bans",
        );
    }
    let lifted: Vec<IpAddr> = if section == "all" || section == "bans" {
        st.overrides.lock().bans.iter().map(|b| b.ip).collect()
    } else {
        Vec::new()
    };
    let r = st.update_overrides_by(actor, "discarded", |o| match section {
        "mode" => o.mode = None,
        "host_modes" => o.host_modes.clear(),
        "bot" => o.bot = Default::default(),
        "rules" => o.rules.clear(),
        "exclusions" => o.exclusions.clear(),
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

/// `POST /api/rules/{id}/toggle` `{"enabled": bool}`: switch a custom rule on or off without
/// deleting it (console rules in place, file rules through an override).
pub async fn toggle_rule(
    st: &Arc<AppState>,
    id: &str,
    req: Request<Incoming>,
    actor: &str,
) -> Resp {
    #[derive(Deserialize)]
    struct B {
        enabled: bool,
    }
    let b: B = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let console = st.overrides.lock().rules.iter().any(|r| r.id == id);
    let in_file = st.base_cfg.load().rules.iter().any(|r| r.id == id);
    if !console && !in_file {
        return err(StatusCode::NOT_FOUND, "no custom rule with this id");
    }
    let res = st.update_overrides_by(actor, "rule switched", |o| {
        if let Some(r) = o.rules.iter_mut().find(|r| r.id == id) {
            r.enabled = Some(b.enabled);
        } else {
            o.rule_enabled.insert(id.to_string(), b.enabled);
        }
    });
    match res {
        Ok(()) => {
            st.audit
                .record_admin(
                    actor,
                    "rule_toggle",
                    json!({ "id": id, "enabled": b.enabled }),
                )
                .await;
            json_ok(&rules(st))
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

/// `POST /api/rules/{id}/move` `{"dir": "up" | "down"}`: change a console rule's place among the
/// console rules (they run after the file's `[[rule]]`s, top to bottom).
pub async fn move_rule(st: &Arc<AppState>, id: &str, req: Request<Incoming>, actor: &str) -> Resp {
    #[derive(Deserialize)]
    struct B {
        dir: String,
    }
    let b: B = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let up = match b.dir.as_str() {
        "up" => true,
        "down" => false,
        _ => return err(StatusCode::BAD_REQUEST, "dir must be up or down"),
    };
    let Some(i) = st.overrides.lock().rules.iter().position(|r| r.id == id) else {
        return err(
            StatusCode::NOT_FOUND,
            "only rules created in the console can be moved; reorder [[rule]]s in denali.toml",
        );
    };
    let n = st.overrides.lock().rules.len();
    let j = if up {
        i.checked_sub(1)
    } else {
        (i + 1 < n).then_some(i + 1)
    };
    let Some(j) = j else {
        return json_ok(&rules(st));
    };
    match st.update_overrides_by(actor, "rule moved", |o| o.rules.swap(i, j)) {
        Ok(()) => {
            st.audit
                .record_admin(actor, "rule_move", json!({ "id": id, "dir": b.dir }))
                .await;
            json_ok(&rules(st))
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

/// `PUT /api/detect/rules/{id}` `{"enabled": bool}`: switch a detection rule on or off
/// everywhere (an override of `[detect] disabled_rules`; per path or host, use an exception).
pub async fn toggle_detect_rule(
    st: &Arc<AppState>,
    id: &str,
    req: Request<Incoming>,
    actor: &str,
) -> Resp {
    #[derive(Deserialize)]
    struct B {
        enabled: bool,
    }
    let b: B = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let known = st
        .detect
        .load()
        .catalog()
        .iter()
        .any(|r| r.id.eq_ignore_ascii_case(id));
    if !known {
        return err(StatusCode::NOT_FOUND, "no detection rule with this id");
    }
    let file_off = st
        .base_cfg
        .load()
        .detect
        .disabled_rules
        .iter()
        .any(|r| r.eq_ignore_ascii_case(id));
    let res = st.update_overrides_by(actor, "detection rule switched", |o| {
        // Back to what the file says: no override needed.
        if b.enabled != file_off {
            o.detect_disabled.remove(id);
        } else {
            o.detect_disabled.insert(id.to_string(), !b.enabled);
        }
    });
    match res {
        Ok(()) => {
            st.audit
                .record_admin(
                    actor,
                    "detect_rule_toggle",
                    json!({ "id": id, "enabled": b.enabled }),
                )
                .await;
            json_ok(&rules(st))
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

/// `PUT /api/detect/packs/{name}` `{"enabled": bool}`: switch a managed rule pack.
pub async fn set_pack(st: &Arc<AppState>, name: &str, req: Request<Incoming>, actor: &str) -> Resp {
    #[derive(Deserialize)]
    struct B {
        enabled: bool,
    }
    let b: B = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Some(p) = crate::detect::packs::PACKS.iter().find(|p| p.name == name) else {
        return err(StatusCode::NOT_FOUND, "no rule pack with this name");
    };
    let file_on = crate::detect::packs::pack_on(&st.base_cfg.load().detect.packs, p.name);
    let res = st.update_overrides_by(actor, "rule pack switched", |o| {
        if b.enabled == file_on {
            o.packs.remove(p.name);
        } else {
            o.packs.insert(p.name.to_string(), b.enabled);
        }
    });
    match res {
        Ok(()) => {
            st.audit
                .record_admin(
                    actor,
                    "rule_pack",
                    json!({ "pack": p.name, "enabled": b.enabled }),
                )
                .await;
            json_ok(&rules(st))
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

/// `POST /api/rules/{id}/promote`: end a console rule's staged rollout now (full action).
pub async fn promote_rule(st: &Arc<AppState>, id: &str, actor: &str) -> Resp {
    let staged = st
        .overrides
        .lock()
        .rules
        .iter()
        .find(|r| r.id == id)
        .map(|r| r.staged_until_ms.is_some());
    match staged {
        None => {
            return err(
                StatusCode::NOT_FOUND,
                "only rules created in the console can be promoted here; edit denali.toml for the others",
            );
        }
        Some(false) => return err(StatusCode::CONFLICT, "this rule is not staged"),
        Some(true) => {}
    }
    let res = st.update_overrides_by(actor, "rule promoted", |o| {
        if let Some(r) = o.rules.iter_mut().find(|r| r.id == id) {
            r.staged_until_ms = None;
            r.staged_percent = 0;
        }
    });
    match res {
        Ok(()) => {
            st.audit
                .record_admin(actor, "rule_promote", json!({ "id": id }))
                .await;
            json_ok(&rules(st))
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

/// `GET /api/health`: the machinery behind the traffic, in one answer. Upstream targets and their
/// health, connections and the inspection pool, SIEM sinks, the audit log and the event index,
/// response DLP and account-takeover protection.
pub fn health(st: &AppState) -> Value {
    let cfg = st.cfg.load();
    let d = &cfg.dlp;
    let (inflight, over_budget) = crate::dlp::inflight();
    json!({
        "proxy": crate::net::stats_json(),
        "sinks": st.audit.sinks_json(),
        "audit": st.audit.audit_info(),
        "index": st.audit.index_json(),
        "dlp": {
            "enabled": d.enabled,
            "hosts": d.hosts,
            "paths": d.paths,
            "modes": {
                "cards": d.cards, "private_keys": d.private_keys,
                "secrets": d.secrets, "errors": d.errors,
            },
            "patterns": d.patterns.iter().map(|p| &p.name).collect::<Vec<_>>(),
            "max_bytes": d.max_bytes,
            "max_inflight_mb": d.max_inflight_mb,
            "inflight_bytes": inflight,
            "over_budget": over_budget,
        },
        "ato": st.ato.load().json(crate::core::now_ms(), 50),
        "bola": st.bola.load().status(crate::core::now_ms(), 50),
        "jwt": st.jwt.load().status(crate::core::now_ms()),
        "proxy_protocol": cfg.server.proxy_protocol,
        "upstream_tls": {
            "ca_file": cfg.server.upstream_ca_file,
            "client_cert": cfg.server.upstream_client_cert.is_some(),
            "pool_max_idle": cfg.server.upstream_pool_max_idle,
        },
    })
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
