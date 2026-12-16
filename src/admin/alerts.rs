//! `GET /api/alerts` (rules, channels, history), `POST /api/alerts/test` (a test message to one
//! channel) and `POST /api/alerts/mute` (silence a rule for a while).

use super::http_util::*;
use crate::state::AppState;
use http::StatusCode;
use hyper::Request;
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

pub fn status(st: &Arc<AppState>) -> Resp {
    match st.audit.alerts() {
        Some(e) => json_ok(&e.status()),
        None => json_ok(&json!({ "enabled": false })),
    }
}

/// The alert engine has taken the console change (status reads after this show it).
async fn settled(st: &Arc<AppState>) {
    if let Some(e) = st.audit.alerts() {
        e.settled().await;
    }
}

fn engine(st: &Arc<AppState>) -> Result<Arc<crate::alert::Engine>, Resp> {
    st.audit.alerts().ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            "alerts are off: add [[alert.channel]] and [[alert.rule]] to denali.toml and reload",
        )
    })
}

pub async fn test(st: &Arc<AppState>, req: Request<Incoming>, actor: &str) -> Resp {
    #[derive(Deserialize)]
    struct B {
        channel: String,
    }
    let b: B = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let e = match engine(st) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let r = e.test(&b.channel).await;
    st.audit
        .record_admin(
            actor,
            "alert_test",
            json!({ "channel": b.channel, "ok": r.is_ok(), "error": r.as_ref().err() }),
        )
        .await;
    match r {
        Ok(n) => json_ok(&json!({ "ok": true, "channel": b.channel, "attempts": n })),
        Err(msg) => err(StatusCode::BAD_GATEWAY, &format!("{}: {msg}", b.channel)),
    }
}

pub async fn mute(st: &Arc<AppState>, req: Request<Incoming>, actor: &str) -> Resp {
    #[derive(Deserialize)]
    struct B {
        rule: String,
        #[serde(default)]
        minutes: u64,
    }
    let b: B = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let e = match engine(st) {
        Ok(e) => e,
        Err(r) => return r,
    };
    match e.mute(&b.rule, b.minutes) {
        Ok(until) => {
            st.audit
                .record_admin(
                    actor,
                    "alert_mute",
                    json!({ "rule": b.rule, "minutes": b.minutes }),
                )
                .await;
            json_ok(&json!({ "ok": true, "rule": b.rule, "muted_until_ms": until }))
        }
        Err(m) => err(StatusCode::NOT_FOUND, &m),
    }
}

/// Secret fields of a channel: never sent back to the console.
const CHANNEL_SECRETS: &[&str] = &["bot_token", "hmac_secret", "url"];

/// `GET /api/alerts/config` (admin): the effective channels and rules, each marked `file` or
/// `console`, with secrets replaced by `"(set)"`.
pub fn config(st: &Arc<AppState>) -> Resp {
    let cfg = st.cfg.load();
    let ov = st.overrides.lock().clone();
    let channels: Vec<Value> = cfg
        .alert
        .channels
        .iter()
        .map(|c| {
            let mut v = serde_json::to_value(c).unwrap_or_default();
            for k in CHANNEL_SECRETS {
                // Slack and webhook URLs carry their secret in the path.
                let secret = *k != "url" || c.kind != crate::alert::config::ChannelKind::Webhook;
                if secret && v.get(*k).is_some_and(|x| !x.is_null()) {
                    v[*k] = json!("(set)");
                }
            }
            v["source"] = json!(if ov.alert_channels.contains_key(&c.name) {
                "console"
            } else {
                "file"
            });
            v
        })
        .collect();
    let rules: Vec<Value> = cfg
        .alert
        .rules
        .iter()
        .map(|r| {
            let mut v = serde_json::to_value(r).unwrap_or_default();
            v["source"] = json!(if ov.alert_rules.contains_key(&r.name) {
                "console"
            } else {
                "file"
            });
            v
        })
        .collect();
    json_ok(&json!({ "channels": channels, "rules": rules }))
}

fn valid_name(n: &str) -> Result<String, Resp> {
    let n = n.trim();
    if n.is_empty()
        || n.len() > 64
        || !n
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "name: 1-64 letters, digits, '-', '_' or '.'",
        ));
    }
    Ok(n.to_string())
}

/// `PUT /api/alerts/channels/{name}` (admin): create or replace a console channel. A secret sent
/// as `"(set)"` or left out keeps the stored one.
pub async fn put_channel(
    st: &Arc<AppState>,
    name: &str,
    req: Request<Incoming>,
    actor: &str,
) -> Resp {
    let name = match valid_name(name) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let mut body: Value = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    // Keep stored secrets the console never saw.
    let prev = st
        .cfg
        .load()
        .alert
        .channels
        .iter()
        .find(|c| c.name == name)
        .map(|c| serde_json::to_value(c).unwrap_or_default());
    if let (Some(prev), Some(o)) = (prev, body.as_object_mut()) {
        for k in CHANNEL_SECRETS {
            let keep = o.get(*k).is_none_or(|v| v.is_null() || v == "(set)");
            if keep && let Some(p) = prev.get(*k).filter(|p| !p.is_null()) {
                o.insert((*k).to_string(), p.clone());
            }
        }
    }
    if let Some(o) = body.as_object_mut() {
        o.insert("name".into(), json!(name));
        o.remove("source");
    }
    let ch: crate::alert::config::ChannelConfig = match serde_json::from_value(body) {
        Ok(c) => c,
        Err(e) => return err(StatusCode::BAD_REQUEST, &format!("channel: {e}")),
    };
    let kind = ch.kind.as_str();
    match st.update_overrides_by(actor, "alert_channel", |o| {
        o.alert_channels.insert(name.clone(), ch);
    }) {
        Ok(()) => {
            settled(st).await;
            st.audit
                .record_admin(
                    actor,
                    "alert_channel_put",
                    json!({ "name": name, "type": kind }),
                )
                .await;
            config(st)
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

/// `PUT /api/alerts/rules/{name}` (admin): create or replace a console rule.
pub async fn put_rule(st: &Arc<AppState>, name: &str, req: Request<Incoming>, actor: &str) -> Resp {
    let name = match valid_name(name) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let mut body: Value = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if let Some(o) = body.as_object_mut() {
        o.insert("name".into(), json!(name));
        o.remove("source");
    }
    let rule: crate::alert::config::AlertRule = match serde_json::from_value(body) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, &format!("rule: {e}")),
    };
    match st.update_overrides_by(actor, "alert_rule", |o| {
        o.alert_rules.insert(name.clone(), rule);
    }) {
        Ok(()) => {
            settled(st).await;
            st.audit
                .record_admin(actor, "alert_rule_put", json!({ "name": name }))
                .await;
            config(st)
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

/// `DELETE /api/alerts/channels/{name}` or `/rules/{name}` (admin): remove a console entry (a
/// channel or rule of denali.toml comes back if the console replaced it).
pub async fn delete(st: &Arc<AppState>, what: &str, name: &str, actor: &str) -> Resp {
    let name = name.to_string();
    let present = {
        let o = st.overrides.lock();
        if what == "channels" {
            o.alert_channels.contains_key(&name)
        } else {
            o.alert_rules.contains_key(&name)
        }
    };
    if !present {
        return err(
            StatusCode::NOT_FOUND,
            "no console entry by that name (entries from denali.toml are changed there)",
        );
    }
    let r = st.update_overrides_by(actor, "alert_delete", |o| {
        if what == "channels" {
            o.alert_channels.remove(&name);
        } else {
            o.alert_rules.remove(&name);
        }
    });
    match r {
        Ok(()) => {
            settled(st).await;
            st.audit
                .record_admin(actor, "alert_delete", json!({ "what": what, "name": name }))
                .await;
            config(st)
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}
