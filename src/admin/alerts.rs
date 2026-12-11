//! `GET /api/alerts` (rules, channels, history), `POST /api/alerts/test` (a test message to one
//! channel) and `POST /api/alerts/mute` (silence a rule for a while).

use super::http_util::*;
use crate::state::AppState;
use http::StatusCode;
use hyper::Request;
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

pub fn status(st: &Arc<AppState>) -> Resp {
    match st.audit.alerts() {
        Some(e) => json_ok(&e.status()),
        None => json_ok(&json!({ "enabled": false })),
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
