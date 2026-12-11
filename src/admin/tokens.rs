//! `/api/tokens`: personal API access tokens (see `crate::auth::tokens`).
//!
//! * `GET /api/tokens`: your own tokens; admins see everyone's.
//! * `POST /api/tokens {name, role, expires_in_days}`: create one. Only a signed-in user (console
//!   session) or the break-glass admin can create tokens; a token cannot create tokens. The role
//!   can never be higher than the creator's. The token is in this response only.
//! * `DELETE /api/tokens/{id}`: revoke (owner or admin).

use super::Auth;
use super::http_util::*;
use crate::auth::{self, Role, tokens};
use crate::core::now_ms;
use crate::state::AppState;
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

impl Auth {
    /// Stable subject of the caller (None in open mode).
    pub(super) fn subject(&self) -> Option<String> {
        match self {
            Auth::Open => None,
            Auth::Bearer => Some(auth::BREAK_GLASS_ID.into()),
            Auth::Session(s) => Some(s.identity.subject.clone()),
            Auth::Token(t) => Some(t.record.owner.subject.clone()),
        }
    }
}

/// Send a created or revoked token to the other cluster nodes.
pub(super) fn replicate(st: &AppState, rec: &tokens::TokenRecord) {
    if let Some(c) = st.cluster() {
        c.record_token(&rec.id, rec.replicated_json());
    }
}

/// Hourly: drop tokens that expired more than 30 days ago (here and, as deletes, cluster-wide).
pub(super) fn spawn_maintenance(st: Arc<AppState>) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(3600));
        loop {
            t.tick().await;
            let s = st.clone();
            let gone = tokio::task::spawn_blocking(move || s.auth.tokens.purge(now_ms()))
                .await
                .unwrap_or_default();
            if let Some(c) = st.cluster() {
                for id in &gone {
                    c.record_token(id, Value::Null);
                }
            }
        }
    });
}

pub(super) async fn route(
    st: &Arc<AppState>,
    req: Request<Incoming>,
    method: &Method,
    path: &str,
    who: &Auth,
    actor: &str,
) -> Resp {
    match (method, path) {
        (&Method::GET, "/api/tokens") => list(st, who),
        (&Method::POST, "/api/tokens") => create(st, req, who, actor).await,
        (&Method::DELETE, p) if p.starts_with("/api/tokens/") => {
            let id = percent_decode(&p["/api/tokens/".len()..]);
            revoke(st, &id, who, actor).await
        }
        _ => err(StatusCode::NOT_FOUND, "no such endpoint"),
    }
}

fn list(st: &AppState, who: &Auth) -> Resp {
    let now = now_ms();
    let admin = who.role() == Role::Admin;
    let me = who.subject();
    let tokens: Vec<Value> = st
        .auth
        .tokens
        .list()
        .iter()
        .filter(|r| admin || me.as_deref() == Some(r.owner.subject.as_str()))
        .map(|r| {
            let mut v = r.public_json(now);
            v["mine"] = json!(me.as_deref() == Some(r.owner.subject.as_str()));
            v["current"] = json!(matches!(who, Auth::Token(t) if t.record.id == r.id));
            v
        })
        .collect();
    let cfg = st.cfg.load();
    json_ok(&json!({
        "tokens": tokens,
        "all": admin,
        "settings": cfg.auth.api_tokens,
        "enabled": st.auth.tokens_enabled(),
        "can_create": can_create(who).is_ok() && st.auth.tokens_enabled(),
        "your_role": who.role(),
        "persisted": st.auth.tokens.path().is_some(),
        "path": st.auth.tokens.path().map(|p| p.display().to_string()),
        "replicated": st.cluster().is_some(),
    }))
}

/// Who may mint tokens: signed-in console users and the break-glass admin, not tokens.
fn can_create(who: &Auth) -> Result<(), (StatusCode, &'static str)> {
    match who {
        Auth::Session(_) | Auth::Bearer => Ok(()),
        Auth::Open => Err((
            StatusCode::BAD_REQUEST,
            "API tokens need a sign-in method: configure admin.token, OIDC or LDAP first",
        )),
        Auth::Token(_) => Err((
            StatusCode::FORBIDDEN,
            "an API token cannot create tokens; sign in to the console or use the break-glass admin token",
        )),
    }
}

fn owner_of(who: &Auth) -> Option<tokens::TokenOwner> {
    match who {
        Auth::Session(s) => Some(tokens::TokenOwner {
            subject: s.identity.subject.clone(),
            provider: s.identity.provider.clone(),
            kind: s.identity.kind,
            username: s.identity.username.clone(),
            display_name: s.identity.display_name.clone(),
        }),
        Auth::Bearer => Some(tokens::TokenOwner {
            subject: auth::BREAK_GLASS_ID.into(),
            provider: auth::BREAK_GLASS_ID.into(),
            kind: auth::ProviderKind::BreakGlass,
            username: auth::BREAK_GLASS_ID.into(),
            display_name: Some("Break-glass admin".into()),
        }),
        _ => None,
    }
}

async fn create(st: &Arc<AppState>, req: Request<Incoming>, who: &Auth, actor: &str) -> Resp {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        name: String,
        #[serde(default)]
        role: Option<Role>,
        /// Limit the token to these hosts (inside the creator's own host scope, if any).
        #[serde(default)]
        hosts: Vec<String>,
        #[serde(default)]
        expires_in_days: Option<u64>,
    }
    if !st.auth.tokens_enabled() {
        return err(
            StatusCode::FORBIDDEN,
            "API tokens are disabled (auth.api_tokens.enabled = false)",
        );
    }
    if let Err((code, msg)) = can_create(who) {
        return err(code, msg);
    }
    let b: Body = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let name = match tokens::clean_name(&b.name) {
        Ok(n) => n,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    let mine = who.role();
    let role = b.role.unwrap_or(Role::Viewer);
    if role > mine {
        return json_resp(
            StatusCode::FORBIDDEN,
            &json!({
                "error": format!("a token cannot have a higher role than yours: you are {mine}, the token asks for {role}"),
                "role": mine,
            }),
        );
    }
    let mut hosts = Vec::with_capacity(b.hosts.len());
    for h in &b.hosts {
        match crate::config::normalize_host_pattern(h) {
            Ok(h) if !hosts.contains(&h) => hosts.push(h),
            Ok(_) => {}
            Err(e) => return err(StatusCode::BAD_REQUEST, &format!("hosts: {e}")),
        }
    }
    let hosts = match (who.hosts(), hosts.is_empty()) {
        (None, true) => None,
        (None, false) => Some(hosts),
        (Some(mine), true) => Some(mine.to_vec()),
        (Some(mine), false) => match super::scope::check_hosts(mine, "token", &hosts) {
            Ok(()) => Some(hosts),
            Err(e) => return err(StatusCode::FORBIDDEN, &e),
        },
    };
    let now = now_ms();
    let cfg = st.cfg.load().auth.api_tokens.clone();
    let expires_ms = match cfg.expiry_ms(b.expires_in_days, now) {
        Ok(e) => e,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e),
    };
    let Some(owner) = owner_of(who) else {
        return err(StatusCode::FORBIDDEN, "cannot tell who owns this token");
    };
    if st.auth.tokens.active_count(&owner.subject, now) >= cfg.max_per_user {
        return err(
            StatusCode::CONFLICT,
            &format!(
                "you already have {} active tokens (auth.api_tokens.max_per_user); revoke one first",
                cfg.max_per_user
            ),
        );
    }
    let s = st.clone();
    let created = tokio::task::spawn_blocking(move || {
        s.auth
            .tokens
            .create_scoped(owner, name, role, expires_ms, now, hosts)
    })
    .await;
    let new = match created {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("could not save the token: {e}"),
            );
        }
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let r = &new.record;
    replicate(st, r);
    st.audit
        .record_admin(
            actor,
            "auth.token_created",
            json!({
                "token_id": r.id, "name": r.name, "role": r.role, "expires_ms": r.expires_ms, "hosts": r.hosts,
                "owner": r.owner.subject, "owner_username": r.owner.username, "provider": r.owner.provider,
            }),
        )
        .await;
    let mut out = r.public_json(now);
    out["token"] = json!(new.token);
    out["warning"] = json!("Store this token now: it is not shown again.");
    out["persisted"] = json!(st.auth.tokens.path().is_some());
    json_resp(StatusCode::CREATED, &out)
}

async fn revoke(st: &Arc<AppState>, id: &str, who: &Auth, actor: &str) -> Resp {
    let Some(rec) = st.auth.tokens.get(id) else {
        return err(StatusCode::NOT_FOUND, "no token with this id");
    };
    let admin = who.role() == Role::Admin;
    if !admin && who.subject().as_deref() != Some(rec.owner.subject.as_str()) {
        // Same answer as a missing id: token ids of other users are not confirmed.
        return err(StatusCode::NOT_FOUND, "no token with this id");
    }
    let s = st.clone();
    let (id2, by) = (id.to_string(), actor.to_string());
    let r = tokio::task::spawn_blocking(move || s.auth.tokens.revoke(&id2, &by, now_ms())).await;
    let Ok(Some((rec, changed))) = r else {
        return err(StatusCode::NOT_FOUND, "no token with this id");
    };
    if changed {
        replicate(st, &rec);
        st.audit
            .record_admin(
                actor,
                "auth.token_revoked",
                json!({
                    "token_id": rec.id, "name": rec.name, "role": rec.role,
                    "owner": rec.owner.subject, "owner_username": rec.owner.username, "provider": rec.owner.provider,
                }),
            )
            .await;
    }
    json_ok(&json!({ "ok": true, "id": rec.id, "already_revoked": !changed }))
}

/// "Sign out everywhere" with `revoke_tokens`: revoke every token of the subject.
pub(super) async fn revoke_all_of(st: &Arc<AppState>, subject: &str, actor: &str) -> usize {
    let s = st.clone();
    let (sub, by) = (subject.to_string(), actor.to_string());
    let gone =
        tokio::task::spawn_blocking(move || s.auth.tokens.revoke_subject(&sub, &by, now_ms()))
            .await
            .unwrap_or_default();
    for r in &gone {
        replicate(st, r);
    }
    if !gone.is_empty() {
        st.audit
            .record_admin(
                actor,
                "auth.tokens_revoked",
                json!({
                    "owner": subject,
                    "count": gone.len(),
                    "token_ids": gone.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
                }),
            )
            .await;
    }
    gone.len()
}
