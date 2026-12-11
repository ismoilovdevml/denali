//! Local console users (`/api/identity/users`, admin only) and the own-password change
//! (`POST /api/session/password`, any local user).

use super::http_util::*;
use crate::auth::local::{self, LocalUser};
use crate::auth::{Role, session::ProviderKind};
use crate::core::now_ms;
use crate::state::AppState;
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Body {
    username: Option<String>,
    password: Option<String>,
    role: Option<Role>,
    /// `null` or absent = every host; a list = only these.
    hosts: Option<Vec<String>>,
    /// Clear the host limit (every host).
    all_hosts: bool,
    display_name: Option<String>,
    email: Option<String>,
    disabled: Option<bool>,
}

fn list(st: &AppState) -> Value {
    json!({
        "users": st.auth.users.list().iter().map(LocalUser::public_json).collect::<Vec<_>>(),
        "persisted": st.auth.users.persisted(),
        "min_password": local::MIN_PASSWORD,
    })
}

fn clean_hosts(hosts: Vec<String>) -> Result<Option<Vec<String>>, String> {
    let mut out = Vec::new();
    for h in hosts {
        let h = crate::config::normalize_host_pattern(&h).map_err(|e| format!("hosts: {e}"))?;
        if !out.contains(&h) {
            out.push(h);
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

fn text(v: Option<String>, max: usize) -> Option<String> {
    v.map(|s| crate::core::truncate(s.trim(), max))
        .filter(|s| !s.is_empty())
}

async fn hash(pw: String) -> String {
    tokio::task::spawn_blocking(move || local::hash_password(&pw))
        .await
        .unwrap_or_default()
}

/// Sign out a user's sessions and revoke their tokens (deleted, disabled or password reset).
fn end_access(st: &AppState, username: &str, by: &str, tokens: bool) {
    let subject = format!("{}:{username}", local::LOCAL_ID);
    st.auth.sessions.remove_subject(&subject);
    if tokens {
        for r in st.auth.tokens.revoke_subject(&subject, by, now_ms()) {
            if let Some(c) = st.cluster() {
                c.record_token(&r.id, r.replicated_json());
            }
        }
    }
}

fn replicate(st: &AppState, username: &str) {
    if let Some(c) = st.cluster() {
        let v = st
            .auth
            .users
            .get(username)
            .map(|u| serde_json::to_value(u).unwrap_or(Value::Null))
            .unwrap_or(Value::Null);
        c.record_user(username, v);
    }
}

pub(super) async fn route(
    st: &Arc<AppState>,
    req: Request<Incoming>,
    method: &Method,
    rest: &str,
    actor: &str,
) -> Resp {
    let name = rest.strip_prefix("users/").map(percent_decode);
    match (method, name) {
        (&Method::GET, None) => json_ok(&list(st)),
        (&Method::POST, None) => create(st, req, actor).await,
        (&Method::PUT, Some(n)) => update(st, &n, req, actor).await,
        (&Method::DELETE, Some(n)) => {
            let n = n.to_lowercase();
            match st.auth.users.remove(&n) {
                Ok(true) => {
                    end_access(st, &n, actor, true);
                    replicate(st, &n);
                    st.audit
                        .record_admin(actor, "local_user_delete", json!({ "username": n }))
                        .await;
                    json_ok(&list(st))
                }
                Ok(false) => err(StatusCode::NOT_FOUND, "no such local user"),
                Err(e) => err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("could not save: {e}"),
                ),
            }
        }
        _ => err(StatusCode::NOT_FOUND, "no such endpoint"),
    }
}

async fn create(st: &Arc<AppState>, req: Request<Incoming>, actor: &str) -> Resp {
    let b: Body = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let username = match local::clean_username(b.username.as_deref().unwrap_or("")) {
        Ok(u) => u,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e),
    };
    if st.auth.users.get(&username).is_some() {
        return err(StatusCode::CONFLICT, "a local user with this name exists");
    }
    let Some(pw) = b.password else {
        return err(StatusCode::BAD_REQUEST, "password is required");
    };
    if let Err(e) = local::check_password(&username, &pw) {
        return err(StatusCode::BAD_REQUEST, &e);
    }
    let hosts = match clean_hosts(b.hosts.unwrap_or_default()) {
        Ok(h) => h,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e),
    };
    let now = now_ms();
    let u = LocalUser {
        username: username.clone(),
        display_name: text(b.display_name, 120),
        email: text(b.email, 254),
        role: b.role.unwrap_or(Role::Viewer),
        hosts,
        hash: hash(pw).await,
        disabled: b.disabled.unwrap_or(false),
        created_ms: now,
        updated_ms: now,
        password_changed_ms: now,
        created_by: Some(actor.to_string()),
    };
    if let Err(e) = st.auth.users.put(u.clone()) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("could not save: {e}"),
        );
    }
    replicate(st, &username);
    st.audit
        .record_admin(
            actor,
            "local_user_create",
            json!({ "username": username, "role": u.role, "hosts": u.hosts }),
        )
        .await;
    json_resp(StatusCode::CREATED, &list(st))
}

async fn update(st: &Arc<AppState>, name: &str, req: Request<Incoming>, actor: &str) -> Resp {
    let b: Body = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Some(mut u) = st.auth.users.get(name) else {
        return err(StatusCode::NOT_FOUND, "no such local user");
    };
    let mut changed = Vec::new();
    let mut end = false;
    if let Some(r) = b.role
        && r != u.role
    {
        u.role = r;
        changed.push("role");
        end = true;
    }
    if b.all_hosts && u.hosts.is_some() {
        u.hosts = None;
        changed.push("hosts");
        end = true;
    } else if let Some(h) = b.hosts {
        match clean_hosts(h) {
            Ok(h) if h != u.hosts => {
                u.hosts = h;
                changed.push("hosts");
                end = true;
            }
            Ok(_) => {}
            Err(e) => return err(StatusCode::BAD_REQUEST, &e),
        }
    }
    if let Some(d) = b.disabled
        && d != u.disabled
    {
        u.disabled = d;
        changed.push(if d { "disabled" } else { "enabled" });
        end |= d;
    }
    if b.display_name.is_some() {
        u.display_name = text(b.display_name, 120);
        changed.push("display_name");
    }
    if b.email.is_some() {
        u.email = text(b.email, 254);
        changed.push("email");
    }
    if let Some(pw) = b.password {
        if let Err(e) = local::check_password(&u.username, &pw) {
            return err(StatusCode::BAD_REQUEST, &e);
        }
        u.hash = hash(pw).await;
        u.password_changed_ms = now_ms();
        changed.push("password");
        end = true;
    }
    if changed.is_empty() {
        return json_ok(&list(st));
    }
    u.updated_ms = now_ms();
    if let Err(e) = st.auth.users.put(u.clone()) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("could not save: {e}"),
        );
    }
    // New role, hosts or password, or disabled: open sessions end and API tokens are revoked
    // (both carry the old role and hosts).
    if end {
        end_access(st, &u.username, actor, true);
    }
    replicate(st, &u.username);
    st.audit
        .record_admin(
            actor,
            "local_user_update",
            json!({ "username": u.username, "changed": changed }),
        )
        .await;
    json_ok(&list(st))
}

/// `POST /api/session/password` `{"current": "...", "new": "..."}`: a local user changes their
/// own password. Other sessions of the user end.
pub(super) async fn change_own(
    st: &Arc<AppState>,
    req: Request<Incoming>,
    session: &crate::auth::Session,
    actor: &str,
) -> Resp {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct B {
        current: String,
        new: String,
    }
    if session.identity.kind != ProviderKind::Local {
        return err(
            StatusCode::BAD_REQUEST,
            "only local users have a password here; change it with your identity provider",
        );
    }
    let b: B = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let name = session.identity.username.clone();
    let Some(mut u) = st.auth.users.get(&name) else {
        return err(StatusCode::NOT_FOUND, "your account no longer exists");
    };
    let (cur, hash_now) = (b.current.clone(), u.hash.clone());
    let ok = tokio::task::spawn_blocking(move || local::verify_password(&cur, &hash_now))
        .await
        .unwrap_or(false);
    if !ok {
        return err(StatusCode::FORBIDDEN, "the current password is wrong");
    }
    if let Err(e) = local::check_password(&name, &b.new) {
        return err(StatusCode::BAD_REQUEST, &e);
    }
    if b.new == b.current {
        return err(
            StatusCode::BAD_REQUEST,
            "the new password is the same as the current one",
        );
    }
    u.hash = hash(b.new).await;
    u.password_changed_ms = now_ms();
    u.updated_ms = u.password_changed_ms;
    if let Err(e) = st.auth.users.put(u) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("could not save: {e}"),
        );
    }
    // Other sessions of this user end; this one stays.
    let subject = session.identity.subject.clone();
    let keep = session.id.clone();
    st.auth.sessions.remove_subject_except(&subject, &keep);
    replicate(st, &name);
    st.audit
        .record_admin(actor, "password_change", json!({ "username": name }))
        .await;
    json_ok(&json!({ "ok": true }))
}
