//! `/api/identity/*` (admin only): sign-in providers and their status, the role mapping, the LDAP
//! connection test and live sessions with revoke.

use super::Auth;
use super::http_util::*;
use crate::auth;
use crate::state::AppState;
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use serde_json::{Value, json};
use std::sync::Arc;

pub(super) async fn route(
    st: &Arc<AppState>,
    req: Request<Incoming>,
    method: &Method,
    path: &str,
    who: &Auth,
    meta: &auth::RequestMeta,
    actor: &str,
) -> Resp {
    let svc = &st.auth;
    let rest = &path["/api/identity/".len()..];
    if rest == "users" || rest.starts_with("users/") {
        return super::users::route(st, req, method, rest, actor).await;
    }
    match (method, rest) {
        (&Method::GET, "providers") => {
            let cfg = st.cfg.load();
            let view = cfg.auth.redacted_view();
            let role_maps: Vec<Value> = cfg
                .auth
                .oidc
                .iter()
                .map(|o| json!({ "provider": o.id, "kind": "oidc", "default_role": o.default_role, "role_map": o.role_map }))
                .chain(cfg.auth.ldap.iter().map(|l| {
                    json!({ "provider": l.id, "kind": "ldap", "default_role": l.default_role, "role_map": l.role_map })
                }))
                .collect();
            json_ok(&json!({
                "providers": svc.providers_status_json().await,
                "role_maps": role_maps,
                "settings": {
                    "public_url": view["public_url"],
                    "session_ttl_secs": view["session_ttl_secs"],
                    "session_idle_secs": view["session_idle_secs"],
                    "max_sessions": view["max_sessions"],
                    "max_sessions_per_user": view["max_sessions_per_user"],
                    "break_glass": view["break_glass"],
                    "lockout_secs": view["lockout_secs"],
                },
                "endpoints": auth::ENDPOINTS.iter().map(|e| json!({
                    "method": e.method, "path": e.path, "action": e.action, "role": e.action.min_role(),
                })).collect::<Vec<_>>(),
            }))
        }
        (&Method::POST, p) if p.starts_with("ldap/") && p.ends_with("/test") => {
            let id = percent_decode(&p["ldap/".len()..p.len() - "/test".len()]);
            match svc.test_ldap(&id).await {
                Some(checks) => {
                    st.audit
                        .record_admin(
                            actor,
                            "auth.ldap_test",
                            json!({ "provider": id, "ok": checks.iter().all(|c| c.ok) }),
                        )
                        .await;
                    json_ok(&json!({ "provider": id, "servers": checks }))
                }
                None => err(StatusCode::NOT_FOUND, "no LDAP provider with this id"),
            }
        }
        (&Method::GET, "sessions") => {
            let current = match who {
                Auth::Session(s) => Some(s.id.clone()),
                _ => None,
            };
            let list: Vec<Value> = auth::list_sessions(svc)
                .into_iter()
                .map(|s| {
                    json!({
                        "id": s.id,
                        "current": current.as_deref() == Some(s.id.as_str()),
                        "username": s.identity.username,
                        "display_name": s.identity.display_name,
                        "provider": s.identity.provider,
                        "kind": s.identity.kind,
                        "role": s.role,
                        "ip": s.ip,
                        "user_agent": s.user_agent,
                        "created_ms": s.created_ms,
                        "last_seen_ms": s.last_seen_ms,
                        "expires_ms": s.expires_ms,
                    })
                })
                .collect();
            json_ok(&json!({ "sessions": list }))
        }
        (&Method::DELETE, p) if p.starts_with("sessions/") => {
            let id = percent_decode(&p["sessions/".len()..]);
            let done = match who {
                Auth::Session(s) => match auth::revoke_session(svc, &id, s, meta) {
                    Some(ev) => {
                        let (a, action, detail) = ev.audit_parts();
                        st.audit.record_admin(&a, action, detail).await;
                        true
                    }
                    None => false,
                },
                _ => match svc.sessions.revoke(&id) {
                    Some(s) => {
                        st.audit
                            .record_admin(
                                actor,
                                "auth.session_revoked",
                                json!({ "session_id": s.id, "subject": s.identity.subject, "provider": s.identity.provider }),
                            )
                            .await;
                        true
                    }
                    None => false,
                },
            };
            if done {
                json_ok(&json!({ "ok": true, "id": id }))
            } else {
                err(StatusCode::NOT_FOUND, "no live session with this id")
            }
        }
        _ => err(StatusCode::NOT_FOUND, "no such endpoint"),
    }
}
