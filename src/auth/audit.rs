//! Structured sign-in events. The auth module returns them; the admin module writes them to the
//! tamper-evident audit chain (`AuditLog::record_admin(actor, action, details)`).

use super::roles::Role;
use super::session::ProviderKind;
use serde::Serialize;
use serde_json::{Value, json};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthEventKind {
    LoginSuccess,
    LoginFailure,
    Logout,
    LogoutEverywhere,
    SessionRevoked,
}

impl AuthEventKind {
    /// Action name for the audit chain.
    pub fn action(self) -> &'static str {
        match self {
            AuthEventKind::LoginSuccess => "auth.login",
            AuthEventKind::LoginFailure => "auth.login_failed",
            AuthEventKind::Logout => "auth.logout",
            AuthEventKind::LogoutEverywhere => "auth.logout_everywhere",
            AuthEventKind::SessionRevoked => "auth.session_revoked",
        }
    }
}

/// One sign-in related event. Never contains a password, token, code or cookie value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuthEvent {
    pub ts_ms: u64,
    pub kind: AuthEventKind,
    /// Provider id (`keycloak`, `corp-ad`, `break-glass`), or `unknown` when the request named none.
    pub provider: String,
    pub provider_kind: Option<ProviderKind>,
    /// Username as typed or as the IdP returned it (truncated, control characters removed).
    pub username: Option<String>,
    /// Stable subject (`oidc:keycloak:<sub>`), on success.
    pub subject: Option<String>,
    pub role: Option<Role>,
    pub ip: IpAddr,
    pub user_agent: Option<String>,
    /// Failure reason code (see `AuthError::code`).
    pub reason: Option<&'static str>,
    /// Public session id (on success / logout / revoke).
    pub session_id: Option<String>,
    /// Sessions removed (logout everywhere).
    pub count: Option<usize>,
}

impl AuthEvent {
    pub(crate) fn new(
        kind: AuthEventKind,
        provider: &str,
        provider_kind: Option<ProviderKind>,
        ip: IpAddr,
        user_agent: Option<&str>,
    ) -> Self {
        Self {
            ts_ms: crate::core::now_ms(),
            kind,
            provider: clean(provider, 64),
            provider_kind,
            username: None,
            subject: None,
            role: None,
            ip,
            user_agent: user_agent.map(|u| clean(u, 200)),
            reason: None,
            session_id: None,
            count: None,
        }
    }

    pub(crate) fn user(mut self, u: &str) -> Self {
        if !u.is_empty() {
            self.username = Some(clean(u, 128));
        }
        self
    }

    /// `(actor, action, details)` for `AuditLog::record_admin`.
    pub fn audit_parts(&self) -> (String, &'static str, Value) {
        let who = self
            .username
            .as_deref()
            .or(self.subject.as_deref())
            .unwrap_or("-");
        let actor = format!("{} ({} via {})", self.ip, who, self.provider);
        let details = serde_json::to_value(self).unwrap_or_else(|_| json!({}));
        (actor, self.kind.action(), details)
    }
}

/// Truncate and drop control characters so a hostile username cannot forge log lines.
pub(crate) fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_and_cleaning() {
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let mut e = AuthEvent::new(
            AuthEventKind::LoginFailure,
            "corp-ad",
            Some(ProviderKind::Ldap),
            ip,
            Some("curl/8"),
        )
        .user("eve\n2026-01-01 forged line");
        e.reason = Some("invalid_credentials");
        let (actor, action, details) = e.audit_parts();
        assert_eq!(action, "auth.login_failed");
        assert!(actor.contains("192.0.2.7") && actor.contains("corp-ad"));
        assert!(!actor.contains('\n'));
        assert_eq!(details["reason"], "invalid_credentials");
        assert_eq!(details["provider_kind"], "ldap");
        assert_eq!(clean(&"x".repeat(500), 128).len(), 128);
    }
}
