//! `bearer_auth`: API tokens next to the break-glass token, per-IP limit, provider removal.

use super::tokens::TokenOwner;
use super::*;

fn owner(provider: &str, kind: ProviderKind) -> TokenOwner {
    TokenOwner {
        subject: format!("{provider}:alice"),
        provider: provider.into(),
        kind,
        username: "alice".into(),
        display_name: Some("Alice".into()),
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn token_and_break_glass_bearer() {
    let s = AuthService::new(&AuthConfig::default(), Some("break-glass-token-123".into())).unwrap();
    let n = s
        .tokens
        .create(
            owner(BREAK_GLASS_ID, ProviderKind::BreakGlass),
            "ci".into(),
            Role::Operator,
            None,
            now_ms(),
        )
        .unwrap();
    match bearer_auth(&s, &format!("Bearer {}", n.token), ip("192.0.2.1")) {
        (BearerOutcome::Token(rec, id), flush) => {
            assert_eq!(rec.role, Role::Operator);
            assert_eq!(id.username, "alice");
            assert!(flush, "first use is saved");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        bearer_auth(&s, "Bearer break-glass-token-123", ip("192.0.2.1")).0,
        BearerOutcome::BreakGlass(_, Role::Admin)
    ));
    // Revoked: refused, and the record is reported for the audit trail.
    s.tokens.revoke(&n.record.id, "test", now_ms());
    match bearer_auth(&s, &format!("Bearer {}", n.token), ip("192.0.2.1")).0 {
        BearerOutcome::Invalid { reason, token } => {
            assert_eq!(reason, "revoked");
            assert_eq!(token.unwrap().id, n.record.id);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn failed_bearer_attempts_lock_out_the_ip_only() {
    let cfg = AuthConfig {
        max_failures_per_ip: 3,
        ..Default::default()
    };
    let s = AuthService::new(&cfg, Some("break-glass-token-123".into())).unwrap();
    for _ in 0..3 {
        assert!(matches!(
            bearer_auth(
                &s,
                "Bearer dnl_000000000000_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ip("198.51.100.7")
            )
            .0,
            BearerOutcome::Invalid {
                reason: "unknown",
                token: None
            }
        ));
    }
    // Locked out, even with the right token.
    assert!(matches!(
        bearer_auth(&s, "Bearer break-glass-token-123", ip("198.51.100.7")).0,
        BearerOutcome::LockedOut
    ));
    // Another address is not affected.
    assert!(matches!(
        bearer_auth(&s, "Bearer break-glass-token-123", ip("198.51.100.8")).0,
        BearerOutcome::BreakGlass(..)
    ));
}

#[test]
fn tokens_of_a_removed_provider_or_disabled_feature_stop_working() {
    let s = AuthService::new(&AuthConfig::default(), Some("break-glass-token-123".into())).unwrap();
    let n = s
        .tokens
        .create(
            owner("corp-ad", ProviderKind::Ldap),
            "ci".into(),
            Role::Viewer,
            None,
            now_ms(),
        )
        .unwrap();
    // corp-ad is not configured here: the token does not authenticate.
    assert!(matches!(
        bearer_auth(&s, &format!("Bearer {}", n.token), ip("192.0.2.1")).0,
        BearerOutcome::Invalid {
            reason: "provider_removed",
            ..
        }
    ));
    let bg = s
        .tokens
        .create(
            owner(BREAK_GLASS_ID, ProviderKind::BreakGlass),
            "ci".into(),
            Role::Viewer,
            None,
            now_ms(),
        )
        .unwrap();
    let off = AuthConfig {
        api_tokens: tokens::TokensConfig {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    };
    s.reload(&off, Some("break-glass-token-123".into()))
        .unwrap();
    assert!(matches!(
        bearer_auth(&s, &format!("Bearer {}", bg.token), ip("192.0.2.1")).0,
        BearerOutcome::Invalid {
            reason: "tokens_disabled",
            ..
        }
    ));
    // The break-glass bearer is unaffected.
    assert!(matches!(
        bearer_auth(&s, "Bearer break-glass-token-123", ip("192.0.2.1")).0,
        BearerOutcome::BreakGlass(..)
    ));
}
