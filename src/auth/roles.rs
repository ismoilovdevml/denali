//! Roles, permissions, the endpoint-to-permission table and group-to-role mapping.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Console role. Ordered: a higher role can do everything a lower one can.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Read-only: dashboards, events, bans, rules, audit trail.
    Viewer,
    /// Viewer plus day-to-day changes: bans, bot policy, rules, mode, exports.
    Operator,
    /// Everything, including config reload, the effective config and identity settings.
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }

    /// Whether this role may perform `action`.
    pub fn can(self, action: Action) -> bool {
        self >= action.min_role()
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Something a console user does. Each action has one minimum role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Read dashboards, stats, events, live stream, bans, rules, bot and geo data, metrics.
    Read,
    /// Read the admin-action audit trail.
    ReadAudit,
    /// Download events or reports (`/api/export`).
    Export,
    /// Run sample requests through the engine (dry-run, inspect, TOML preview).
    Analyze,
    /// Add or remove IP bans.
    ManageBans,
    /// Change bot / AI-crawler policy.
    ManagePolicies,
    /// Create or delete custom rules.
    ManageRules,
    /// Switch block / monitor mode.
    SetMode,
    /// Clear console overrides (bans, policy, rules, mode made in the console).
    ClearOverrides,
    /// Read the effective (redacted) configuration.
    ReadConfig,
    /// Reload the configuration file.
    ReloadConfig,
    /// View or change identity providers, role mappings and other users' sessions.
    ManageAuth,
    /// Create, list and revoke your own API tokens (admins: everyone's). The token role can never
    /// exceed the creator's role.
    ManageOwnTokens,
}

impl Action {
    pub fn min_role(self) -> Role {
        match self {
            Action::Read | Action::ReadAudit | Action::ManageOwnTokens => Role::Viewer,
            Action::Export
            | Action::Analyze
            | Action::ManageBans
            | Action::ManagePolicies
            | Action::ManageRules
            | Action::SetMode
            | Action::ClearOverrides => Role::Operator,
            Action::ReadConfig | Action::ReloadConfig | Action::ManageAuth => Role::Admin,
        }
    }
}

/// One row of the endpoint table. `path` ending in `*` matches any suffix.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct EndpointRule {
    pub method: &'static str,
    pub path: &'static str,
    pub action: Action,
}

const fn ep(method: &'static str, path: &'static str, action: Action) -> EndpointRule {
    EndpointRule {
        method,
        path,
        action,
    }
}

/// Admin endpoints (as of v0.1.1) and the action each one needs. The admin module checks
/// `session.role.can(required_action(method, path))` after authentication and CSRF.
/// Endpoints that every signed-in user may call (`/api/session`, `/logout`) and the public ones
/// (`/healthz`, assets, `/login`, `/auth/*`) are not in this table.
pub const ENDPOINTS: &[EndpointRule] = &[
    ep("GET", "/metrics", Action::Read),
    ep("GET", "/api/stats", Action::Read),
    ep("GET", "/api/hosts", Action::Read),
    ep("GET", "/api/anomalies", Action::Read),
    ep("GET", "/api/events", Action::Read),
    ep("GET", "/api/events/stream", Action::Read),
    ep("GET", "/api/events/*", Action::Read),
    ep("GET", "/api/campaigns", Action::Read),
    ep("GET", "/api/readiness", Action::Read),
    ep("GET", "/api/bans", Action::Read),
    ep("GET", "/api/alerts", Action::Read),
    ep("GET", "/api/intel", Action::Read),
    ep("GET", "/api/discovery", Action::Read),
    ep("POST", "/api/intel/refresh", Action::ManagePolicies),
    ep("POST", "/api/alerts/test", Action::ManagePolicies),
    ep("POST", "/api/alerts/mute", Action::ManagePolicies),
    ep("GET", "/api/alerts/config", Action::ReadConfig),
    ep("PUT", "/api/alerts/channels/*", Action::ReloadConfig),
    ep("PUT", "/api/alerts/rules/*", Action::ReloadConfig),
    ep("DELETE", "/api/alerts/channels/*", Action::ReloadConfig),
    ep("DELETE", "/api/alerts/rules/*", Action::ReloadConfig),
    ep("GET", "/api/reports/schedules", Action::Read),
    ep("POST", "/api/reports/schedules/*", Action::ManagePolicies),
    ep("POST", "/api/bans", Action::ManageBans),
    ep("GET", "/api/health", Action::Read),
    ep("GET", "/api/bundles", Action::ReadConfig),
    ep("GET", "/api/console/traffic", Action::Read),
    ep(
        "PUT",
        "/api/console/service_clients/*",
        Action::ManagePolicies,
    ),
    ep(
        "DELETE",
        "/api/console/service_clients/*",
        Action::ManagePolicies,
    ),
    ep("PUT", "/api/console/path_limits/*", Action::ManagePolicies),
    ep(
        "DELETE",
        "/api/console/path_limits/*",
        Action::ManagePolicies,
    ),
    ep(
        "PUT",
        "/api/console/trusted_networks/*",
        Action::ManagePolicies,
    ),
    ep(
        "DELETE",
        "/api/console/trusted_networks/*",
        Action::ManagePolicies,
    ),
    ep("PUT", "/api/console/body_overrides/*", Action::ReloadConfig),
    ep(
        "DELETE",
        "/api/console/body_overrides/*",
        Action::ReloadConfig,
    ),
    ep("PUT", "/api/console/branding/*", Action::ReloadConfig),
    ep("DELETE", "/api/console/branding/*", Action::ReloadConfig),
    ep("GET", "/api/branding/preview", Action::Read),
    ep("POST", "/api/branding/preview", Action::Read),
    ep("POST", "/api/bundles", Action::ReloadConfig),
    ep("DELETE", "/api/bundles/*", Action::ReloadConfig),
    ep("GET", "/api/ato", Action::Read),
    ep("POST", "/api/ato/unblock", Action::ManageBans),
    ep("DELETE", "/api/bans/*", Action::ManageBans),
    ep("GET", "/api/geo", Action::Read),
    ep("GET", "/api/system", Action::Read),
    ep("GET", "/api/bot", Action::Read),
    ep("GET", "/api/bot/client", Action::Read),
    ep("PUT", "/api/bot/policy", Action::ManagePolicies),
    ep("GET", "/api/rules", Action::Read),
    ep("POST", "/api/rules", Action::ManageRules),
    ep("POST", "/api/rules/dry-run", Action::Analyze),
    ep("POST", "/api/rules/toml", Action::Analyze),
    ep("PUT", "/api/rules/*", Action::ManageRules),
    ep("POST", "/api/rules/*", Action::ManageRules),
    ep("PUT", "/api/detect/rules/*", Action::ManageRules),
    ep("PUT", "/api/detect/packs/*", Action::ManageRules),
    ep("DELETE", "/api/rules/*", Action::ManageRules),
    ep("POST", "/api/exclusions", Action::ManageRules),
    ep("POST", "/api/exclusions/dry-run", Action::Analyze),
    ep("DELETE", "/api/exclusions/*", Action::ManageRules),
    ep("POST", "/api/inspect", Action::Analyze),
    ep("GET", "/api/export", Action::Export),
    ep("GET", "/api/report", Action::Export),
    ep("GET", "/api/sinks", Action::ReadAudit),
    ep("GET", "/api/cluster", Action::Read),
    ep("GET", "/api/overrides", Action::Read),
    ep("GET", "/api/overrides/history", Action::Read),
    ep("POST", "/api/overrides/rollback", Action::ClearOverrides),
    ep("DELETE", "/api/overrides", Action::ClearOverrides),
    ep("GET", "/api/mode", Action::Read),
    ep("PUT", "/api/mode", Action::SetMode),
    ep("POST", "/api/reload", Action::ReloadConfig),
    ep("GET", "/api/config", Action::ReadConfig),
    ep("GET", "/api/audit", Action::ReadAudit),
    // Personal API tokens (ownership is checked by the handler).
    ep("GET", "/api/tokens", Action::ManageOwnTokens),
    ep("POST", "/api/tokens", Action::ManageOwnTokens),
    ep("DELETE", "/api/tokens/*", Action::ManageOwnTokens),
    // Identity management.
    ep("GET", "/api/identity/*", Action::ManageAuth),
    ep("PUT", "/api/identity/*", Action::ManageAuth),
    ep("POST", "/api/identity/*", Action::ManageAuth),
    ep("DELETE", "/api/identity/*", Action::ManageAuth),
];

/// The action an admin request needs. Exact paths win over `*` prefixes. Unknown endpoints,
/// including ones added later and not yet listed, need [`Action::ManageAuth`] (admin only):
/// the table fails closed.
pub fn required_action(method: &str, path: &str) -> Action {
    let method = if method.eq_ignore_ascii_case("HEAD") {
        "GET"
    } else {
        method
    };
    let mut prefix_hit: Option<(usize, Action)> = None;
    for r in ENDPOINTS {
        if !r.method.eq_ignore_ascii_case(method) {
            continue;
        }
        if let Some(prefix) = r.path.strip_suffix('*') {
            if path.len() > prefix.len()
                && path.starts_with(prefix)
                && prefix_hit.is_none_or(|(l, _)| prefix.len() > l)
            {
                prefix_hit = Some((prefix.len(), r.action));
            }
        } else if r.path == path {
            return r.action;
        }
    }
    prefix_hit.map_or(Action::ManageAuth, |(_, a)| a)
}

/// One `[[auth.*.role_map]]` entry: a directory/IdP group (or one email address) and its role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleMapEntry {
    /// Group name, group path (`/waf-admins`), group DN (`cn=waf-admins,ou=groups,...`) or
    /// object ID (Entra). Case-insensitive.
    #[serde(default)]
    pub group: Option<String>,
    /// Exact email address (for IdPs without groups, e.g. Google). Case-insensitive.
    #[serde(default)]
    pub email: Option<String>,
    pub role: Role,
    /// Limit this entry to these hosts (`shop.example.com`, `*.example.com`): the console then
    /// shows only their traffic and allows only changes scoped to them. Empty = every host.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
}

/// The highest role any entry grants for these groups / this email, else `default_role`.
pub fn map_role(
    entries: &[RoleMapEntry],
    default_role: Option<Role>,
    groups: &[String],
    email: Option<&str>,
) -> Option<Role> {
    let mut best: Option<Role> = None;
    for e in entries {
        let hit = e
            .group
            .as_deref()
            .is_some_and(|g| groups.iter().any(|have| group_matches(g, have)))
            || e.email
                .as_deref()
                .zip(email)
                .is_some_and(|(want, have)| want.eq_ignore_ascii_case(have));
        if hit && best.is_none_or(|b| e.role > b) {
            best = Some(e.role);
        }
    }
    best.or(default_role)
}

/// The host scope that goes with the role [`map_role`] grants: `None` = every host.
///
/// Only the entries that grant that (highest) role count: if any of them has no `hosts`, access is
/// unrestricted; otherwise it is the union of their hosts. A lower-role entry never widens or
/// narrows a higher one. The default role (no entry matched) is unrestricted.
pub fn map_hosts(
    entries: &[RoleMapEntry],
    role: Role,
    groups: &[String],
    email: Option<&str>,
) -> Option<Vec<String>> {
    let mut hosts: Vec<String> = Vec::new();
    let mut any = false;
    for e in entries.iter().filter(|e| e.role == role) {
        let hit = e
            .group
            .as_deref()
            .is_some_and(|g| groups.iter().any(|have| group_matches(g, have)))
            || e.email
                .as_deref()
                .zip(email)
                .is_some_and(|(want, have)| want.eq_ignore_ascii_case(have));
        if !hit {
            continue;
        }
        any = true;
        if e.hosts.is_empty() {
            return None;
        }
        for h in &e.hosts {
            let h = crate::net::host::normalized_host(h);
            if !hosts.contains(&h) {
                hosts.push(h);
            }
        }
    }
    (any && !hosts.is_empty()).then_some(hosts)
}

/// Compare a configured group with one the IdP/directory returned.
/// * configured value containing `=` is a DN: compared as a whole (case and spaces after commas ignored);
/// * otherwise it matches the group name, a Keycloak-style path's last segment or full path, or
///   the first RDN value of a DN (`cn=waf-admins,ou=groups,dc=example,dc=com` -> `waf-admins`).
pub fn group_matches(configured: &str, have: &str) -> bool {
    let c = configured.trim();
    if c.is_empty() {
        return false;
    }
    if c.contains('=') {
        return normalize_dn(c) == normalize_dn(have);
    }
    if c.eq_ignore_ascii_case(have) {
        return true;
    }
    if have.starts_with('/') {
        let c_path = c.trim_start_matches('/');
        let have_path = have.trim_start_matches('/');
        return c_path.eq_ignore_ascii_case(have_path)
            || (!c.contains('/')
                && have_path
                    .rsplit('/')
                    .next()
                    .is_some_and(|last| last.eq_ignore_ascii_case(c)));
    }
    first_rdn_value(have).is_some_and(|v| v.eq_ignore_ascii_case(c))
}

fn normalize_dn(dn: &str) -> String {
    dn.split(',')
        .map(|p| p.trim().to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(",")
}

/// `cn=waf-admins,ou=groups` -> `waf-admins` (escaped commas are left alone, which is fine for matching).
fn first_rdn_value(dn: &str) -> Option<&str> {
    let first = dn.split(',').next()?;
    let (_, v) = first.split_once('=')?;
    Some(v.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_order_and_can() {
        assert!(Role::Admin > Role::Operator && Role::Operator > Role::Viewer);
        assert!(Role::Viewer.can(Action::Read));
        assert!(Role::Viewer.can(Action::ReadAudit));
        assert!(!Role::Viewer.can(Action::Export));
        assert!(!Role::Viewer.can(Action::ManageBans));
        assert!(Role::Operator.can(Action::ManageBans));
        assert!(Role::Operator.can(Action::SetMode));
        assert!(!Role::Operator.can(Action::ReloadConfig));
        assert!(!Role::Operator.can(Action::ManageAuth));
        assert!(!Role::Operator.can(Action::ReadConfig));
        assert!(Role::Admin.can(Action::ManageAuth));
        assert!(Role::Admin.can(Action::ReloadConfig));
    }

    #[test]
    fn endpoint_table() {
        assert_eq!(required_action("GET", "/api/stats"), Action::Read);
        assert_eq!(required_action("HEAD", "/api/stats"), Action::Read);
        assert_eq!(required_action("GET", "/api/events/stream"), Action::Read);
        assert_eq!(required_action("GET", "/api/events/abc"), Action::Read);
        assert_eq!(required_action("POST", "/api/bans"), Action::ManageBans);
        assert_eq!(
            required_action("DELETE", "/api/bans/1.2.3.4"),
            Action::ManageBans
        );
        // Exact path beats the `/api/rules/*` prefix.
        assert_eq!(
            required_action("POST", "/api/rules/dry-run"),
            Action::Analyze
        );
        assert_eq!(
            required_action("DELETE", "/api/rules/r1"),
            Action::ManageRules
        );
        assert_eq!(required_action("PUT", "/api/mode"), Action::SetMode);
        assert_eq!(required_action("POST", "/api/reload"), Action::ReloadConfig);
        assert_eq!(required_action("GET", "/api/config"), Action::ReadConfig);
        assert_eq!(
            required_action("PUT", "/api/identity/providers/kc"),
            Action::ManageAuth
        );
        // Unknown endpoints and wrong methods fail closed.
        assert_eq!(required_action("GET", "/api/new-thing"), Action::ManageAuth);
        assert_eq!(required_action("PATCH", "/api/bans"), Action::ManageAuth);
        assert_eq!(required_action("DELETE", "/api/bans/"), Action::ManageAuth);
        // Every table row is reachable with its own method and path.
        for r in ENDPOINTS {
            let p = r.path.replace('*', "x");
            assert_eq!(
                required_action(r.method, &p),
                r.action,
                "{} {}",
                r.method,
                r.path
            );
        }
    }

    #[test]
    fn group_matching() {
        assert!(group_matches("waf-admins", "waf-admins"));
        assert!(group_matches("WAF-Admins", "waf-admins"));
        assert!(group_matches("waf-admins", "/waf-admins"));
        assert!(group_matches("waf-admins", "/ops/waf-admins"));
        assert!(group_matches("/ops/waf-admins", "/ops/waf-admins"));
        assert!(!group_matches("/ops/waf-admins", "/dev/waf-admins"));
        assert!(group_matches(
            "waf-admins",
            "cn=waf-admins,cn=groups,cn=accounts,dc=example,dc=com"
        ));
        assert!(group_matches(
            "CN=WAF-Admins, OU=Groups,DC=corp,DC=example,DC=com",
            "cn=waf-admins,ou=groups,dc=corp,dc=example,dc=com"
        ));
        assert!(!group_matches(
            "cn=waf-admins,ou=other,dc=corp",
            "cn=waf-admins,ou=groups,dc=corp"
        ));
        assert!(!group_matches("waf-admins", "waf-admins-old"));
        assert!(!group_matches("admins", "cn=waf-admins,dc=x"));
        assert!(!group_matches("", ""));
    }

    #[test]
    fn highest_role_wins() {
        let m = vec![
            RoleMapEntry {
                group: Some("waf-viewers".into()),
                email: None,
                role: Role::Viewer,
                hosts: vec![],
            },
            RoleMapEntry {
                group: Some("waf-admins".into()),
                email: None,
                role: Role::Admin,
                hosts: vec![],
            },
            RoleMapEntry {
                group: Some("waf-ops".into()),
                email: None,
                role: Role::Operator,
                hosts: vec![],
            },
            RoleMapEntry {
                group: None,
                email: Some("boss@example.com".into()),
                role: Role::Admin,
                hosts: vec![],
            },
        ];
        let g = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            map_role(&m, None, &g(&["waf-viewers", "waf-ops"]), None),
            Some(Role::Operator)
        );
        assert_eq!(
            map_role(
                &m,
                None,
                &g(&["waf-ops", "waf-admins", "waf-viewers"]),
                None
            ),
            Some(Role::Admin)
        );
        assert_eq!(map_role(&m, None, &g(&["other"]), None), None);
        assert_eq!(
            map_role(&m, Some(Role::Viewer), &g(&["other"]), None),
            Some(Role::Viewer)
        );
        assert_eq!(
            map_role(&m, None, &[], Some("Boss@Example.com")),
            Some(Role::Admin)
        );
    }

    #[test]
    fn host_scope_follows_the_granted_role() {
        let e = |g: &str, role: Role, hosts: &[&str]| RoleMapEntry {
            group: Some(g.into()),
            email: None,
            role,
            hosts: hosts.iter().map(|s| s.to_string()).collect(),
        };
        let m = vec![
            e("pay-ops", Role::Operator, &["pay.example.com"]),
            e(
                "shop-ops",
                Role::Operator,
                &["Shop.Example.com", "*.shop.example.com"],
            ),
            e("all-view", Role::Viewer, &[]),
            e("admins", Role::Admin, &[]),
        ];
        let g = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Scoped operator: union of the operator entries' hosts, normalized.
        assert_eq!(
            map_hosts(&m, Role::Operator, &g(&["pay-ops", "shop-ops"]), None),
            Some(vec![
                "pay.example.com".to_string(),
                "shop.example.com".into(),
                "*.shop.example.com".into()
            ])
        );
        // A lower unrestricted entry does not widen the operator scope.
        assert_eq!(
            map_hosts(&m, Role::Operator, &g(&["pay-ops", "all-view"]), None),
            Some(vec!["pay.example.com".to_string()])
        );
        // The higher unrestricted role wins.
        let r = map_role(&m, None, &g(&["pay-ops", "admins"]), None).unwrap();
        assert_eq!(r, Role::Admin);
        assert_eq!(map_hosts(&m, r, &g(&["pay-ops", "admins"]), None), None);
        // Default role (no entry matched): unrestricted.
        assert_eq!(map_hosts(&m, Role::Viewer, &g(&["nobody"]), None), None);
    }
}
