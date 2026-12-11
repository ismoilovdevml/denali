# Console sign-in: SSO, directories and roles

Denali's admin console can sign people in through **OpenID Connect** (Keycloak, Authentik, Entra ID, Okta,
Google, Zitadel, Auth0, ...) and through **LDAP directories** (FreeIPA / Red Hat IdM, Active Directory,
OpenLDAP / 389-DS), all at the same time. Groups from the identity provider or directory decide the
**role** on every sign-in. The `admin.token` login stays as a **break-glass** admin account.

Everything is pure Rust and ends up in the same static binary: no OpenSSL, libldap, libxmlsec1 or libgssapi.

The console's login screen shows a "Continue with ..." button per OIDC provider, a directory form when LDAP is
configured, and the break-glass token. Admins see providers, the role mapping and every live session (with revoke)
under Settings, Identity. Every API call is checked against the endpoint table below; the console disables what
the signed-in role cannot use.

## Roles

| Role | Can |
|---|---|
| `viewer` | Read dashboards, events, the live stream, bans, rules, bot and geo data, metrics and the admin audit trail. |
| `operator` | Everything a viewer can, plus bans, bot / AI-crawler policy, custom rules, block / monitor mode, clearing console overrides, exports, and the rule test tools (dry-run, inspect). |
| `admin` | Everything, including reloading the config, reading the effective config, identity settings and other users' sessions. |

Break-glass (`admin.token`, as a password on the login form or as `Authorization: Bearer`) is always `admin`.
Personal API tokens (`Authorization: Bearer dnl_...`) act as the user who created them, with the role chosen
at creation (at most that user's role); see `docs/book/src/api.md`.

### Which endpoint needs which role

| Method | Path | Role |
|---|---|---|
| GET | `/metrics`, `/api/stats`, `/api/events`, `/api/events/facets`, `/api/events/stream`, `/api/events/{id}`, `/api/bans`, `/api/geo`, `/api/system`, `/api/bot`, `/api/rules`, `/api/overrides`, `/api/mode`, `/api/audit`, `/api/sinks`, `/api/cluster` | viewer |
| POST / DELETE | `/api/bans`, `/api/bans/{ip}` | operator |
| PUT | `/api/bot/policy` | operator |
| POST / PUT / DELETE | `/api/rules`, `/api/rules/{id}` | operator |
| POST | `/api/rules/dry-run`, `/api/rules/toml`, `/api/inspect` | operator |
| GET | `/api/export`, `/api/report` | operator |
| PUT | `/api/mode` | operator |
| DELETE | `/api/overrides` | operator |
| GET / POST / DELETE | `/api/tokens`, `/api/tokens/{id}` (own API tokens; admins see and revoke all) | viewer |
| GET | `/api/config` | admin |
| POST | `/api/reload` | admin |
| any | `/api/identity/*` | admin |
| any | an endpoint not in this table | admin (fails closed) |

Any signed-in user may call `/api/session`, `/logout` and `POST /api/session/logout-everywhere`. Public:
`/auth/providers` (the login screen's list), `/auth/oidc/{id}/login`, `/auth/oidc/{id}/callback` and `POST /login`
(`{"provider": "corp", "username": "...", "password": "..."}`; `{"provider": "break-glass", "password": "<token>"}`
or the old `token=<token>` form). `/cluster/*` uses the cluster token instead. The table lives in code as `auth::ENDPOINTS`;
`auth::required_action(method, path)` looks it up and `role.can(action)` decides.

## Role mapping

Each provider has its own `role_map`:

```toml
[[auth.oidc.role_map]]
group = "waf-admins"
role = "admin"

[[auth.oidc.role_map]]
group = "waf-operators"
role = "operator"

[[auth.oidc.role_map]]
email = "oncall@example.com"   # for IdPs without groups (Google)
role = "operator"
```

- **The highest matching role wins.** A user in `waf-viewers` and `waf-admins` is an admin.
- `group` matching ignores case and accepts the forms IdPs and directories use:
  - a plain name (`waf-admins`) matches the group name, the last segment of a path (`/ops/waf-admins`, Keycloak with
    "full group path" on) and the first value of a DN (`cn=waf-admins,ou=groups,dc=example,dc=com`);
  - a path (`/ops/waf-admins`) matches only that path;
  - a DN (anything with `=`) matches only that DN (spaces after commas ignored);
  - Entra ID sends group **object IDs**: use the ID (`group = "5f0e...-..."`).
- `email` entries match only a **verified** email (see `require_verified_email`).
- No match: `default_role` if set, otherwise the sign-in is refused with "no Denali role" (HTTP 403).
  Leave `default_role` unset unless every account the provider can authenticate should get in.
- Roles are decided at sign-in. A session keeps its role until it ends (`session_ttl_secs`, default 8 h,
  or `session_idle_secs`, default 1 h). To take access away at once, remove the user from the group and revoke
  their sessions in the console.

## Console accounts (username and password)

Next to single sign-on, LDAP and the break-glass token, an admin can give people a plain username
and password: **Settings → Identity → Console users** (or `POST /api/identity/users`). Each account
has a role and, optionally, the hosts it may see and change (as with `role_map.hosts`). The sign-in
screen shows a username and password form as soon as one account is enabled.

- **Passwords** need 12 characters or more (not one repeated character, not containing the
  username). They are stored as PBKDF2-HMAC-SHA256 with a random salt and 600,000 iterations in
  `denali-users.json` next to the console state file, written 0600; no API ever returns them.
- **Changing an account** (role, hosts, a new password set by an admin) or disabling or deleting it
  ends its sessions and revokes its API tokens, since both carry the old values. A user changes their
  own password under **Settings → API tokens → Your password** (`POST /api/session/password` with the
  current one); their other sessions end.
- **Sign-in** goes through the same lockout as LDAP (`max_failures_per_ip`, `max_failures_per_user`,
  `lockout_secs`) and the same minimum answer time for failures; an unknown username costs as much
  as a wrong password, so timing does not tell which names exist.
- **First account without SSO:** with no sign-in method configured the console is open on loopback;
  creating the first account there turns sign-in on.
- **Clusters:** accounts replicate to every node (`usr/<name>`), and a change on one node ends the
  account's sessions on the others.

```bash
curl -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"username":"ali","password":"a long enough secret","role":"operator","hosts":["pay.example.com"]}' \
  https://waf-admin.example.com/api/identity/users
```

## Per-host access

A `role_map` entry can limit its users to some hosts, so a team sees and manages only its own sites:

```toml
[[auth.oidc.role_map]]
group = "payments-team"
role = "operator"
hosts = ["pay.example.com", "*.pay.example.com"]

[[auth.oidc.role_map]]
group = "shop-team"
role = "viewer"
hosts = ["shop.example.com"]
```

- **What a host-scoped user sees.** Events (memory, audit log, index, cluster-wide searches), facets, campaigns,
  the live stream and exports contain only requests whose Host is inside the scope. Statistics, reports and the API
  catalog are those of one host of the scope (`host=` is filled in with the first one); another host is refused.
  The host table lists only the scope's hosts. Counters kept for all hosts together (AI agents, low-signal traffic,
  active bans) are left out.
- **What a host-scoped user may change** (as far as the role allows): console rules and exceptions whose `hosts`
  are all inside the scope (a rule without `hosts` applies to every host, so it is refused), the per-host mode of a
  host inside the scope, and their own API tokens.
- **What stays global and is refused (403):** bans, bot and AI-crawler policy, the global mode and under-attack
  mode, detection-rule switches, alerts, threat feeds, discarding or rolling back console changes, the change
  history, the console overrides (`/api/overrides`), cluster status, the admin audit trail, reload and the
  configuration, identity settings, the threat map and bot pages.
- **Rules and modes are trimmed to the scope.** `/api/rules`, `/api/mode` and the answers of rule, exception
  and mode changes list only the rules, exceptions, host modes and hosts limited to the caller's hosts: other
  teams' host names, paths and patterns are not shown. Rules and exceptions without `hosts` apply to every
  host and are managed by unscoped users.
- **Which entry decides.** Only the entries that grant the user's (highest) role count. If any of them has no
  `hosts`, access is to every host; otherwise it is the union of their `hosts`. A user in `payments-team`
  (operator, pay) and an unscoped `waf-viewers` (viewer) is an operator for pay only; a user who is also in
  `waf-admins` (admin, no hosts) is an admin for every host. `default_role` is always unscoped.
- `*.example.com` covers every subdomain of example.com, not example.com itself.
- **API tokens** made by a host-scoped user carry that scope (or the part of it given in `hosts` when creating the
  token) and can never be wider. An unscoped user can also make a host-limited token:
  `POST /api/tokens {"name": "ci", "role": "operator", "hosts": ["pay.example.com"]}`.
- The scope is decided at sign-in, like the role. `/api/session` returns it as `hosts`; the console shows it next to
  the role and hides the pages that are global.

## Common settings

```toml
[auth]
public_url = "https://waf-admin.example.com"   # how browsers reach the console; OIDC callback base
session_ttl_secs = 28800      # absolute session lifetime
session_idle_secs = 3600      # sign out after this long without a request
max_sessions = 1000           # all users together
max_sessions_per_user = 10    # the oldest session of that user is closed beyond this
break_glass = true            # keep admin.token as an emergency admin login
max_failures_per_ip = 10      # failed password logins per client IP ...
max_failures_per_user = 5     # ... and per username (any IP) ...
lockout_secs = 300            # ... before this lockout
```

Secrets are write-only: `client_secret` and `bind_password` are never returned by any API or written to a log,
and `/api/config` omits them. Prefer the file forms, readable only by the `denali` user:

```toml
client_secret_file = "/etc/denali/oidc-keycloak.secret"
bind_password_file = "/etc/denali/ldap-bind.secret"
```

Both forms accept `[auth.oidc]` (one provider) and `[[auth.oidc]]` (several). Unknown keys are an error, so a typo
such as `bind_pasword` is caught at startup instead of silently disabling a setting.

## OpenID Connect

What Denali does: authorization code flow with PKCE (S256), discovery from the issuer, JWKS cached for an hour and
refetched when an unknown key id appears (key rotation), and full ID token validation: signature (RS256, ES256 or
EdDSA only; `none` and HMAC are refused), `iss`, `aud` (and `azp` when there are several audiences), `exp`, `nbf`,
`iat`, `nonce`, with 60 seconds of clock leeway. `state`, `nonce` and the PKCE verifier travel in a short-lived
(10 min) encrypted and authenticated cookie (`denali_oidc`, ChaCha20-Poly1305 under a per-process key).

The redirect URI to register at the IdP is:

```
{public_url}/auth/oidc/{id}/callback        e.g. https://waf-admin.example.com/auth/oidc/keycloak/callback
```

All options:

```toml
[[auth.oidc]]
id = "keycloak"                       # used in URLs; letters, digits, - and _
name = "Company SSO"                  # button label
issuer = "https://sso.example.com/realms/ops"
client_id = "denali"
client_secret_file = "/etc/denali/oidc-keycloak.secret"   # omit for a public client
scopes = ["openid", "profile", "email"]                     # openid is always added
groups_claim = "groups"               # dotted paths work: "realm_access.roles"
username_claim = "preferred_username" # falls back to email, then sub
allowed_email_domains = []            # e.g. ["example.com"]; needs a verified email
require_verified_email = true
algorithms = ["RS256", "ES256", "EdDSA"]
# redirect_uri = "https://..."        # override {public_url}/auth/oidc/{id}/callback
# ca_file = "/etc/denali/internal-ca.pem"   # private CA; replaces the public web roots
# default_role = "viewer"
timeout_secs = 10
```

The issuer must be `https://` (plain `http://` only for `127.0.0.1` / `localhost`), and the discovery document's
`issuer` must equal it exactly, trailing slash included.

### Keycloak

1. Clients -> Create client: OpenID Connect, client ID `denali`, **Client authentication on**, Standard flow only.
2. Valid redirect URIs: `https://waf-admin.example.com/auth/oidc/keycloak/callback`.
   Advanced -> "Proof Key for Code Exchange Code Challenge Method": `S256`.
3. Client scopes -> `denali-dedicated` -> Add mapper -> By configuration -> **Group Membership**: token claim name
   `groups`, "Add to ID token" on. "Full group path" may stay on; matching handles `/waf-admins`.
4. Credentials tab: copy the secret into `/etc/denali/oidc-keycloak.secret`.

```toml
[[auth.oidc]]
id = "keycloak"
name = "Keycloak"
issuer = "https://sso.example.com/realms/ops"
client_id = "denali"
client_secret_file = "/etc/denali/oidc-keycloak.secret"

[[auth.oidc.role_map]]
group = "waf-admins"
role = "admin"
```

To use realm roles instead of groups, add a "User Realm Role" mapper with "Add to ID token" on and set
`groups_claim = "realm_access.roles"` (by default Keycloak puts realm roles only in the access token).

### Authentik

1. Applications -> Providers -> Create -> OAuth2/OpenID Provider, client type Confidential,
   redirect URI `https://waf-admin.example.com/auth/oidc/authentik/callback` (strict).
2. **Signing key: pick a certificate.** Without one Authentik signs ID tokens with HS256 (the client secret),
   which Denali refuses by design.
3. Create an Application `denali` using this provider. The default `profile` scope mapping already sends `groups`.

```toml
[[auth.oidc]]
id = "authentik"
issuer = "https://auth.example.com/application/o/denali/"   # Authentik's issuer ends with a slash
client_id = "..."
client_secret_file = "/etc/denali/oidc-authentik.secret"

[[auth.oidc.role_map]]
group = "WAF Admins"
role = "admin"
```

### Microsoft Entra ID

1. App registrations -> New registration; Web redirect URI `https://waf-admin.example.com/auth/oidc/entra/callback`.
2. Certificates & secrets -> New client secret.
3. Token configuration -> Add groups claim -> "Security groups" (or "Groups assigned to the application", which also
   avoids the 200-group overage limit), ID token: Group ID.
   Alternative: define **App roles** and set `groups_claim = "roles"`.

```toml
[[auth.oidc]]
id = "entra"
name = "Microsoft"
issuer = "https://login.microsoftonline.com/<tenant-id>/v2.0"   # tenant-specific; "common" is not supported
client_id = "<application-id>"
client_secret_file = "/etc/denali/oidc-entra.secret"
scopes = ["openid", "profile", "email"]

[[auth.oidc.role_map]]
group = "3f2b6c1e-0000-0000-0000-000000000000"   # object ID of the security group
role = "admin"
```

Entra does not send `email_verified`, and its `email` claim is user-editable in some tenants. Do not use
`allowed_email_domains` or `email` role mappings with Entra; the tenant-specific issuer already limits sign-in to
your tenant, and groups or app roles decide the role.

### Okta

1. Applications -> Create App Integration -> OIDC, Web Application; sign-in redirect URI
   `https://waf-admin.example.com/auth/oidc/okta/callback`; client authentication "Client secret"; PKCE required.
2. Security -> API -> Authorization Servers -> `default` -> Claims -> Add claim `groups`, include in **ID Token**,
   value type Groups, filter e.g. "Starts with `waf-`".

```toml
[[auth.oidc]]
id = "okta"
issuer = "https://example.okta.com/oauth2/default"
client_id = "..."
client_secret_file = "/etc/denali/oidc-okta.secret"

[[auth.oidc.role_map]]
group = "waf-admins"
role = "admin"
```

### Google

Google has no groups claim. Restrict to your Workspace domain and map individual addresses, or give everyone in the
domain a low default role:

```toml
[[auth.oidc]]
id = "google"
name = "Google"
issuer = "https://accounts.google.com"
client_id = "....apps.googleusercontent.com"
client_secret_file = "/etc/denali/oidc-google.secret"
allowed_email_domains = ["example.com"]
default_role = "viewer"

[[auth.oidc.role_map]]
email = "alice@example.com"
role = "admin"
```

## LDAP, FreeIPA and Active Directory

Users type their directory username and password on the console's login form. For each server in `urls`, in
order, Denali:

1. connects with **LDAPS** (`ldaps://`) or **StartTLS** (`ldap://` with `starttls = true`, the default), verifying the
   server certificate against `ca_file` (or the public roots);
2. binds as the service account (`bind_dn`), or anonymously if none, and searches `user_filter` with the username
   escaped per RFC 4515; exactly one entry must match;
3. binds as that entry with the user's password;
4. reads the user's groups as the service account.

If a server cannot be reached or times out in steps 1-2, the next server is tried. Once the password has been sent,
the answer is final (no second server sees it). Plain LDAP without TLS is refused except to `127.0.0.1`.
An empty password is rejected before any network traffic (LDAP would treat it as an anonymous bind and report success).

Wrong password, unknown user and ambiguous username all give the same "Invalid username or password", and failed
sign-ins take at least 400 ms, so the form does not reveal which accounts exist.

All options (presets fill in the commented ones):

```toml
[[auth.ldap]]
id = "corp"
name = "Corporate directory"
preset = "freeipa"                   # freeipa | active_directory | openldap
urls = ["ldaps://ipa1.example.com", "ldaps://ipa2.example.com"]   # tried in order
# starttls = true                    # for ldap:// URLs
ca_file = "/etc/ipa/ca.crt"
base_dn = "dc=example,dc=com"
bind_dn = "uid=denali,cn=sysaccounts,cn=etc,dc=example,dc=com"
bind_password_file = "/etc/denali/ldap-bind.secret"
# user_base_dn = "cn=users,cn=accounts,{base_dn}"
# user_filter = "(&(objectClass=person)(uid={username}))"
# group_mode = "member_of"           # member_of | ad_recursive | group_search
# group_attr = "memberOf"
# group_base_dn = "{base_dn}"
# group_filter = "(&(objectClass=groupOfNames)(member={dn}))"   # group_search; {dn}, {username}
# display_name_attr = "displayName"
# email_attr = "mail"
connect_timeout_secs = 5
timeout_secs = 10
# default_role = "viewer"
```

| Preset | User base | User filter | Groups |
|---|---|---|---|
| `freeipa` | `cn=users,cn=accounts,{base_dn}` | `(&(objectClass=person)(uid={username}))` | `memberOf` (FreeIPA includes nested groups) |
| `active_directory` | `{base_dn}` | `(&(objectCategory=person)(objectClass=user)(\|(sAMAccountName={username})(userPrincipalName={username})))` | nested, via `(member:1.2.840.113556.1.4.1941:=<user DN>)` |
| `openldap` | `{base_dn}` | `(&(objectClass=inetOrgPerson)(uid={username}))` | `memberOf` (needs the memberof overlay; otherwise `group_mode = "group_search"`) |

### FreeIPA / Red Hat IdM

Create a system account for the search (`ldapmodify` into `cn=sysaccounts,cn=etc,...`) or use anonymous search if your
IPA allows it. Users with OTP enabled type password and current OTP code together, as with any IPA LDAP bind.

```toml
[[auth.ldap]]
id = "ipa"
name = "FreeIPA"
preset = "freeipa"
urls = ["ldaps://ipa1.example.com", "ldaps://ipa2.example.com"]
ca_file = "/etc/ipa/ca.crt"
base_dn = "dc=example,dc=com"
bind_dn = "uid=denali,cn=sysaccounts,cn=etc,dc=example,dc=com"
bind_password_file = "/etc/denali/ipa-bind.secret"

[[auth.ldap.role_map]]
group = "waf-admins"
role = "admin"
```

### Active Directory

AD needs LDAPS (a DC certificate, e.g. from AD CS) or StartTLS on 389. List the domain controllers explicitly; DNS SRV
discovery is not implemented. Use an ordinary low-privilege service account (gMSA passwords cannot be used for a
simple bind). Users can sign in with `sAMAccountName` or their UPN.

```toml
[[auth.ldap]]
id = "ad"
name = "Active Directory"
preset = "active_directory"
urls = ["ldaps://dc1.corp.example.com", "ldaps://dc2.corp.example.com"]
ca_file = "/etc/denali/corp-root-ca.pem"
base_dn = "dc=corp,dc=example,dc=com"
bind_dn = "CN=svc-denali,OU=Service Accounts,DC=corp,DC=example,DC=com"
bind_password_file = "/etc/denali/ad-bind.secret"

[[auth.ldap.role_map]]
group = "WAF-Admins"            # nested membership counts
role = "admin"

[[auth.ldap.role_map]]
group = "CN=WAF-Operators,OU=Groups,DC=corp,DC=example,DC=com"
role = "operator"
```

### OpenLDAP / 389-DS

```toml
[[auth.ldap]]
id = "ldap"
preset = "openldap"
urls = ["ldap://ldap.example.com"]       # StartTLS
ca_file = "/etc/denali/ldap-ca.pem"
base_dn = "dc=example,dc=com"
bind_dn = "cn=denali,ou=services,dc=example,dc=com"
bind_password_file = "/etc/denali/ldap-bind.secret"
group_mode = "group_search"              # if the memberof overlay is not enabled
group_base_dn = "ou=groups,{base_dn}"

[[auth.ldap.role_map]]
group = "waf-admins"
role = "admin"
```

## Sessions and audit

- Sessions are server-side and in memory: a 256-bit random id in an `HttpOnly; SameSite=Strict` cookie
  (`Secure` over HTTPS), stored as its SHA-256 so a listing never exposes a usable cookie. Each session has its own
  CSRF token. A restart signs everyone out; several Denali instances behind one console URL need sticky sessions.
- Users can sign out, or **sign out everywhere** (all their sessions). Admins can list and revoke any session.
- Every sign-in, failure, logout and revocation produces an audit event (who, provider, role, IP, user agent,
  failure reason, public session id) that goes into Denali's tamper-evident audit chain. Events never contain
  passwords, tokens, authorization codes or cookie values.

## Not supported, and what to use instead

| Feature | Status | Why | Use instead |
|---|---|---|---|
| **SAML 2.0** | Not built in | Verifying SAML needs XML signature verification (canonicalization, reference checks, no signature wrapping). The established Rust crate, `samael` 0.0.22, verifies signatures only through its `xmlsec` feature, which links the C libraries libxml2 and xmlsec1: not possible in Denali's static musl binary. The pure-Rust option, `saml-rs` 0.8.0 on `bergshamra` 0.12.2, is under a year old (first releases 2026-06 and 2026-02) and its README says it "has had no external security audit". Writing our own XML-DSig verifier is how signature-wrapping bugs happen. | Broker through Keycloak or Authentik: add the SAML IdP there (Keycloak: Identity providers -> SAML v2.0; Authentik: Federation -> SAML source) and connect Denali with OIDC. |
| **Kerberos / SPNEGO** | Not built in (yet) | `sspi` 0.23.1 (Devolutions) has a pure-Rust Kerberos acceptor that checks ticket decryption, times, client name and replays. Using it safely in an HTTP server needs more than the crate gives: its replay cache is per security context with no expiry (HTTP `Negotiate` creates one per request), it takes a raw service key rather than a keytab, it returns no groups (a directory lookup is needed), and it cannot be tested without a KDC. | Keycloak "Kerberos" user federation (or LDAP federation with Kerberos authentication) gives browser SPNEGO single sign-on; Denali signs in through Keycloak with OIDC. |
| **SCIM 2.0** | Not needed | Denali keeps no user accounts. Every sign-in asks the IdP or directory, so a removed or disabled user cannot sign in again; existing sessions end within `session_idle_secs` / `session_ttl_secs`, or at once when an admin revokes them. | Provision in your IdP. Lower the session lifetimes if access must end faster. |
| **RADIUS / TACACS+** | Not built in | RADIUS PAP protects passwords with an MD5-based scheme; the safe variant (RADIUS over TLS) is rare. Typical use is OTP, which IdPs do better. | MFA in the IdP (Keycloak OTP or WebAuthn, Entra, Okta) with OIDC. FreeIPA OTP already works through the LDAP login (password followed by the code). |
| **Client certificates (mTLS)** | Planned | Needs TLS on the admin listener itself, which is part of the admin integration step. | Until then, terminate mTLS in front of the console only as an additional network gate, not as the identity. |
| **Passkeys, MFA policy, step-up** | Via the IdP | | Require them in the IdP; Denali trusts its result. |

## Testing against a real IdP (lab)

The test suite runs an in-process mock IdP (keys generated per run) and an in-process LDAP server (plain, LDAPS and
StartTLS with a generated CA). To try a real Keycloak on a lab VM (not part of CI):

```sh
# on the lab VM
podman run -d --name kc -p 127.0.0.1:8080:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=change-me \
  quay.io/keycloak/keycloak:26.0 start-dev
# from the workstation: one tunnel, so the browser and Denali both see Keycloak at 127.0.0.1:8080
ssh -L 8080:127.0.0.1:8080 -L 9090:127.0.0.1:9090 user@lab-vm
```

In Keycloak (http://127.0.0.1:8080): create realm `ops`, group `waf-admins`, a user in it, and the `denali` client as
described above with redirect URI `http://127.0.0.1:9090/auth/oidc/keycloak/callback`. Then run Denali on the VM with:

```toml
[admin]
listen = "127.0.0.1:9090"
token_file = "/etc/denali/admin.token"

[auth]
public_url = "http://127.0.0.1:9090"

[[auth.oidc]]
id = "keycloak"
issuer = "http://127.0.0.1:8080/realms/ops"   # plain http is accepted only for loopback
client_id = "denali"
client_secret_file = "/etc/denali/oidc-keycloak.secret"

[[auth.oidc.role_map]]
group = "waf-admins"
role = "admin"
```

Check: sign-in lands on the console as admin; a user outside the group gets "no Denali role"; after rotating the realm
keys (Realm settings -> Keys -> add a provider, disable the old one) sign-in still works; the audit log shows
`auth.login` / `auth.login_failed` events. The same works against an LDAP container, e.g. 389-DS
(`quay.io/389ds/dirsrv`) with `preset = "openldap"`, or a Samba AD DC for the nested-group rule.
