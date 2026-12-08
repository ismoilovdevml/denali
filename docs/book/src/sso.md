# SSO

Single sign-on for the console is documented in
[`docs/sso.md`](https://github.com/ismoilovdevml/denali/blob/main/docs/sso.md) in the repository.

Without SSO the console uses the admin token (`admin.token` / `admin.token_file`): `POST /login` with
the token issues a session cookie bound to a CSRF value; API clients send
`Authorization: Bearer <token>`.

For scripts, prefer a personal API token (`dnl_...`) bound to your account over the shared admin
token: see [Admin API and API tokens](api.md) and [`denali ctl`](cli.md).
