# Behind nginx, Caddy, HAProxy or Cloudflare

Rate limits, bans, challenge passes, GeoIP and the access lists all work on the **client IP**. When
Denali sits behind another proxy, the TCP peer is that proxy, so Denali has to read the client IP
from a header, and must only do so for proxies it trusts.

## How Denali finds the client IP

From `src/proxy.rs` (`client_ip`):

1. If the TCP peer is **not** inside `server.trusted_proxies` (or the list is empty), the peer
   address is the client IP. Headers are ignored.
2. Otherwise Denali reads the **first** `X-Forwarded-For` header line and walks it from right to left,
   skipping addresses that are inside `trusted_proxies`. The first address that is not trusted is
   the client IP. A value that is not an IP address stops the walk.
3. If that yields nothing, it uses `X-Real-IP` if present and valid.
4. Otherwise the peer address.

Consequences:

- `trusted_proxies` must contain every proxy hop between the internet and Denali (for example the
  Cloudflare ranges **and** your nginx), but never a range that clients can send from.
- A client cannot spoof its address by sending its own `X-Forwarded-For`, as long as your proxy
  *appends* to the header (the spoofed values end up left of the real client IP).
- Denali reads every `X-Forwarded-For` line, in order, as one list. A proxy that adds a *second*
  line instead of appending (HAProxy's `option forwardfor` does this) still works, but deleting the
  incoming header at the edge is the simplest way to make sure a client cannot choose its IP. The
  HAProxy example below does that.
- `trusted_proxies` is reloaded with the rest of the config (`systemctl reload denali` / SIGHUP).
  The admin listener uses the same list unless `admin.trusted_proxies` is set.

Denali itself sends `X-Forwarded-For` (appended), `X-Real-IP`, `X-Forwarded-Proto` and
`X-Forwarded-Host` to the upstream.

Check the result: the console's event list shows the client IP Denali used for each request. If every
event shows the same private address, `trusted_proxies` is wrong.

When TLS ends at the proxy, let it send `X-Forwarded-Proto: https`. Once such a request arrives from
a trusted proxy, the console's protection posture shows "TLS terminated upstream" and leaves TLS
out of the score. JA4 TLS fingerprints are not available in this setup: they need the TLS handshake
on Denali itself.

## The admin console behind a proxy

The admin listener resolves the client the same way. By default it believes the proxies in
`server.trusted_proxies`; set `admin.trusted_proxies` when the console is reached through a
different proxy, or `admin.trusted_proxies = []` to use the socket address only. From a trusted
proxy:

- the address from `X-Forwarded-For` (right-most untrusted hop, then `X-Real-IP`) is what console
  sessions, the admin audit trail (`auth.login`, `auth.login_failed`, every change) and the
  failed-login lockout (`auth.max_failures_per_ip`) use, so one client's wrong tokens do not lock
  everyone out;
- `X-Forwarded-Proto: https` marks session cookies `Secure`.

From any other peer both headers are ignored. Keep the list narrow: a peer inside it can choose the
address the console records.

## nginx in front of Denali

```nginx
upstream denali { server 127.0.0.1:8080; keepalive 64; }

server {
    listen 443 ssl;
    http2 on;
    server_name app.example.com;
    # ssl_certificate ...; ssl_certificate_key ...;

    client_max_body_size 16m;          # keep in line with server.max_body_bytes

    location / {
        proxy_pass http://denali;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;   # appends $remote_addr
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 75s;
    }
}
```

```toml
[server]
listen = "127.0.0.1:8080"
trusted_proxies = ["127.0.0.1/32", "::1/128"]
```

If nginx itself is behind a load balancer or CDN, configure nginx's `real_ip` module **or** add
those ranges to Denali's `trusted_proxies`; do not do both with different lists.

## Caddy in front of Denali

```caddyfile
app.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Caddy's `reverse_proxy` sets `X-Forwarded-For` (appending the client address), `X-Forwarded-Proto`
and `X-Forwarded-Host`. It passes on an incoming `X-Forwarded-For` only from addresses in Caddy's own
`trusted_proxies` server option. Denali:

```toml
[server]
listen = "127.0.0.1:8080"
trusted_proxies = ["127.0.0.1/32", "::1/128"]
```

## HAProxy in front of Denali

```haproxy
frontend fe_https
    bind :443 ssl crt /etc/haproxy/certs/
    mode http
    # Drop whatever the client sent; HAProxy adds a new header line instead of appending.
    http-request del-header X-Forwarded-For
    option forwardfor
    http-request set-header X-Forwarded-Proto https
    default_backend be_denali

backend be_denali
    mode http
    server denali1 127.0.0.1:8080 check
```

```toml
[server]
trusted_proxies = ["127.0.0.1/32"]
```

If HAProxy is itself behind another proxy whose header you want to keep, replace the `del-header`
line with a rule that rewrites the header into a single line (for example
`http-request set-header X-Forwarded-For "%[req.fhdr(X-Forwarded-For)], %[src]"` when the
previous hop is trusted) and list that hop in `trusted_proxies`.

Health check against Denali's admin listener instead of the application:
`option httpchk GET /healthz` with `server denali1 127.0.0.1:8080 check port 9090`.

## Denali in front of nginx (or any other proxy)

Denali is the first hop: leave `trusted_proxies` empty. The upstream receives the client IP in
`X-Forwarded-For` / `X-Real-IP`; configure the upstream to trust Denali's address (nginx:
`set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For; real_ip_recursive on;`).

## Cloudflare

Cloudflare connects from its published ranges and appends the visitor's IP to `X-Forwarded-For`
(it also sends `CF-Connecting-IP`, which Denali does not read).

1. Allow only Cloudflare to reach your origin (firewall), otherwise clients can bypass Cloudflare.
2. Put the current ranges from <https://www.cloudflare.com/ips-v4> and
   <https://www.cloudflare.com/ips-v6> into `trusted_proxies`, plus any proxy between Cloudflare
   and Denali:

```toml
[server]
trusted_proxies = [
  # https://www.cloudflare.com/ips-v4 and ips-v6 as fetched on 2026-12-07
  "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
  "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
  "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
  "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
  "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
  "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
  "127.0.0.1/32",      # local nginx between Cloudflare and Denali, if any
]
```

The list changes rarely but does change; regenerate it from the URLs above as part of your config
management and restart Denali when it changes.

With Cloudflare's own bot and challenge features in front, consider `bot.challenge_enabled = false`
or a higher `bot.challenge_threshold` so visitors are not challenged twice.

## Load balancers (AWS, GCP, Azure, MetalLB)

- **Layer 4 (TCP/NLB) with client IP preservation**: the peer is the client; leave
  `trusted_proxies` empty.
- **Layer 7 (ALB, Google HTTPS LB, Azure Application Gateway)**: they append to `X-Forwarded-For`;
  add the load balancer's source ranges (VPC subnets or the provider's published ranges) to
  `trusted_proxies`.
- **PROXY protocol** is not supported by Denali; use a mode that preserves the source IP or sets
  `X-Forwarded-For`.
