# TLS

Denali can terminate TLS itself or run behind a proxy that does.

## Terminating TLS in Denali

```toml
[server]
listen = "0.0.0.0:8080"          # keep for plain HTTP (redirects, health checks) or remove the value

[tls]
listen = "0.0.0.0:8443"
cert = "/etc/denali/fullchain.pem"
key = "/etc/denali/privkey.pem"
```

- One certificate and key per process (no SNI selection between several certificates).
- `cert` is a PEM chain, leaf first; `key` is a PEM private key (PKCS#8, PKCS#1 RSA or SEC1 EC).
- ALPN offers `h2` and `http/1.1`. TLS 1.2 and 1.3, rustls with the ring provider.
- Denali reads the ClientHello before the handshake and computes the **JA4** fingerprint. It feeds
  the bot heuristics, `[[rule]] ja4` conditions and `bot.ja4_tools`. Behind a TLS-terminating proxy
  there is no JA4.
- Certificates are loaded at start-up. After a renewal, restart: `systemctl restart denali`
  (a reload does not reopen listeners).
- Ports below 1024: the systemd unit grants `CAP_NET_BIND_SERVICE`, so `listen = "0.0.0.0:443"`
  works as the `denali` user.

### Let's Encrypt with certbot

```sh
certbot certonly --webroot -w /var/www/acme -d app.example.com \
  --deploy-hook 'install -m 0640 -g denali /etc/letsencrypt/live/app.example.com/fullchain.pem /etc/denali/fullchain.pem && \
                 install -m 0640 -g denali /etc/letsencrypt/live/app.example.com/privkey.pem /etc/denali/privkey.pem && \
                 systemctl restart denali'
```

Serve the ACME webroot from another server block, or use the DNS challenge; Denali does not answer
ACME challenges itself.

## TLS on a proxy in front

When nginx, Caddy, HAProxy, a cloud load balancer or an ingress controller terminates TLS, Denali
listens on plain HTTP on a private address and the proxy sets `X-Forwarded-Proto`. Configure
`server.trusted_proxies`, see [Behind other proxies](reverse-proxies.md).

## TLS to the upstream

`server.upstream` and `[[route]] upstream` accept `https://` URLs. Upstream certificates are verified
against the bundled public web roots (webpki-roots); a private CA for upstreams is not configurable
in this version.

## Admin listener

The admin listener is plain HTTP. Keep it on `127.0.0.1` and use SSH port forwarding, or put a
TLS proxy with access control in front of it. Do not publish it on the internet.

## Cluster traffic

Node-to-node traffic has its own TLS and mutual-TLS settings, see [Cluster](cluster.md#tls).
