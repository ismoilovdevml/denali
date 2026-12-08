# Quick start

This puts Denali in front of an application listening on `127.0.0.1:3000` on a Linux host with
systemd, in monitor mode.

## 1. Install

```sh
curl -fsSL https://raw.githubusercontent.com/ismoilovdevml/denali/main/install.sh | sudo sh
```

The installer creates `/etc/denali/denali.toml`, a random admin token in `/etc/denali/admin.token`,
an audit HMAC key in `/etc/denali/audit.key`, the data directory `/var/lib/denali` and a `denali`
systemd service. Details: [Install and upgrade](install.md).

## 2. Point it at your application

Edit `/etc/denali/denali.toml`:

```toml
[server]
listen = "0.0.0.0:8080"
upstream = "http://127.0.0.1:3000"

[waf]
mode = "monitor"
```

Check the file (`denali doctor` also probes the upstream, ports and the running service; see
[Troubleshooting](troubleshooting.md)), then reload:

```sh
denali check -c /etc/denali/denali.toml
sudo systemctl reload denali
```

`reload` (SIGHUP) re-reads detection, rules, bot settings, GeoIP databases and the mode. Listener
addresses, TLS certificates, `server.trusted_proxies`, the audit sink and `[cluster]` need
`systemctl restart denali`.

## 3. Send traffic through it

Move your public port to Denali (or point your load balancer at port 8080), then test:

```sh
curl -i http://127.0.0.1:8080/
curl -i "http://127.0.0.1:8080/?q=1'%20union%20select%20password%20from%20users--"
```

In monitor mode both requests reach the application; the second appears in the console as a
would-be block.

## 4. Open the console

The admin listener is on `127.0.0.1:9090`. From your workstation:

```sh
ssh -L 9090:127.0.0.1:9090 your-server
```

Open <http://127.0.0.1:9090> and sign in with the token from `/etc/denali/admin.token`.

## 5. Tune, then block

Leave monitor mode on until the console shows no false positives for your normal traffic (a few days
of real traffic is typical), following [Tuning false positives](tuning.md). Then:

```toml
[waf]
mode = "block"
```

and `sudo systemctl reload denali`. The console's mode switch does the same without editing the file
(it is stored in the console state file, see [Configuration reference](configuration.md#admin)).

## Ask Denali why

```sh
denali inspect "/search?q=1' or 1=1--"
denali inspect -X POST -H 'Content-Type: application/json' -d '{"q":"<script>"}' /api/search
```

prints the findings, the total score and whether the request would be blocked, without a running
server.
