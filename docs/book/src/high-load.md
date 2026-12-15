# High load

Denali is one process. Requests are handled on a Tokio runtime with one worker thread per core.
Bodies larger than `inline_inspect_bytes` go to a separate pool of inspection threads, which run
at a lower priority, so small requests keep their latency while large uploads are inspected. This
page lists the settings that matter past a few thousand requests per second, and where the limits
are. Measured numbers are on the [Benchmarks](benchmarks.md) page.

## Sizing

- **Small requests:** budget about 15–20 k requests per second per core over HTTP/1.1 or HTTP/2,
  with TLS terminated by Denali. Lab result: 4 cores reached about 60 k requests per second on
  small GETs, with a p99 under 1 ms at 10 k rps.
- **Large bodies cost per byte inspected.** A 512 KiB form body takes a few milliseconds of one
  core. Long prose (1 MiB of text in one value) is the slowest kind, at about 25 ms. If large
  uploads are common, put them on the inspection pool and cap what is read:
  `[[server.body_override]] inspect_body_bytes` per path, and `detect.cpu_budget_ms` as the
  ceiling per request.
- **Memory:** about 150–250 MB resident for one node under steady load, plus the audit index cache
  (`[audit.index] cache_mb`) and DLP buffering (`[dlp] max_inflight_mb`).

## Settings

```toml
[server]
max_connections = 50000          # all listeners together
max_connections_per_ip = 512     # raise behind a balancer that is not in trusted_proxies
listen_backlog = 16384           # capped by net.core.somaxconn
acceptors = 4                    # SO_REUSEPORT: the kernel spreads accepts across them
upstream_pool_max_idle = 1024    # keep-alive connections kept per upstream host
inspect_workers = 0              # 0 = one per CPU
inspect_queue = 256
```

- **`acceptors`** helps when new connections arrive faster than one accept loop takes them, such
  as many short-lived TLS clients. With keep-alive traffic from a balancer, one is enough.
- **`upstream_pool_max_idle`:** too low, and every burst opens new upstream connections, which
  costs a TCP handshake (and TLS, with `https://` upstreams) per request. Raise it when the
  upstream sees many connections in TIME_WAIT.
- **`max_connections_per_ip`:** connections from `trusted_proxies` are exempt. Without that, a
  balancer's few addresses would hit the cap first.

## The operating system

```sh
# /etc/sysctl.d/90-denali.conf
net.core.somaxconn = 16384
net.ipv4.tcp_max_syn_backlog = 16384
net.ipv4.ip_local_port_range = 10240 65535   # upstream connections from one address
net.ipv4.tcp_tw_reuse = 1
```

The packaged systemd unit already sets `LimitNOFILE=1048576`.

## Several nodes

- Put the nodes behind an L4 balancer (HAProxy in TCP mode, an NLB, keepalived with IPVS). Use
  `proxy_protocol = true` so Denali sees the client address.
- Join them with `[cluster]`. Bans, console changes and login-attack blocks then replicate.
- Rate limits are counted per node unless `[rate_store]` points at Valkey or Redis. With N nodes
  and no shared store, `cluster.rate_scale = "divide"` keeps the totals near what one node would
  allow.
- Statistics and events stay per node. The console searches all nodes from any one of them.

## When it is overloaded

- **Large-body inspection pool full:** `server.inspect_overload` decides what happens next. Either
  the request gets a 503 (`"block"`, the default), or it passes uninspected with an
  `inspect-overload` finding (`"allow"`). One client can hold at most `inspect_queue_per_ip` of
  those slots.
- **Connection caps:** past `max_connections`, new connections are closed right after accept.
  This is counted on the Health page as *refused at the global cap*.
- **Under an L7 flood:** turn on *under attack* mode in the console. Every browser request then
  gets the browser check, and clients that cannot run it are refused. Rate limits, bans and
  `ban_scope` handle scripts.
- **Health page:** watch connections against the caps, the inspection pool queue, upstream
  ejections and failovers.
