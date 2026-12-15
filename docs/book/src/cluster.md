# Cluster (several nodes)

Run several Denali nodes behind one load balancer and keep them consistent:

| State | Without `[cluster]` | With `[cluster]` |
|---|---|---|
| Bans (automatic and console) | per node | replicated |
| Console changes: mode (global and per host), AI policy, bot switches, under-attack mode, console rules and exceptions | per node | replicated |
| Login-attack blocks (`[[ato.endpoint]]`: an account under attack, a stuffing JA4) and their lifts | per node | replicated; the failure counts behind them stay per node |
| Challenge passes | valid on every node only with the same `bot.challenge_secret` | the same secret is **required** |
| Used challenge solutions (one-time use) | per node | per node, **not replicated** (see [Limits](#limits)) |
| Rate limits | per node | per node, optionally divided by the live node count; counters are **not shared** |
| Events, statistics, audit log | per node | per node |
| `denali.toml` | per node | per node (distribute it with your config management) |

## Configuration

Every node:

```toml
[bot]
challenge_secret = "same 64 hex characters on every node"   # openssl rand -hex 32

[cluster]
node_name = "edge-1"                     # unique; default: host name
peers = ["https://10.0.0.11:9444", "https://10.0.0.12:9444", "https://10.0.0.13:9444"]
token_file = "/etc/denali/cluster.token" # same 16+ character token on every node
listen = "0.0.0.0:9444"
max_connections = 128                    # open connections on listen at once (default 128)
tls_cert = "/etc/denali/cluster.crt"
tls_key = "/etc/denali/cluster.key"
tls_ca = "/etc/denali/cluster-ca.crt"
require_client_cert = true
rate_scale = "none"                      # or "divide", see below
```

```sh
openssl rand -hex 32 | sudo tee /etc/denali/cluster.token >/dev/null
sudo chgrp denali /etc/denali/cluster.token && sudo chmod 0640 /etc/denali/cluster.token
```

The same `peers` list can be used on every node: a node recognises itself (by a random instance id
exchanged in the digest call) and skips that entry. For dynamic membership, use
`peers_dns = "denali-cluster.internal:9444"`: the name is resolved every sync round and every
address becomes a peer (the Helm chart does this with a headless Service).

A node with peers refuses to start when:

- `bot.challenge_secret` is empty. The error explains why: a pass cookie issued by one node would be
  rejected by the next node behind the load balancer and visitors would loop on the challenge page;
- the cluster token is missing or shorter than 16 characters;
- a peer URL is not `http://` or `https://`;
- `require_client_cert = true` without `listen`, `tls_cert`, `tls_key` and `tls_ca`;
- `peer_timeout_secs` is less than twice `sync_interval_secs`;
- `max_connections`, `queue_size` or `batch_size` is 0.

## Listener, connections and shutdown

- **Connection cap**: `cluster.listen` holds at most `max_connections` (default 128) open
  connections. Further connections are closed right after accept and a warning is logged (at most
  every 10 s). A node needs about one connection per peer, two while a push and a sync round
  overlap, so the default leaves room for dozens of nodes.
- **Timeouts on `listen`**: TLS handshake 10 s; request head 10 s, which is also how long an idle
  keep-alive connection stays open; a push body must arrive within 30 s (else 408). Pushed bodies
  are limited to 16 MiB.
- **Keep-alive to peers**: peer calls go through a connection pool (HTTP/1.1 keep-alive), so the
  digest, snapshot and push calls of a sync round reuse one TCP + TLS connection per peer instead of
  a new handshake per call. Idle pooled connections close after 8 s (below the listener's 10 s, so
  a node never picks a connection its peer is closing); at the default 5 s `sync_interval_secs` the
  connection stays open. Each call is still bounded by `request_timeout_secs` (connect included).
- **Certificate reload**: `SIGHUP` (`systemctl reload denali`) re-reads `tls_cert`, `tls_key` and
  `tls_ca` from the paths configured at start-up, for both the listener and the client certificate
  sent to peers. New connections use the new files, established ones finish on the old ones. If a
  file is unreadable or the key does not match, nothing changes and the error is logged. Changing
  the paths themselves (or any other `[cluster]` key) needs a restart.
- **Graceful shutdown**: on `SIGTERM` / Ctrl-C the cluster stops with the main listeners and shares
  their `server.shutdown_grace_secs`: `listen` stops accepting at once, requests already on it
  (a push being uploaded) finish, the sync round in progress finishes, queued changes are still
  pushed while peers answer, and the replicated state is saved to `state_file` (so bans made in the
  last seconds survive a restart).

## How replication works

- Each replicated item is a key with a **last-writer-wins** value. Keys: `ban/<ip>`, `ov/<field>`
  (e.g. `ov/mode`), `bot/<field>` (e.g. `bot/challenge_all`), `ai/<crawler>`, `rule/<id>`,
  `hostmode/<host>` (per-host mode), `excl/<id>` (console detection exceptions) and
  `ato/<endpoint>/<kind>/<value>` (login-attack blocks).
  Deleting writes a tombstone (`null`).
- Every write carries a **hybrid logical clock** stamp `(wall ms, counter, node name)`. The larger
  stamp wins on every node, so all nodes pick the same winner regardless of the order in which
  changes arrive. Concurrent edits of the same key: the later wall-clock edit wins; different keys
  never conflict.
- **Push**: a local change is stamped, applied locally and copied into a bounded outbox per peer.
  One task per peer sends batches (`batch_size`) with exponential backoff (0.25 s up to 30 s). The
  request path only does a non-blocking enqueue: a full queue drops the oldest change and counts it
  under `dropped`; anti-entropy delivers it later.
- **Anti-entropy and heartbeat**: every `sync_interval_secs` each node fetches each peer's digest
  (64 bucket hashes over `(key, stamp)` pairs, maintained incrementally) and pulls only the buckets
  that differ. This repairs anything a push missed (partition, restart, dropped queue entries). A
  successful digest call is the heartbeat: a peer is *live* while its last one is younger than
  `peer_timeout_secs`.
- **Persistence**: the replicated state, including tombstones and automatic bans, is saved every
  10 s to `state_file` (default `denali-cluster.json` next to the console state file). At start-up
  the local console file is folded in as a write made at the time it was last saved, so a node that
  was down cannot bring back state that was deleted elsewhere in the meantime.
- **Clock skew**: changes stamped more than `max_clock_skew_secs` (60) in the future are rejected
  and reported. Run NTP on every node.
- **Tombstones** are dropped after `tombstone_ttl_secs` (7 days); expired bans 60 s after they
  expire. A node that was partitioned longer than the tombstone TTL can bring a deleted item back.
- Remote changes to console state are written to the audit log as admin action `cluster_sync` with
  actor `cluster:<origin node>`.

Consistency is eventual: after a partition heals, nodes converge within about one
`sync_interval_secs` plus transfer time. While partitioned, each side keeps working with its own
view.

## Rate limits across nodes

`rate_scale = "none"` (default): each node enforces the configured limits. Right when the load
balancer sends a client to one node (IP hash, consistent hashing, sticky sessions). With round-robin,
a client gets up to N times the limit.

`rate_scale = "divide"`: each node enforces `rate_rps / N`, `rate_burst / N` and the same for every
`path_limits` entry (bursts never below 1), where N is the number of live nodes from the heartbeat
(this node plus live peers). Right when the load balancer spreads each client's requests evenly
(round-robin, least-connections, Kubernetes Services). N follows membership: when a node fails its
peers raise their share within `peer_timeout_secs`. Do not combine `divide` with IP-hash balancing:
the limit becomes N times stricter.

The automatic ban after `rate_ban_after` rate-limited requests is counted per node and then
replicated.

### Exact limits with Valkey / Redis (`[rate_store]`)

For a limit that holds per client whatever the balancer does, give every node the same store:

```toml
[rate_store]
url = "redis://10.0.0.20:6379/0"       # rediss:// for TLS; valkey:// works too
password_file = "/etc/denali/redis.pass"
```

Nothing is added to the request path: each node decides in memory. Requests are counted per client
in windows of `window_secs` (default 10) and checked against a sliding estimate (the previous
window weighted by its overlap plus the current one). A client below `local_share` (10 %) of its
limit on a node stays local; once above, the node adds its new requests to the client's counter in
the store every `sync_ms` (default 250 ms, one pipelined round trip for all such clients) and reads
back the total of every node. The limit `rps` / `burst` becomes `max(rps × window_secs, burst)`
per window, so the sustained rate across the cluster is `rps`; each node's own token buckets keep
shaping bursts. `path_limits` work the same way, per identity when they have a `key`.

Measured on two nodes behind round-robin, one client at 20 requests/s for 30 s with
`rate_rps = 2`, `rate_burst = 10`: per-node limits let 138 through (4.6/s), `[rate_store]` 75
(2.5/s: the 2/s limit plus the initial burst). Store round trip 0.3 ms on the same host.

If the store stops answering, the shared check pauses and every node applies its own limits (log
line, console, `denali_rate_store_healthy 0` in `/metrics`); it resumes on its own. Keys are
`denali:rl:{<sha256 of limit and client>}:<window>` with a TTL of two windows: no IP addresses,
API keys or session ids are stored. One Valkey / Redis (or one behind Sentinel or a TCP proxy) is
supported; Redis Cluster redirects are not followed. `[rate_store]` replaces `rate_scale =
"divide"`; the two cannot be set together.

## Limits

These are deliberate: replicating them would put a network round trip on the request path.

- **Rate-limit counters are not global without `[rate_store]`.** Each node counts only the
  requests it sees. `divide` approximates a cluster-wide limit for an evenly spreading load
  balancer; it is not an exact global counter. Use `[rate_store]` (above), or IP-hash balancing
  with `none`, when a limit must hold per client.
- **One-time use of challenge solutions is per node.** A solved proof-of-work challenge can be
  redeemed once per node: the "already used" record is not replicated, so the same solution can be
  redeemed again on each other node within its validity window (at most N passes per solve for N
  nodes). The pass cookie it yields is bound to the client network and expires as configured.
  With IP-hash or sticky balancing a client reaches one node and this does not arise.
- **Events, statistics and the audit log stay per node**; collect them centrally with a SIEM sink.
- **Consistency is eventual**, see above: a ban made on one node reaches the others within about
  one push (milliseconds) or, after a failure, one `sync_interval_secs`.

## Endpoints

Served on `cluster.listen` (with TLS and mutual TLS if configured) and, once mounted, on the admin
listener. All need `Authorization: Bearer <cluster token>` (constant-time comparison). With
`require_client_cert = true`, calls that do not arrive over verified mutual TLS are refused with 403,
so the admin-listener mount cannot be used then.

| Method | Path | Body / answer |
|---|---|---|
| `POST` | `/cluster/v1/changes` | `{"from", "instance", "changes": [{"key", "value", "hlc": {"wall", "logical", "node"}}]}` → `{"applied", "ignored", "rejected"}` |
| `GET` | `/cluster/v1/digest` | `{"protocol", "node", "instance", "version", "entries", "buckets": [64 hex], "time_ms", "live_nodes"}` |
| `GET` | `/cluster/v1/snapshot` | optional `?buckets=1,5,9`; `{"node", "changes": [...]}` |
| `GET` | `/cluster/v1/status` | the node view below |

Pushed bodies are limited to 16 MiB; changes with an unknown key space, a malformed ban or a rule
whose id does not match its key are rejected and counted.

## Status and troubleshooting

```sh
curl -s -H "Authorization: Bearer $(cat /etc/denali/cluster.token)" \
  --cacert /etc/denali/cluster-ca.crt --cert /etc/denali/cluster.crt --key /etc/denali/cluster.key \
  https://10.0.0.11:9444/cluster/v1/status | jq
```

```json
{
  "enabled": true, "node": "edge-1", "version": "0.1.1", "protocol": 1,
  "live_nodes": 3, "rate_scale": "divide", "entries": 1204, "tombstones": 17,
  "counters": { "local": 310, "pushed": 620, "received": 598, "applied": 590, "rejected": 0, "dropped": 0 },
  "errors": [],
  "nodes": [
    { "name": "edge-1", "self": true, "state": "self", "...": "..." },
    { "name": "edge-2", "url": "https://10.0.0.12:9444", "state": "up", "version": "0.1.1",
      "last_seen_ms": 1796648755434, "lag_ms": 0, "in_sync": true, "outbox": 0, "outbox_age_ms": 0,
      "clock_skew_ms": 3, "consecutive_failures": 0, "last_error": null }
  ]
}
```

- `state`: `up`, `down` (no successful sync within `peer_timeout_secs`), `unknown` (never tried yet).
- `lag_ms`: 0 when the last digests matched, otherwise the time since they last matched.
- `outbox` / `outbox_age_ms`: changes waiting for this peer and the age of the oldest.
- `errors`: the last 32 replication errors (connection refused, TLS, HTTP 401, clock skew, rejected
  changes, duplicate `node_name`).

| Symptom | Cause |
|---|---|
| peer `down`, `last_error` "HTTP 401" | different cluster tokens |
| TLS "unknown issuer" / handshake failure | `tls_ca` does not match the peer's certificate, or the peer requires a client certificate you do not send |
| TLS "certificate not valid for name" | set `tls_server_name` to a name in the certificate's SAN |
| "same node_name" error | two nodes share a name; set `node_name` |
| "stamped ... ms in the future" | clock skew; fix NTP on the named node |
| `dropped` grows | change bursts larger than `queue_size`; harmless (anti-entropy repairs), raise `queue_size` if constant |
| visitors loop on the challenge page | `bot.challenge_secret` differs between nodes |

## TLS

- `https://` peers are verified against `tls_ca` (or the public web roots if unset) with the host from
  the peer URL, or `tls_server_name` if set. IP addresses work if the certificate has IP SANs.
- `tls_cert` / `tls_key` are both the server certificate on `listen` and the client certificate this
  node presents to peers, so one certificate with `serverAuth` and `clientAuth` usage per node (or one
  shared one) is enough.
- Plain `http://` peers are allowed, for private networks; the token then travels unencrypted and a
  warning is logged for non-loopback peers.
- `insecure_skip_verify = true` disables certificate verification (the handshake signature is still
  checked and the token still authenticates). For testing only.

Example with OpenSSL (one CA, one shared certificate for the name `denali-cluster` and the node IPs):

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
  -keyout cluster-ca.key -out cluster-ca.crt -subj /CN=denali-cluster-ca \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout cluster.key -out cluster.csr -subj /CN=denali-cluster
printf 'subjectAltName=DNS:denali-cluster,IP:10.0.0.11,IP:10.0.0.12,IP:10.0.0.13\nextendedKeyUsage=serverAuth,clientAuth\n' > ext.cnf
openssl x509 -req -in cluster.csr -CA cluster-ca.crt -CAkey cluster-ca.key -CAcreateserial \
  -days 825 -out cluster.crt -extfile ext.cnf
```

## Tested behaviour

`src/cluster/tests.rs` runs real nodes in one process over loopback HTTP:

- three nodes converge on bans (automatic and console), AI policy, under-attack mode, mode and console
  rules made on different nodes; then node 3 is cut off in both directions, both sides change state
  (including a conflicting AI policy for the same crawler), and after the heal all three nodes hold
  identical state and identical digests, with the later conflicting write winning everywhere;
- live-node counting follows the partition (3 → 2 / 1 → 3) and `divide` changes the enforced burst
  (10 → 15 / 30 → 10 for a burst of 30);
- queues of one entry drop almost every push and anti-entropy still delivers all 50 bans;
- a restart with a stale console file does not resurrect a rule or ban deleted later, and automatic
  bans survive the restart;
- mutual TLS replicates; a client without a certificate fails the handshake; a wrong token gets 401;
- a node with peers and no challenge secret refuses to start;
- 40 sequential peer calls open one TCP connection (counted on a test listener), and 10 mutual-TLS
  calls open one TLS connection;
- a certificate reload makes the listener present the new certificate and peers receive the new
  client certificate (one new pooled connection); a reload with a broken key changes nothing;
- with `max_connections = 2` a third connection is closed at once and a freed slot is reused;
- shutdown closes `listen` at once, lets a half-uploaded push finish with 200, stops every
  replication task and saves the state file within the grace period.

## Code integration (for contributors)

`src/cluster` exposes these calls; they are no-ops when `[cluster]` is off. They are wired: the hooks go
through `AppState::cluster()` (set by `cluster::start`), so several nodes can share one process in tests
(`AppState::auto_ban`, `AppState::unban`, `AppState::effective_bot`, and `update_overrides`).

| Where | Call |
|---|---|
| `main.rs` `run()`, after `AppState::new` | `denali::cluster::start(&state).await?;` (validates, loads state, binds `cluster.listen`, spawns tasks) |
| `main.rs` `Check` | `denali::cluster::validate(&cfg)?;` |
| `main.rs` SIGHUP handler | `denali::cluster::reload_tls();` (re-reads the cluster certificate files, logs the result) |
| `main.rs` graceful shutdown, next to draining the listeners | `denali::cluster::shutdown(deadline).await;` |
| `proxy.rs`, after `state.bans.ban(client_ip, secs, reason)` | `crate::cluster::on_ban(client_ip, secs, &reason);` |
| admin `DELETE /api/bans/<ip>` and `clear_overrides` after `st.bans.unban(&ip)` | `crate::cluster::on_unban(ip);` |
| `AppState::update_overrides`, after `next.save(p)?` succeeded, before `*guard = next` | `crate::cluster::on_overrides_saved(&guard, &next);` |
| every `bot.reconfigure(&cfg.bot)` and `BotGuard::new(&cfg.bot)` | pass `&crate::cluster::effective_bot(&cfg.bot)` |
| admin `route()`, before authentication | `if crate::cluster::is_cluster_path(path) { return crate::cluster::handle(req).await.map(\|b\| b.boxed()); }` |
| console "Nodes" view | `crate::cluster::status()` (serialisable `ClusterStatus`) |

`on_ban` and `on_unban` take a short mutex and do a non-blocking channel send. Console bans need no
`on_ban` call: they reach the cluster through `on_overrides_saved`.
