# Kubernetes and Helm

The chart is in [`deploy/helm/denali`](https://github.com/ismoilovdevml/denali/tree/main/deploy/helm/denali)
and is published as an OCI artifact on every release:

```sh
helm install denali oci://ghcr.io/ismoilovdevml/charts/denali --version 0.1.1 \
  --namespace web --create-namespace \
  --set upstream=http://shop.web.svc.cluster.local:8080
```

Chart version = Denali version.

## What the chart creates

| Object | When | Notes |
|---|---|---|
| Deployment or DaemonSet | always (`kind`) | non-root (UID 65532), read-only root filesystem, all capabilities dropped, `RuntimeDefault` seccomp, probes on `/healthz` |
| ConfigMap `<name>-config` | default | `denali.toml` rendered from `values.config` |
| Secret `<name>-config` | `challengeSecret` set | the same file, as a Secret because it contains the challenge secret |
| Secret `<name>-secrets` | no `secrets.existingSecret` | `admin.token`, `audit.key`, `cluster.token`; generated once and kept on upgrades (`helm.sh/resource-policy: keep`) |
| Service `<name>` | always | port `service.port` (80) to the proxy port 8080 |
| Service `<name>-admin` | always | ClusterIP, port 9090: console, API, `/metrics` |
| Service `<name>-cluster` | `cluster.enabled` | headless, `publishNotReadyAddresses`, used for peer discovery |
| PodDisruptionBudget | `pdb.enabled` (default) | `maxUnavailable: 1` |
| HorizontalPodAutoscaler | `autoscaling.enabled` | CPU (and optional memory) target |
| Ingress | `ingress.enabled` | to the Denali Service |
| HTTPRoute | `httpRoute.enabled` | Gateway API `gateway.networking.k8s.io/v1` |
| ServiceMonitor | `serviceMonitor.enabled` | scrapes `/metrics` with the admin token |
| PrometheusRule | `prometheusRule.enabled` | the alerts of [Observability](observability.md#alerts) |
| ConfigMap (dashboard) | `grafanaDashboard.enabled` | Grafana dashboard for the Grafana sidecar (`grafana_dashboard: "1"`) |
| PersistentVolumeClaim | `persistence.enabled` | single-pod Deployments only |

Data (`/var/lib/denali`: audit log, console state, cluster state) is an `emptyDir` unless
`persistence.enabled`. With several pods, keep audit events with `config.audit.stdout_json: true`
(the default in the chart) and your log pipeline, or with [SIEM sinks](siem.md).

`values.config` is written to `denali.toml` key by key, so any key from the
[configuration reference](configuration.md) can be set:

```yaml
config:
  server:
    trusted_proxies: ["10.244.0.0/16"]
  waf:
    mode: block
  detect:
    paranoia: 2
  bot:
    ai_default_action: challenge
    ai_crawlers: { GPTBot: block }
  rule:
    - { id: admin-internal, action: block, paths: ["/admin*"], not_ips: ["10.0.0.0/8"] }
```

The chart owns the listeners, file paths, token files and `[cluster]`; values you set for those keys
are overridden. To manage `denali.toml` yourself, put it in a Secret (key `denali.toml`) and set
`existingConfigSecret`.

## Topology 1: Denali as an in-cluster proxy in front of a Service

```
client -> Service denali (LoadBalancer or via ingress) -> Denali pods -> Service shop -> shop pods
```

```yaml
upstream: http://shop.web.svc.cluster.local:8080
replicaCount: 2
challengeSecret: "<openssl rand -hex 32>"
service:
  type: LoadBalancer
  externalTrafficPolicy: Local    # keeps the client source IP
```

`externalTrafficPolicy: Local` preserves the client IP for `LoadBalancer` and `NodePort` Services;
with the default `Cluster` policy kube-proxy SNATs and every client appears as a node IP. With
`Local`, leave `trusted_proxies` empty. Remove direct access to the `shop` Service from outside the
namespace (NetworkPolicy) so it cannot be reached around Denali.

## Topology 2: behind ingress-nginx or a Gateway

```
client -> ingress-nginx / Gateway -> Service denali -> Denali pods -> Service shop
```

Enable the chart's Ingress or HTTPRoute (it points at the Denali Service), and trust the controller
pods:

```yaml
upstream: http://shop.web.svc.cluster.local:8080
ingress:
  enabled: true
  className: nginx
  hosts:
    - host: shop.example.com
      paths: [{ path: /, pathType: Prefix }]
  tls:
    - { secretName: shop-example-com-tls, hosts: [shop.example.com] }
config:
  server:
    trusted_proxies: ["10.244.0.0/16"]   # the pod CIDR (where ingress-nginx pods live)
```

ingress-nginx appends the client address to `X-Forwarded-For`. For the client address to be the
real one, the controller itself must see it: its Service needs `externalTrafficPolicy: Local`, or,
behind a cloud L7 load balancer, `use-forwarded-headers: "true"` and `proxy-real-ip-cidr` in the
controller ConfigMap. Envoy-based Gateways (Envoy Gateway, Istio, Contour) append to
`X-Forwarded-For` as well; trust the Gateway pods' CIDR.

Narrower than the whole pod CIDR: if your CNI gives the controller pods a stable range or you run the
controller with `hostNetwork`, trust only that range (or the node CIDR).

## Topology 3: in front of ingress-nginx

```
client -> Service denali (LoadBalancer, Local) -> Denali -> ingress-nginx controller Service -> apps
```

```yaml
upstream: http://ingress-nginx-controller.ingress-nginx.svc.cluster.local:80
service:
  type: LoadBalancer
  externalTrafficPolicy: Local
```

Denali protects every host behind the controller. Configure ingress-nginx to trust Denali's
`X-Forwarded-For` (`use-forwarded-headers: "true"`, `proxy-real-ip-cidr: <pod CIDR>`). TLS then
terminates either in Denali (`config.tls` with a mounted certificate via `extraVolumes`) or on a
cloud load balancer in front.

## Several replicas

Any setup where more than one pod serves traffic (replicaCount > 1, DaemonSet, HPA) needs
`challengeSecret`, or a challenge solved on one pod fails on the next. The chart refuses to render
without it. Bans, console changes and rate limits stay per pod unless you enable the cluster.

## Cluster mode

```yaml
replicaCount: 3
challengeSecret: "<openssl rand -hex 32>"
cluster:
  enabled: true
  rateScale: divide      # Service load balancing is per connection, round-robin-like
  tls:
    secretName: denali-cluster-tls   # optional; see below
```

The chart adds a headless Service and sets `[cluster] peers_dns` to it, so pods find each other
through DNS as they scale. Details and guarantees: [Cluster](cluster.md).

`rateScale: divide` is right for the default Service load balancing (connections spread over pods).
With session affinity (`sessionAffinity: ClientIP`) or an ingress using consistent hashing on the
client IP, set `rateScale: none`.

Mutual TLS between pods with cert-manager:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: denali-cluster-tls, namespace: web }
spec:
  secretName: denali-cluster-tls
  issuerRef: { name: internal-ca, kind: ClusterIssuer }   # a CA issuer: ca.crt is filled in
  commonName: denali-denali-cluster
  dnsNames: [denali-denali-cluster]                       # = <fullname>-cluster
  usages: [server auth, client auth, digital signature]
```

All pods share this one certificate; peers verify it against `ca.crt` with the name
`cluster.tls.serverName` (default `<fullname>-cluster`).

## Console and metrics

```sh
kubectl -n web port-forward svc/denali-admin 9090:9090
kubectl -n web get secret denali-secrets -o jsonpath='{.data.admin\.token}' | base64 -d
```

The admin Service is ClusterIP; do not expose it through the public ingress. `/metrics` needs the
admin token unless `config.admin.metrics_public: true`; the ServiceMonitor sends it.

Each pod has its own console view (events and statistics are per pod). With the cluster enabled the
console changes and bans are shared.

## Validating the chart

The repository CI runs, for each file in `deploy/helm/denali/ci/`:

```sh
helm lint --strict deploy/helm/denali -f deploy/helm/denali/ci/cluster-values.yaml
helm template t deploy/helm/denali -f deploy/helm/denali/ci/cluster-values.yaml | kubeconform -strict -summary \
  -schema-location default \
  -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
```
