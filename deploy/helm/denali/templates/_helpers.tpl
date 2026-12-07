{{- define "denali.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "denali.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "denali.selectorLabels" -}}
app.kubernetes.io/name: {{ include "denali.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "denali.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "denali.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "denali.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{- define "denali.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "denali.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "denali.secretName" -}}
{{- default (printf "%s-secrets" (include "denali.fullname" .)) .Values.secrets.existingSecret -}}
{{- end -}}

{{- define "denali.headlessName" -}}
{{- printf "%s-cluster" (include "denali.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* More than one pod can serve traffic. */}}
{{- define "denali.multiPod" -}}
{{- if or (eq .Values.kind "DaemonSet") (gt (int .Values.replicaCount) 1) .Values.autoscaling.enabled .Values.cluster.enabled -}}true{{- end -}}
{{- end -}}

{{/* The config lives in a Secret when it holds the challenge secret. */}}
{{- define "denali.configInSecret" -}}
{{- if .Values.challengeSecret -}}true{{- end -}}
{{- end -}}

{{- define "denali.validate" -}}
{{- if not (has .Values.kind (list "Deployment" "DaemonSet")) -}}
{{- fail "kind must be Deployment or DaemonSet" -}}
{{- end -}}
{{- if not .Values.existingConfigSecret -}}
{{- if and (not .Values.upstream) (not (dig "route" nil .Values.config)) (not (dig "server" "upstream" nil .Values.config)) -}}
{{- fail "set upstream (the Service Denali protects, e.g. http://app.app.svc.cluster.local:8080) or config.route" -}}
{{- end -}}
{{- if and (include "denali.multiPod" .) (not .Values.challengeSecret) -}}
{{- fail "challengeSecret is required when more than one pod serves traffic (replicaCount > 1, DaemonSet, autoscaling or cluster.enabled): otherwise a challenge pass from one pod is rejected by the next and visitors loop on the challenge page. Generate one with: openssl rand -hex 32" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.persistence.enabled (include "denali.multiPod" .) -}}
{{- fail "persistence.enabled needs a single-pod Deployment (replicaCount 1, no autoscaling, no cluster): pods must not share one audit log. Use emptyDir with config.audit.stdout_json or SIEM sinks instead" -}}
{{- end -}}
{{- if not (has .Values.cluster.rateScale (list "none" "divide")) -}}
{{- fail "cluster.rateScale must be none or divide" -}}
{{- end -}}
{{- end -}}

{{/* ---- TOML rendering (Helm's toToml prints whole numbers from values as floats) ---- */}}

{{- define "denali.tomlKey" -}}
{{- if regexMatch "^[A-Za-z0-9_-]+$" . -}}{{ . }}{{- else -}}{{ toJson . }}{{- end -}}
{{- end -}}

{{- define "denali.tomlValue" -}}
{{- $v := . -}}
{{- if kindIs "string" $v -}}{{ toJson $v }}
{{- else if kindIs "bool" $v -}}{{ $v }}
{{- else if or (kindIs "float64" $v) (kindIs "float32" $v) -}}{{ if eq (floor $v) $v }}{{ int64 $v }}{{ else }}{{ $v }}{{ end }}
{{- else if or (kindIs "int" $v) (kindIs "int64" $v) (kindIs "int32" $v) (kindIs "uint64" $v) -}}{{ $v }}
{{- else if kindIs "slice" $v -}}[{{ range $i, $x := $v }}{{ if $i }}, {{ end }}{{ include "denali.tomlValue" $x }}{{ end }}]
{{- else if kindIs "map" $v -}}{ {{- $first := true -}}{{- range $k, $x := $v -}}{{- if not (kindIs "invalid" $x) -}}{{ if not $first }}, {{ end }}{{ $first = false }}{{ include "denali.tomlKey" $k }} = {{ include "denali.tomlValue" $x }}{{- end -}}{{- end -}} }
{{- else -}}{{ fail (printf "cannot render %v (%s) as TOML" $v (kindOf $v)) }}
{{- end -}}
{{- end -}}

{{- define "denali.isTableList" -}}
{{- if and (kindIs "slice" .) (gt (len .) 0) -}}{{- if kindIs "map" (first .) -}}true{{- end -}}{{- end -}}
{{- end -}}

{{/* dict "path" "a.b" "map" $m: plain keys first, then [sub.tables] and [[arrays.of.tables]]. */}}
{{- define "denali.tomlTable" -}}
{{- $path := .path -}}
{{- range $k, $v := .map -}}
{{- if and (not (kindIs "invalid" $v)) (not (kindIs "map" $v)) (not (include "denali.isTableList" $v)) }}
{{ include "denali.tomlKey" $k }} = {{ include "denali.tomlValue" $v }}
{{- end -}}
{{- end -}}
{{- range $k, $v := .map -}}
{{- $p := include "denali.tomlKey" $k -}}
{{- if $path -}}{{- $p = printf "%s.%s" $path $p -}}{{- end -}}
{{- if kindIs "map" $v }}

[{{ $p }}]
{{- include "denali.tomlTable" (dict "path" $p "map" $v) -}}
{{- else if include "denali.isTableList" $v -}}
{{- range $item := $v }}

[[{{ $p }}]]
{{- include "denali.tomlTable" (dict "path" $p "map" $item) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The full denali.toml: user config with the chart-managed keys on top. */}}
{{- define "denali.config" -}}
{{- $managed := dict
  "server" (dict "listen" "0.0.0.0:8080")
  "admin" (dict "enabled" true "listen" "0.0.0.0:9090" "token_file" "/etc/denali/secrets/admin.token" "state_file" "/var/lib/denali/denali-console.json")
  "audit" (dict "path" "/var/lib/denali/audit.jsonl" "hmac_key_file" "/etc/denali/secrets/audit.key")
-}}
{{- if .Values.upstream -}}
{{- $_ := set $managed.server "upstream" .Values.upstream -}}
{{- end -}}
{{- if .Values.challengeSecret -}}
{{- $_ := set $managed "bot" (dict "challenge_secret" .Values.challengeSecret) -}}
{{- end -}}
{{- if .Values.cluster.enabled -}}
{{- $c := .Values.cluster -}}
{{- $tls := $c.tls.secretName -}}
{{- $cl := dict
  "peers_dns" (printf "%s.%s.svc.%s:%d" (include "denali.headlessName" .) .Release.Namespace .Values.clusterDomain (int $c.port))
  "peers_dns_scheme" (ternary "https" "http" (not (empty $tls)))
  "listen" (printf "0.0.0.0:%d" (int $c.port))
  "token_file" "/etc/denali/secrets/cluster.token"
  "state_file" "/var/lib/denali/denali-cluster.json"
  "rate_scale" $c.rateScale
  "sync_interval_secs" $c.syncIntervalSecs
  "peer_timeout_secs" $c.peerTimeoutSecs
-}}
{{- if $tls -}}
{{- $_ := set $cl "tls_cert" "/etc/denali/cluster-tls/tls.crt" -}}
{{- $_ := set $cl "tls_key" "/etc/denali/cluster-tls/tls.key" -}}
{{- $_ := set $cl "tls_ca" "/etc/denali/cluster-tls/ca.crt" -}}
{{- $_ := set $cl "tls_server_name" (default (include "denali.headlessName" .) $c.tls.serverName) -}}
{{- $_ := set $cl "require_client_cert" $c.tls.requireClientCert -}}
{{- end -}}
{{- $_ := set $managed "cluster" $cl -}}
{{- end -}}
{{- $cfg := mustMergeOverwrite (deepCopy (default dict .Values.config)) $managed -}}
# Rendered by the denali Helm chart. Reference: docs/book/src/configuration.md
{{- include "denali.tomlTable" (dict "path" "" "map" $cfg) }}
{{ end -}}
