#!/bin/sh
# Lint the Helm chart and validate the rendered manifests with kubeconform, once per values file in
# deploy/helm/denali/ci/. Needs helm and kubeconform on PATH (CI installs them).
set -eu
CHART=$(cd "$(dirname "$0")/denali" && pwd)
KUBE_VERSION=${KUBE_VERSION:-1.29.0}
CRDS='https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
for f in "$CHART"/ci/*.yaml; do
  echo "== $(basename "$f")"
  helm lint --strict "$CHART" -f "$f"
  helm template denali "$CHART" -f "$f" --namespace denali \
    | kubeconform -strict -summary -kubernetes-version "$KUBE_VERSION" \
        -schema-location default -schema-location "$CRDS"
done
