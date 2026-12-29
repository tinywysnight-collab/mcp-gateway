#!/usr/bin/env bash
# Run after the existing Minikube overlay has installed the workloads and keys.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
chart="$here/../../../helm/mcp-gateway"
kube=(kubectl --context minikube)
args=(-f "$chart/values-minikube.yaml" --set-string "workloads.gateway.image.tag=${GATEWAY_TAG:-v1}")
if [[ $# -gt 1 ]]; then echo "Usage: apply-edge.sh [local-values-file]" >&2; exit 2; fi
if [[ $# == 1 ]]; then args+=(-f "$1"); fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Keep the existing root CA, workload certificates, Services and monitors.
helm template mcp-gateway "$chart" "${args[@]}" \
  -s templates/configmaps.yaml -s templates/deployments.yaml -s templates/ingress.yaml > "$work/release.yaml"
# Check the mounted Secrets before changing the running login and ingress rules.
secrets=$("${kube[@]}" create --dry-run=client -f "$work/release.yaml" -o json |
  jq -rs '.[] | select(.kind=="Deployment") | .spec.template.spec.volumes[] |
    (.secret.secretName // empty), (.projected.sources[]?.secret.name // empty)' | sort -u)
while IFS= read -r name; do
  "${kube[@]}" -n business get secret "$name" -o name
done <<< "$secrets"
"${kube[@]}" create namespace mcp-edge --dry-run=client -o yaml | "${kube[@]}" apply -f -
"${kube[@]}" apply -f "$work/release.yaml"
"${kube[@]}" -n mcp-edge wait --for=condition=Ready certificate/mcp-api-tls certificate/mcp-auth-tls --timeout=120s
"${kube[@]}" apply -f "$here/edge.yaml"
for name in order support gateway; do
  "${kube[@]}" -n business rollout status "deployment/$name" --timeout=120s
done
"${kube[@]}" -n mcp-edge rollout status deployment/mcp-traefik --timeout=120s
"${kube[@]}" -n mcp-edge get ingress
