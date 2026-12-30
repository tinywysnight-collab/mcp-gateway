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
jq_lib='def docs: .[] | if .kind == "List" then .items[] else . end;
  def one(f): [docs | select(f)] | if length == 1 then .[0] else error("expected unique resource match") end;'
# Keep the existing root CA, workload certificates, Services and monitors.
helm template mcp-gateway "$chart" "${args[@]}" \
  -s templates/configmaps.yaml -s templates/deployments.yaml -s templates/ingress.yaml > "$work/release.yaml"
"${kube[@]}" create --dry-run=client -f "$work/release.yaml" -o json > "$work/release.json"
a2ui_secret=$(jq -rs "$jq_lib"'
  [docs | select(.kind == "Deployment" and .metadata.namespace == "business" and .metadata.name == "a2ui")] |
  if length == 0 then ""
  elif length == 1 then
    ([.[0].spec.template.spec.volumes[]? | select(.name == "mtls") | .secret.secretName // empty | select(length > 0)] |
     if length == 1 then .[0] else error("Deployment/a2ui requires one mtls secretName") end)
  else error("duplicate Deployment/a2ui") end' "$work/release.json")
if [[ -n $a2ui_secret ]]; then
  helm template mcp-gateway "$chart" "${args[@]}" \
    -s templates/services.yaml -s templates/certificates.yaml -s templates/networkpolicies.yaml > "$work/a2ui-deps.yaml"
  "${kube[@]}" create --dry-run=client -f "$work/a2ui-deps.yaml" -o json > "$work/a2ui-deps.json"
  jq -se --arg sec "$a2ui_secret" "$jq_lib"'
    one(.kind == "Certificate" and .metadata.namespace == "business" and .spec.secretName == $sec) |
    select(((.spec.isCA // false) | not) and ((.metadata.name // "") != ""))' "$work/a2ui-deps.json" > "$work/a2ui-cert.json"
  jq -se "$jq_lib"'
    one(.kind == "NetworkPolicy" and .metadata.namespace == "business" and .metadata.name == "demo-services" and
      any(.spec.podSelector.matchExpressions[]?;
        (.key // "app.kubernetes.io/name") == "app.kubernetes.io/name" and (.operator // "In") == "In" and
        ((.values // []) | index("a2ui") != null)))' "$work/a2ui-deps.json" > "$work/a2ui-netpol.json"
  jq -se "$jq_lib"'
    one(.kind == "Service" and .metadata.namespace == "business" and .metadata.name == "a2ui")' "$work/a2ui-deps.json" > "$work/a2ui-svc.json"
  a2ui_cert=$(jq -er '.metadata.name' "$work/a2ui-cert.json")
  "${kube[@]}" apply -f "$work/a2ui-cert.json"
  "${kube[@]}" -n business wait --for=condition=Ready "certificate/$a2ui_cert" --timeout=120s
fi
# Check the mounted Secrets before changing the running login and ingress rules.
secrets=$(jq -rs "$jq_lib"'
  docs | select(.kind=="Deployment") | .spec.template.spec.volumes[]? |
  (.secret.secretName // empty), (.projected.sources[]?.secret.name // empty)' "$work/release.json" | sort -u)
while IFS= read -r name; do
  "${kube[@]}" -n business get secret "$name" -o name
done <<< "$secrets"
"${kube[@]}" create namespace mcp-edge --dry-run=client -o yaml | "${kube[@]}" apply -f -
if [[ -n $a2ui_secret ]]; then
  "${kube[@]}" apply -f "$work/a2ui-netpol.json"
  "${kube[@]}" apply -f "$work/a2ui-svc.json"
fi
"${kube[@]}" apply -f "$work/release.yaml"
"${kube[@]}" -n mcp-edge wait --for=condition=Ready certificate/mcp-api-tls certificate/mcp-auth-tls --timeout=120s
"${kube[@]}" apply -f "$here/edge.yaml"
workloads=()
while IFS= read -r name; do
  [[ -z "$name" ]] || workloads+=("$name")
done < <(jq -rs "$jq_lib"'
  ([docs | select(.kind == "Deployment" and .metadata.namespace == "business") | .metadata.name] | unique) as $all |
  ($all | map(select(. != "gateway")))[], ($all | map(select(. == "gateway")))[]' "$work/release.json")
for name in "${workloads[@]}"; do
  "${kube[@]}" -n business rollout status "deployment/$name" --timeout=120s
done
"${kube[@]}" -n mcp-edge rollout status deployment/mcp-traefik --timeout=120s
"${kube[@]}" -n mcp-edge get ingress
