#!/usr/bin/env bash
# Local render tests. No credentials or cluster needed.
set -euo pipefail
chart=$(cd "$(dirname "$0")/mcp-gateway" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

render() {
  helm template mcp-gateway "$chart" -f "$chart/values-minikube.yaml" "$@"
}
for profile in minikube eks; do
  helm lint "$chart" -f "$chart/values-$profile.yaml"
done
helm lint "$chart"
render > "$work/local"
render --set authMode=entra > "$work/entra"
test "$(grep -c '^    autoDemoRecords: true' "$work/entra")" -eq 2
test "$(grep -c '^    demoTenant:' "$work/entra")" -eq 2
if grep -q '^    demoAlex:' "$work/entra"; then exit 1; fi
render --set authMode=entra,workloads.order.demoOwners.alex=owner1,workloads.order.demoOwners.sam=owner2 \
  -s templates/configmaps.yaml > "$work/order-only"
test "$(grep -c '^    demoAlex:' "$work/order-only")" -eq 1
test "$(grep -c '^    autoDemoRecords: true' "$work/order-only")" -eq 2
sed -n '/name: order-settings/,/^---/p' "$work/order-only" | grep -q 'demoAlex: "owner1"'
render --set authMode=entra,autoDemoRecords=false,demoOwners.alex=owner1,demoOwners.sam=owner2 \
  -s templates/configmaps.yaml > "$work/both-owners"
test "$(grep -c '^    demoTenant:' "$work/both-owners")" -eq 2
helm template mcp-gateway "$chart" -f "$chart/values-eks.yaml" > "$work/eks"
if grep -q '^    autoDemoRecords:' "$work/local" "$work/eks" "$work/both-owners"; then exit 1; fi
helm template mcp-gateway "$chart" -f "$chart/values-eks.yaml" --set ingress.enabled=true --set entra.oauth.issuerURL=https://auth.example.com > "$work/split"
for mode in local entra split; do
  doc="$work/$mode"
  test "$(grep -c '^kind: Ingress$' "$doc")" -eq 2
  if grep -q 'subPath:' "$doc"; then exit 1; fi
  awk '/^kind: Ingress$/{on=1} /^---/{on=0} on' "$doc" > "$work/routes"
  if grep -Eq 'path: "/(metrics)?"|9090' "$work/routes"; then exit 1; fi
  test "$(grep -c 'name: mcp-upstream' "$work/routes")" -eq "$(grep -c 'path: ' "$work/routes")"
  awk '/name: mcp-auth$/{exit} {print}' "$work/routes" > "$work/api"
  sed -n '/name: mcp-auth$/,$p' "$work/routes" > "$work/auth"
  grep -q 'path: "/mcp"' "$work/api"
  if grep -Eq 'path: "/(oauth|auth)/|oauth-authorization-server' "$work/api"; then exit 1; fi
  if grep -Eq 'path: "/(mcp|orders|tickets)|oauth-protected-resource' "$work/auth"; then exit 1; fi
  if [[ $mode == local ]]; then
    grep -q 'path: "/auth/login"' "$work/auth"
    grep -q 'secretName: gateway-users' "$doc"
    if grep -q '/etc/entra-oauth' "$doc"; then exit 1; fi
  else
    grep -q 'oauth-protected-resource' "$work/api"
    grep -q 'oauth-authorization-server' "$work/auth"
    for path in authorize callback token; do grep -q "path: \"/oauth/$path\"" "$work/auth"; done
    if grep -q '/oauth/register' "$work/auth"; then exit 1; fi
    grep -q 'preauthorizedClients: .*"vscode-copilot"' "$doc"
    grep -q '/etc/entra-oauth' "$doc"
    if grep -q '/etc/accounts' "$doc"; then exit 1; fi
  fi
done
helm template mcp-gateway "$chart" --set authMode=entra,ingress.enabled=true,entra.oauth.enabled=true,entra.oauth.issuerURL=https://auth.example.org > "$work/dynamic"
grep -q 'path: "/oauth/register"' "$work/dynamic"
test "$(grep -c '^kind: ExternalSecret$' "$work/eks")" -eq 16
test "$(grep -c '^kind: Certificate$' "$work/entra")" -eq 7
render --set workloads.a2ui.enabled=true > "$work/a2ui"
test "$(grep -c '^kind: Certificate$' "$work/a2ui")" -eq 8
test "$(grep -c '^kind: Ingress$' "$work/a2ui")" -eq 2
grep -q 'name: a2ui-tls' "$work/a2ui"
grep -q 'anonymous: true' "$work/a2ui"
grep -q 'serverName: a2ui.business.svc.cluster.local' "$work/a2ui"
grep -q 'name: a2ui$' "$work/a2ui"
if grep -q 'subPath:' "$work/a2ui"; then exit 1; fi
for setting in entra.oauth.issuerURL=https://gateway.localhost:18443 entra.oauth.enabled=false entra.oauth.publicURL=https://example.org/path 'ingress.restPrefixes[0]=/'; do
  if render --set authMode=entra --set "$setting" > /dev/null 2>&1; then
    echo "Unexpected success for $setting" >&2
    exit 1
  fi
done
echo "Ingress render checks passed"
