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
helm template mcp-gateway "$chart" > "$work/chart-default"
grep -q -- '--auth-mode=entra' "$work/chart-default"
if grep -q -- '--auth-mode=local' "$work/chart-default"; then echo "Default chart must use entra" >&2; exit 1; fi
if helm template mcp-gateway "$chart" -f "$chart/values-eks.yaml" --set authMode=local > /dev/null 2>&1; then
  echo "EKS platform must reject authMode=local" >&2
  exit 1
fi
render > "$work/local"
grep -q 'name: MCP_GATEWAY_LOCAL_AUTH' "$work/local"
grep -q 'value: development' "$work/local"
render --set authMode=entra > "$work/entra"
helm template mcp-gateway "$chart" -f "$chart/values-eks.yaml" > "$work/eks"
for doc in "$work/chart-default" "$work/local" "$work/eks"; do
  grep -q 'path: /readyz' "$doc"
  grep -q 'path: /healthz' "$doc"
  grep -q 'scheme: HTTPS' "$doc"
  grep -q 'terminationGracePeriodSeconds:' "$doc"
  grep -q 'topologySpreadConstraints:' "$doc"
done
grep -q '^kind: PodDisruptionBudget$' "$work/eks"
grep -q '^kind: PodDisruptionBudget$' "$work/local"
if grep -q '^kind: PodDisruptionBudget$' "$work/chart-default"; then echo "Single-replica default should not render PDB" >&2; exit 1; fi
grep -q 'trustedProxyHops: 1' "$work/eks"
grep -q 'drainDelay: 15s' "$work/eks"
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
  if grep -Eq 'path: "/(mcp|profile|reports|workspaces)|oauth-protected-resource' "$work/auth"; then exit 1; fi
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
test "$(grep -c '^kind: ExternalSecret$' "$work/eks")" -eq 19
if grep -Eq 'gateway-routes|/etc/routes' "$work/eks"; then exit 1; fi
test "$(grep -c '^kind: Certificate$' "$work/entra")" -eq 9
render --set workloads.a2ui.enabled=true > "$work/a2ui"
test "$(grep -c '^kind: Certificate$' "$work/a2ui")" -eq 10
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

grep -q '^          - a2ui$' "$work/a2ui"
test "$(grep -A3 '^kind: Service$' "$work/a2ui" | grep -c '^  name: a2ui$')" -eq 1
extract_deployment() {
  awk -v target="$1" '
    function flush() { if (is_deploy && hit) printf "%s", doc; doc=""; is_deploy=0; hit=0 }
    /^---$/ { flush(); next }
    { doc = doc $0 "\n" }
    /^kind: Deployment$/ { is_deploy = 1 }
    is_deploy && $0 == ("  name: " target) { hit = 1 }
    END { flush() }
  ' "$2"
}
extract_deployment a2ui "$work/a2ui" > "$work/a2ui-deploy"
test -s "$work/a2ui-deploy"
test "$(grep -c 'app.kubernetes.io/name: a2ui' "$work/a2ui-deploy")" -ge 5
if grep -q 'app.kubernetes.io/name: gateway' "$work/a2ui-deploy"; then
  echo "a2ui Deployment must not select gateway pods in topologySpreadConstraints" >&2
  exit 1
fi
render --set workloads.a2ui.enabled=true,workloads.a2ui.terminationGracePeriodSeconds=63 > "$work/a2ui-grace"
extract_deployment a2ui "$work/a2ui-grace" | grep -q 'terminationGracePeriodSeconds: 63'
extract_deployment gateway "$work/a2ui" > "$work/gw-deploy"
test -s "$work/gw-deploy"
test "$(grep -c 'app.kubernetes.io/name: gateway' "$work/gw-deploy")" -ge 5
if grep -q 'app.kubernetes.io/name: a2ui' "$work/gw-deploy"; then
  echo "gateway Deployment must not select a2ui pods in topologySpreadConstraints" >&2
  exit 1
fi
for doc in "$work/chart-default" "$work/local" "$work/eks"; do
  test "$(grep -c 'metrics: ":9090"' "$doc")" -eq 1
  test "$(grep -c 'healthListen: ":8081"' "$doc")" -eq 4
  test "$(grep -c 'containerPort: 8081' "$doc")" -eq 4
  test "$(grep -c 'port: health' "$doc")" -eq 8
  if grep -q 'tcpSocket:' "$doc"; then
    echo "Default workloads must use httpGet probes instead of tcpSocket" >&2
    exit 1
  fi
  awk '/^kind: (Service|NetworkPolicy)$/{on=1} /^---$/{on=0} on' "$doc" > "$work/net-svc"
  if grep -Eq '8081|port: health|targetPort: health' "$work/net-svc"; then
    echo "Pod-only health port must not be exposed in Service or NetworkPolicy" >&2
    exit 1
  fi
done
# Verify terminationGracePeriodSeconds > drainDelay + shutdownTimeout validation across templates.
for bad_grace in 15 14; do
  if render --set workloads.gateway.terminationGracePeriodSeconds="$bad_grace" > /dev/null 2>&1; then
    echo "Expected minikube gateway terminationGracePeriodSeconds=$bad_grace (<= 5s + 10s) to fail" >&2
    exit 1
  fi
  if render -s templates/ingress.yaml --set workloads.gateway.terminationGracePeriodSeconds="$bad_grace" > /dev/null 2>&1; then
    echo "Expected ingress.yaml standalone render to enforce mcp-gateway.validate" >&2
    exit 1
  fi
done
render --set workloads.gateway.terminationGracePeriodSeconds=16 > /dev/null
for bad_eks_grace in 35 34; do
  if helm template mcp-gateway "$chart" -f "$chart/values-eks.yaml" --set workloads.gateway.terminationGracePeriodSeconds="$bad_eks_grace" > /dev/null 2>&1; then
    echo "Expected EKS gateway terminationGracePeriodSeconds=$bad_eks_grace (<= 15s + 20s) to fail" >&2
    exit 1
  fi
done
helm template mcp-gateway "$chart" -f "$chart/values-eks.yaml" --set workloads.gateway.terminationGracePeriodSeconds=36 > /dev/null
for bad_zero in 'workloads.gateway.drainDelay=0s' 'workloads.gateway.shutdownTimeout=0s' 'workloads.gateway.terminationGracePeriodSeconds=0' 'workloads.restReports.terminationGracePeriodSeconds=0'; do
  if render --set "$bad_zero" > /dev/null 2>&1; then
    echo "Expected zero duration/grace $bad_zero to fail Helm render" >&2
    exit 1
  fi
done
render --set workloads.restReports.drainDelay=1s,workloads.restReports.terminationGracePeriodSeconds=12 > "$work/custom-demo-drain"
grep -q 'drainDelay: 1s' "$work/custom-demo-drain"
if render --set workloads.restReports.drainDelay=5s,workloads.restReports.terminationGracePeriodSeconds=15 > /dev/null 2>&1; then
  echo "Expected restReports terminationGracePeriodSeconds=15 (<= 5s + 10s) to fail" >&2
  exit 1
fi
if render --set workloads.mcpNotes.terminationGracePeriodSeconds=15 > /dev/null 2>&1; then
  echo "Expected mcpNotes terminationGracePeriodSeconds=15 (<= 5s + 10s) to fail" >&2
  exit 1
fi
# Verify Gateway-only EKS render, ALB gatewayIngressCIDRs, and Prometheus-free render.
helm template mcp-gateway "$chart" -f "$chart/values-eks.yaml" \
  --set 'workloads.gateway.targets.orders.protocols[0]=rest' \
  --set workloads.mcpNotes.enabled=false \
  --set workloads.mcpProjects.enabled=false \
  --set workloads.restProfile.enabled=false \
  --set workloads.restReports.enabled=false \
  --set 'networkPolicies.gatewayIngressCIDRs={10.0.10.0/24,10.0.11.0/24}' > "$work/eks-gw-only"
test "$(grep -c '^kind: Deployment$' "$work/eks-gw-only")" -eq 1
test "$(grep -c '^kind: ExternalSecret$' "$work/eks-gw-only")" -eq 11
grep -q 'orders:' "$work/eks-gw-only"
grep -q 'cidr: "10.0.10.0/24"' "$work/eks-gw-only"
grep -q 'cidr: "10.0.11.0/24"' "$work/eks-gw-only"
if render --set 'networkPolicies.gatewayIngressCIDRs={not-a-cidr}' > /dev/null 2>&1; then
  echo "Expected invalid gatewayIngressCIDRs entry to fail Helm render" >&2
  exit 1
fi
helm template mcp-gateway "$chart" -f "$chart/values-eks.yaml" \
  --set monitoring.serviceMonitors.enabled=false \
  --set monitoring.grafanaDashboard.enabled=false \
  --set monitoring.toolAlerts.enabled=false > "$work/eks-no-prom"
if grep -Eq 'monitoring\.coreos\.com|grafana_dashboard' "$work/eks-no-prom"; then
  echo "Expected Prometheus-disabled render to omit ServiceMonitor/PrometheusRule/Grafana resources" >&2
  exit 1
fi
kube="$chart/../../kubernetes/v1"
kubectl kustomize "$kube/entra-unmonitored" > "$work/kube-no-prom"
kubectl kustomize "$kube/external-secrets" > "$work/application-secrets"
grep -q 'name: gateway-permissions' "$work/application-secrets"
if grep -Eq 'namespace: observability|prometheus-scrape|mcp/tls/prometheus' "$work/application-secrets"; then
  echo "Application-only secrets include scraper credentials" >&2
  exit 1
fi
for doc in "$work/eks-no-prom" "$work/kube-no-prom"; do
  if grep -Eq 'monitoring\.coreos\.com|grafana_dashboard|prometheus-scrape|mcp/tls/prometheus|metricsListen|monitoring\.example\.com/' "$doc"; then
    echo "Unexpected monitoring dependency in $doc" >&2
    exit 1
  fi
  test "$(grep -c 'metrics: ":9090"' "$doc")" -eq 1
  test "$(grep -c 'containerPort: 9090' "$doc")" -eq 1
  test "$(grep -c 'targetPort: metrics' "$doc")" -eq 1
done
for profile in minikube entra; do
  kubectl kustomize "$kube/$profile-monitored" > "$work/$profile-monitored"
  test "$(grep -c '^kind: ServiceMonitor$' "$work/$profile-monitored")" -eq 5
  test "$(grep -c 'metricsListen: ":9090"' "$work/$profile-monitored")" -eq 4
done
render \
  --set-string 'workloads.mcpNotes.healthListen=:8181' \
  --set-string 'workloads.mcpProjects.healthListen=0.0.0.0:8182' \
  --set-string 'workloads.restProfile.healthListen=[::]:8183' \
  --set-string 'workloads.restReports.healthListen=:8184' > "$work/custom-health"
for p in 8181 8182 8183 8184; do
  grep -q ":$p\"" "$work/custom-health"
  grep -q "containerPort: $p}" "$work/custom-health"
done
awk '/^kind: (Service|NetworkPolicy)$/{on=1} /^---$/{on=0} on' "$work/custom-health" > "$work/custom-net-svc"
if grep -Eq '818[1-4]|port: health|targetPort: health' "$work/custom-net-svc"; then
  echo "Custom Pod-only health port leaked into Service or NetworkPolicy" >&2
  exit 1
fi
for bad_hl in ':0' ':70000' ':8443' ':9090' '127.0.0.1:8184' 'localhost:8184' '[::1]:8184' '8081' 'invalid'; do
  if render --set-string "workloads.mcpNotes.healthListen=$bad_hl" > /dev/null 2>&1; then
    echo "Expected invalid healthListen $bad_hl to fail Helm render" >&2
    exit 1
  fi
done
for svc in mcp-notes mcp-projects rest-profile rest-reports; do
  grep -q "^  name: $svc$" "$work/local"
  grep -q "^  name: $svc-settings$" "$work/local"
  grep -q "^  name: $svc-tls$" "$work/local"
  grep -q "^          - $svc$" "$work/local"
done
if grep -q 'subPath:' "$work/local"; then exit 1; fi
edge_script="$chart/../../kubernetes/v1/minikube/apply-edge.sh"
mkdir -p "$work/bin" "$work/default" "$work/enabled"
cat > "$work/bin/kubectl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
dir=${FAKE_KUBE_DIR:?}
log="$dir/events.log"
ctx="" ns="" file="" out="" dry="" pos=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --context) ctx=$2; shift 2 ;;
    -n) ns=$2; shift 2 ;;
    -f) file=$2; shift 2 ;;
    -o) out=$2; shift 2 ;;
    --dry-run=*) dry=${1#*=}; shift ;;
    --for=*|--timeout=*) shift ;;
    *) pos+=("$1"); shift ;;
  esac
done
test "$ctx" = "minikube"
case "${pos[0]}" in
  create)
    if [[ ${pos[1]:-} == "namespace" && $dry == "client" ]]; then
      printf '{"kind":"Namespace","metadata":{"name":"%s"}}\n' "${pos[2]}"
    elif [[ $dry == "client" && $out == "json" ]] && grep -q '^kind: Deployment$' "$file"; then
      for dep in gateway mcp-notes mcp-projects rest-profile rest-reports a2ui; do
        if grep -q "^  name: $dep$" "$file"; then
          printf '{"kind":"Deployment","metadata":{"name":"%s","namespace":"business"},"spec":{"template":{"spec":{"volumes":[{"name":"mtls","secret":{"secretName":"%s-tls"}}]}}}}\n' "$dep" "$dep"
        fi
      done
    elif [[ $dry == "client" && $out == "json" ]]; then
      cat <<'JSON'
{"kind":"Certificate","metadata":{"name":"mcp-gateway-root-ca","namespace":"cert-manager"},"spec":{"isCA":true,"secretName":"mcp-gateway-root-ca"}}
{"kind":"Certificate","metadata":{"name":"gateway-tls","namespace":"business"},"spec":{"secretName":"gateway-tls"}}
{"kind":"NetworkPolicy","metadata":{"name":"mcp-metrics","namespace":"business"}}
{"kind":"Service","metadata":{"name":"gateway","namespace":"business"}}
JSON
      if grep -q '^  secretName: a2ui-tls$' "$file"; then
        printf '{"kind":"Certificate","metadata":{"name":"a2ui-tls","namespace":"business"},"spec":{"secretName":"a2ui-tls"}}\n'
      fi
      if grep -q '^  name: demo-services$' "$file" && grep -q '^          - a2ui$' "$file"; then
        printf '{"kind":"NetworkPolicy","metadata":{"name":"demo-services","namespace":"business"},"spec":{"podSelector":{"matchExpressions":[{"key":"app.kubernetes.io/name","operator":"In","values":["mcp-notes","mcp-projects","rest-profile","rest-reports","a2ui"]}]}}}\n'
      fi
      if grep -q '^  name: a2ui$' "$file"; then
        printf '{"kind":"Service","metadata":{"name":"a2ui","namespace":"business"}}\n'
      fi
    fi ;;
  apply)
    if [[ $file == "-" ]]; then
      jq -r '"apply \(.kind)/\(.metadata.name)"' >> "$log"
    elif [[ $file == *.json ]]; then
      tag=$(jq -r '"\(.kind)/\(.metadata.namespace)/\(.metadata.name)"' "$file")
      echo "apply $tag" >> "$log"
      [[ $tag != "Certificate/business/a2ui-tls" ]] || : > "$dir/applied-a2ui-tls"
    else
      echo "apply $(basename "$file")" >> "$log"
      for dep in gateway mcp-notes mcp-projects rest-profile rest-reports a2ui; do
        if grep -q "^  name: $dep$" "$file"; then
          : > "$dir/deploy-business-$dep"
        fi
      done
      if grep -q '^  name: mcp-traefik$' "$file"; then
        : > "$dir/deploy-mcp-edge-mcp-traefik"
      fi
      ! grep -q '^  name: a2ui$' "$file" || echo "apply Deployment/business/a2ui" >> "$log"
    fi ;;
  wait)
    for ((i = 1; i < ${#pos[@]}; i++)); do
      [[ $ns/${pos[$i]} != "business/certificate/a2ui-tls" ]] || { test -f "$dir/applied-a2ui-tls"; : > "$dir/ready-a2ui-tls"; }
      echo "wait $ns/${pos[$i]}" >> "$log"
    done ;;
  get)
    if [[ ${pos[1]:-} == "secret" ]]; then
      [[ ${pos[2]} != "a2ui-tls" ]] || test -f "$dir/ready-a2ui-tls"
      printf 'secret %s/%s\n' "$ns" "${pos[2]}" >> "$log"
      printf 'secret/%s\n' "${pos[2]}"
    else
      echo "get $ns/${pos[1]}" >> "$log"
    fi ;;
  rollout)
    dep_name="${pos[2]#deployment/}"
    test -f "$dir/deploy-$ns-$dep_name"
    echo "rollout $ns/${pos[2]}" >> "$log" ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$work/bin/kubectl"
PATH="$work/bin:$PATH" FAKE_KUBE_DIR="$work/default" bash "$edge_script" > /dev/null
if grep -Eq 'a2ui|demo-services' "$work/default/events.log"; then exit 1; fi
grep -q '^rollout business/deployment/gateway$' "$work/default/events.log"
printf 'workloads:\n  a2ui:\n    enabled: true\n' > "$work/a2ui-values.yaml"
PATH="$work/bin:$PATH" FAKE_KUBE_DIR="$work/enabled" bash "$edge_script" "$work/a2ui-values.yaml" > /dev/null
if grep -Eq 'mcp-gateway-root-ca|Certificate/business/gateway-tls|mcp-metrics|Service/business/gateway' "$work/enabled/events.log"; then exit 1; fi
printf '%s\n' 'apply Certificate/business/a2ui-tls' 'wait business/certificate/a2ui-tls' 'secret business/a2ui-tls' \
  'apply NetworkPolicy/business/demo-services' 'apply Service/business/a2ui' 'apply Deployment/business/a2ui' \
  'rollout business/deployment/a2ui' > "$work/want"
grep -Fxf "$work/want" "$work/enabled/events.log" > "$work/got"
cmp -s "$work/want" "$work/got"
echo "Ingress render checks passed"
