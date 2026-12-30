#!/usr/bin/env bash
# Read-only checks, except for a deliberately invalid local login.
# Requires the loopback port-forward described in docs/Minikube-OAuth.html.
set -euo pipefail
kube=(kubectl --context minikube)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"${kube[@]}" -n mcp-edge get secret mcp-api-tls -o jsonpath='{.data.ca\.crt}' | base64 -d > "$work/ca.crt"
mode=$("${kube[@]}" -n business get deployment gateway -o jsonpath='{.spec.template.spec.containers[0].args[0]}')
request() {
  local method=$1 host=$2 path=$3 want=$4 status
  status=$(curl --noproxy '*' --cacert "$work/ca.crt" --resolve "$host.localhost:18443:127.0.0.1" \
    --max-time 10 --silent --show-error -X "$method" -D "$work/headers" -o "$work/body" \
    -w '%{http_code}' "https://$host.localhost:18443$path")
  printf '%s %s %s %s\n' "$status" "$method" "$host" "$path"
  [[ $status == "$want" ]]
}
"${kube[@]}" -n mcp-edge wait --for=condition=Ready certificate/mcp-api-tls certificate/mcp-auth-tls --timeout=30s
request GET gateway /metrics 404
request GET auth /metrics 404
request POST gateway /auth/login 404
request GET gateway /oauth/authorize 404
request GET gateway /.well-known/oauth-authorization-server 404
request GET auth /.well-known/oauth-protected-resource 404
for group in notes projects workspace; do
  path="/mcp/$group"
  metadata="/.well-known/oauth-protected-resource$path"
  request POST auth "$path" 404
  request POST gateway "$path" 401
  grep -iq '^www-authenticate: Bearer' "$work/headers"
  if [[ $mode == --auth-mode=entra ]]; then
    grep -Fq "resource_metadata=\"https://gateway.localhost:18443$metadata\"" "$work/headers"
    request GET gateway "$metadata" 200
    jq -e --arg resource "https://gateway.localhost:18443$path" \
      '.resource == $resource and .authorization_servers == ["https://auth.localhost:18443"]' "$work/body" >/dev/null
  else
    request GET gateway "$metadata" 404
  fi
done
case $mode in
  --auth-mode=local)
    request POST auth /auth/login 400
    request GET auth /.well-known/oauth-authorization-server 404
    ;;
  --auth-mode=entra)
    request GET auth /.well-known/oauth-authorization-server 200
    if grep -q '"registration_endpoint"' "$work/body"; then
      grep -Fq '"registration_endpoint":"https://auth.localhost:18443/oauth/register"' "$work/body"
    else
      grep -Fq '"authorization_endpoint":"https://auth.localhost:18443/oauth/authorize"' "$work/body"
      request POST auth /oauth/register 404
      request POST auth /oauth/authorize 405
    fi
    request POST auth /auth/login 404
    ;;
  *) echo "Unexpected auth mode" >&2; exit 1 ;;
esac
