#!/usr/bin/env bash
# Run stepped-concurrency REST & MCP load tests against the Minikube Ingress
# (mcp-traefik) from an ephemeral in-cluster Pod, bypassing kubectl port-forward.
#
# Usage examples:
#   # Run against an already-local gateway:
#   ./deploy/kubernetes/v1/minikube/run-loadtest.sh --login-file /path/to/alex.json
#
#   # Temporarily switch gateway from entra -> local, run loadtest, then restore entra:
#   ./deploy/kubernetes/v1/minikube/run-loadtest.sh --switch-local --login-file /path/to/alex.json
#
#   # Run against current entra gateway with a pre-fetched Entra Bearer token:
#   LOADTEST_TOKEN="..." ./deploy/kubernetes/v1/minikube/run-loadtest.sh
#
#   # Run only anonymous a2ui + custom scenarios without touching cluster auth:
#   ./deploy/kubernetes/v1/minikube/run-loadtest.sh --scenarios mcp_a2ui_list --concurrencies 1,8,32
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$here/../../../.." && pwd)"
kube=(kubectl --context minikube)

SWITCH_LOCAL=0
KEEP_POD=0
POD_NAMESPACE="default"
POD_NAME="mcp-loadtest-runner-$$-$RANDOM"
POD_IMAGE="docker.io/library/nginx:stable-alpine"
DIAL_ADDR="mcp-traefik.mcp-edge.svc.cluster.local:443"
GATEWAY_URL="https://gateway.localhost"
AUTH_URL="https://auth.localhost"
CA_FILE="$repo_root/output/minikube/ca.crt"
LOGIN_FILE="${LOGIN_JSON:-}"
SCENARIOS="rest_get_profile,rest_list_reports,rest_get_report,mcp_ping,mcp_list_notes,mcp_call_get_note,mcp_call_list_projects,mixed"
SCENARIOS_SET=0
CONCURRENCIES="1,4,16,32,64"
DURATION="10s"
WARMUP="2s"
TIMEOUT="30s"
OPEN_LOOP_RPS=0
HTTP1=0
OUT_DIR="$repo_root/output/minikube/loadtest"

usage() {
  cat <<'EOF'
Usage: run-loadtest.sh [options]

Options:
  --switch-local            Temporarily switch business/gateway & mcp-auth to local auth,
                            then restore the exact prior manifests on exit.
  --login-file PATH         Path to local login JSON ({"username":"alex","password":"..."}).
  --ca-file PATH            Path to Minikube root CA PEM (default: output/minikube/ca.crt).
  --scenarios LIST          Comma-separated scenarios or 'all'.
  --concurrencies LIST      Comma-separated concurrency levels (default: 1,4,16,32,64).
  --duration DUR            Duration per stage (default: 10s).
  --warmup DUR              Warmup per stage (default: 2s).
  --timeout DUR             Per-request timeout (default: 30s).
  --open-loop-rps N         Offered requests per second (default: 0 for closed loop).
  --http1                   Force HTTP/1.1 between load generator and Ingress.
  --pod-image IMAGE         Cached utility image for runner pod (default: docker.io/library/nginx:stable-alpine).
  --out-dir DIR             Output directory for JSON report (default: output/minikube/loadtest).
  --help                    Show this help message.

Environment:
  LOADTEST_TOKEN            Pre-fetched Bearer token (used instead of --login-file).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --switch-local) SWITCH_LOCAL=1; shift ;;
    --keep-pod) KEEP_POD=1; shift ;;
    --login-file) LOGIN_FILE="$2"; shift 2 ;;
    --ca-file) CA_FILE="$2"; shift 2 ;;
    --scenarios) SCENARIOS="$2"; SCENARIOS_SET=1; shift 2 ;;
    --concurrencies) CONCURRENCIES="$2"; shift 2 ;;
    --duration) DURATION="$2"; shift 2 ;;
    --warmup) WARMUP="$2"; shift 2 ;;
    --timeout) TIMEOUT="$2"; shift 2 ;;
    --open-loop-rps) OPEN_LOOP_RPS="$2"; shift 2 ;;
    --http1) HTTP1=1; shift ;;
    --pod-image) POD_IMAGE="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ ! -r "$CA_FILE" ]]; then
  echo "CA file not found: $CA_FILE" >&2
  exit 1
fi
if [[ -n "$LOGIN_FILE" && ! -r "$LOGIN_FILE" ]]; then
  echo "Login file not found: $LOGIN_FILE" >&2
  exit 1
fi

work="$(mktemp -d)"
SWITCHED=0
CREATED=0

cleanup() {
  local rc=$?
  if [[ "$CREATED" -eq 1 && "$KEEP_POD" -eq 0 ]]; then
    "${kube[@]}" -n "$POD_NAMESPACE" delete pod "$POD_NAME" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  fi
  if [[ "$SWITCHED" -eq 1 ]]; then
    echo ""
    echo "==> Restoring gateway, gateway-settings, and mcp-auth back to previous state..."
    "${kube[@]}" apply -f "$work/backup-gateway-settings.yaml" >/dev/null
    "${kube[@]}" apply -f "$work/backup-gateway-deploy.yaml" >/dev/null
    "${kube[@]}" apply -f "$work/backup-mcp-auth.yaml" >/dev/null
    "${kube[@]}" -n business rollout status deployment/gateway --timeout=120s
    echo "==> Previous gateway auth configuration restored."
  fi
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT

strip_live_meta() {
  jq 'del(.metadata.resourceVersion, .metadata.uid, .metadata.creationTimestamp, .metadata.generation, .metadata.managedFields, .status, .metadata.annotations["deployment.kubernetes.io/revision"])'
}

switch_to_local() {
  echo "==> Backing up current gateway Deployment, gateway-settings ConfigMap, and mcp-auth Ingress..."
  "${kube[@]}" -n business get deploy gateway -o json | strip_live_meta > "$work/backup-gateway-deploy.yaml"
  "${kube[@]}" -n business get cm gateway-settings -o json | strip_live_meta > "$work/backup-gateway-settings.yaml"
  "${kube[@]}" -n mcp-edge get ingress mcp-auth -o json | strip_live_meta > "$work/backup-mcp-auth.yaml"

  # Verify required local secrets exist before modifying anything.
  for sec in gateway-users gateway-local-signing gateway-local-public; do
    "${kube[@]}" -n business get secret "$sec" -o name >/dev/null
  done

  echo "==> Switching gateway to --auth-mode=local (keeping current image and targets)..."
  # Build local gateway-settings preserving existing base settings (listen, tls, targets, etc.)
  # and replacing the 'entra:' block with 'local:'.
  python3 - "$work/backup-gateway-settings.yaml" "$work/local-gateway-settings.yaml" <<'PY'
import json, sys

with open(sys.argv[1]) as f:
    cm = json.load(f)

settings = cm["data"]["settings.yaml"]
lines = settings.splitlines()
kept = []
for line in lines:
    if line.startswith("entra:"):
        break
    kept.append(line)

local_block = """local:
  users: /etc/accounts/users.yaml
  issuer: https://gateway.example.com/local
  audience: mcp-gateway
  kid: local-1
  signingKey: /etc/local-signing/local.key
  verify:
    publicKey: /etc/local-public/local.pem
    kid: local-1"""

cm["data"]["settings.yaml"] = "\n".join(kept).rstrip() + "\n" + local_block + "\n"
with open(sys.argv[2], "w") as f:
    json.dump(cm, f, indent=2)
PY

  python3 - "$work/backup-gateway-deploy.yaml" "$work/local-gateway-deploy.yaml" <<'PY'
import json, sys, time

with open(sys.argv[1]) as f:
    dep = json.load(f)

pod = dep["spec"]["template"]
pod.setdefault("metadata", {}).setdefault("annotations", {})["loadtest/auth-switch"] = str(int(time.time()))

c = pod["spec"]["containers"][0]
c["args"] = ["--auth-mode=local", "--config=/etc/settings/settings.yaml"]
c["env"] = [e for e in c.get("env", []) if e["name"] != "MCP_GATEWAY_LOCAL_AUTH"]
c["env"].append({"name": "MCP_GATEWAY_LOCAL_AUTH", "value": "development"})
c["volumeMounts"] = [m for m in c["volumeMounts"] if m["name"] not in ("entra-oauth", "accounts", "local-signing", "local-public")]
c["volumeMounts"].extend([
    {"name": "accounts", "mountPath": "/etc/accounts", "readOnly": True},
    {"name": "local-signing", "mountPath": "/etc/local-signing", "readOnly": True},
    {"name": "local-public", "mountPath": "/etc/local-public", "readOnly": True},
])

vols = [v for v in pod["spec"]["volumes"] if v["name"] not in ("entra-oauth", "accounts", "local-signing", "local-public")]
vols.extend([
    {"name": "accounts", "secret": {"secretName": "gateway-users", "defaultMode": 288}},
    {"name": "local-signing", "secret": {"secretName": "gateway-local-signing", "defaultMode": 288}},
    {"name": "local-public", "secret": {"secretName": "gateway-local-public", "defaultMode": 288}},
])
pod["spec"]["volumes"] = vols

with open(sys.argv[2], "w") as f:
    json.dump(dep, f, indent=2)
PY

  python3 - "$work/backup-mcp-auth.yaml" "$work/local-mcp-auth.yaml" <<'PY'
import json, sys

with open(sys.argv[1]) as f:
    ing = json.load(f)

ing["spec"]["rules"][0]["http"]["paths"] = [
    {
        "path": "/auth/login",
        "pathType": "Exact",
        "backend": {
            "service": {
                "name": "mcp-upstream",
                "port": {"number": 8443},
            }
        },
    }
]
with open(sys.argv[2], "w") as f:
    json.dump(ing, f, indent=2)
PY

  SWITCHED=1
  "${kube[@]}" apply -f "$work/local-gateway-settings.yaml" >/dev/null
  "${kube[@]}" apply -f "$work/local-gateway-deploy.yaml" >/dev/null
  "${kube[@]}" apply -f "$work/local-mcp-auth.yaml" >/dev/null
  "${kube[@]}" -n business rollout status deployment/gateway --timeout=120s
  # Give gateway a moment to complete initial catalog discovery on fresh pods.
  sleep 3
}

node_arch="$("${kube[@]}" get nodes -o jsonpath='{.items[0].status.nodeInfo.architecture}')"
echo "==> Building static loadtest binary (linux/${node_arch})..."
(cd "$repo_root" && CGO_ENABLED=0 GOOS=linux GOARCH="$node_arch" go build -o "$work/loadtest" ./cmd/loadtest)

if [[ "$SWITCH_LOCAL" -eq 1 ]]; then
  switch_to_local
fi
if [[ "$SCENARIOS_SET" -eq 0 ]] && "${kube[@]}" -n business get deploy a2ui >/dev/null 2>&1; then
  SCENARIOS="rest_get_profile,rest_list_reports,rest_get_report,mcp_ping,mcp_list_notes,mcp_call_get_note,mcp_call_list_projects,mcp_a2ui_list,mixed"
fi

echo "==> Starting ephemeral runner Pod (${POD_NAMESPACE}/${POD_NAME})..."
"${kube[@]}" -n "$POD_NAMESPACE" run "$POD_NAME" \
  --image="$POD_IMAGE" \
  --image-pull-policy=Never \
  --restart=Never \
  --command -- sleep 3600 >/dev/null
CREATED=1

"${kube[@]}" -n "$POD_NAMESPACE" wait --for=condition=Ready "pod/$POD_NAME" --timeout=60s >/dev/null
"${kube[@]}" -n "$POD_NAMESPACE" cp "$work/loadtest" "${POD_NAME}:/tmp/loadtest"
"${kube[@]}" -n "$POD_NAMESPACE" cp "$CA_FILE" "${POD_NAME}:/tmp/ca.crt"
"${kube[@]}" -n "$POD_NAMESPACE" exec "$POD_NAME" -- chmod +x /tmp/loadtest

cmd=(
  /tmp/loadtest
  --gateway-url="$GATEWAY_URL"
  --auth-url="$AUTH_URL"
  --dial-addr="$DIAL_ADDR"
  --ca-file=/tmp/ca.crt
  --scenarios="$SCENARIOS"
  --concurrencies="$CONCURRENCIES"
  --duration="$DURATION"
  --warmup="$WARMUP"
  --timeout="$TIMEOUT"
  --open-loop-rps="$OPEN_LOOP_RPS"
  --json-out=/tmp/report.json
)
if [[ "$HTTP1" -eq 1 ]]; then
  cmd+=(--http1)
fi
if [[ -n "$LOGIN_FILE" ]]; then
  cmd+=(--login-file=-)
fi

echo "==> Executing load test inside Minikube against ${DIAL_ADDR}..."
if [[ -n "${LOADTEST_TOKEN:-}" ]]; then
  # Stream credentials via stdin; never place tokens or password files on argv or pod disk.
  {
    printf '%s\n' "$LOADTEST_TOKEN"
    [[ -z "$LOGIN_FILE" ]] || cat "$LOGIN_FILE"
  } | "${kube[@]}" -n "$POD_NAMESPACE" exec -i "$POD_NAME" -- \
    sh -c 'IFS= read -r LOADTEST_TOKEN && export LOADTEST_TOKEN && exec "$@"' sh "${cmd[@]}"
elif [[ -n "$LOGIN_FILE" ]]; then
  "${kube[@]}" -n "$POD_NAMESPACE" exec -i "$POD_NAME" -- "${cmd[@]}" < "$LOGIN_FILE"
else
  "${kube[@]}" -n "$POD_NAMESPACE" exec "$POD_NAME" -- "${cmd[@]}"
fi

mkdir -p "$OUT_DIR"
ts="$(date -u +%Y%m%dT%H%M%SZ)"
out_json="$OUT_DIR/loadtest-${ts}.json"
"${kube[@]}" -n "$POD_NAMESPACE" cp "${POD_NAME}:/tmp/report.json" "$out_json"
ln -sf "$(basename "$out_json")" "$OUT_DIR/latest.json"
echo "==> Saved JSON report to $out_json (and $OUT_DIR/latest.json)"
