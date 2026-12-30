# Restricted Kubernetes deployment

[中文部署手册](README.zh-CN.md) · Use a dedicated test installation with the `business` and `observability` namespaces. Check the selected cluster first. The two Kustomize overlays use the same Gateway binary. Each sets one required startup flag. The base alone has no authentication mode. Do not apply the old order workflow patches to these demos.

## Optional monitoring profiles

Use `kubectl kustomize deploy/kubernetes/v1/entra-unmonitored` for Entra without Prometheus Operator. For application-only External Secrets, render `kubectl kustomize deploy/kubernetes/v1/external-secrets` separately. The Gateway keeps its private listener. Omit unused monitoring grants. For the monitored paths below, use the original overlay for Gateway only or `entra-monitored` (split credentials) and `minikube-monitored` (combined credentials) for all four starters. Choose one overlay. Follow the [enrollment and release runbook](../../../docs/Observability.html#reload-enrollment). Target ConfigMaps belong to the publisher and stay outside application manifests.

## Prepare the images and settings

Build from the repository root. Set `REGISTRY` to an approved private repository and `TAG` to a unique release tag. The example uses Podman. Publish through the team's normal release process. Replace the five `example.invalid/mcp` image references with the approved image digests, or load those exact example names in a disposable cluster.

```sh
for program in gateway mcp-notes mcp-projects rest-profile rest-reports; do
  podman build -f deploy/kubernetes/v1/Dockerfile --build-arg PROGRAM="$program" \
    -t "$REGISTRY/$program:$TAG" .
done
```

The [Dockerfile](Dockerfile) builds the five programs with `golang:1.27.5-alpine` and `CGO_ENABLED=0`. The final `scratch` image contains the program and the root certificate bundle. Run diagnostic tools from an approved client pod. The application images have no shell.

The pods run as a non-root user with a read-only root filesystem. Each has an internal HTTPS port (`8443`); Gateway also serves a separate mutual TLS (mTLS) metrics port (`9090`) and unauthenticated HTTPS `/healthz` and `/readyz` probes on `8443` with graceful SIGTERM draining (`drainDelay` + `shutdownTimeout`), while the four mTLS starter demos expose a Pod-only plain-HTTP health port (`healthListen: ":8081"`, omitted from `Service` and `NetworkPolicy`) for kubelet `httpGet` `/readyz` and `/healthz` probes. Public Gateway MCP endpoints require MCP protocol `2025-06-18` or newer (VS Code `1.102+`) and reject JSON-RPC batch arrays with HTTP `400`. Local mode (`--auth-mode=local`) is restricted to development/trial and requires `MCP_GATEWAY_LOCAL_AUTH=development`; the Helm chart defaults to `authMode: entra` and rejects `platform: eks` with `authMode: local`. They use files and DNS for application traffic. They have no mounted Kubernetes service account token and need no Kubernetes API permissions. Each process loads its settings from `/etc/settings/settings.yaml`. Kustomize updates the ConfigMap name when settings change.

1. Set the company and cluster names on each certificate and in its settings. Use a distinct certificate and private key per workload. The subject alternative names (SANs) must include both names. The sample Gateway accepts user HTTPS without a client certificate. Services and the Gateway metrics port require verified client certificates.
2. Use [the four service approvals](../../../review/gateway-targets.yaml) and [the sample policy](permissions.example.yaml). Keep the address, trusted server name, audience and certificate in sync. Replace `com.example` in the shared metadata convention with a domain the team owns before onboarding real services.
3. Install Prometheus Operator and the ServiceMonitor resource definition. Check [the monitoring guide](../../../docs/Observability.html#kubernetes-discovery) for namespace selection, labels, server names and certificate references. Both application overlays expect the existing Prometheus installation to select `team: gateway` in `observability`.
4. Use a network plugin that enforces NetworkPolicy. Only pods in `business` with `mcp-gateway-client: "true"` can use the Gateway entry port. Gateway pods can reach the four services. A pod with the label `app.kubernetes.io/name: report-job` can also reach only the reports service over HTTPS. Only Prometheus pods in `observability` with `app.kubernetes.io/name: prometheus` can reach the metrics ports. Restrict who can set these labels. Review other policies because Kubernetes combines all allowed sources. Expose only the user entry port through any external load balancer.

## Review service contracts

The local and Entra settings pin the four demo contracts. Check the live service definitions with `go run ./cmd/review-metadata --auth-mode=entra --config=FILE` from a host that can reach the services and read the configured Gateway certificate files. Review the output before updating any `targets.<name>.approvedDigest`. Never copy it automatically. Missing or mismatched digests remove that service. See [approval and migration](../../../docs/Routes-and-Permissions.html#approval).

Update the mounted settings ConfigMap to reload approvals. Kustomize can also create a new ConfigMap and roll the Gateway. Changes to other fields require restart. The default installation has no route Secret. For monitoring, render the `routes` marker with `go run ./cmd/reload-intent --scope routes --file deploy/kubernetes/v1/entra/gateway-settings.yaml`. Use the settings for the actual deployment.

The four starters share `business-internal-api`. Configure any isolated audience on both the Gateway target and the protected service. The job example needs its own client certificate for `report-job.business.svc.cluster.local`. Keep this key exclusively in the job. This package creates no scheduled job and issues no job key. Remove the example grant and its NetworkPolicy if unused.

## Mount list

Use [External Secrets Operator](https://external-secrets.io/latest/api/externalsecret/) to sync files from [AWS Secrets Manager](https://external-secrets.io/latest/provider/aws-secrets-manager/). The examples assume a `ClusterSecretStore` named `aws-secrets-manager`. Give the operator read access only to the required source paths. Each source contains one complete file. Replace the sample paths with the private paths for this installation.

Apply the files for one mode before starting the application pods. The files are separate from the application overlays so a private trial can supply disposable Secrets directly.

| Installation | ExternalSecret manifests |
| --- | --- |
| Entra | [Common](external-secrets/common.yaml) and [the Collector trust bundle](external-secrets/trial.yaml) |
| Local | [Common](external-secrets/common.yaml), [local accounts and keys](external-secrets/local.yaml) and [the Collector trust bundle](external-secrets/trial.yaml) |
| Trial | Same files as local |

The file named `trial.yaml` supplies only `business/collector-ca`. All three installations use it for tracing. Check that each ExternalSecret is ready in the indicated namespace. The examples refresh routes, permissions and accounts every minute. Certificates and keys refresh every five minutes. Each volume mounts a complete read-only directory. Never use `subPath`. Keep private keys and client credentials out of the repository.

| Namespace | Secret and key | Mounted by | Path |
| --- | --- | --- | --- |
| business | `<name>-tls-cert` with `tls.crt`, `<name>-tls-key` with `tls.key`, `enterprise-ca` with `ca.crt` | Each of `gateway`, `mcp-notes`, `mcp-projects`, `rest-profile`, and `rest-reports` using its own name | `/etc/mtls/` |
| business | `gateway-permissions` with `permissions.yaml` | All five | `/etc/permissions/` |
| business | `gateway-settings` ConfigMap with `settings.yaml` | Gateway only | `/etc/settings/` |
| business | `gateway-internal-signing` with `internal.key` | Gateway in either mode | `/etc/internal/` |
| business | `internal-jwt-public` with `internal.pem` | Four demo services only | `/etc/jwt/` |
| business | `gateway-users` with `users.yaml` | Local Gateway only | `/etc/accounts/` |
| business | `gateway-local-signing` with `local.key` | Local Gateway only | `/etc/local-signing/` |
| business | `gateway-local-public` with `local.pem` | Local Gateway only | `/etc/local-public/` |
| observability | `enterprise-ca` with `ca.crt`, `prometheus-scrape-cert` with `tls.crt` and `prometheus-scrape-key` with `tls.key` | Prometheus through ServiceMonitor | Managed by the operator |
| business | `collector-ca` with `ca.crt` | All five when trace export is enabled | `/etc/collector/` |

**Local mode** uses [local settings](local/gateway-settings.yaml). Replace the password placeholders in [the account template](../../../review/users.example.yaml) with separate Argon2id hashes. Use distinct keys (`ES256`/`EdDSA`/`RS256`, default `ES256`) for local and internal tokens. Store private keys as unencrypted PKCS #8 PEM in protected Secrets. Configure the corresponding public keys and matching key IDs. No Entra configuration is needed.

**Permission bindings** in the [sample policy](permissions.example.yaml) accept one `action`, a list of `roles`, or both for callers, AD groups and direct clients. Combine their permissions within a binding. A bare role list still works for groups and clients. Grant system actions such as `catalog.read` explicitly to callers. Upgrade every reader before publishing new syntax. Restore compatible policy content under a fresh version before rolling back readers.

**Entra mode** uses [Entra settings](entra/gateway-settings.yaml). Omit all three local-only Secrets. Set the tenant, application ID and delegated scope. Allow outbound HTTPS to the trusted tenant's OpenID metadata and signing keys. Configure `entraGroupRoles` with the same tenant ID and exact values of the signed `groups` claim. Use group object IDs if that is what the tenant emits. A missing or incomplete claim grants no permissions. This version makes no Active Directory lookup. An empty map for the configured tenant revokes all mapped permissions. Removing the tenant key rejects the update.

**Direct Entra clients** must have an entry under `entraClientRoles` for this tenant. Use the application client ID from `azp`. Require delegated access to the Gateway and let each client keep its own secret or certificate. The Gateway accepts signed `azpacr` values `"1"` and `"2"`. Each request gets the permissions common to the user's groups and the client's binding. Missing entries deny direct requests. Broker tickets continue to use their existing group and resource checks.

Update service policy readers first. Keep direct traffic closed while upgrading Gateway replicas and publishing the new shared policy. Old readers reject unfamiliar fields and binding shapes. New Gateways deny direct traffic with an old policy. Verify the active version on each replica. Test an unregistered client (403) and two registered clients with the same user. With all four user groups in the [sample policy](permissions.example.yaml), the first client can access notes and `/profile`, the second projects and `/reports`. Check that `POST /auth/login` returns 404 and a local token gets 401. Keep credentials and user IDs out of evidence. For rollback, close direct traffic before restoring the previous policy and binaries. Older Gateways lack client limits.

## Trace storage and collection

Gateway and the four zero-SDK starter demos (`mcp-notes`, `mcp-projects`, `rest-profile`, `rest-reports`) send traces over the OpenTelemetry Protocol (OTLP) using HTTPS. The OpenTelemetry Collector batches them in its sending queue and retries delivery to Tempo. Tempo writes completed blocks to Amazon S3. Grafana queries Tempo. Prometheus scrapes Gateway separately. A log agent reads standard output.

Use Bash at the repository root. Work in a private release copy. Confirm the cluster, AWS account and namespace owners. Use one of `local`, `entra` or `trial`. Keep the same terminal for the commands below. For an existing shared installation, check these settings with its owner and reuse the services. Avoid replacing a shared release or its policies.

```bash
set -euo pipefail
CTX=$(kubectl config current-context)
gateway_kubectl() { kubectl --context="$CTX" "$@"; }
printf 'Cluster context: %s\n' "$CTX"
gateway_kubectl get namespace business observability
aws sts get-caller-identity --query Account --output text
MODE=local
case "$MODE" in local|entra|trial) ;; *) exit 1 ;; esac
umask 077
REL=$(mktemp -d)
cp -R deploy/kubernetes/v1/. "$REL/"
```

Make all release changes in `$REL`. Replace the three image references, test settings, issuer names and Secret paths. Keep credentials out of release files.

### Give only Tempo access to S3

Use a private, encrypted bucket per environment. Block public access. Give the Tempo AWS Identity and Access Management (IAM) role [these S3 permissions](https://grafana.com/docs/tempo/latest/configuration/hosted-storage/s3/). Replace BUCKET with the actual name.

| Resource | Allowed actions |
| --- | --- |
| `arn:aws:s3:::BUCKET` | `s3:ListBucket` |
| `arn:aws:s3:::BUCKET/*` | `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `s3:GetObjectTagging`, `s3:PutObjectTagging` |

For a customer-managed encryption key, allow [data key generation and decryption](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html) on that key. Keep long-lived access keys out of Helm values.

This example uses [Amazon Elastic Kubernetes Service (EKS) Pod Identity](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-association.html). Check that the node agent is available. The role must trust `pods.eks.amazonaws.com` for `sts:AssumeRole` and `sts:TagSession`. Restrict session tags to the cluster, namespace and service account. Supply the cluster name, AWS Region, bucket name and role identifier below. Use the same region for the cluster and bucket in this example.

```bash
: "${EKS_CLUSTER:?}" "${AWS_REGION:?}" "${TEMPO_BUCKET:?}" "${TEMPO_ROLE_ARN:?}"
export AWS_REGION
EKS_URL=$(aws eks describe-cluster --name "$EKS_CLUSTER" \
  --query cluster.endpoint --output text)
CTX_URL=$(gateway_kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
[[ "$EKS_URL" == "$CTX_URL" ]] || exit 1
aws eks list-pod-identity-associations --cluster-name "$EKS_CLUSTER" \
  --namespace observability --service-account tempo
```

Skip creation if the correct association exists. Resolve any conflict before continuing.

```bash
# First installation only. Wait for the association before starting Tempo.
aws eks create-pod-identity-association --cluster-name "$EKS_CLUSTER" \
  --namespace observability --service-account tempo --role-arn "$TEMPO_ROLE_ARN"
```

### Install the two services

Provision the following Secrets in `observability` using your certificate process. Put the matching service name in the certificate SAN. Include the full server chain. The applications trust the Collector through `business/collector-ca`.

| Secret | Keys | Service name or use |
| --- | --- | --- |
| `tempo-tls` | `tls.crt`, `tls.key` | `tempo.observability.svc.cluster.local` |
| `otel-collector-tls` | `tls.crt`, `tls.key` | `otel-collector.observability.svc.cluster.local` |
| `tempo-ca` | `ca.crt` | The Collector trusts Tempo through this certificate authority (CA) |

Check [the ingress rules](tracing/network.yaml) against your pod labels. Allow the five applications to reach the Collector on 4318. Allow the Collector to reach Tempo on 4318. Allow Grafana in `observability` to reach Tempo on 3200. Check other policies for broader access. If egress is restricted, allow those connections, name resolution, S3 over HTTPS and access to the Pod Identity agent.

```bash
T="$REL/tracing"
gateway_kubectl -n observability get secret tempo-tls otel-collector-tls tempo-ca
gateway_kubectl apply --server-side --dry-run=server -f "$T/network.yaml"
gateway_kubectl apply --server-side -f "$T/network.yaml"
trace_helm() { helm --kube-context "$CTX" -n observability "$@"; }
```

Check [Tempo values](tracing/tempo-values.yaml) before installing. Review the example 24-hour retention period and the bucket lifecycle. Keep active blocks until Tempo expires them. The endpoint below uses the standard AWS partition.

```bash
p=tempo.storage.trace.s3
trace_helm upgrade --install tempo tempo --version 3.2.2 \
  --repo https://grafana-community.github.io/helm-charts \
  -f "$T/tempo-values.yaml" --set-string "$p.bucket=$TEMPO_BUCKET" \
  --set-string "$p.region=$AWS_REGION" \
  --set-string "$p.endpoint=s3.$AWS_REGION.amazonaws.com" --wait --timeout 10m
```

One Tempo pod keeps its write-ahead log (WAL) on `emptyDir`. A replacement pod can read uploaded blocks across availability zones. Unflushed traces can be lost. If this risk is unacceptable, use a dedicated persistent volume for the WAL and remove the temporary mount at that path. Never share a WAL across replicas.

The [Collector values](tracing/collector-values.yaml) use a Deployment with a bounded memory queue. Queued data can be lost when the pod is replaced, retries expire or the queue fills up. This setup needs no OpenTelemetry Operator. Neither service needs a Kubernetes Role or RoleBinding. The trial Prometheus instance has its own discovery permissions.

```bash
trace_helm upgrade --install otel-collector opentelemetry-collector \
  --version 0.185.0 --repo https://open-telemetry.github.io/opentelemetry-helm-charts \
  -f "$T/collector-values.yaml" --wait --timeout 5m
gateway_kubectl -n observability get statefulset/tempo deployment/otel-collector
```

Expect one ready pod for each service. The pinned charts use Tempo 3.1.2 and Collector 0.167.0. Size memory and temporary storage for the expected trace volume. Check that the nodes can reach the image registries.

## Verify and roll out

The plain local and Entra overlays omit trace export. The release wrapper below adds [the same Strategic Merge trace patch](trial/tracing.yaml) to both, matching each Deployment and container name so existing variables (including `MCP_GATEWAY_LOCAL_AUTH=development` in `local` mode) stay intact. If a cluster does not run Prometheus Operator, omit `monitors.yaml` from your Kustomize base copy (the Gateway still serves `/metrics` passively without error). The [trial](trial/) already includes tracing, a short scrape interval and [a small Prometheus instance](trial/prometheus.yaml).

```bash
APP_DIR="$REL/$MODE"
if [[ "$MODE" != trial ]]; then
  APP_DIR="$REL/with-traces"
  mkdir -p "$APP_DIR"
  cp "$REL/trial/tracing.yaml" "$APP_DIR/"
  cat > "$APP_DIR/kustomization.yaml" <<YAML
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources: [../$MODE]
patches:
  - path: tracing.yaml
YAML
fi
kubectl kustomize "$APP_DIR" > "$REL/rendered.yaml"
if grep -q 'example.invalid/mcp/' "$REL/rendered.yaml"; then
  echo "Replace all example image references first" >&2
  exit 1
fi
gateway_kubectl apply --server-side --dry-run=server \
  --validate=strict -f "$REL/rendered.yaml"
```

Sync the files in the [mount list](#mount-list) or check equivalent Secrets before deploying. These commands use External Secrets Operator.

```bash
sources=(common)
if [[ "$MODE" != entra ]]; then sources+=(local); fi
sources+=(trial)
for name in "${sources[@]}"; do
  file="$REL/external-secrets/$name.yaml"
  gateway_kubectl apply --server-side --dry-run=server -f "$file"
  gateway_kubectl apply --server-side -f "$file"
  gateway_kubectl wait --for=condition=Ready --timeout=6m -f "$file"
done
gateway_kubectl apply --server-side -f "$REL/rendered.yaml"
for app in mcp-notes mcp-projects rest-profile rest-reports gateway; do
  gateway_kubectl -n business rollout status "deployment/$app" --timeout=5m
done
gateway_kubectl -n business get pods -l app.kubernetes.io/part-of=mcp-gateway
gateway_kubectl -n observability get servicemonitors -l team=gateway
```

In Grafana, add the Tempo data source at `https://tempo.observability.svc.cluster.local:3200`. Configure the trusted Tempo CA and keep certificate checks enabled. Limit access to authorized users. Record the `X-Trace-Id` of a successful report or profile read. In Explore, look it up in Tempo. Check that the Gateway and downstream service child spans match the two access logs.

A recent result may still be in memory. Wait for the block upload and check the new objects using an approved read-only identity. In an isolated test, replace the test Tempo pod with a fresh WAL and look up the same trace ID. In production, verify a known historical trace outside the live window. Keep the production pods and WAL intact.

Verify each replica's `started`, `policy_loaded`, `routes_loaded` and local `users_loaded` events as applicable. Check both tools and an owned REST record. During startup the Gateway rechecks a transient network error, a timeout or a 502, 503 or 504 response from OpenAPI once. It waits one second and limits the extra pass to three seconds in total. The check only reads metadata. A missing catalog stays hidden until a successful discovery pass. The normal interval is one minute. Use a known denial as well as a successful call. Search the [access logs](../../../docs/Observability.html#find-a-users-requests) by trace ID and confirm parent and child spans in Tempo.

For E18, compare the Prometheus targets with ready Gateway pod names. Scale the Gateway from one to two replicas in the isolated trial. Verify that each ready pod has one healthy target. Try a selector that matches no Service, then a mismatched TLS server name. Revoke `metrics.read` for the Gateway and confirm both scrapes fail. Check the network boundary from a regular client pod. After each exercise restore the approved configuration and wait for convergence.

## Rotate keys and roll back

- For tracing, restore the previous compatible Helm releases and application patch. Preserve the bucket and role association. Verify both new and historical traces. Roll the affected workloads after rotating trace certificates or changing the trusted CA.

- For a certificate change, distribute overlapping trusted CAs first. Replace the certificate and key as separate files. A mismatch must emit a rejection event and leave the working set active. Check the new certificate on a new connection. Remove the old CA only after all callers and receivers have switched.
- For token verification use one source per profile. Set `verify.publicKey` for the mounted PEM or JSON Web Key Set (JWKS). For a fixed HTTPS source replace `publicKey` with `keysURL`, use a trusted HTTPS address and remove that unused public-key mount. Set `verify.kid` for a single PEM key. The HTTPS reader checks every five minutes and rejects keys after 30 minutes without a successful refresh. Entra has its own tenant-specific reader.
- For a planned signer change, publish both verification keys in a JWKS for Gateway local token verification—or in either a JWKS or a multi-block `PUBLIC KEY` PEM for `pkg/gwauth` internal-token receivers—before rolling the signer and key ID. Roll the Gateway to reload its private signing key. Before shrinking a receiver's multi-block PEM back to a single key, ensure `verify.kid` is empty or matches the retained key ID; then retire the old public key after all old tokens expire. For a compromised key, revoke it promptly and verify denials on every replica.
- If a rollout fails, remove affected replicas from traffic. Restore the previous compatible images and settings with a new policy version. Carry forward revoked users, callers, group mappings and keys. Do not restore a stale Secret snapshot blindly. A malformed file keeps the last valid configuration. Publish a valid replacement and check every replica's loaded versions, a success and a denial before reopening traffic. If the first installation fails, leave it offline.
