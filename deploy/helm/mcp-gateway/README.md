# MCP Gateway Helm Chart

Unified Helm chart supporting both self-managed Kubernetes / Minikube (`platform: k8s`) and AWS EKS (`platform: eks`), across `authMode: entra` (production default) and `authMode: local` (development only, rejected on `platform: eks`).

## Platform behavior (`values.yaml` -> `platform`)

| Feature | `platform: k8s` | `platform: eks` |
| --- | --- | --- |
| Secret sync | No `ExternalSecret` resources (uses direct Kubernetes Secrets) | Generates `ExternalSecret` (`external-secrets.io/v1`) from `aws-secrets-manager` (`ClusterSecretStore`) |
| Workload mTLS (`/etc/mtls`) | If `k8s.certManager.enabled: true`, issues `Certificate` CRDs (`gateway-tls`, `mcp-notes-tls`, `mcp-projects-tls`, `rest-profile-tls`, `rest-reports-tls`) and mounts each directly. If `false`, expects 3-secret projected layout. | Projects 3 Secrets per enabled service (`<name>-tls-cert`, `<name>-tls-key`, shared `enterprise-ca`) without `subPath` |
| Prometheus scrape TLS | `cert-manager` `Certificate` `prometheus-scrape-tls` in `observability` (Gateway and opt-in receivers on `:9090`) | 3 `ExternalSecret`s in `observability`: `enterprise-ca`, `prometheus-scrape-cert`, `prometheus-scrape-key` (when `monitoring.serviceMonitors.enabled=true`) |

## Complete EKS ExternalSecret inventory

| Category | Secret name | Namespace | Key | When created |
| --- | --- | --- | --- | --- |
| Gateway mTLS (3 Secrets) | `enterprise-ca`, `gateway-tls-cert`, `gateway-tls-key` | `business` | `ca.crt`, `tls.crt`, `tls.key` | Always (`platform=eks`) |
| Starter demo mTLS (2 per enabled demo) | `<demo>-tls-cert`, `<demo>-tls-key` (`mcp-notes`, `mcp-projects`, `rest-profile`, `rest-reports`) | `business` | `tls.crt`, `tls.key` | Respective `workloads.<demo>.enabled=true` |
| Policy | `gateway-permissions` | `business` | `permissions.yaml` | Always (`platform=eks`) |
| Legacy routes | `gateway-routes` | `business` | `routes.yaml` | Only with `workloads.gateway.legacyRoutes=true` on EKS |
| Internal JWT (shared by `entra` & `local`) | `gateway-internal-signing`, `internal-jwt-public` | `business` | `internal.key`, `internal.pem` | Always (`platform=eks`) |
| Entra OAuth 2.1 Broker (optional) | `gateway-entra-oauth-client-secret`, `gateway-entra-oauth-state-key` | `business` | `client-secret`, `state-key` | `authMode=entra` & `entra.oauth.enabled=true` |
| Prometheus mTLS | `enterprise-ca`, `prometheus-scrape-cert`, `prometheus-scrape-key` | `observability` | `ca.crt`, `tls.crt`, `tls.key` | `monitoring.serviceMonitors.enabled=true` |
| OTLP tracing CA | `collector-ca` | `business` | `ca.crt` | `tracing.enabled=true` only |

> **Local test login (`authMode: local`)**: `users.yaml` is mounted from a `ConfigMap` (`localAuth.usersConfigMap`, default `gateway-users`) or Secret (`localAuth.usersSecret`), and the separate local client JWT signing/verifying keys (`localAuth.signingSecret`, `localAuth.publicSecret`) use plain Kubernetes Secrets rather than AWS Secrets Manager / `ExternalSecret`. They are never mounted in `authMode: entra`.

## AWS ALB Ingress, NetworkPolicies, and Prometheus-optional installs

- **AWS ALB Ingress (`trustedProxyHops: 1`)**: When an external AWS Application Load Balancer (ALB) terminates public TLS and forwards HTTPS traffic directly to Gateway pods (`ip` target type), keep `workloads.gateway.trustedProxyHops: 1` (set in `values-eks.yaml`) so `client_ip` in Gateway access logs records the client IP appended by ALB rather than the ALB ENI IP, and set `networkPolicies.gatewayIngressCIDRs` to your ALB subnet IPv4 CIDRs (for example `["10.0.10.0/24", "10.0.11.0/24"]`) so `NetworkPolicy/gateway-clients` permits ALB ingress on `:8443`. If clients connect directly without a trusted reverse proxy, set `trustedProxyHops: 0`.
- **Graceful drain bounds**: Template validation enforces `terminationGracePeriodSeconds > drainDelay + shutdownTimeout` on `workloads.gateway` (and `> drainDelay + 10s` on enabled starter demos) so Kubernetes never sends `SIGKILL` before `SIGTERM` readiness draining and in-flight request shutdown finish.
- **Clusters without Prometheus**: The Gateway exposes `GET /metrics` passively on `:9090` and never pushes metrics or errors when unscraped. If Prometheus Operator CRDs (`ServiceMonitor` / `PrometheusRule`) are not installed, pass `--set monitoring.serviceMonitors.enabled=false --set monitoring.grafanaDashboard.enabled=false` (leaving `monitoring.toolAlerts.enabled=false`).

For protected direct Entra traffic, register the confidential application's client ID in the tenant's `entraClientRoles` in the shared policy. Missing entries deny direct requests. Read the [policy example and rollout order](../../../docs/Routes-and-Permissions.html#rollout) before upgrading strict readers. Existing broker clients need no direct client entry.

## Two HTTPS entry points (Minikube / self-managed Ingress)

The Minikube values use two Ingress objects in `mcp-edge`. The resource host serves tools and business routes. The other host serves local login or the OAuth flow. Both forward to the same Gateway over HTTPS. The chart reads the two hosts from `entra.oauth.publicURL` and `entra.oauth.issuerURL`. Set `ingress.restPrefixes` to the approved top-level business paths.

For an existing Minikube installation, follow the [split ingress guide](../../../docs/Minikube-OAuth.html). The script uses a dedicated Traefik controller (`256Mi` memory limit). For another cluster, provision the edge namespace and a compatible controller first. It must allow ExternalName services and trust the Gateway certificate authority. With cert-manager disabled, supply the edge server certificates in `mcp-api-tls` and `mcp-auth-tls`. The EKS example leaves in-chart Traefik ingress off by default because production EKS typically places AWS ALB Ingress in front of the Gateway Service. Run `deploy/helm/check-ingress.sh` for local checks.

## Usage

```sh
# Validate chart
helm lint deploy/helm/mcp-gateway

# Render for Minikube / k8s (local mode + cert-manager)
helm template mcp-gateway deploy/helm/mcp-gateway \
  -f deploy/helm/mcp-gateway/values-minikube.yaml

# Render for AWS EKS (Entra mode + ExternalSecrets + starter demos)
helm template mcp-gateway deploy/helm/mcp-gateway \
  -f deploy/helm/mcp-gateway/values-eks.yaml

# Render for AWS EKS deploying Gateway only behind AWS ALB (replace workloads.gateway.targets
# with actual protocols and reviewed digests, then publish the permissions Secret)
helm template mcp-gateway deploy/helm/mcp-gateway \
  -f deploy/helm/mcp-gateway/values-eks.yaml \
  --set 'workloads.gateway.targets.orders.protocols[0]=rest' \
  --set workloads.mcpNotes.enabled=false \
  --set workloads.mcpProjects.enabled=false \
  --set workloads.restProfile.enabled=false \
  --set workloads.restReports.enabled=false \
  --set 'networkPolicies.gatewayIngressCIDRs={10.0.10.0/24,10.0.11.0/24}'

# Render without Prometheus Operator CRDs or Grafana dashboard ConfigMaps
helm template mcp-gateway deploy/helm/mcp-gateway \
  -f deploy/helm/mcp-gateway/values-eks.yaml \
  --set monitoring.serviceMonitors.enabled=false \
  --set monitoring.grafanaDashboard.enabled=false

# Render for Minikube with optional internal mTLS A2UI MCP Apps workload enabled
helm template mcp-gateway deploy/helm/mcp-gateway \
  -f deploy/helm/mcp-gateway/values-minikube.yaml \
  --set workloads.a2ui.enabled=true
```

### Review service contracts

Each enabled starter gets a protocol and an approved digest in `workloads.gateway.targets`. Disabled starters are omitted unless explicitly configured with an address or server name. Additional services start private if they have no digest. The Gateway-only example above leaves the example orders service unpublished. Run [the read-only review](../../../docs/Routes-and-Permissions.html#approval) before adding a digest. A digest-only upgrade reloads the mounted ConfigMap. Endpoint or audience changes roll the affected pods. Use `workloads.gateway.legacyRoutes=true` only while operating the explicit route file.

The four receivers inherit `jwt.internalAudience`. Set `workloads.gateway.targets.rest-reports.audience` to override the reports audience at both ends. The optional reports job needs its own client certificate and `app.kubernetes.io/name: report-job` label. The chart creates neither the job nor its private key.

### Optional internal MCP Apps workload (`workloads.a2ui`)

When `workloads.a2ui.enabled=true`, the chart adds an internal-only `a2ui` ClusterIP Service (`:8443`), cert-manager `Certificate` (`a2ui-tls`), `Deployment` mounting `/etc/mtls` and `/etc/permissions` (without `subPath`), `NetworkPolicy` permitting only `gateway` -> `a2ui:8443`, and an anonymous Gateway target (`anonymous: true`, `serverName: a2ui.business.svc.cluster.local`). The target stays private until its tools declare group membership, its digest is reviewed and `workloads.gateway.toolGroupSettings.a2ui.auth` is set to `none`. Set only `workloads.gateway.targets.a2ui.approvedDigest` for the approval. The chart keeps the managed renderer's anonymous MCP defaults, DNS name and configured port. It rejects an audience, authenticated mode or a different protocol. The group uses the existing `/mcp` prefix on `mcp-api`. If `a2ui` is deployed from its own chart/namespace, leave `workloads.a2ui.enabled=false` and register its Service DNS under `workloads.gateway.targets.a2ui` with `anonymous: true` and `protocols: [mcp]`.

## Observe a rollout

The [operator guide](../../../docs/Observability.html#reload-enrollment) covers the certificate layouts, grants, release history, verification and rollback. The chart never installs Prometheus. Use a compatible image before enabling the receiver listener. Manage permissions independently. Give only the monitoring caller `metrics.read` for each enrolled service. In manual mode supply your own monitoring Secrets when `monitoring.serviceMonitors.enabled=false`.

- Use `monitoring.receiverMetrics.enabled=true` to enable the four deployed starter listeners. The chart creates receiver monitors only when ServiceMonitors are enabled.
- Merge [the label allowlist](../../kubernetes/v1/kube-state-metrics-reload-values.yaml) with the site's kube-prometheus-stack values. Verify the inventory service, job and rule selection labels. Turn on `monitoring.reload.enabled` to reconcile expected pods, including enrolled deployments without a scrape. Set `monitoring.reload.tlsModes.<workload>` to `managed` or `health` for explicit ownership. Configure external readers in `monitoring.reload.externalWorkloads`.
- Assign each versioned policy, legacy routes or users file a fresh release ID. For metadata approvals, derive the `routes` marker directly from the rendered Gateway settings file. Run `go run ./cmd/reload-intent` from the repository root against approved artifacts. Use a durable private history for the release owner, including after a pipeline restart. Keep target ConfigMaps outside Helm. For External Secrets, publish the target before writing the approved bytes to the external store. Verify the target, provider sync and each reader independently. Direct Secret releases use the same target workflow. Emergency revocation can proceed without monitoring.
- For a rollback retain the revocation. Disable reload alerts before recording rules. Disable receiver monitoring before rolling back to an incompatible image.
