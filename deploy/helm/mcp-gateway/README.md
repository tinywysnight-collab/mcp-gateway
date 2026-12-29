# MCP Gateway Helm Chart

Unified Helm chart supporting both self-managed Kubernetes / Minikube (`platform: k8s`) and AWS EKS (`platform: eks`), across both `authMode: local` and `authMode: entra`.

## Platform behavior (`values.yaml` -> `platform`)

| Feature | `platform: k8s` | `platform: eks` |
| --- | --- | --- |
| Secret sync | No `ExternalSecret` resources (uses direct Kubernetes Secrets) | Generates `ExternalSecret` (`external-secrets.io/v1`) from `aws-secrets-manager` (`ClusterSecretStore`) |
| Workload mTLS (`/etc/mtls`) | If `k8s.certManager.enabled: true`, issues `Certificate` CRDs (`gateway-tls`, `order-tls`, `support-tls`) and mounts each directly. If `false`, expects 3-secret projected layout. | Projects 3 Secrets per service (`<name>-tls-cert`, `<name>-tls-key`, shared `enterprise-ca`) without `subPath` |
| Prometheus scrape TLS | `cert-manager` `Certificate` `prometheus-scrape-tls` in `observability` | 3 `ExternalSecret`s in `observability`: `enterprise-ca`, `prometheus-scrape-cert`, `prometheus-scrape-key` |

## Complete EKS ExternalSecret inventory

| Category | Secret name | Namespace | Key | When created |
| --- | --- | --- | --- | --- |
| Service mTLS (3 per service) | `enterprise-ca`, `gateway-tls-cert`, `gateway-tls-key` | `business` | `ca.crt`, `tls.crt`, `tls.key` | Always (`platform=eks`) |
| Order mTLS | `order-tls-cert`, `order-tls-key` | `business` | `tls.crt`, `tls.key` | `workloads.order.enabled=true` |
| Support mTLS | `support-tls-cert`, `support-tls-key` | `business` | `tls.crt`, `tls.key` | `workloads.support.enabled=true` |
| Routing & policy | `gateway-routes`, `gateway-permissions` | `business` | `routes.yaml`, `permissions.yaml` | Always (`platform=eks`) |
| Internal JWT (shared by `entra` & `local`) | `gateway-internal-signing`, `internal-jwt-public` | `business` | `internal.key`, `internal.pem` | Always (`platform=eks`) |
| Entra OAuth 2.1 Broker (optional, public clients with dynamic registration) | `gateway-entra-oauth-client-secret`, `gateway-entra-oauth-state-key` | `business` | `client-secret`, `state-key` | `authMode=entra` & `entra.oauth.enabled=true` |
| Prometheus mTLS | `enterprise-ca`, `prometheus-scrape-cert`, `prometheus-scrape-key` | `observability` | `ca.crt`, `tls.crt`, `tls.key` | `monitoring.serviceMonitors.enabled=true` |
| OTLP tracing CA | `collector-ca` | `business` | `ca.crt` | `tracing.enabled=true` only |

> **Local test login (`authMode: local`)**: `users.yaml` is mounted from a `ConfigMap` (`localAuth.usersConfigMap`, default `gateway-users`), and the separate local client JWT signing/verifying keys (`localAuth.signingSecret`, `localAuth.publicSecret`) use plain Kubernetes Secrets rather than AWS Secrets Manager / `ExternalSecret`. They are never mounted in `authMode: entra`.

## Two HTTPS entry points

The Minikube values use two Ingress objects in `mcp-edge`. The resource host serves tools and business routes. The other host serves local login or the OAuth flow. Both forward to the same Gateway over HTTPS. The chart reads the two hosts from `entra.oauth.publicURL` and `entra.oauth.issuerURL`. Set `ingress.restPrefixes` to the approved top-level business paths.

For an existing Minikube installation, follow the [split ingress guide](../../../docs/Minikube-OAuth.html). The script uses a dedicated Traefik controller. For another cluster, provision the edge namespace and a compatible controller first. It must allow ExternalName services and trust the Gateway certificate authority. With cert-manager disabled, supply the edge server certificates in `mcp-api-tls` and `mcp-auth-tls`. The EKS example leaves ingress off by default. Configure both hosts before enabling it. Run `deploy/helm/check-ingress.sh` for local checks.

The Minikube profile mounts the existing `gateway-users` Secret through `localAuth.usersSecret`. This overrides the default ConfigMap source.

In Entra mode the Minikube profile sets `autoDemoRecords: true`. Each demo service generates one stable record for each authorized user in the configured tenant. The service uses the tenant and user object IDs. Fixed `demoOwners` entries take priority. The base chart and the EKS profile leave automatic generation off.

## Usage

```sh
# Validate chart
helm lint deploy/helm/mcp-gateway

# Render for Minikube / k8s (local mode + cert-manager)
helm template mcp-gateway deploy/helm/mcp-gateway \
  -f deploy/helm/mcp-gateway/values-minikube.yaml

# Render for AWS EKS (Entra mode + ExternalSecrets)
helm template mcp-gateway deploy/helm/mcp-gateway \
  -f deploy/helm/mcp-gateway/values-eks.yaml

# Render for AWS EKS deploying Gateway only (connecting to existing services)
helm template mcp-gateway deploy/helm/mcp-gateway \
  -f deploy/helm/mcp-gateway/values-eks.yaml \
  --set workloads.order.enabled=false \
  --set workloads.support.enabled=false

# Render for Minikube with optional internal mTLS A2UI MCP Apps workload enabled
helm template mcp-gateway deploy/helm/mcp-gateway \
  -f deploy/helm/mcp-gateway/values-minikube.yaml \
  --set workloads.a2ui.enabled=true
```

### Optional internal MCP Apps workload (`workloads.a2ui`)

When `workloads.a2ui.enabled=true`, the chart adds an internal-only `a2ui` ClusterIP Service (`:8443`), cert-manager `Certificate` (`a2ui-tls`), `Deployment` mounting `/etc/mtls` and `/etc/permissions` (without `subPath`), `NetworkPolicy` permitting only `gateway` -> `a2ui:8443`, and an anonymous Gateway target (`anonymous: true`, `serverName: a2ui.business.svc.cluster.local`). No separate Ingress is created; `/mcp/a2ui` is served through the existing `/mcp` prefix on `mcp-api` (compatible with both the default `mcp-traefik` controller and NGINX Ingress configured with HTTPS backend verification). If `a2ui` is deployed from its own chart/namespace, leave `workloads.a2ui.enabled=false` and register its Service DNS under `workloads.gateway.targets.a2ui` with `anonymous: true`.
