# Proposal

## Why

The team needs one Gateway release for both local accounts and Microsoft Entra ID. Each instance must trust only the identity source its operator selects. Users need the same access checks for HTTP APIs (REST) and Model Context Protocol (MCP) tools in either mode.

## What Changes

- Require one startup option per instance, `--auth-mode=local` or `--auth-mode=entra`. Never fall back to the other mode.
- In local mode, issue a short-lived token at sign-in and read current account roles on each request. In Entra mode, verify the Gateway access token and map its Active Directory (AD) group values to local roles in `permissions.yaml`.
- Use the same role grants in both modes. Sign a separate token for each approved service call. Keep the incoming token at the Gateway.
- In Entra mode, accept direct v2.0 delegated access tokens and optionally run a stateless OAuth 2.1 authorization broker (`/.well-known/*`, `/oauth/*`) with Proof Key for Code Exchange (PKCE) S256, group-bound broker tokens, dual-key rotation and opt-in browser Cross-Origin Resource Sharing (CORS) for Model Context Protocol (MCP) clients.
- Serve REST routes and MCP tool groups (including an aggregated `all` group and optional client-side login-prefixed record IDs) from one Gateway. Apply current permissions when listing tools and again on every call.
- Discover operations at runtime. Check their declared permissions and retry policies against registered handlers.
- Place shared service authentication, metadata, mutual TLS (mTLS), policy and telemetry packages in an independent `sdk/` Go submodule while keeping Gateway-specific packages in `internal/`.
- Let each service verify the direct caller, user action and resource locally. Reload access rules and credentials without a restart.
- Make each request traceable and keep the two client protocols distinct. Limit retries to eligible REST GET requests.
- Embed a Prometheus exporter in the Gateway and each service. Let Prometheus scrape each replica through a ServiceMonitor. Keep OpenTelemetry for traces (via OpenTelemetry Collector, Tempo and object storage in cluster deployments) and structured logs on stdout.
- Build the Gateway first. Then demonstrate the behavior with separate Orders and Support processes using synthetic data, including optional deterministic per-user demo records in Entra trials, plus Kustomize and unified Helm deployment profiles.

## Capabilities

### New Capabilities

- `local-authentication` — Sign in locally, issue a client token and resolve the current account without Entra.
- `entra-authentication` — Verify a v2.0 user access token from the configured tenant, map its groups to local roles and optionally broker OAuth 2.1 sign-in for MCP clients.
- `tool-access` — Select tools by group, route, catalog and role, format optional login-prefixed tool IDs and reject direct calls that bypass the list.
- `operation-discovery` — Read OpenAPI and MCP definitions and check permission and retry metadata, including built-in login and OAuth endpoints.
- `service-authorization` — Verify service certificates, scoped user tokens and resource ownership.
- `gateway-forwarding` — Route requests, bound retries and preserve REST and MCP response formats.
- `configuration-reload` — Choose one authentication mode at startup, distribute read-only files, isolate split edge entry points and verify updates and revocation per replica.
- `request-observability` — Follow each request in logs and traces. Measure requests, duration, denials, errors and retries with Prometheus.
- `demo-services` — Run two independent services using the `sdk/` submodule and demonstrate access with fixed local records or deterministic per-user Entra trial records.

### Modified Capabilities

None. This is the first OpenSpec change in this worktree.

## Impact

The implementation separates reusable service packages into the `sdk/` Go submodule (`example.com/mcp-gateway/sdk`) and connects Gateway-only packages in `internal/` to the Gateway binary and two independent demo servers (`demos/orders/`, `demos/support/`). It delivers local sign-in, Entra v2.0 token validation, group mapping, optional stateless Entra OAuth 2.1 brokering for MCP clients, internal token signing, dual listeners, Kustomize overlays and a unified Helm chart (`platform: k8s` and `platform: eks`).

The cluster needs Prometheus and Prometheus Operator. Each workload exposes a protected mTLS metrics port and a ServiceMonitor. Applications need no Prometheus URL, separate exporter container or metrics push pipeline.

See [the Phase 1 specification](../../../SPEC.md) for both modes. The local demo inputs in `review/` take precedence over the older deployment fixtures. Entra issues its own access tokens, and the optional OAuth broker never collects Entra passwords. Phase 1 expects the token to contain AD groups. A later change will query AD when group information is missing. Rate limiting, a permissions database and an admin interface remain outside Phase 1.
