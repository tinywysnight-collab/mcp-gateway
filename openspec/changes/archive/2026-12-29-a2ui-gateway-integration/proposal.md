# Proposal

## Why

We have an independent A2UI pure-UI renderer MCP server (`company-a2ui-mcp`, maintained in a separate repository) that renders interactive cards, tables, and forms inside VS Code Copilot Chat via MCP Apps. Today, `mcp-gateway` cannot host it behind the unified gateway edge because Gateway requires user authentication on every `/mcp/{group}` endpoint, requires REST paths on every route, does not proxy MCP Apps `resources/*` or server `instructions`, and cannot instruct agents to render business MCP results with A2UI automatically without a separate client-side Skill.

## What Changes

- **Per-group anonymous MCP access**: Allow `routes.yaml` to opt specific MCP tool groups (starting with `a2ui`) into unauthenticated external access (`auth: none`) while keeping all other MCP groups and all REST routes authenticated by default. Enforce at config validation time that anonymous groups can reference only services explicitly marked for mTLS-only (no user token) forwarding, and return HTTP 404 on OAuth protected-resource metadata for anonymous groups so OAuth clients do not trigger sign-in prompts.
- **MCP-only route definitions**: Allow `routes.yaml` entries to declare MCP-only tools (`tool`, `target`, `permission`) without requiring dummy REST `method` and `path` fields, and allow anonymous mTLS-only targets to omit internal JWT `audience` configuration.
- **MCP Apps discovery and forwarding (`resources/*` and `instructions`)**:
  - Extend Gateway runtime mTLS discovery (`sdk/catalog` and `internal/catalog`) to read optional MCP `resources/list` (when advertised by the upstream server) and upstream `InitializeResult.Instructions`, while continuing to enforce `_meta["com.example/permission"]` and `_meta["com.example/retry"]` on every tool and preserving additional metadata such as `_meta.ui.resourceUri`.
  - Extend Gateway MCP serving (`internal/gateway/mcp.go`) to expose discovered resources for services visible in the active group, proxy `resources/list` and `resources/read` over mTLS (preserving `mimeType`, text/blob contents, `_meta`, and tool `structuredContent`), and synthesize server `Instructions` by combining upstream service instructions with optional group-level instructions from `routes.yaml`.
- **Observability for anonymous MCP groups and resources**: Record `resources/list` and `resources/read` operations and anonymous group traffic (`caller: "anonymous"`, empty user fields, `tool_group`, `trace_id`) in structured access logs and Prometheus metrics without leaking raw URIs or payloads.
- **A2UI rendering guidance via Gateway `instructions` and `descriptionSuffix`**: Support Gateway-level `toolGroupSettings.<group>.instructions` plus route/group-level `descriptionSuffix` so business MCPs stay pure domain services while Gateway centrally injects component-agnostic A2UI hints via hot-reloaded config without requiring a separate Skill; also add optional `ToolServerWithInstructions` to `sdk/service` for services with domain-specific instructions.
- **Helm & Minikube optional MCP Apps workload wiring and service onboarding guide**: Extend `deploy/helm/mcp-gateway` with optional `workloads.a2ui` (default disabled), cert-manager mTLS Certificate, ClusterIP Service, NetworkPolicy (`gateway` -> `a2ui:8443`), and Gateway target/route configuration so an externally built mTLS A2UI image can be deployed into Minikube and exposed at `/mcp/a2ui` through the existing HTTPS edge Ingress (compatible with both `mcp-traefik` and NGINX Ingress); add reusable backend onboarding guidance in `docs/Service-Onboarding.html`.

## Capabilities

### New Capabilities
<!-- No new top-level capability is needed; all behaviors extend existing cohesive Gateway capabilities. -->

### Modified Capabilities
- `tool-access`: Support per-group anonymous (`auth: none`) MCP access with strict config-time isolation from user-authenticated services, MCP-only tool routes, and synthesized MCP server `instructions` per tool group.
- `operation-discovery`: Discover optional MCP `resources/list` entries and upstream `InitializeResult.Instructions` over mTLS alongside strict tool permission and retry metadata checks.
- `gateway-forwarding`: Proxy MCP `resources/list` and `resources/read` over mTLS for visible group services, preserve MCP Apps `_meta` and `structuredContent`, and support mTLS-only (no per-user JWT) forwarding for anonymous MCP services.
- `entra-authentication`: Exempt explicitly configured anonymous MCP groups from OAuth 2.1 challenges and return HTTP 404 for their `/.well-known/oauth-protected-resource/mcp/{group}` discovery path.
- `request-observability`: Audit MCP `resources/list` and `resources/read` requests and anonymous MCP group access records while redacting unapproved URIs and payloads.

## Impact

- **Go Gateway & SDK (`mcp-gateway` repo)**:
  - `internal/routes/routes.go`, `internal/config/config.go` (`routes.yaml` schema for MCP-only routes, `anonymous` services, `toolGroupSettings.{auth,instructions}`)
  - `sdk/catalog/operations.go`, `internal/catalog/catalog.go` (discover upstream MCP `resources` and `instructions`)
  - `internal/gateway/gateway.go`, `internal/gateway/mcp.go`, `internal/gateway/oauth.go` (anonymous group handling, OAuth metadata exemption, `resources/*` proxy, `Instructions` synthesis)
  - `sdk/telemetry/mcp.go` (telemetry operation handling for `resources/list` and `resources/read`)
  - `sdk/service/service.go`, `demos/internal/records/records.go`, `demos/orders/main.go`, `demos/support/main.go` (MCP server `Instructions` support and demo hints)
  - `review/routes.yaml`, `review/permissions.yaml`, `deploy/helm/mcp-gateway/` (optional `a2ui` workload, mTLS Certificate, NetworkPolicy, Gateway targets, Minikube values and edge verification)
  - Unit and integration tests covering anonymous groups, MCP Apps resource forwarding, instruction synthesis, OAuth exemption, and mTLS enforcement
- **External MCP Apps upstream contract (out of repo)**:
  - Upstream anonymous MCP Apps services (such as the separate `a2ui` repo) are expected to serve HTTPS/mTLS, verify the Gateway caller identity, and publish `_meta["com.example/permission"]` and `_meta["com.example/retry"]` alongside `_meta.ui.resourceUri`. No files outside `mcp-gateway` are modified by this change.
