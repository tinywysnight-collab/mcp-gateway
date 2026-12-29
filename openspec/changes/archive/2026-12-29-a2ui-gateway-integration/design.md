# Design

## Context

See `proposal.md` for motivation and scope. Two separate repositories remain independent:

- `mcp-gateway` (Go 1.25): edge Gateway (`cmd/gateway`, `internal/`), shared service SDK (`sdk/`), synthetic demos (`demos/orders`, `demos/support`), and Helm/Minikube deployment (`deploy/helm/mcp-gateway`).
- `company-a2ui-mcp` (`/Users/tiny-mini/orca/workspaces/a2ui/cabezon`, TypeScript + React 19 + Vite + Node.js): stateless pure-UI renderer MCP Apps server exposing `render_table_view`, `render_form_card`, `render_a2ui`, and the bundled UI resource `ui://company-a2ui/shell.html`.

Current constraints in `mcp-gateway`:
- `internal/gateway/gateway.go` enforces bearer authentication on every `/mcp/{group}` request, and `internal/gateway/oauth.go` advertises OAuth protected-resource metadata for every group when `entra.oauth` is enabled.
- `internal/routes/routes.go` requires every route to have REST `method`, `path`, and `permission`, and `internal/config/config.go` requires every target to declare an internal JWT `audience`.
- `sdk/catalog/operations.go` discovers only OpenAPI and `tools/list` over mTLS; `internal/gateway/mcp.go` exposes only `Capabilities.Tools` with empty `ServerOptions.Instructions` and no `resources/list` or `resources/read` handlers.
- In Minikube (`deploy/helm/mcp-gateway`), the edge uses a dedicated Traefik controller (`mcp-traefik` in `mcp-edge`) serving `https://gateway.localhost:18443` with `/mcp` (`Prefix`) routed over HTTPS to `gateway.business.svc.cluster.local:8443`.

## Goals / Non-Goals

**Goals:**
- Support explicitly configured unauthenticated MCP tool groups (`auth: none`) while preserving strict default-deny authentication on all other MCP groups and all REST routes.
- Preserve full internal mTLS and caller-action authorization (`Gateway <--mTLS--> a2ui`) with zero downgrade of transport security.
- Support MCP Apps protocol forwarding through Gateway (`resources/list`, `resources/read`, `_meta.ui`, `structuredContent`) and synthesized MCP server `instructions`.
- Enable zero-Skill A2UI rendering across business MCP groups via two-layer `instructions` (upstream service hints + hot-reloadable Gateway group instructions).
- Deploy `a2ui` in Minikube behind Gateway with cert-manager mTLS certificates, NetworkPolicy isolation, and existing `/mcp` edge Ingress routing (plus compatibility notes for NGINX Ingress).

**Non-Goals:**
- Merging the `a2ui` repository into `mcp-gateway`.
- Supporting anonymous REST routes or unauthenticated access to user-scoped business services.
- Implementing MCP resource subscriptions, resource templates, or Phase 2 rate limiting.
- Exposing `a2ui` directly on an external Ingress bypassing Gateway.

## Decisions

### D1: Explicit `anonymous` service + `toolGroupSettings` schema in `routes.yaml` and `gateway.yaml`

Add backward-compatible fields rather than changing existing `toolGroups` map syntax:

- In `gateway.yaml` `targets.<name>`: add optional `anonymous: true` (default `false`). When `anonymous: false`, `audience` remains mandatory. When `anonymous: true`, `audience` MUST be empty (an anonymous target never receives per-user internal JWTs) and `serverName` remains supported for mTLS verification.
- In `routes.yaml`:
  - `services.<name>`: add optional `anonymous: true` (default `false`). Cross-checked against `gateway.yaml` `targets.<name>.anonymous` so routes cannot unilaterally declare a service anonymous without operator Gateway config.
  - `routes`: allow MCP-only entries where `tool` is non-empty and `method` and `path` are both empty. Providing only one of `method` or `path` is invalid. `permission` remains mandatory and non-wildcard (e.g. `a2ui.render`), and discovery still enforces `_meta["com.example/permission"] == route.Permission`. Optional `descriptionSuffix` (non-empty only on routes with `tool`) appends a short per-tool hint in `tools/list`.
  - `toolGroupSettings.<group>`: optional map keyed by existing `toolGroups` names, with:
    - `auth`: `""` | `"required"` (default) | `"none"`
    - `instructions`: optional multi-line string appended to synthesized MCP `ServerOptions.Instructions` for that group.
    - `descriptionSuffix`: optional short string appended to every tool description in that group when the route itself does not specify `descriptionSuffix` (Gateway shallow-copies `*op.Tool` before appending so the cached catalog entry is never mutated).
- **Safety invariant**: If `toolGroupSettings.<group>.auth == "none"`, every tool in `toolGroups.<group>` MUST target a service with `anonymous: true`. Mixing any user-authenticated tool (such as `get_order`) into an `auth: none` group fails config validation immediately at startup or reload.

*Alternative considered*: Using a special role like `Anonymous` in `permissions.yaml`. Rejected because role-based anonymous grants risk accidental leakage into authenticated groups or REST routes; explicit service + group opt-in with cross-checked config validation guarantees strict isolation.

### D2: Extend `sdk/catalog` and `internal/catalog` to capture MCP Resources and Instructions

Keep `sdk/catalog.Read` and `ReadWithWarn` signatures backward-compatible for existing tests and services, and introduce a richer discovery snapshot (`ServiceCatalog` / `ReadServiceWithWarn`):
- During MCP discovery over mTLS:
  - Read `session.InitializeResult().Instructions` (trimmed).
  - Iterate `session.Tools(ctx, nil)` as today, enforcing `com.example/permission` and `com.example/retry` while preserving the full `*mcp.Tool` including extra `_meta` keys (e.g. `_meta.ui.resourceUri`).
  - If `initRes.Capabilities != nil && initRes.Capabilities.Resources != nil`, iterate `session.Resources(ctx, nil)` and store discovered `*mcp.Resource` definitions (validating unique, non-empty absolute URIs via `server.AddResource` safety check). Existing services like Orders and Support do not advertise `Resources`, so discovery makes zero extra calls to them.
- `internal/catalog.Catalog` stores per-service `Operations`, `Resources`, and `Instructions` atomically per refresh, bound to the exact `routes.Service` source address.

### D3: Gateway MCP Apps forwarding (`resources/*`, `instructions`, and mTLS-only upstream calls)

In `internal/gateway/mcp.go`:
- **Tool visibility**:
  - For authenticated groups, unchanged (`view.ListTools(group)` checks user role grants).
  - For `auth: none` groups, `view.AnonymousListTools(group)` returns configured group tools whose target is `anonymous: true` and whose discovered permission matches `route.Permission`.
- **Instructions synthesis**:
  - Collect unique services that have at least one visible tool in the current request's group (sorted by service name for deterministic output), gather their non-empty discovered `Instructions`, and append non-empty `toolGroupSettings.<group>.instructions`, joined by `\n\n`. Pass the combined string into `mcp.ServerOptions.Instructions`.
- **Resource listing and reading**:
  - For each service with at least one visible tool in the current group, register its discovered `*mcp.Resource` definitions on the per-request `mcp.Server` via `server.AddResource` (skipping duplicates deterministically or rejecting conflicting URIs across two services in one group).
  - Advertise `Capabilities.Resources = &mcp.ResourceCapabilities{}` only when at least one resource is registered for this group, keeping existing non-resource groups byte-compatible in `initialize`.
  - On `resources/read`, re-verify the service is still visible in the current group and open an mTLS `StreamableClientTransport` session to the upstream, calling `session.ReadResource(ctx, &mcp.ReadResourceParams{URI: req.Params.URI})`.
- **Upstream `callTransport`**:
  - Allow a single outbound `tools/call` OR `resources/read` per request transport.
  - Always propagate W3C trace context (`telemetry.Inject(c.trace, req.Header)`).
  - Attach `Authorization: Bearer <internal-jwt>` ONLY when `token != ""` (authenticated services); omit `Authorization` for `anonymous: true` services (upstream verifies Gateway's mTLS client cert and action grant).
- **Observability (`sdk/telemetry/mcp.go`)**:
  - Recognize `resources/list` (`a.Operation = "resources/list"`).
  - Initialize `resources/read` as `a.Operation = "unmatched"`; the registered resource callback sets `a.Operation = "resources/read"`, `a.TargetService`, `a.Target`, and `a.Decision = "allow"`. Unmatched URIs fail with JSON-RPC error and `outcome: "denied"`, never logging the raw unknown URI or resource contents.

### D4: OAuth 2.1 exemption for anonymous groups

- In `internal/gateway/gateway.go`: when `a.Protocol == "MCP"` and `group, ok := strings.CutPrefix(r.URL.Path, "/mcp/")` matches an `auth: none` group in `g.routes`, bypass `local`/`oauth`/`entra` token validation, set `a.Caller = "anonymous"`, `a.ToolGroup = group`, leave `TenantID`/`UserID`/`Username`/`ClientID` empty, and dispatch directly to `g.mcp` with an anonymous `View`.
- In `internal/gateway/oauth.go`: on `GET /.well-known/oauth-protected-resource/mcp/{group}`, check `g.routes.IsAnonymousGroup(group)` and return HTTP 404 (`NOT_FOUND`) so OAuth-capable clients (such as VS Code Copilot) connect directly to `/mcp/{group}` without initiating Entra login.

### D5: Central Gateway `descriptionSuffix` and `instructions` (keeping business MCPs A2UI-agnostic)

- **Business MCP layer**: Business services (including `demos/orders` and `demos/support`) remain purely domain-focused and do not hardcode A2UI tool names or rendering boilerplate. `sdk/service.ToolServerWithInstructions` remains available for any service that needs domain-specific server instructions.
- **Gateway layer**: `routes.yaml` `toolGroupSettings.<group>.descriptionSuffix` (and optional `instructions`) centrally injects a short, component-agnostic conditional hint (telling the agent to use available A2UI rendering tools and pick the best-fitting components, or silently fall back to Markdown when A2UI is absent). Omitting it in environments without A2UI adds zero tokens.
- **A2UI server layer**: `a2ui` (and/or `toolGroupSettings.a2ui.instructions`) exclusively owns component-selection guidance (for example, composite detail `Card` + inner `Table`s via `render_a2ui` for single rich records, `render_table_view` for multi-record lists, and `render_form_card` for parameter forms), so adding new A2UI components requires zero changes to business MCPs.

### D6: Upstream MCP Apps contract (implemented in the separate `a2ui` repository)

This change modifies only `mcp-gateway`. Any external anonymous MCP Apps upstream (such as `a2ui` in its own repo) satisfies the following mTLS and discovery contract to plug into Gateway:
- **mTLS & caller verification**: Serve HTTPS/mTLS on `:8443` with the shared CA and service cert/key (SANs including Kubernetes DNS and company DNS), verifying the Gateway client certificate SAN against `permissions.yaml` (`catalog.read` for discovery/`resources/list`; `a2ui.render` for `tools/call` and `resources/read`).
- **Tool metadata**: Publish `_meta["com.example/permission"]` (e.g. `a2ui.render`) and `_meta["com.example/retry"]` (`{"allowed": false, "maxRetries": 0}`) alongside `_meta.ui.resourceUri`, validated by its own independent metadata test.
- **No per-user JWT**: Anonymous services do not require a per-user `Authorization` bearer token from Gateway.

### D7: Minikube deployment and Ingress routing (Traefik & NGINX Ingress)

- **Helm Chart (`deploy/helm/mcp-gateway`)**: Add optional `workloads.a2ui` (default `enabled: false` in base `values.yaml`, enabled in Minikube profile/override), generating:
  - cert-manager `Certificate` (`a2ui-tls`, DNS SANs `a2ui.business.svc.cluster.local` & `a2ui.internal.company.com`, `server auth` + `client auth`)
  - ClusterIP `Service` (`a2ui` on port `8443`) and `Deployment` mounting `/etc/mtls` and `/etc/permissions` read-only
  - `NetworkPolicy` permitting ingress to `a2ui:8443` ONLY from `gateway` pods
  - Gateway `targets.a2ui` (`anonymous: true`, `serverName: a2ui.business.svc.cluster.local`) and `routes.yaml` / `permissions.yaml` entries for the `a2ui` group
- **Edge Ingress exposure**:
  - In this repository's existing Minikube setup, `mcp-api` Ingress (`https://gateway.localhost:18443`, managed by `mcp-traefik` in `mcp-edge`) ALREADY forwards `/mcp` (`Prefix`) over HTTPS to `gateway.business.svc.cluster.local:8443`. Therefore `https://gateway.localhost:18443/mcp/a2ui` works immediately through the existing Ingress with no separate `a2ui` Ingress rule!
  - If deploying behind **NGINX Ingress Controller** (in Minikube with `minikube addons enable ingress` or another cluster), configure an Ingress targeting `gateway.business.svc.cluster.local:8443` with `nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"` (and `proxy-ssl-secret` / `proxy-ssl-verify: "on"` with the cluster CA) for `/mcp` — keeping `a2ui` internal-only over mTLS behind Gateway.

## Risks / Trade-offs

- **[Accidental exposure of protected tools on an anonymous group]** → Mitigation: Config validation in both `gateway.yaml` (`targets.<name>.anonymous: true`, empty `audience`) and `routes.yaml` (`services.<name>.anonymous: true`, `toolGroupSettings.<group>.auth: none`) strictly rejects any anonymous group containing a non-anonymous service, and protected business services continue to require valid per-user internal JWTs as defense in depth.
- **[Prompt bloat or flaky A2UI invocation in long chats]** → Mitigation: Keep business/group `instructions` concise (2–3 sentences with explicit conditional check and silent Markdown fallback) and keep detailed component schemas on `a2ui` itself.
- **[Cross-repository contract drift between `mcp-gateway` and `a2ui`]** → Mitigation: Enforce independent metadata contract tests in `a2ui` (`npm run test:metadata`), enforce strict catalog discovery checks in `mcp-gateway`, and cover end-to-end mTLS + MCP Apps forwarding in Go integration tests using a local mTLS test server.
- **[Minikube ingress controller mismatch (Traefik vs NGINX)]** → Mitigation: Document clearly that Minikube's existing `apply-edge.sh` uses `mcp-traefik` and already covers `/mcp/a2ui`, while providing the equivalent NGINX Ingress snippet for clusters running `ingress-nginx`.

## Migration Plan

1. Implement and test Gateway, SDK, and demo instruction changes in `mcp-gateway` (all existing E01–E18 tests remain green; new unit and integration tests verify anonymous groups, MCP Apps `resources/*`, `instructions`, and OAuth exemption against a local mTLS MCP Apps test double).
2. Update `deploy/helm/mcp-gateway` and Minikube documentation/scripts (`deploy/helm/check-ingress.sh`, `docs/Minikube-OAuth.html`) to support optional `workloads.a2ui` deployment and document both existing `mcp-traefik` and NGINX Ingress edge setups.
3. Once the externally built `a2ui` mTLS image is loaded into Minikube and `workloads.a2ui.enabled=true` is applied with `routes.yaml` / `permissions.yaml`, verify `https://gateway.localhost:18443/mcp/a2ui` (anonymous) alongside authenticated `/mcp/orders` and `/mcp/support` in VS Code Copilot Chat.
4. Rollback: Disable `workloads.a2ui.enabled` and remove `a2ui` from `routes.yaml` / `permissions.yaml`; hot reload drops the `a2ui` group with zero downtime to authenticated groups.
