# Tasks

## 1. Config and Route Schema for Anonymous Groups, MCP-Only Routes, and Group Instructions

- [x] 1.1 Extend `internal/config/config.go` so `Target` supports optional `anonymous: bool`, requiring non-empty `audience` when `anonymous` is false and empty `audience` when `anonymous` is true; add unit tests in `internal/config/config_test.go` and verify `go test -race -count=1 ./internal/config` passes.
- [x] 1.2 Extend `internal/routes/routes.go` to support `services.<name>.anonymous`, MCP-only route entries (`tool` + `target` + `permission` with empty `method` and `path`), route-level `descriptionSuffix`, and `toolGroupSettings.<group>.{auth,instructions,descriptionSuffix}`; cross-check `anonymous` targets against Gateway target config and reject any `auth: none` group referencing a non-anonymous service or invalid auth mode; add `IsAnonymousGroup`, `GroupInstructions`, `GroupDescriptionSuffix`, and anonymous tool-listing/lookup helpers on `Gateway`/`View`, and verify `go test -race -count=1 ./internal/routes` passes including negative validation tests.

## 2. MCP Apps Discovery (`resources/*` and `instructions`)

- [x] 2.1 Extend `sdk/catalog/operations.go` (preserving existing `Read` and `ReadWithWarn` signatures) to provide `ServiceCatalog` discovery capturing upstream `InitializeResult.Instructions`, validated tools with all extra `_meta` keys preserved (such as `_meta.ui.resourceUri`), and paginated `resources/list` entries when the upstream server advertises `resources` capability; add unit tests in `sdk/catalog` and verify `(cd sdk && go test -race -count=1 ./catalog)` passes.
- [x] 2.2 Extend `internal/catalog/catalog.go` to store per-service `Instructions` and `Resources` alongside `Operations` bound to the current `routes.Service` source, exposing read-only lookup methods; add discovery unit tests in `internal/catalog/discovery_test.go` covering MCP Apps servers (with resources, instructions, `_meta.ui`) and non-resource servers, and verify `go test -race -count=1 ./internal/catalog` passes.

## 3. Gateway Anonymous Groups, MCP Apps Forwarding, OAuth Exemption, and Observability

- [x] 3.1 Update `sdk/telemetry/mcp.go` to record `resources/list` and matched `resources/read` operations while keeping unknown resource URIs as `operation: "unmatched"` and `outcome: "denied"` without logging raw URIs or payloads; add tests in `sdk/telemetry/telemetry_test.go` and verify `(cd sdk && go test -race -count=1 ./telemetry)` passes.
- [x] 3.2 Update `internal/gateway/gateway.go` and `internal/gateway/oauth.go` to bypass user authentication on explicitly configured `auth: none` MCP groups (setting `caller: "anonymous"` with empty user fields), keep all other MCP groups and REST routes authenticated, and return HTTP 404 on `/.well-known/oauth-protected-resource/mcp/{group}` for anonymous groups; verify unit tests in `internal/gateway/oauth_test.go` and `internal/gateway/oauth_metadata_test.go` pass.
- [x] 3.3 Update `internal/gateway/mcp.go` to synthesize `mcp.ServerOptions.Instructions` from visible upstream services and `toolGroupSettings.<group>.instructions`, shallow-copy visible `*mcp.Tool` definitions to append route-level or group-level `descriptionSuffix`, register and proxy `resources/list` and `resources/read` over mTLS only for services with visible tools in the active group, support mTLS-only (no per-user `Authorization` header) forwarding in `callTransport` for `anonymous: true` services, and preserve `structuredContent` and `_meta`; add gateway tests in `internal/gateway/gateway_test.go` covering anonymous A2UI calls, resource forwarding, group isolation, instruction synthesis, description suffix precedence, and redaction, and verify `go test -race -count=1 ./internal/gateway` passes.

## 4. SDK Instructions Support

- [x] 4.1 Add `ToolServerWithInstructions` (keeping `ToolServer` backward-compatible) to `sdk/service/service.go` and optional `Instructions` plumbing in `demos/internal/records/records.go` while keeping Orders and Support tool descriptions pure domain text (relying on Gateway `routes.yaml` `toolGroupSettings` for A2UI rendering hints); verify `(cd sdk && go test -race -count=1 ./service)` and `go test -race -count=1 ./demos/orders ./demos/support` pass.

## 5. Helm Chart, Minikube Deployment, and Documentation

- [x] 5.1 Extend `deploy/helm/mcp-gateway/` (`values.yaml`, `templates/configmaps.yaml`, `templates/certificates.yaml`, `templates/deployments.yaml`, `templates/services.yaml`, `templates/networkpolicies.yaml`, `templates/_helpers.tpl`) with optional `workloads.a2ui` (default `enabled: false`), mTLS Certificate (`a2ui-tls`), ClusterIP Service (`:8443`), `gateway` -> `a2ui` NetworkPolicy, and anonymous Gateway target support; verify `deploy/helm/check-ingress.sh` and `helm template` checks pass for both default and `workloads.a2ui.enabled=true` profiles.
- [x] 5.2 Add reusable backend onboarding documentation in `docs/Service-Onboarding.html` and document anonymous MCP group configuration, MCP Apps forwarding, `instructions`/`descriptionSuffix` injection, and Minikube edge exposure (reusing existing `mcp-traefik` `/mcp` Ingress plus NGINX Ingress HTTPS backend configuration) in `docs/Minikube-OAuth.html` and `deploy/helm/mcp-gateway/README.md`, and verify example YAML snippets match the validated schema.

## 6. End-to-End Integration Verification

- [x] 6.1 Add an integration test in `demos/integration/` running a local mTLS MCP Apps test server alongside Gateway, Orders, and Support to verify anonymous `/mcp/a2ui` (`initialize`, `tools/list`, `tools/call` with `structuredContent`, `resources/list`, `resources/read`), mTLS enforcement, OAuth 404 exemption, synthesized `instructions` on `/mcp/orders` and `/mcp/support`, and structured access logs; verify `go test -race -count=1 ./...` and `(cd sdk && go test -race -count=1 ./...)` pass cleanly.
