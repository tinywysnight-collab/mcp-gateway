# Design

## Context

See `proposal.md` for motivation and scope. Today:
- `internal/gateway/login_id.go`, `internal/gateway/mcp.go`, `internal/gateway/rest.go`, and `internal/routes/routes.go` embed demo business rules (`loginPrefixedID`, `includeLogin`, hardcoded `ticketID` `T`+digits and numeric order ID validation, JSON result rewriting, and `{"loggedInAs": ...}` injection).
- `internal/gateway/rest.go` buffers up to 8 MiB per REST response to parse and enforce `{data, meta.traceId}`, rewrites upstream HTTP errors using hardcoded domain codes (`ORDER_NOT_FOUND`, `TICKET_NOT_FOUND`, `ORDER_CONFLICT`), and shares `g.client()`'s fixed 5-second discovery `http.Client.Timeout` despite setting a 20-second outer context deadline.
- `internal/gateway/gateway.go` / `internal/auth/accounts.go` execute unauthenticated 19 MiB Argon2id derivations on `POST /auth/login` with no concurrency limit.
- `internal/catalog/catalog.go` replaces `c.services = next` on every periodic refresh, immediately dropping a service's entire catalog after a single transient blip.
- `internal/auth/tokens.go` signs every internal operation JWT with RS256 (~659 µs/op), and `internal/gateway/mcp.go` reconstructs `mcp.NewServer` and re-registers every visible tool on every HTTP request (~22 MB across 4 pages of 256 tools).
- `sdk/tokens.Claims` carries `tid` and `sub` in internal JWTs but omits `preferred_username`; `sdk/service.Service.Handler` panics if `rest == nil` or `tools == nil`; and `demos/` only provides dual-protocol `orders`/`support` servers coupled to `demos/internal/records`.
- Local file `secret.txt` (an Entra client secret) was captured in local git checkpoint ref `refs/orca/checkpoints/1810289014d743994c367397/turn-a6c9df9d538e5e845ba0` (`ae708e8`).
- An unarchived in-flight change (`harden-gateway-and-optimize-mcp`) has uncommitted code in the working tree that extended `loginPrefixedID` for MCP-only routes; this change supersedes that `loginPrefixedID` binding with generic `resourceParam`.

## Goals / Non-Goals

**Goals:**
- Keep the Gateway strictly scoped to MCP routing, REST routing, login, authentication, authorization, internal token issuance, and observability with zero domain business logic.
- Provide a business-agnostic `resourceParam` route setting for MCP-only single-record tools and multi-parameter REST routes.
- Deliver Gateway-verified login identity (`preferred_username`) and the user's granted `permissions` array inside short-lived (60s) signed internal JWTs (`tid`, `sub`, `preferred_username`, `permissions`) so entry services and downstream multi-hop services (`Service A -> Service B`) verify tokens uniformly with standard Go/Java/Python JOSE libraries without any Gateway SDK.
- Make REST forwarding a streaming pure passthrough with safe header sanitization and a dedicated forwarding HTTP client free of the 5-second discovery timeout.
- Eliminate P0 availability/security hazards: bounded `/auth/login` Argon2id concurrency, bounded stale catalog retention on transient refresh failures, and `secret.txt` / checkpoint ref cleanup.
- Eliminate P1 hot-path bottlenecks: fast `ES256`/`EdDSA` internal JWT signing (~40x faster than RS256) and safe per-`(group, anonymous, routesGen, catalogGen, effectiveGrants)` MCP server view caching.
- Remove the public `sdk/` submodule completely by consolidating Gateway-used packages into `internal/`, and deliver four zero-dependency protocol-guide demo servers wired into the Gateway.

**Non-Goals:**
- Removing REST proxying or `/auth/login` from the Gateway.
- Removing MCP `descriptionSuffix` or group/upstream `instructions` (retained as MCP gateway features).
- Distributed rate limiting (Phase 2), retry jitter/budget, Entra JWKS stale grace tuning, Helm PDB/HPA/readiness endpoints, or stateful MCP sessions.

## Decisions

### 1. Remove `loginPrefixedID` / `includeLogin` and introduce generic `resourceParam`

- **Change**: Delete `internal/gateway/login_id.go` and `internal/gateway/login_id_test.go`. Remove `LoginPrefixedID` and `IncludeLogin` from `routes.Route` so YAML strict decoding (`KnownFields(true)`) rejects them. Add optional `ResourceParam string` (`yaml:"resourceParam,omitempty"`).
- **Validation rules in `routes.Reload`**:
  - `resourceParam` must contain no whitespace, `/`, `{`, or `}` and is forbidden on routes targeting an `anonymous: true` service.
  - For REST routes (`path != ""`): count `{param}` segments.
    - 0 placeholders: `resourceParam` must be empty.
    - 1 placeholder: `resourceParam` is optional; if set, it must match that placeholder.
    - 2+ placeholders (such as `/workspaces/{workspaceID}/reports/{reportID}`): `resourceParam` is required and must match one placeholder name.
  - For MCP-only routes (`path == ""`): `resourceParam` is optional; when set, it names the required top-level string argument key in `tools/call` arguments.
- **Generic runtime extraction (`internal/gateway/rest.go`)**: Extract the parameter from the REST path segment or MCP top-level JSON arguments; reject only blank/whitespace-only strings, `/` or `\`, Unicode control characters (`unicode.IsControl`), or non-clean REST paths. Zero domain regexes or payload mutation. Keep `descriptionSuffix` and `instructions` untouched.
- **Alternatives considered**: *Dropping MCP-only resource binding* → rejected because single-record MCP-only tools still need `resourceParam` validation and structured audit `resource_id` recording.

### 2. Carry `permissions` array + verified `preferred_username` and support `ES256`/`EdDSA`/`RS256` in internal JWTs

- **Claims (`internal/tokens`, `internal/auth`, `internal/policy`, `internal/routes`)**:
  - Replace single-hop `action`/`operation`/`resourceId` claims in `internal/tokens.Claims` with `Permissions []string` (`json:"permissions,omitempty"`) alongside required `tid`, `sub`, and optional `Username string` (`json:"preferred_username,omitempty"`).
  - `policy.Grants.List()` and `routes.View.Permissions()` return the sorted, deduplicated granted permissions for the authenticated user.
  - `Signer.Internal(u, aud, permissions)` validates non-empty permissions (rejecting blanks, wildcards, whitespace, or reserved system actions `catalog.read`, `auth.login`, `metrics.read`), populates `preferred_username` strictly from Gateway-verified `auth.User.Name` (omitted when empty), caps expiry at 60 seconds (`min(now+1m, u.Expires)`), and excludes `groups`, `roles`, `azp`, `oid`, `username`, `action`, `operation`, and `resourceId`. Local client tokens omit `permissions` (`len(c.Permissions) == 0`).
  - `tokens.VerifyInternal(v, raw, requiredPermission)` checks signature, pinned algorithm, issuer, sole audience, strict `exp` (zero leeway on `exp`, <=30s skew only on `iat`/`nbf`), non-empty `tid`/`sub`, and `slices.Contains(c.Permissions, requiredPermission)`. Both entry services (hop 1) and downstream services (hop 2+, receiving the same short-lived token over the calling service's mTLS certificate) use the exact same verification rule alongside mTLS caller checks and `(tid, sub)` ownership enforcement.
  - Downstream services extract `preferred_username` from the verified internal JWT and write it as `username` in structured access logs (excluded from traces and metrics); ownership remains keyed on `(tid, sub)`.
- **Algorithms (`internal/auth/tokens.go`, `internal/jwtkeys/`, `internal/config/`)**:
  - `auth.NewSigner` inspects the PKCS#8 private key type and signs with:
    - `*ecdsa.PrivateKey` (P-256) → `jose.ES256` (~17 µs/op)
    - `ed25519.PrivateKey` → `jose.EdDSA` (~14 µs/op)
    - `*rsa.PrivateKey` (>= 2048 bits) → `jose.RS256` (backward compatibility)
  - `Signer.Matches` uses `interface{ Equal(crypto.PublicKey) bool }` so ECDSA/Ed25519/RSA key separation checks work uniformly.
  - `internal/jwtkeys` adds `EdDSA` (`ed25519.PublicKey`) alongside `ES256` and `RS256`, generalizes `AcceptsKey` to `Equal(crypto.PublicKey) bool`, and supports both an explicit pinned `Algorithm` (`RS256`, `ES256`, or `EdDSA`) and key-pinned asymmetric verification when `Verification.Algorithm` is omitted (`""`).
  - `internal/demokit` generates ECDSA P-256 (`ES256`) internal signing keys by default.
- **Alternatives considered**: *Keeping per-operation single `action` + `operation` + `resourceId` JWT binding* → rejected because forwarding the token from Service A to Service B fails when Service B's permission/operation differs from Service A's, and Phase 1 avoids operating a separate RFC 8693 OBO Token Exchange service. Future multi-team isolation can introduce Token Exchange issuing narrower `permissions` arrays without changing downstream verification logic.

### 3. Streaming pure-passthrough REST forwarding with decoupled timeout

- **Forwarding client separation (`internal/gateway/gateway.go`, `internal/gateway/rest.go`, `internal/config/config.go`)**:
  - Keep `g.client()` (5-second timeout) exclusively for catalog discovery.
  - Add `g.forwardClient(name, svc)` sharing the same pooled mTLS `http.RoundTripper` (and `CheckRedirect: ErrUseLastResponse`) with `Timeout: 0`, so the per-request REST deadline (`cfg.RESTTimeout`, defaulting to 20s) and caller cancellation control total duration end-to-end without premature 5-second aborts or amplified GET retries.
- **Pure passthrough (`forward()` in `internal/gateway/rest.go`)**:
  - Keep outbound request header allowlist (`Content-Type`, `Accept`, `If-None-Match`, `If-Modified-Since`) plus Gateway `Authorization: Bearer <internal-jwt>` and W3C `traceparent`.
  - Reject upstream `3xx` redirects (except `304 Not Modified`) and any non-relative `Location` header (must start with `/`, not `//`, and contain no `\`) with Gateway `502 BAD_GATEWAY` (`application/problem+json`).
  - Strip RFC 9110 hop-by-hop headers (`Connection`, headers named in `Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`) and security-sensitive / Gateway-owned headers (`Set-Cookie`, `WWW-Authenticate`, `Server`, `X-Powered-By`, `Access-Control-*`, `Strict-Transport-Security`, upstream `X-Trace-Id`). Always set `X-Trace-Id` to the active Gateway trace ID.
  - Return `204` and `304` with no body; for all other `2xx` and all `4xx`/`5xx`, write upstream status + sanitized headers and stream `res.Body` directly via `io.Copy(w, res.Body)`. Remove hardcoded `ORDER_NOT_FOUND`, `TICKET_NOT_FOUND`, and `ORDER_CONFLICT` mappings.

### 4. Bound `/auth/login` Argon2id concurrency

- **Change (`internal/gateway/gateway.go`, `internal/config/config.go`)**:
  - Add optional `MaxConcurrentLogins int` (`yaml:"maxConcurrentLogins,omitempty"`) on `config.Local`, defaulting to `max(2, runtime.NumCPU()*2)`.
  - Hold a buffered channel semaphore (`loginSem chan struct{}`) sized to `MaxConcurrentLogins` on `Gateway` (initialized in local mode).
  - In `signIn()`, after validating request JSON (so malformed 400s do not consume slots), attempt a non-blocking acquire (`select { case g.loginSem <- struct{}{}: defer func() { <-g.loginSem }(); default: reject 503 SERVICE_UNAVAILABLE }`).
  - On rejection, preserve `Cache-Control: no-store`, `X-Trace-Id`, and `application/problem+json` `SERVICE_UNAVAILABLE` without running Argon2id or logging passwords.

### 5. Bounded stale catalog retention on transient refresh failures

- **Change (`internal/catalog/catalog.go`, `internal/config/config.go`)**:
  - Add `CatalogMaxStale time.Duration` (`yaml:"catalogMaxStale,omitempty"`) on `config.Gateway`, defaulting to `10 * time.Minute` (`defaultCatalogMaxStale`).
  - Track `updated time.Time` alongside each cached `ServiceCatalog` entry and a monotonic `version uint64` counter on `Catalog` (incremented whenever published catalog entries change, used to invalidate the MCP server cache).
  - In `discoverPass` (non-startup periodic refreshes):
    - If fetch fails with `out.transient == true` (network/DNS error, timeout, HTTP 502/503/504) AND an existing entry for the exact same `routes.Service` exists AND `now.Sub(prev.updated) < maxStale`: retain the previous `ServiceCatalog` and its original `updated` timestamp, and emit structured warning `event: "catalog_stale"` (or `catalog_unavailable` with `"retained": true` — emit `catalog_unavailable` with `"retained": true` so existing alerting on `catalog_unavailable` still fires while distinguishing retained vs evicted!).
    - Otherwise (non-transient failure such as HTTP 401/403 or invalid permission/retry metadata, changed service endpoint, or `now.Sub(prev.updated) >= maxStale`): evict the service entry and emit `catalog_unavailable` with `"retained": false`.
  - Update `e2e/process_test.go` (`startStack`) to set a short `catalogMaxStale: 1500ms` (alongside `discoveryInterval: 750ms`) so E11 outage eviction remains fast and deterministic while unit tests cover both transient retention and stale-expiry / non-transient eviction.

### 6. Safe MCP server view caching

- **Change (`internal/gateway/mcp.go`, `internal/routes/routes.go`, `internal/catalog/catalog.go`)**:
  - Assign monotonic generation counters: `routes.table.gen uint64` (incremented on each published `routes.Reload`) and `catalog.Catalog.gen uint64` (incremented on each state-changing catalog publication).
  - Define an unexported request-context struct `mcpCallContext{user auth.User, view routes.View, access *telemetry.Access, reqCtx context.Context}` attached to `r.Context()` before invoking the MCP HTTP handler.
  - Cache constructed `http.Handler` (wrapping a pre-built `*mcp.Server` + `telemetry.MCPHandlerWithOrigins`) in a bounded LRU cache (e.g., 256 entries) protected by a mutex, keyed by:
    - `group string`, `anonymous bool`, `routesGen uint64`, `catalogGen uint64`, and a deterministic `permHash [32]byte` computed over the sorted list of route permissions relevant to `group` that are granted to the current caller (empty hash for anonymous).
  - Tool callbacks and resource callbacks inside the cached `*mcp.Server` read `mcpCallContext` from `ctx` instead of closing over per-request `user`, `view`, `a`, or `r.Context()`. Every `tools/call` still re-checks `callCtx.view.Tool(group, req.Params.Name, callCtx.access)` and signs a fresh per-call internal JWT for `callCtx.user`.
  - Keep `inspectMCPRequest` fast path for `ping` / `notifications/*` if desired, or let the cached handler serve `tools/list`, `tools/call`, `initialize`, `resources/list`, `resources/read`, and `ping` directly with zero per-request `mcp.NewServer` / `AddTool` allocations!
  - **Alternatives considered**: *Caching only `[]*mcp.Tool` and still constructing `mcp.NewServer` per request* → rejected because profiling showed ~88% of allocations were inside `mcp.Server.AddTool` and `mcp.NewServer`.

### 7. Remove `sdk/`, `internal/service/`, and legacy demos; provide four zero-SDK protocol-guide demos with official OTel tracing

- **Remove `sdk/` submodule and `internal/service/`**: Move `sdk/config` into `internal/config`, `sdk/catalog` into `internal/catalog` (with `retry.Policy` in `internal/retry`), and `sdk/{host,jwtkeys,mtls,policy,refresh,restresponse,telemetry,testkit,tokens}` into `internal/`. Delete `sdk/`, `internal/service/`, `demos/orders/`, `demos/support/`, `demos/internal/`, and the `sdk` `replace` directive in `go.mod` and `Dockerfile`. Business services integrate strictly through wire protocols (mTLS, standard JWT verification, OpenAPI/MCP metadata, REST response format, W3C `traceparent` / OpenTelemetry tracing, and structured JSON logs) documented in `docs/Service-Onboarding.html` with Go and Java (Spring Security + OpenTelemetry) examples.
- **Four zero-SDK demo servers under `demos/`** (importing zero `example.com/mcp-gateway/...` packages in either `main.go` or `main_test.go`; using only Go stdlib, `go-jose/v4`, `yaml/v3`, official `go.opentelemetry.io/otel` + `otlptracehttp`, and official `go-sdk/mcp` for MCP):
  1. `demos/mcp-notes` (`mcp-notes`, `mcp-notes-api`, `note.read`, `9443`): pure MCP HTTP server (`/mcp`) with `list_notes` and `get_note` (`resourceParam: noteID`), plus mTLS + `permissions.yaml` hot-reload and OTel child spans.
  2. `demos/mcp-projects` (`mcp-projects`, `mcp-projects-api`, `project.read`, `9444`): pure MCP HTTP server (`/mcp`) with `list_projects` and `get_project` (`resourceParam: projectID`), plus mTLS + `permissions.yaml` hot-reload and OTel child spans.
  3. `demos/rest-profile` (`rest-profile`, `rest-profile-api`, `profile.read`, `9445`): pure REST API server (`GET /openapi.json`, `GET /profile` → `get_profile`) following `docs/API-Responses.html`, returning verified `username`, `tenantId`, `userId` in `data`, creating OTel child spans, and logging `trace_id`, `span_id`, `duration_ms`, and verified `username` to structured JSON stdout.
  4. `demos/rest-reports` (`rest-reports`, `rest-reports-api`, `report.read`, `9446`): pure REST API server (`GET /openapi.json`, `GET /reports`, `GET /workspaces/{workspaceID}/reports/{reportID}` → `get_report` with `resourceParam: reportID`), following `docs/API-Responses.html` (including `404 REPORT_NOT_FOUND`), creating OTel child spans, returning verified `username` in `data`, and logging `trace_id`, `span_id`, `duration_ms`, and verified `username` to structured JSON stdout.
- **Gateway wiring**: Update `review/routes.yaml` (remove `order`/`support` and `loginPrefixedID`/`includeLogin`; wire the four zero-SDK servers and groups `notes`, `projects`, `workspace`), `review/permissions.yaml`, `review/users.example.yaml`, `internal/demokit/setup.go`, `cmd/loadtest/`, `e2e/`, `deploy/kubernetes/v1/`, and `deploy/helm/mcp-gateway/`.

### 8. Explicit MCP resource permissions (`_meta["com.example/permission"]`)

- **Change (`internal/catalog`, `internal/gateway/mcp.go`)**:
  - Add `Resource *mcp.ReadResourceRequest` to `catalog.Call` and `Bindings.Resource(server, res, permission, handler)` setting `res.Meta[MetaKey] = permission` and recording `"MCP-RESOURCE " + res.URI` in `b.registered` so `Bindings.CheckService` (used by `TestPermissionMetadata`) validates registered vs published resource permissions bidirectionally.
  - In `internal/catalog`, reject non-anonymous services (`!s.Anonymous`) if any discovered resource omits valid `_meta["com.example/permission"]` (non-transient failure, immediately fail-closed).
  - In `internal/gateway/mcp.go`, delete `servicePerm` (which previously borrowed the first sorted tool's permission). Expose a non-anonymous service's resource only when its own declared permission `perm` is granted to the current caller (`view.Allows(perm)`), and sign `resources/read` internal tokens with the caller's verified `permissions`. Anonymous services (`anonymous: true` in `auth: none` groups) continue serving anonymous UI shell resources without user tokens.

### 9. Exposed `secret.txt` and git checkpoint ref remediation

- Operator rotates the Entra client secret in Microsoft Entra ID first, then local `secret.txt` is deleted, local ref `refs/orca/checkpoints/1810289014d743994c367397/turn-a6c9df9d538e5e845ba0` (commit `ae708e8`) is removed via `git update-ref -d`, and `git gc --prune=now` purges unreachable objects.

## Risks / Trade-offs

- **[Breaking route schema]** `routes.yaml` files with `loginPrefixedID`/`includeLogin` or multi-param REST paths without `resourceParam` fail strict validation. → Update all fixtures/tests/docs together and document migration clearly.
- **[Upstream REST error safety shifts to services]** Pure passthrough forwards upstream 4xx/5xx bodies verbatim. → Keep the `docs/API-Responses.html` RFC 9457 Problem Details convention as the service standard, verify safe Problem Details in service unit tests (as shown in `demos/rest-reports`), and strip unsafe headers in Gateway.
- **[Permissions array token blast radius]** Carrying a user's granted `permissions` array instead of single-operation binding trades single-operation token pinning for uniform multi-hop (`Service A -> Service B`) verification without a Token Exchange server. → Mitigate with 60-second TTL, mandatory mTLS caller verification, `aud` domain scoping, and mandatory `(tid, sub)` ownership checks; later multi-team deployments can introduce OBO Token Exchange issuing narrower `permissions` arrays without changing service verification code.
- **[Cached MCP handlers must never leak per-request state]** A handler capturing stale `user`, `access`, or `view` would be a severe security bug. → Bind all per-request state exclusively via `context.Context`, verify concurrent multi-user isolation under `go test -race`, and key the cache by `(group, anonymous, routesGen, catalogGen, permHash)`.
- **[Catalog stale retention vs outage tests]** Retaining transient failures for 10 minutes would break tests expecting immediate outage eviction. → Make `catalogMaxStale` configurable (default 10m; short duration in E11 integration test) and keep non-transient 4xx/metadata failures fail-closed immediately.
- **[Key rotation between RS256 and ES256/EdDSA]** Existing deployments may still mount RSA keys. → Keep `RS256` supported alongside `ES256`/`EdDSA` with per-key algorithm pinning so services verify old and new keys cleanly during rotation.

## Migration Plan

1. Operator rotates the Entra client secret in Entra ID; remove local `secret.txt` and purge checkpoint ref `ae708e8`.
2. Upgrade `sdk` consumers (backward-compatible: optional `preferred_username`, `ES256`/`EdDSA`/`RS256` key-pinned verification, single-protocol `service.Handler`).
3. Update `routes.yaml` (remove `loginPrefixedID`/`includeLogin`, set `resourceParam` on MCP-only single-record and multi-parameter REST routes) and add `targets` for any new services in `gateway.yaml`.
4. Deploy the updated Gateway and switch internal signing keys from RSA to ECDSA P-256 (`ES256`) or Ed25519 (`EdDSA`) via standard JWKS overlap rotation. Rollback restores the previous Gateway binary and `routes.yaml`.
