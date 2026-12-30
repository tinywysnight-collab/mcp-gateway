# Design

## Context

See `proposal.md` for motivation and scope. Two constraints govern every implementation choice in this change:
1. `pkg/gwauth` MUST remain a two-file (`gwauth.go` + `mcp.go`), zero-`internal/`-import package whose existing exported function signatures stay source-compatible for Go business services.
2. YAGNI discipline: fix verified contract, security, resilience, and deployment defects directly with standard-library primitives rather than introducing extra abstraction layers, background schedulers, or new modes in `pkg/gwauth`.

## Goals / Non-Goals

**Goals:**
- Prevent any unauthenticated or bypassed execution on `pkg/gwauth` MCP servers and fail fast at startup on invalid route/tool/resource declarations.
- Settle Gateway REST circuit-breaker and access-log outcomes on actual response-body completion and cap OAuth Broker internal JWT lifetimes by the outer broker token.
- Keep Gateway `/healthz` and `/readyz` reachable during initial startup discovery, handle MCP discovery pagination 503s and read-time stale TTL expiry accurately, and clean up retired client/session entries on `routes.yaml` reloads.
- Align starter demos, `TestPermissionMetadata`, Kustomize/Helm manifests (including ALB Ingress CIDRs, Prometheus-optional deploys, and `256Mi` Minikube `mcp-traefik`), and docs/specs.

**Non-Goals:**
- Adding a global JWT-less `Anonymous` mode to `pkg/gwauth.Guard` (`e2e/mcp_apps_test.go` enforces per-method `catalog.read` vs `a2ui.render` directly in the `a2ui` test fixture).
- Raising production Linux Gateway container memory limits (Linux Gateway RSS peaks at 45–56 MiB) or changing `trustedProxyHops: 1` behind AWS ALB Ingress.
- Deleting `deploy/gateway` order review fixtures required by `SPEC.md` and `internal/routes/routes_test.go`.

## Decisions

1. **Pre-dispatch `MCPRegistry` pointer verification, controlled callbacks, and middleware ordering (`pkg/gwauth/mcp.go`)**
   - *Choice*: Associate each `*mcp.Server` with at most one `MCPRegistry` (`sync.Map` + per-server `*sync.Once` idempotent `AddReceivingMiddleware` in `HTTPHandler(srv, path)`), and store the bound `*mcp.Tool` / `*mcp.Resource` pointer alongside the controlled callback inside `MCPRegistry`. On `tools/call` and `resources/read`, verify registry membership, mTLS `CheckCaller`, `VerifyToken` (before `extractToolResource`), `validResourceID`, and live pointer identity (`isLiveTool` / `isLiveResource` via `next` paginated list checks), then invoke the bound `entry.handler` directly rather than delegating by name back to the mutable SDK table. Preserve `go-sdk/mcp` result semantics on controlled callbacks—optional `MCPRegistry.SetCacheable` + default `"public"` `cacheScope` normalization on `resources/read`, and multi-round-trip `InputRequests` / `RequestState` (`input_required`) validation and pass-through on both `resources/read` and `tools/call`. Document the explicit middleware ordering contract: identity-dependent checks wrap `AddTool` / `AddResource` callbacks, while raw protocol middlewares observing `tools/call` or `resources/read` MUST be attached via `srv.AddReceivingMiddleware` after `HTTPHandler(srv, path)` and before serving HTTP traffic.
   - *Alternative rejected*: Delegating `tools/call` or `resources/read` through `next` into the mutable SDK table and checking a post-execution flag—an overwritten `srv.AddTool` / `srv.AddResource` callback still executes its side effects before rejection.

2. **Startup `panic` on invalid `pkg/gwauth` registrations (`pkg/gwauth/gwauth.go`, `mcp.go`)**
   - *Choice*: Validate canonical path, uppercase HTTP method, non-`/openapi.json` path, unique `operationId`/route/tool/resource, valid non-reserved permission, valid `RetryPolicy` (`Allowed: true` only on `GET`, `1 <= MaxRetries <= 3`, `0` when `!Allowed`), and REST `{resourceParam}` template membership at registration time, panicking on violation.
   - *Alternative rejected*: Changing `Handle`/`AddTool`/`AddResource` to return `error`, which breaks source compatibility for static startup wiring.

3. **Deferred REST body-stream settlement and `http.ErrAbortHandler` (`internal/retry/retry.go`, `internal/gateway/rest.go`)**
   - *Choice*: Allow `retry.Options` to optionally defer the final successful attempt's circuit-breaker `done(Outcome)` callback onto a wrapper around `res.Body` (guaranteed `sync.Once` on `EOF`, read/write error, or `Close()`). In `forward`, track upstream `res.Body.Read` errors separately from downstream `w.Write` errors: if an upstream read fails or hits deadline after `w.WriteHeader`, record `OutcomeFailure` on the breaker, set `a.Outcome = "error"` and bounded `a.Reason` (`"upstream_timeout"` or `"upstream_stream_error"`), and `panic(http.ErrAbortHandler)` so `net/http` aborts the chunked stream instead of writing a clean `0\r\n\r\n` terminator. Downstream client cancellations/write failures record `OutcomeIgnore`.

4. **O(1) read-time expiration of retained stale catalogs (`internal/catalog/catalog.go`)**
   - *Choice*: Store `staleUntil map[string]time.Time` and `nextExpiry time.Time` **only** for services retained after a failed refresh (`retained == true`); clear `staleUntil` when a refresh succeeds and never extend `staleUntil` on consecutive failures. On read paths (`Generation`, `Lookup`, `ServiceMeta`, `Service`, `ForService`, `RetryFor`), check `!nextExpiry.IsZero() && !now.Before(nextExpiry)` under `RLock` in O(1); only when expired, upgrade to `Lock`, evict still-expired retained services, recompute `nextExpiry`, and increment `gen` once.

5. **Listener-first Gateway startup (`internal/gateway/gateway.go`, `internal/host/host.go`)**
   - *Choice*: Split listener binding/serving from initial catalog discovery in `gateway.Run`: bind and start `Host` HTTP servers immediately with `g.ready == false` (so `/healthz` returns 200, `/readyz` returns 503 `not_ready`, and business routes see empty catalog / 503 until discovery completes), run `g.Watch(ctx)` concurrently, and set `g.ready.Store(true)` after initial discovery only if shutdown draining has not started (`ctx.Err() == nil`).

6. **Fixed 5-minute Entra refresh with `maxKeyAge >= 15m` (`internal/config/config.go`)**
   - *Choice*: Enforce `*e.MaxKeyAge >= 15*time.Minute` in `config.GatewayArgs` (three 5-minute refresh cycles) rather than adding a dynamic refresh scheduler.

## Risks / Trade-offs

- **[Panic recovery vs `http.ErrAbortHandler`]** → Both `internal/telemetry/http.go` (already pass-through) and `pkg/gwauth`'s new `Guard.Require` deferred audit recovery MUST re-panic `http.ErrAbortHandler` untouched after finalizing audit state so `net/http` aborts truncated streams cleanly without logging stack noise.
- **[Concurrent route reload vs in-flight MCP dial]** → When sweeping stale `mcpSessions` and `clients`, close evicted sessions outside `mcpMu` (`mcp.ClientSession.Close` waits safely for in-flight calls) and verify in `runMCPDial` / `storeOrCloseStateless` that the dialed `mcpEndpoint` still matches `g.routes.Services()` before caching it.
- **[Clusters without Prometheus Operator or behind AWS ALB Ingress]** → Keep `ServiceMonitor` behind `monitoring.serviceMonitors.enabled` (documenting `--set monitoring.serviceMonitors.enabled=false --set monitoring.grafanaDashboard.enabled=false`), add optional `networkPolicies.gatewayIngressCIDRs: []` for ALB subnet `ipBlock` rules, and preserve `trustedProxyHops: 1`.
