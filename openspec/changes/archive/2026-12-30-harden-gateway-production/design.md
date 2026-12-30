# Design

## Context

See proposal.md (Why). The Gateway is designed to stay ingress-agnostic behind any Layer-7 reverse proxy or load balancer while permanently owning Entra ID authentication/OAuth brokering, MCP/REST RBAC, internal short-lived JWT issuance, and upstream resilience. Current behavior that shapes the approach:

- `internal/retry` defaults REST `GET` to 3 retries and retries after transport timeouts and HTTP 502/503/504 using a fixed 100/200/400 ms backoff. This can hit non-idempotent backends twice on timeout/504 or unconfigured GETs, never retries pre-send dial failures, and lacks jitter and a retry budget.
- REST and MCP forwarding share one pooled mTLS transport per target (`internal/mtls.Transport`). The pool allows 16 idle connections per host, has no total connection limit, and decompresses gzip automatically.
- `host.Serve` shuts down within 5 seconds of SIGTERM. The Helm readiness probe is a TCP check.
- `internal/catalog` fails a whole service on any invalid operation and increments `gen` on every refresh pass.
- `internal/auth/entra.go` rejects every token once its key set is 30 minutes old.
- `gateway.yaml` is read once at startup. `routes.yaml`, `permissions.yaml`, keys and certificates reload at runtime.
- The change depends on archiving `decouple-gateway-business-logic` and `harden-gateway-and-optimize-mcp` first. Several MODIFIED deltas here are written against the requirement text those changes introduce.

## Goals / Non-Goals

**Goals:**
- Resilience state is kept in each replica, in memory, without new dependencies or shared storage.
- Retries never hit a backend twice unless the operation explicitly opted in as idempotent AND the failure is strictly safe to retry.
- Every protection fails closed for authorization and fails fast for availability.
- All new settings are optional. Existing `gateway.yaml` files keep working with safe defaults.
- Kubernetes deployment templates remain independent of any specific Ingress controller.

**Non-Goals:**
- Ingress-controller-specific manifests or cloud WAF wiring (ALB, NGINX, Envoy, Gateway API).
- Outlier ejection per pod or load balancing over EndpointSlices. The Gateway keeps dialing the Kubernetes Service address, so circuits are per target, not per pod.
- Sharing circuit or budget state across replicas.
- Hot reload of resilience settings. They live in `gateway.yaml` and change on restart.

## Decisions

### D1. Configuration shape and defaults

```yaml
resilience:                  # defaults for every target
  maxInflightRequests: 512   # global, per replica
  maxConcurrentRequests: 128 # per target, per replica
  circuit:
    consecutiveFailures: 5
    failureRatio: 0.5
    minRequests: 20
    window: 10s
    openDuration: 30s
    halfOpenProbes: 1
  retryBudget:
    ratio: 0.2
    minRetries: 10           # per window, so low traffic can still retry
    window: 10s
drainDelay: 15s
shutdownTimeout: 20s
trustedProxyHops: 0
targets:
  rest-reports:
    restTimeout: 30s         # optional; defaults to restTimeout (20s)
    mcpTimeout: 60s          # optional; defaults to 15s
    resilience: { maxConcurrentRequests: 64, circuit: { openDuration: 60s } }
entra:
  maxKeyAge: 24h
```

Validation rejects zero or negative values, a failure ratio outside (0, 1], and forwarding deadlines above 300 s. A target override replaces only the fields it sets.
*Alternative*: put the settings in `routes.yaml` so they hot-reload. Rejected: `routes.yaml` is shared, reloaded routing data, and resilience is operator tuning that belongs with the other trusted per-target settings (audience, server name) in `gateway.yaml`.

### D2. Circuit breaker in a new `internal/resilience` package

One `Breaker` per target ID holds a mutex-guarded state machine (closed, open, half-open), a consecutive-failure counter, and a ring of one-second buckets for the ratio window. The API is `Allow() (done func(Outcome), ok bool)`. Every upstream attempt, retries included, calls `Allow` first and reports its outcome. Classification:

| Outcome | Counts as failure |
| --- | --- |
| dial, DNS or TLS error; connection reset; timeout or deadline | yes |
| HTTP 502, 503, 504 | yes |
| other HTTP status, MCP JSON-RPC error, tool `isError` | no |
| caller cancellation | ignored (not success either) |

HTTP 500 is excluded because a deterministic bug triggered by one input should not cut off every user. Discovery traffic bypasses breakers so that it can see when a target recovers, and discovery failures do not trip a breaker.
*Alternatives*: `sony/gobreaker` (a new dependency, and its ratio window does not match the per-second buckets that the budget also uses), or a separate sidecar proxy (outside the Go-only constraint).

### D3. Where each protection sits in the request path

```mermaid
flowchart LR
  A["Monitor.HTTP (trace, access record)"] --> B{"/healthz or /readyz?"}
  B -- yes --> H["health handler"]
  B -- no --> C["global in-flight semaphore"]
  C -->|full| S1["503 overloaded"]
  C --> D["authenticate and authorize"]
  D --> E["per-target semaphore"]
  E -->|full| S2["503 overloaded"]
  E --> F["breaker.Allow"]
  F -->|open| S3["503 / isError circuit_open"]
  F --> G["send, then opt-in retry loop: pre-send or 502/503 only, budget, Retry-After, jitter, breaker per attempt"]
```

Both semaphores are non-blocking buffered channels: there is no queue. The global check runs before the MCP SDK reads the body. The per-target check runs after authorization, so an unauthenticated flood cannot fill target slots. For MCP, both checks and the breaker wrap `forwardMCP`; a session reconnect before sending is not an attempt.

### D4. Opt-in idempotent retries with `httptrace` pre-send detection

To prevent hitting non-idempotent backends twice:

- **Opt-in default**: `retry.Default(method)` returns `Policy{Allowed: false, MaxRetries: 0}` for **every** HTTP method (including `GET`) and for MCP. A bodyless REST `GET` is retried only when its upstream OpenAPI `x-retry` explicitly declares `allowed: true` with `maxRetries` in `1..3`. In `pkg/gwauth`, replace `DefaultGETRetry()` with explicit `IdempotentGETRetry(maxRetries int)` alongside `NoRetry()`.
- **Strict pre-send vs post-send distinction**: attach a `net/http/httptrace.ClientTrace` to each outbound attempt recording whether `WroteHeaderField`, `WroteHeaders`, or `WroteRequest` fired (`wroteAny.Store(true)`).
  - If `client.Do` returns a transport error: retry **only** when `!wroteAny.Load()` (guaranteed pre-send: DNS error, TCP dial `ECONNREFUSED`, TLS handshake error, or a dead idle keep-alive connection rejected before writing). Any read timeout or connection reset after `wroteAny` is true is **never** retried.
  - If `client.Do` returns an HTTP response: retry **only** on `502` or `503`. **Never** retry `504` (the upstream may have processed the request), `4xx` (including `429`), or `500`.
- **Backoff, `Retry-After` and budget**:
  - Full-jitter backoff: a random delay in `[0, min(1s, 100ms × 2^attempt)]`.
  - `Retry-After` (delta-seconds or HTTP-date on 503): wait `max(jitter, Retry-After)` if it fits within the remaining context deadline; otherwise return the 503 without retrying.
  - Per-target sliding-window budget: allow a retry while `retries < max(minRetries, ratio × requests)`; otherwise return the result and increment `gateway_retries_suppressed_total`.
  - Stop immediately if the target's circuit opens or the context deadline expires.
*Alternative*: keep GET default retries on and only remove timeouts/504. Rejected: a service with a side-effecting GET that forgets to override `x-retry` would still be retried silently.

### D5. Connection pool and compression

`mtls.TransportFor` gains pool options: `MaxIdleConnsPerHost` and `MaxConnsPerHost` both equal the target's `maxConcurrentRequests`, and `DisableCompression: true`. With compression disabled, Go no longer adds `Accept-Encoding` or decompresses bodies. Client `Accept-Encoding` is forwarded by the expanded header allowlist, so bytes stream through unchanged. TLS session tickets stay disabled; the larger idle pool removes most repeated handshakes instead.

### D6. Health, readiness and draining

`/healthz` and `/readyz` are handled in `Gateway.handle` before authentication and before the global semaphore. They accept only GET and return 200 or 503 with an empty body. A `ready` atomic is set after `Watch` completes the initial discovery pass. On context cancellation, `host.Serve`:
1. clears `ready` and emits `draining`;
2. waits `drainDelay` while still serving;
3. calls `Shutdown` with `shutdownTimeout`, then emits `stopped`.

The draining delay lives in the Gateway itself, so it works in the distroless image (which has no shell for an exec `preStop`) and works uniformly behind any Ingress or Service proxy. The chart sets `terminationGracePeriodSeconds = drainDelay + shutdownTimeout + 10`. Health requests produce normal access records (AGENTS.md requires a record for every REST request) with operation `GET /healthz` or `GET /readyz` and empty identity fields. They are excluded from the circuit and semaphore counters. `routes.yaml` validation adds both paths to the reserved list.

### D7. Generic Kubernetes probes, PDB and spread

The Gateway Deployment uses `httpGet` probes with scheme HTTPS (readiness on `/readyz`, liveness on `/healthz` with a generous failure threshold). It also gets `topologySpreadConstraints` across `topology.kubernetes.io/zone` and `kubernetes.io/hostname` (`ScheduleAnyway`), and a `PodDisruptionBudget` with `maxUnavailable: 1` when `replicas > 1`. Existing optional Traefik edge templates remain unchanged for local Minikube testing, and no cloud-specific Ingress provider template is introduced.

### D8. Local-mode guard

`config.GatewayArgs` checks `MCP_GATEWAY_LOCAL_AUTH == "development"` whenever the mode is `local`, and fails with component `auth-mode` otherwise. `internal/demokit`, `cmd/demo-init` output, the e2e process launcher and the Minikube values set the variable. Chart: `authMode` defaults to `entra`, `mcp-gateway.validate` fails for `platform: eks` with `authMode: local`, and `values-minikube.yaml` sets both `authMode: local` and the environment variable. The login concurrency default becomes `min(4, max(2, runtime.GOMAXPROCS(0)))`. `GOMAXPROCS` alone is not enough because the chart sets no CPU limit, so Go's container-aware default still equals the node CPU count; with the cap of 4, peak Argon2id memory stays near 4 × 19 MiB.

### D9. Entra key age

`lookup` replaces the fixed 30-minute check with `time.Since(lastSuccess) < maxKeyAge`. A failed `load` already keeps the previous set; the change adds a `reload_rejected` event on each failed periodic refresh and a `gateway_entra_keys_age_seconds` gauge. A successful load swaps in the new set, so retired keys disappear at once.

### D10. Per-operation quarantine and change-aware generation

`ReadDocument` and the MCP tool and resource loops return `(ServiceCatalog, []Quarantine{Operation, Reason})` instead of failing. They quarantine missing, blank, wildcard or reserved permissions, invalid tool definitions, and both members of a duplicate pair. Whole-service failures stay as they are: transport and HTTP status errors, unreadable documents, handshake or pagination errors. Quarantined entries are absent from `Operations`, so the existing route-to-catalog check hides and rejects them. An `operation_quarantined` event is emitted when an entry first enters quarantine.

Each service catalog gets a SHA-256 fingerprint of its canonical JSON plus its source. `gen` increments only when the set of available services or any fingerprint changes.

### D11. Stateful upstream reporting

Discovery checks `session.ID()` after connecting. A non-empty ID sets the `gateway_mcp_upstream_stateful{target}` gauge to 1 and emits `mcp_upstream_stateful` once per change. Forwarding already isolates such sessions; that behavior does not change.

### D12. Client IP

`telemetry.Monitor` receives `trustedProxyHops`. `Access.ClientIP` is filled from the Nth entry from the right across all `X-Forwarded-For` values, after parsing it as an IP address. It falls back to the host part of `RemoteAddr`. It is logged as `client_ip`, never used as a span attribute or metric label, and the header stays outside the outbound allowlist.

### D13. New metrics

All labels are bounded configuration IDs:

| Metric | Type | Labels |
| --- | --- | --- |
| `gateway_upstream_circuit_state` | gauge (0 closed, 1 half-open, 2 open) | `target` |
| `gateway_upstream_circuit_rejections_total` | counter | `target`, `protocol` |
| `gateway_requests_shed_total` | counter | `scope` (`global`, `target`), `target` (`none` for global) |
| `gateway_retries_suppressed_total` | counter | `target` |
| `gateway_catalog_quarantined_operations` | gauge | `target` |
| `gateway_mcp_upstream_stateful` | gauge | `target` |
| `gateway_entra_keys_age_seconds` | gauge | none |

The Grafana dashboard gets panels for circuit state and shed requests.

## Risks / Trade-offs

- [Opt-in GET retries are a breaking change for services that relied on the old default] → `AGENTS.md`, `SPEC.md`, `pkg/gwauth`, and starter demos are updated together so only verified idempotent GETs opt in.
- [Per-target circuits over a ClusterIP Service open for the whole target even if only one pod is bad] → The ratio thresholds tolerate partial failure. Outlier ejection per pod is a documented Phase 3 follow-up.
- [A circuit in each replica can disagree with other replicas] → Acceptable: each replica protects its own resources. The defaults are conservative.
- [Quarantine keeps the healthy part of a misconfigured service online, which changes the previous whole-service fail-closed behavior] → Quarantined operations are still hidden and rejected. Only valid, route-matched operations are served, and an event and gauge make the drift visible.
- [Keeping Entra keys for 24 hours delays trust removal if Entra revokes a key while its metadata is unreachable] → A successful refresh drops retired keys at once. Operators can lower `maxKeyAge`.
- [`client_ip` is personal data in some jurisdictions] → It is recorded only in access logs, which AGENTS.md already reserves for approved identifiers.
- [Health probes add access records] → Filter on `operation` in the log pipeline.
- [The breaking local-mode guard can surprise developers] → Demo tooling and docs set `MCP_GATEWAY_LOCAL_AUTH=development`, and the startup error names the setting.

## Migration Plan

1. Archive `decouple-gateway-business-logic` and `harden-gateway-and-optimize-mcp`, so the main specs contain the requirements this change modifies.
2. Update any strictly idempotent REST `GET` handlers in downstream services to explicitly advertise `x-retry: {allowed: true, maxRetries: ...}` if retries are desired; all others default safely to no retries.
3. Ship the Gateway with the defaults. Existing configuration files need no edits, except that local-mode runs need `MCP_GATEWAY_LOCAL_AUTH=development`.
4. Upgrade the Helm chart (HTTP probes, PDB, topology spread, drain grace period) and verify zero 5xx during a rolling restart under `cmd/loadtest`.
5. Rollback: redeploy the previous image and chart. Remove the new `gateway.yaml` keys when rolling back so strict YAML parsing succeeds on the older binary.

## Open Questions

- The default resilience thresholds in D1 are starting points. Tune them after the first production load test; this does not change the specs.
