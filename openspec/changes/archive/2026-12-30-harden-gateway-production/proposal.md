# Proposal

## Why

The Gateway is the permanent ingress-agnostic boundary for Microsoft Entra ID integration, MCP/REST authorization, and internal identity delegation, regardless of which Layer-7 ingress or load balancer sits in front of it. The 2026-12-29 review identified production resilience, safety, and operational gaps in the Gateway itself: no circuit breaking or overload shedding, unsafe default retries that can re-execute non-idempotent endpoints or amplify outages, dropped requests during rolling deployments, whole-service outage from one bad tool declaration, a 30-minute hard cutoff on cached Entra signing keys, and a chart default that can start password-based local mode in production.

## What Changes

- Add a circuit breaker per configured target for REST and MCP forwarding. An open circuit fails fast with REST 503 plus `Retry-After`, or an MCP tool error result. Add state metrics and transition events.
- Add overload protection: a global in-flight request limit, a per-target concurrent request limit, and a larger bounded upstream connection pool. Excess requests get an immediate 503 instead of queuing until the pod runs out of memory.
- **BREAKING — Opt-in idempotent retries**: default every operation—including REST `GET`—to `allowed: false, maxRetries: 0` so non-idempotent endpoints are never retried by accident. Only bodyless `GET` operations whose upstream OpenAPI `x-retry` explicitly declares `allowed: true` (`maxRetries` 1..3) may retry, and only on verified pre-send connection failures (before any request bytes are written) or HTTP 502/503. Never retry read timeouts, HTTP 504, or post-send connection resets. Add full-jitter backoff, a per-target retry budget, `Retry-After` support, and no retries while a circuit is open.
- Allow per-target REST and MCP forwarding deadlines in place of the fixed 15-second MCP deadline. Derive the server write timeout from the largest configured deadline.
- Forward content-negotiation, conditional and idempotency request headers. Stream compressed upstream responses unchanged instead of decompressing them in the Gateway.
- Add unauthenticated `/healthz` and `/readyz` endpoints for Kubernetes and any upstream load balancer probes. Add a drain sequence: on SIGTERM, report not ready, keep serving for a configured delay, then shut down gracefully. Reserve these paths in `routes.yaml`.
- Harden the generic Kubernetes deployment in Helm: HTTP HTTPS-scheme readiness and liveness probes, a PodDisruptionBudget when `replicas > 1`, topology spread constraints, and a matching `terminationGracePeriodSeconds`—keeping the Gateway independent of any specific Ingress controller.
- Keep local password mode out of production. **BREAKING**: `--auth-mode=local` now also requires the environment variable `MCP_GATEWAY_LOCAL_AUTH=development`. The chart default becomes `entra`, and rendering fails for `platform: eks` with `authMode: local`. The default local sign-in concurrency becomes `min(4, max(2, GOMAXPROCS))`.
- **Modify Entra key trust**: keep using the last successfully fetched signing keys while refresh fails, up to a configurable maximum age (default 24 hours), and report the failure. Drop keys only when a successful refresh no longer lists them, or when that maximum age expires.
- **Modify discovery failure handling**: quarantine only the invalid operation or resource instead of evicting the whole service. Increment the catalog generation only when content actually changes, so cached MCP views survive unchanged refreshes. Emit a warning and metric when an upstream MCP endpoint assigns a stateful `Mcp-Session-Id`.
- Record `client_ip` in access logs using a configurable `trustedProxyHops` count (the Nth address from the right of `X-Forwarded-For` when behind a trusted reverse proxy, or the TCP peer address otherwise).

## Capabilities

### New Capabilities

- `upstream-resilience`: circuit breaking, overload protection and bounded connection pooling between the Gateway and its configured targets.
- `production-deployment`: ingress-agnostic health and readiness endpoints, graceful draining, and generic Kubernetes high-availability deployment controls.

### Modified Capabilities

- `gateway-forwarding`: opt-in idempotent GET retries (verified pre-send connection failures and HTTP 502/503 only, never timeouts/504/post-send resets), jitter, retry budget and `Retry-After`; per-target forwarding deadlines; forwarded request headers and compressed response passthrough.
- `operation-discovery`: opt-in default retry metadata (`allowed: false, maxRetries: 0`); per-operation quarantine instead of whole-service eviction; generation bumps only on change; stateful upstream MCP session reporting.
- `entra-authentication`: last-known-good signing keys with a bounded maximum age.
- `configuration-reload`: local authentication mode requires an explicit non-production opt-in; production chart rendering rejects local mode.
- `request-observability`: client IP address derived from a configurable trusted reverse-proxy hop count.

## Impact

- **Code**: `internal/gateway` (REST and MCP forwarding, health and drain handling), `internal/retry` (`httptrace` pre-send detection, opt-in default, jitter, budget, `Retry-After`), a new `internal/resilience` package, `internal/mtls/transport.go`, `internal/catalog`, `internal/routes` (reserved paths), `internal/auth/entra.go`, `internal/config`, `internal/host`, `internal/telemetry`, `pkg/gwauth`, `demos/` (explicit opt-in for idempotent GET demos and SIGTERM drain), and `cmd/loadtest`.
- **Configuration**: new optional `gateway.yaml` keys (`resilience`, `targets.<id>.resilience`, `targets.<id>.restTimeout`, `targets.<id>.mcpTimeout`, `drainDelay`, `shutdownTimeout`, `trustedProxyHops`, `entra.maxKeyAge`). Existing files keep working with the defaults.
- **Deployment**: generic Kubernetes Helm templates and values (HTTPS HTTP probes, PDB, topology spread, drain timing, local-mode guard) and `deploy/helm/check-ingress.sh`. No ingress-controller-specific templates (such as ALB annotations or cloud WAF wiring) are added.
- **Docs**: bilingual updates to `docs/Architecture.html`, `docs/Observability.html`, `docs/Service-Onboarding.html` (opt-in idempotent GET retry policy, stateless upstream MCP guidance, timeout guidance) and `docs/Verification.html`; Chinese `README.md`, `ROADMAP.md` and `AGENTS.md` (updated retry policy rule); English `SPEC.md`.
- **Dependencies**: none new. Two completed changes, `decouple-gateway-business-logic` and `harden-gateway-and-optimize-mcp`, must be archived before this change is archived, because some deltas here modify requirements those changes introduce.
- **Out of scope**: Ingress-controller-specific manifests (ALB/NGINX/Envoy/Gateway API), rate limiting and quotas (Phase 2), outlier ejection per pod, pooling sessions for stateful upstream MCP servers, MCP SSE streaming, prompts, REST-to-MCP conversion, simplifying permission declarations, narrowing internal JWT permissions, Entra `azp` allowlists and TLS session resumption.
