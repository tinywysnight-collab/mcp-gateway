# Proposal

## Why

In the [30 December load test](../../../docs/Performance-2026-12-30.html), all 6,000 `get_note` requests returned HTTP 200, yet the Gateway refused 2,160 before forwarding them. The load generator detected the failures, but clients received the same generic message for overload, an open circuit and a timeout, and HTTP status alone hid the 36% failure rate.

## What Changes

- Document where overload occurs. Keep HTTP 503 with `Retry-After` at global admission and for REST target saturation. Preserve native Model Context Protocol (MCP) tool results and resource errors after dispatch.
- Give authorized clients a safe message and a stable Gateway code in tool result metadata for forwarding failures. Preserve the standard `isError` signal, JSON-RPC errors for invalid requests and the single-send rule.
- **BREAKING** only for services already using the proposed Gateway key. Reserve `result._meta["com.example.gateway/errorCode"]` for the Gateway and strip that exact key from upstream tool results. Preserve all other metadata. Check for collisions before rollout.
- Follow each MCP revision's cancellation rules. Let callers leave a shared handshake independently. Detect a failed response stream even after HTTP 200 and stop automatic replay of ambiguous outcomes.
- Expose all nine tool outcomes at zero before traffic. Separate unsuccessful tool calls from Gateway availability failures. Count overload once, show metric coverage during rollout and verify that Prometheus loads opt-in rules. Keep load reports compatible with clients that omit metadata.
- Verify accounting and isolation locally, including multiple slow targets sharing the global limit. Keep the 512 global and 128 per-target defaults per replica.
- Require a separate capacity check before production rollout with three Gateway replicas at two CPU cores and 2 GiB each, then two. Measure the busiest replica and downstream limits under realistic traffic. Implementation and archival can finish without a production-sized environment.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `gateway-forwarding` defines safe error metadata, compatibility, cancellation and the boundary between parameter errors and forwarding failures.
- `upstream-resilience` specifies rejection at each admission stage and how incomplete streams affect the circuit breaker.
- `request-observability` defines zero initialization, tool and availability ratios, rollout coverage, alert verification and load reporting.

## Impact

The implementation touches `internal/gateway`, `internal/telemetry`, `cmd/loadtest`, tests, Helm monitoring resources, the Minikube dashboard, and client and operator guides for Minikube, Trial and production. No new runtime dependency, business method, permission, rate limiter, queue, automatic MCP retry or production deployment is proposed. Clients that ignore the new metadata continue to use `isError`.
