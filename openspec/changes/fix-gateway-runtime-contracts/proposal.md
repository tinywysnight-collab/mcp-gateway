# Proposal

## Why

Review of `956be6c` reproduced five failures across the Gateway, upstream services and the MCP client library. With a one-minute discovery interval, switching to a healthy address left REST unavailable and the tool list empty for 59.74 seconds in a local test. The other failures depend on interrupted discovery, a positive resource cache lifetime, a continuation request or a long-running operation. These tests establish the failure conditions. Production incidence is unknown.

## What Changes

- #3 Keep resource contents out of shared Model Context Protocol (MCP) sessions. Preserve the cache hint for the requesting client.
- #4 Keep the last validated catalog within its original time limit when an OpenAPI or MCP transfer is interrupted. Reject complete invalid documents and access denials immediately.
- #5 Relay client-driven input requests in the 2026-07-28 protocol. Keep each round authorized and prevent implicit replay for older clients.
- #6 Refresh discovery when a validated reload adds a route or changes a service. Keep existing APIs available during an additive rollout and clear discovery metrics for removed services.
- #7 Let the Go service listener return slow responses within the Gateway's supported deadline range.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `gateway-forwarding` covers per-request resource reads, client continuations and compatible service write deadlines.
- `operation-discovery` covers transport failure classification, service changes and retired metrics.

## Impact

The changes affect `internal/gateway`, `internal/routes`, `internal/catalog`, the standalone `pkg/gwauth` listener and their tests. They preserve the existing configuration, grant model, REST operations, tool registrations and dependencies. They add no server-initiated requests, rate limits or persistent state. Demo source and deployment settings remain unchanged.
