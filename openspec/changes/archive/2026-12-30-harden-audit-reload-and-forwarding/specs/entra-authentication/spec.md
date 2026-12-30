# Spec Delta

## ADDED Requirements

### Requirement: Verify cached Entra keys without blocking on network refreshes
Verifying a token signed by a cached Entra key ID SHALL NOT wait on in-flight periodic or unknown-`kid` metadata and JWKS refreshes. Unknown-`kid` refreshes SHALL be rate-limited, coalesced across concurrent misses under a detached bounded timeout immune to caller cancellation, and recorded as structured `log_type: "event"` logs.

#### Scenario: Keep cached key verification fast during a slow refresh
- **WHEN** a scheduled refresh or rate-limited unknown-`kid` refresh encounters a slow Entra discovery or JWKS endpoint, or the request that triggered an unknown-`kid` refresh disconnects mid-fetch
- **THEN** concurrent requests presenting tokens signed by an already cached `kid` verify without waiting for the network refresh
- **AND** the detached coalesced refresh still completes within its own timeout and emits its structured `event` log record

## MODIFIED Requirements

### Requirement: Broker OAuth 2.1 authorization for MCP clients
When `entra.oauth` is configured in Entra mode, the Gateway SHALL expose OAuth 2.1 protected-resource metadata, authorization-server metadata and stateless authorization-code endpoints with PKCE S256 backed by Microsoft Entra ID, while continuing to accept direct Entra v2.0 bearer tokens. Browser consent and state `__Host-` cookies SHALL be scoped per flow and cleared after use. Broker tokens SHALL remain bound to the approved client and exact `/mcp/{group}` resource URL.

#### Scenario: Challenge and discover per-group OAuth metadata
- **WHEN** an unauthenticated MCP client calls `/mcp/all` or `/mcp/orders` with OAuth brokering enabled
- **THEN** the Gateway returns HTTP 401 with `WWW-Authenticate` referencing `/.well-known/oauth-protected-resource/mcp/{group}` and the required API scope
- **AND** the protected-resource metadata points to the configured `issuerURL` authorization-server metadata without exposing dynamic registration when `preauthorizedClients` is active

#### Scenario: Authorize preauthorized or dynamically registered clients
- **WHEN** a preauthorized client initiates `GET /oauth/authorize` with a matching HTTPS or loopback callback, PKCE S256 challenge, `state` and configured `/mcp/{group}` resource
- **THEN** the Gateway redirects (`302`) directly to Microsoft Entra with a per-flow sealed state cookie, while `/oauth/register` returns HTTP 404 and `POST /oauth/authorize` returns HTTP 405
- **AND** when `preauthorizedClients` is omitted, dynamically registered clients obtain browser consent first using a per-flow consent cookie and cancelling consent redirects (`303`) to the validated callback with `error=access_denied` and original `state`

#### Scenario: Complete two concurrent browser OAuth flows independently
- **WHEN** a user initiates two OAuth login flows concurrently in the same browser (for example `/mcp/notes` and `/mcp/projects`, in either preauthorized or interactive-consent mode) before completing the first callback
- **THEN** each flow reads and clears its own flow-scoped `__Host-` consent and state cookies and both callbacks complete without overwriting or invalidating the other flow

#### Scenario: Enforce PKCE, single-group binding and rotating state keys across replicas
- **WHEN** a client exchanges or refreshes a broker grant across Gateway replicas, including during a two-key `state-key` rotation
- **THEN** the Gateway verifies PKCE S256 and client/resource binding before redeeming the upstream Entra grant, returns HTTP 502 on upstream exchange failures and issues a broker token restricted to that exact `/mcp/{group}` path
- **AND** presenting an `orders` or `all` broker token to `/mcp/support` or a REST endpoint fails with HTTP 401, while opt-in `allowedBrowserOrigins` permits CORS preflight only on OAuth metadata, registration, token and `/mcp/*` endpoints without sharing cookies
