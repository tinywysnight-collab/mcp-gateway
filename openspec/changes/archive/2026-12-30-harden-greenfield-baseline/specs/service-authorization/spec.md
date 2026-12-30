# Spec Delta

## ADDED Requirements

### Requirement: Block bypassed MCP registrations and fail fast on invalid bindings
Receiving MCP registries SHALL install their authorization middleware idempotently when constructing an HTTP handler and SHALL verify registration membership, mTLS caller grants, and internal tokens before dispatching `tools/call` or `resources/read`, rejecting unregistered or overwritten callbacks without running them. REST and MCP registration functions SHALL fail immediately at startup on non-canonical paths, duplicate identifiers, invalid retry rules, or reserved permissions.

#### Scenario: Reject bypassed or overwritten MCP tool and resource callbacks
- **WHEN** a tool or resource is added directly to an MCP server outside the authorization registry—or overwrites a registered name—or the caller omits manual middleware attachment before building the HTTP handler
- **THEN** discovery without `catalog.read` is denied and any `tools/call` or `resources/read` to an unregistered or overwritten callback is rejected with a JSON-RPC error before executing the handler or returning its output

#### Scenario: Fail at startup on invalid route, tool, or resource declarations
- **WHEN** startup code registers a non-canonical REST path such as `/orders/`, an empty or wildcard or reserved permission, a duplicate operation ID or tool name or resource URI, retries on a non-GET operation, or a REST `resourceParam` absent from the path template
- **THEN** registration fails immediately at startup naming the offending operation rather than silently omitting the route or publishing defective metadata

### Requirement: Enforce strict JWKS validation and outer broker token expiry bounds
Receiving services loading internal verification keys from a JWKS SHALL require every key entry to be a valid public signing key with matching pinned algorithm, non-empty unique `kid`, and exact `kid` header matching. When the Gateway authenticates an OAuth Broker access token, any issued internal JWT SHALL expire no later than the earlier of the outer broker token expiration and the inner Entra token expiration.

#### Scenario: Reject malformed or key-ID-mismatched JWKS sets at receivers
- **WHEN** a receiving service reloads a JWKS containing an encryption-use key, a mismatched `alg` declaration, a missing or duplicate `kid`, or receives a token omitting `kid` against a `kid`-pinned key
- **THEN** the invalid JWKS reload is rejected while keeping the last valid key snapshot, and a `kid`-less token does not match a `kid`-pinned key

#### Scenario: Cap internal token expiry by the outer OAuth Broker token
- **WHEN** an OAuth Broker access token has five seconds remaining while its wrapped Entra access token has ten minutes remaining
- **THEN** the Gateway caps the authenticated user expiration at five seconds so the forwarded internal JWT expires no later than the outer broker token

## MODIFIED Requirements

### Requirement: Enforce canonical paths and safe resource identifiers at receivers
Receiving REST services SHALL reject non-canonical request paths without issuing unauthenticated redirects before caller and token checks. Receiving REST and MCP services SHALL verify the internal user token before parsing request resource parameters and SHALL validate every REST path placeholder and configured MCP `resourceParam` against generic safety rules—non-empty after trimming whitespace, containing no `/` or `\`, and containing no control characters—before executing any business handler.

#### Scenario: Reject non-canonical REST paths without unauthenticated redirects
- **WHEN** an mTLS caller sends a non-canonical REST path such as `//profile` or `/workspaces/a/../b/reports/RPT-101` directly to a receiving REST service
- **THEN** the service rejects the request with `application/problem+json` and `X-Trace-Id` without returning an HTTP 301 redirect or invoking any business handler

#### Scenario: Reject unsafe resource identifiers on direct service calls
- **WHEN** an authorized mTLS caller invokes a receiving REST route or MCP tool directly with a `resourceParam` value that is whitespace-only or contains `/`, `\`, or control characters
- **THEN** the service rejects the request before running the business handler and excludes the unsafe value from spans and metrics

#### Scenario: Reject secondary REST placeholders and unauthenticated resource parsing
- **WHEN** an mTLS caller invokes a receiving REST route (including secondary placeholders such as `{workspaceID}`) or MCP tool with an invalid token versus a valid token and an unsafe secondary placeholder
- **THEN** an invalid token fails authentication before parameter extraction, and an unsafe secondary placeholder is rejected before running the business handler while excluding the unsafe value from logs, spans, and metrics
