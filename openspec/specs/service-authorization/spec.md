# service-authorization Specification

## Purpose

Prove who called a service and which user, operation and records that caller may act on.

## Requirements

### Requirement: Verify the immediate caller
Services SHALL use distinct certificates and mutual TLS (mTLS). Each peer SHALL check the chain, validity, TLS usage and expected DNS identity. A receiving service SHALL require an explicit grant for the verified caller and action on every request. Direct service calls SHALL require neither a Gateway round trip nor Kubernetes API authentication.

#### Scenario: Verify the service name
- **WHEN** the Gateway connects to a service using its Kubernetes DNS name
- **THEN** the certificate must include that exact name in its Subject Alternative Name alongside the company DNS name
- **AND** a certificate for another service or a caller name in a header cannot establish the required identity

#### Scenario: Limit catalog access
- **WHEN** a caller has only `catalog.read`
- **THEN** it can read OpenAPI and complete the MCP exchanges needed to list tools
- **AND** business REST requests and `tools/call` are denied before any business handler runs

### Requirement: Issue a scoped user token
After approval the Gateway SHALL issue a short-lived (at most 60s) separately signed internal JWT (`ES256`, `EdDSA`, or `RS256`) carrying verified `tid`, `sub`, optional `preferred_username`, target `aud`, and the user's sorted, deduplicated granted `permissions` array. The token SHALL expire no later than the client token and SHALL omit client credentials, roles, groups, and reserved system permissions.

#### Scenario: Preserve the verified user in either mode
- **WHEN** the Gateway approves a REST request or tool call
- **THEN** it sets internal `tid` and `sub` to `local` and the stable account ID in local mode, or to the verified Entra `tid` and `oid` in Entra mode
- **AND** it sets internal `preferred_username` to the verified local account username or Entra `preferred_username` when non-empty, omitting the claim when empty
- **AND** it populates `permissions` with the user's sorted granted business permissions, excluding client bearer tokens, role lists, group lists, and reserved system permissions

#### Scenario: Shared name still targets Orders
- **WHEN** Alex requests `get_order` for 42 through support
- **THEN** Orders receives the Gateway identity over mTLS and an internal token for `local/u-17` with `preferred_username` equal to `alex`, audience `order-fulfillment-api`, and `permissions` containing `order.read`
- **AND** the service receives neither the original bearer token nor the local password

#### Scenario: Choose an audience from trusted configuration
- **WHEN** the target is Support
- **THEN** the audience is `support-api` regardless of any client-supplied audience
- **AND** a route without a trusted target-to-audience mapping cannot receive a token or a forwarded call

#### Scenario: Sign internal tokens with fast asymmetric keys
- **WHEN** the Gateway is configured with an ECDSA P-256 (`ES256`) or Ed25519 (`EdDSA`) internal signing key, or an existing RSA (`RS256`) key of at least 2048 bits
- **THEN** it signs internal JWTs with the algorithm matching that key type and rejects unsupported, weak, or TLS-shared keys at startup

### Requirement: Enforce record ownership
Each service SHALL check ownership with the verified tenant and stable subject. It SHALL apply the same data rules to REST and MCP. List operations SHALL filter by owner before paging. Services MAY inspect the verified `preferred_username` claim from the internal token for display or service-owned business queries, but equal usernames across different tenant/subject principals SHALL NOT imply shared ownership.

#### Scenario: E06 Read one order
- **WHEN** Alex requests orders 42 and 77 through each protocol with valid tokens
- **THEN** only order 42 returns data
- **AND** order 77 gives HTTP 403 with `ACCESS_DENIED` over REST or an MCP tool execution error without protected details
- **AND** a REST lookup for a nonexistent order returns HTTP 404 with `ORDER_NOT_FOUND`

#### Scenario: Equal display names do not share records
- **WHEN** a local user and an Entra user have the same `preferred_username` and permission but a record belongs only to the local account
- **THEN** the service excludes it from the Entra user's list and denies their detail lookup over both protocols

#### Scenario: List only owned records
- **WHEN** Alex lists orders and Sam lists tickets
- **THEN** the sample results contain only 42 for Alex and only T9 for Sam, even if a supplied username claims a different identity

### Requirement: Reserve the catalog grant at registration and discovery
The service and Gateway SHALL reject `catalog.read` as a business permission in handler registrations and published metadata. The only REST use of that grant SHALL be the GET document reader with operation ID `read_openapi`. No callable MCP tool may use this grant.

#### Scenario: Reject a business binding
- **WHEN** a REST business method, a non-GET document method or a callable tool declares `catalog.read`
- **THEN** registration fails and independent validation or discovery of that declaration fails with the operation identified

#### Scenario: Allow legitimate discovery
- **WHEN** a verified caller with only the catalog grant reads the API document and lists all tool pages
- **THEN** the protocol exchanges succeed and a subsequent business call is denied before its handler runs

### Requirement: Verify the internal permissions token at the receiver
Each receiver SHALL verify the internal key, pinned asymmetric algorithm (`ES256`, `EdDSA`, or `RS256`), signature, issuer, sole audience, expiration, issue time, tenant, and subject using standard JOSE verification without requiring a Gateway SDK. It SHALL require the operation's declared permission to appear in the `permissions` array, expose verified `tid`, `sub`, and optional `preferred_username`, and SHALL NOT fall back to a job identity.

#### Scenario: E03 Reject a client token sent directly to a service
- **WHEN** an authorized mTLS caller presents a local or Entra client access token, an expired token, a token for another audience, a token lacking `permissions`, or no user token for a business request
- **THEN** the receiver denies access without executing the operation or switching to a job endpoint

#### Scenario: E03 Check each call on a reused connection
- **WHEN** a valid MCP call is followed on the same connection by a call presenting a token without the required permission or a client token
- **THEN** the service verifies the second call's own bearer token and rejects the unauthorized call before the business handler while recording the second trace ID
- **AND** the same rejection over REST returns HTTP 403 with `application/problem+json` and matching `X-Trace-Id` and `traceId`

#### Scenario: Support uniform multi-hop permission checks across downstream services
- **WHEN** Service A verifies an internal JWT whose `permissions` array contains `["order.read", "inventory.read"]` and forwards that same short-lived token to Service B over Service A's authorized mTLS certificate within the shared audience domain
- **THEN** Service B verifies the same JWT against its own required permission `inventory.read` and denies calls requiring any ungranted permission such as `order.write`

#### Scenario: Extract verified login username directly from the internal token
- **WHEN** a downstream REST or MCP service verifies a valid internal token carrying `preferred_username`
- **THEN** the service handler receives the verified `preferred_username` alongside `tid` and `sub` from the parsed JWT
- **AND** a client-supplied `X-User` or similar unverified header cannot alter the identity seen by the service

#### Scenario: Verify ES256, EdDSA, and RS256 internal keys without algorithm confusion
- **WHEN** a service verifies internal tokens against a PEM or JWKS key set containing `ES256`, `EdDSA`, or `RS256` keys (including mixed-algorithm JWKS during key rotation)
- **THEN** each key verifies only tokens signed with its exact pinned asymmetric algorithm and rejects symmetric (`HS*`), `none`, or mismatched-algorithm headers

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

### Requirement: Support multi-key PEM bundles during internal signer rotation
When a receiving service loads internal JWT verification keys from a PEM file, it SHALL parse every `PUBLIC KEY` block in the file, reject unexpected PEM block types or trailing non-PEM bytes, and ignore any single-key default `kid` when multiple PEM keys are present so tokens signed with a rotated `kid` verify without restarting receiver pods.

#### Scenario: Rotate internal signing key and kid with a multi-block PEM file
- **WHEN** an operator publishes both old and new `PUBLIC KEY` blocks in the mounted PEM file and rotates the Gateway internal signing key to a new `kid`
- **THEN** the receiving service hot-reloads both keys and verifies tokens signed by either key without requiring a pod restart
- **AND** a PEM file containing a `CERTIFICATE` or `PRIVATE KEY` block or trailing garbage is rejected while keeping the previous valid keys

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
