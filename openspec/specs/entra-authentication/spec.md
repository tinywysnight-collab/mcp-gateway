# entra-authentication Specification

## Purpose

Let people use a Microsoft Entra ID access token for both REST requests and Model Context Protocol (MCP) tools. Give them only the local roles mapped to their verified Active Directory (AD) groups.

## Requirements

### Requirement: Verify the user access token
In Entra mode the Gateway SHALL verify a delegated v2.0 user access token on every protected request before trusting any claim. It SHALL check the allowed algorithm (`RS256`), signature, version (`2.0`), tenant v2.0 issuer (`iss`), configured tenant (`tid`), sole Gateway audience (`aud`), issue time (`iat`), validity window and expiry (`exp`). It SHALL require a user object ID (`oid`) and the configured delegated scope in `scp`.

#### Scenario: E13 Accept a Gateway user token
- **WHEN** the user presents a valid v2.0 access token for this Gateway from the configured tenant with the required scope
- **THEN** the Gateway identifies the user by `tid` and `oid` and checks their mapped roles for the requested operation
- **AND** it needs no local password, matching username or local account

#### Scenario: E14 Reject a mismatched token version
- **WHEN** the version is missing or is not `2.0`, or the issuer does not match `https://login.microsoftonline.com/<tenant>/v2.0`
- **THEN** the Gateway rejects the request with HTTP 401 without trying another verifier or forwarding the request

#### Scenario: E14 Reject the wrong credential
- **WHEN** a request has no token, a local or internal token, an ID token, an app-only token, a token for another API or tenant, or a token missing `iat`, `exp` or `oid`, or one with an invalid signature, issuer or time window
- **THEN** the Gateway returns HTTP 401 with a Bearer challenge, issues no internal token and sends no business request
- **AND** it does not try local authentication or trust a key URL from the request

#### Scenario: E14 Bound clock skew
- **WHEN** the Gateway checks a token's time window
- **THEN** it rejects `iat` or `nbf` more than 30 seconds in the future and rejects a token at or after `exp`
- **AND** an otherwise valid token with `nbf` five seconds ahead is within the allowed clock skew

#### Scenario: Insufficient delegated scope
- **WHEN** a valid delegated token lists other scopes but lacks the exact Gateway scope
- **THEN** the Gateway returns HTTP 403 before listing tools or forwarding any request

### Requirement: Map verified groups to local roles
The Gateway SHALL match the verified tenant and exact values of `groups` against `entraGroupRoles` in the current `permissions.yaml`. It SHALL combine the mapped local roles and apply the current role grants, routes and tool group checks. Token `roles`, usernames, unverified group names and caller headers SHALL NOT grant roles.

#### Scenario: E13 Use a mapped group on both protocols
- **GIVEN** `CORP\OrderReaders` maps to `OrderReader` and `CORP\SupportReaders` to `SupportReader` for the configured tenant
- **WHEN** a user with both groups and one unrelated group lists tools in support, calls `get_order` there and requests the same order over REST
- **THEN** the list contains all three configured support tools and both reads go to Orders with the same verified owner identity
- **AND** each approved read gets a scoped internal token and Orders receives no Entra token
- **AND** the Gateway makes no AD lookup

#### Scenario: E15 Empty or unmatched groups
- **WHEN** a valid user token has an empty `groups` array or only groups with no mapping in this tenant
- **THEN** the Gateway uses no local roles and makes no AD lookup, even if `roles` names a local role
- **AND** a known tool group lists no tools, a direct tool call returns the unknown-tool error and protected REST operations return HTTP 403
- **AND** the Gateway sends no downstream business request

#### Scenario: E15 Missing or incomplete group information
- **WHEN** a valid user token omits `groups`, has an invalid group list or signals too many groups with `hasgroups` or `_claim_names.groups`
- **THEN** Phase 1 grants no roles and records a safe reason without logging the token or group values
- **AND** the same list and call denials apply, with no internal token or business request
- **AND** the Gateway never tries local sign-in or follows a directory URL in a token

#### Scenario: E16 Revoke a mapping for an existing token
- **WHEN** a replica loads a policy removing the user's last mapping for `order.read` and the user reuses the same token and connection
- **THEN** the next list omits the order tools, an old tool name fails and the REST read is denied before forwarding
- **AND** a change only in Entra group membership takes effect when a token carrying the new membership is presented

### Requirement: Trust only the configured issuer's signing keys
The Gateway SHALL select a key by key ID (`kid`) only from the configured tenant's trusted signing keys. It SHALL refresh those keys without a restart and reject tokens it cannot verify. If a refresh fails, it SHALL keep the last successfully fetched key set until that set reaches a configured maximum age (default 24 hours). Each failed refresh SHALL produce an event and a metric. A key SHALL be dropped as soon as a successful refresh no longer lists it.

#### Scenario: Select a trusted signing key
- **WHEN** the configured tenant's OpenID Connect metadata gives a signing key URL with a fixed query and the key set includes other key types
- **THEN** the Gateway checks the issuer and uses only a matching signing key for the allowed algorithm from that trusted source
- **AND** neither the key URL nor its query can come from the request

#### Scenario: Rotate an Entra signing key
- **WHEN** a trusted refresh publishes a new signing key
- **THEN** a valid user token signed with that key passes authentication
- **AND** a token with an unresolved key ID is rejected with HTTP 401 and no business request

#### Scenario: Survive an Entra metadata outage
- **WHEN** Entra metadata is unreachable for two hours after a successful key refresh
- **THEN** tokens signed with keys from the last successful set still pass authentication
- **AND** the Gateway emits a `reload_rejected` event for each failed refresh and exposes the age of its current key set as a metric

#### Scenario: Stop trusting keys past the maximum age
- **WHEN** no refresh has succeeded within the configured maximum key age
- **THEN** the Gateway rejects every Entra token with HTTP 401 until a refresh succeeds

#### Scenario: Drop a retired key immediately
- **WHEN** a successful refresh no longer lists a key ID that the previous set contained
- **THEN** a token signed with the retired key is rejected with HTTP 401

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

### Requirement: Exempt anonymous MCP groups from OAuth brokering
When `entra.oauth` is enabled and an MCP tool group is explicitly configured with `auth: none`, the Gateway SHALL serve `/mcp/{group}` without returning HTTP 401 or a `WWW-Authenticate` OAuth challenge and SHALL return HTTP 404 on `/.well-known/oauth-protected-resource/mcp/{group}`.

#### Scenario: Exempt an anonymous MCP group from OAuth discovery and challenges
- **WHEN** an unauthenticated MCP client probes `/.well-known/oauth-protected-resource/mcp/a2ui` or calls `/mcp/a2ui` while `entra.oauth` is enabled and `a2ui` is configured with `auth: none`
- **THEN** the Gateway returns HTTP 404 for the protected-resource metadata path and serves `/mcp/a2ui` directly with no `WWW-Authenticate` challenge
- **AND** `/mcp/orders` and `/.well-known/oauth-protected-resource/mcp/orders` continue to require OAuth authentication

### Requirement: Verify cached Entra keys without blocking on network refreshes
Verifying a token signed by a cached Entra key ID SHALL NOT wait on in-flight periodic or unknown-`kid` metadata and JWKS refreshes. Unknown-`kid` refreshes SHALL be rate-limited, coalesced across concurrent misses under a detached bounded timeout immune to caller cancellation, and recorded as structured `log_type: "event"` logs.

#### Scenario: Keep cached key verification fast during a slow refresh
- **WHEN** a scheduled refresh or rate-limited unknown-`kid` refresh encounters a slow Entra discovery or JWKS endpoint, or the request that triggered an unknown-`kid` refresh disconnects mid-fetch
- **THEN** concurrent requests presenting tokens signed by an already cached `kid` verify without waiting for the network refresh
- **AND** the detached coalesced refresh still completes within its own timeout and emits its structured `event` log record
