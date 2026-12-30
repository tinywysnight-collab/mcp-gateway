# Spec Delta

## MODIFIED Requirements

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

## ADDED Requirements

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

## REMOVED Requirements

### Requirement: Check the internal token at the receiver
**Reason**: Pinning internal JWTs to a single `action`, `operation`, and `resourceId` broke multi-hop forwarding (`Service A -> Service B`) when downstream hops required different permissions or operations within the same audience domain.
**Migration**: Replace single-operation claim checks with `Verify the internal permissions token at the receiver`: verify the short-lived internal JWT's signature, pinned algorithm, `iss`, sole `aud`, `iat`, `exp`, `tid`, `sub`, optional `preferred_username`, and that the service's required permission is present in `permissions`, paired with mTLS caller verification and `(tid, sub)` ownership checks.
