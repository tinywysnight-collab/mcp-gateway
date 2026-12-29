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
After approval the Gateway SHALL replace the client token with a separately signed internal JSON Web Token (JWT). It SHALL bind the verified tenant and subject to the target audience, granted action, canonical operation and single-record ID when applicable. The token SHALL expire no later than the client token.

#### Scenario: Preserve the verified user in either mode
- **WHEN** the Gateway approves a REST request or tool call
- **THEN** it sets internal `tid` and `sub` to `local` and the stable account ID in local mode, or to the verified Entra `tid` and `oid` in Entra mode
- **AND** the receiver gets the same user key used for the access log and ownership checks, with no client bearer token or group list

#### Scenario: Shared name still targets Orders
- **WHEN** Alex requests `get_order` for 42 through support
- **THEN** Orders receives the Gateway identity over mTLS and an internal token for `local/u-17`, audience `order-fulfillment-api`, action `order.read`, operation `get_order` and resource `42`
- **AND** the service receives neither the original bearer token nor the local password

#### Scenario: Choose an audience from trusted configuration
- **WHEN** the target is Support
- **THEN** the audience is `support-api` regardless of any client-supplied audience
- **AND** a route without a trusted target-to-audience mapping cannot receive a token or a forwarded call

### Requirement: Check the internal token at the receiver
Each receiver SHALL verify the configured internal key and algorithm, signature, issuer, audience, expiration, issue time, tenant and subject. It SHALL match action, operation and applicable resource ID against the actual request before accessing protected data. No user request SHALL fall back to a job identity.

#### Scenario: E03 Reject a client token sent directly to a service
- **WHEN** an authorized mTLS caller presents a local or Entra client access token, an expired token, a token for another audience or no user token for a business request
- **THEN** the receiver denies access without executing the operation or switching to a job endpoint

#### Scenario: E03 Check each call on a reused connection
- **WHEN** a valid MCP call for order 42 is followed on the same connection by a call for 77 with a token for 42
- **THEN** the service checks the second call's own token, tool name and arguments, rejects the mismatch before the business handler and records the second trace ID
- **AND** the same mismatch over REST returns HTTP 403 with `application/problem+json` and matching `X-Trace-Id` and `traceId`

#### Scenario: Restrict use to one operation and record
- **WHEN** a caller presents a valid token for `get_order` on 42 to read 77 or run `list_orders`
- **THEN** the service denies both even though all three requests require `order.read`

### Requirement: Enforce record ownership
Each service SHALL check ownership with the verified tenant and stable subject. It SHALL apply the same data rules to REST and MCP. List operations SHALL filter by owner before paging.

#### Scenario: E06 Read one order
- **WHEN** Alex requests orders 42 and 77 through each protocol with valid per-request tokens
- **THEN** only order 42 returns data
- **AND** order 77 gives HTTP 403 with `ACCESS_DENIED` over REST or an MCP tool execution error without protected details
- **AND** a REST lookup for a nonexistent order returns HTTP 404 with `ORDER_NOT_FOUND`

#### Scenario: Equal display names do not share records
- **WHEN** a local user and an Entra user have the same display name and permission but a record belongs only to the local account
- **THEN** the service excludes it from the Entra user's list and denies their detail lookup over both protocols

#### Scenario: List only owned records
- **WHEN** Alex lists orders and Sam lists tickets
- **THEN** the sample results contain only 42 for Alex and only T9 for Sam, even if a supplied username claims a different identity
