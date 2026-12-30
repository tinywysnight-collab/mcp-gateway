# Proposal

## Why

Review of revision `36b2c94` reproduced mismatches between configured access rules, issued tokens, forwarded requests and audit records. Listing 256 tools took 256 local requests and about 782 MB of cumulative allocations, independent metadata reads delayed each other during startup and refresh, and every forwarded MCP call repeated an upstream handshake under a five-second HTTP client timeout that cut off the fifteen-second operation budget.

## What Changes

- Stop local sign-in with a safe HTTP 503 when the signing key is no longer trusted or the verifier is stale. Keep revocations in force.
- Reserve `catalog.read` for discovery. Bind protected MCP-only record calls to the canonical resource. Reject malformed IDs on paired REST routes before forwarding.
- Reject invalid route and grant replacements. Require the exact retry fields and disable retries on defective REST declarations.
- Include the configured target service and known group in access records, including early denials where applicable.
- Batch visible tools into bounded pages. Reduce repeated registration and filtering work while preserving per-request checks. Reuse stateless upstream MCP sessions with per-call token and trace isolation and honor the full fifteen-second operation deadline. Fetch independent service catalogs with limited concurrency and preserve shared connection pools across ordinary refreshes.
- Complete the optional Minikube A2UI deployment when applying the edge configuration.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `local-authentication` covers safe token issuance after key rotation.
- `service-authorization` reserves the catalog permission when handlers are registered and metadata is read.
- `tool-access` covers canonical IDs and efficient pagination of authorized tools.
- `gateway-forwarding` covers stateless upstream MCP session reuse and full operation deadlines on forwarded MCP calls.
- `configuration-reload` covers route and policy validation and the Minikube edge resource set.
- `operation-discovery` covers exact retry declarations and bounded discovery.
- `request-observability` records safe target and group identifiers.

## Impact

The Gateway, shared Go SDK, login OpenAPI document, demo fixtures, deployment script and local checks are affected. Clients must follow opaque cursors and handle HTTP 400 for invalid record IDs and HTTP 503 during signing outages. Existing valid single-protocol routes, catalog readers and revocations remain supported. No new grant, identity provider, rate limiter, live deployment or EKS secret provisioning is included.
