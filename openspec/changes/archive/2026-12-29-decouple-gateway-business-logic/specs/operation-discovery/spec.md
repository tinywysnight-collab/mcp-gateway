# Spec Delta

## ADDED Requirements

### Requirement: Require explicit permission metadata on protected MCP resources
Every MCP resource published by a non-anonymous service SHALL declare a specific, non-empty, non-reserved permission in `_meta["com.example/permission"]` matching its registered handler. Discovery SHALL reject non-anonymous service catalogs containing a resource with missing, blank, wildcard, or reserved permission metadata, and independent metadata tests SHALL compare registered and published resource permissions bidirectionally.

#### Scenario: Reject a non-anonymous resource missing permission metadata
- **WHEN** a non-anonymous service publishes an MCP resource without `_meta["com.example/permission"]` or with a reserved permission such as `catalog.read`
- **THEN** Gateway discovery rejects that service catalog as a non-transient metadata failure and does not expose the resource
- **AND** an anonymous service configured with `anonymous: true` may continue serving anonymous UI shell resources in `auth: none` groups

#### Scenario: Verify registered and published MCP resources bidirectionally
- **WHEN** an independent local metadata test checks a service with registered MCP resources
- **THEN** a missing, extra, blank, or mismatched resource permission fails the test and identifies the resource URI

## MODIFIED Requirements

### Requirement: Read the service catalog
The Gateway SHALL read OpenAPI, MCP `tools/list`, upstream `instructions`, and advertised MCP `resources/list` over mutual TLS at startup and periodic refresh into its in-memory catalog, requiring no CI job, registration endpoint, or database. On a transient periodic refresh failure for an unchanged endpoint, it SHALL retain the last valid catalog up to a bounded stale TTL (default ten minutes) with a warning event, and SHALL evict it on stale expiry, endpoint change, or non-transient failure.

#### Scenario: Discover a new tool
- **WHEN** an upstream adds an operation on the second page with no matching Gateway route
- **THEN** discovery reads the definition without executing the tool, changing routes, granting access or publishing it to clients

#### Scenario: Retain catalog across a brief transient refresh blip
- **WHEN** a previously discovered service fails one periodic refresh with a transient network error, timeout, or HTTP 503 while still within the configured stale TTL and with unchanged endpoint configuration
- **THEN** the Gateway retains the last valid catalog for that service, emits a structured warning event indicating retained stale catalog state, and continues serving authorized requests while enforcing live route and permission checks
- **AND** a subsequent successful refresh updates the catalog and resets its freshness timestamp

#### Scenario: Isolate a failed refresh
- **WHEN** the Orders refresh fails past the configured stale TTL, or fails with a non-transient rejection such as HTTP 403 or invalid permission metadata
- **THEN** the Gateway marks the Orders catalog unavailable, evicts its entries, and records the failure
- **AND** it omits Orders tools and rejects their direct use while Support tools remain available
- **AND** a successful later refresh restores only tools that pass the current checks

#### Scenario: Discover MCP resources and server instructions
- **WHEN** the Gateway refreshes an upstream MCP Apps service over mTLS that advertises `resources` capability, one `ui://` resource and server `instructions`
- **THEN** discovery captures the instructions and all resource definitions in the in-memory service catalog without executing any tool or reading resource contents
- **AND** services that do not advertise `resources` capability continue to succeed with zero `resources/list` requests
