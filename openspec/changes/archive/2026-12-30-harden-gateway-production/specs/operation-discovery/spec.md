# Spec Delta

## ADDED Requirements

### Requirement: Keep cached views across unchanged refreshes
The Gateway SHALL change its catalog generation only when a refresh changes a service's operations, resources, instructions, endpoint or availability. A refresh that reads identical metadata SHALL keep cached filtered MCP views valid.

#### Scenario: Refresh without changes
- **WHEN** a periodic refresh reads the same metadata from every target
- **THEN** the catalog generation stays the same, and the next `tools/list` reuses the cached view

#### Scenario: Refresh with a changed tool
- **WHEN** an upstream changes a tool description and the next refresh reads it
- **THEN** the catalog generation changes, and the next `tools/list` returns the new description

### Requirement: Report stateful upstream MCP sessions
When discovery or forwarding finds that an upstream MCP endpoint assigns a session ID, the Gateway SHALL emit a warning event and expose a metric for that target. It SHALL keep isolating each forwarded call in its own session and never share a stateful upstream session between callers.

#### Scenario: Discover a stateful upstream
- **WHEN** discovery connects to an MCP target that returns `Mcp-Session-Id`
- **THEN** the Gateway emits one `mcp_upstream_stateful` warning naming the target and still serves its approved tools

## MODIFIED Requirements

### Requirement: Publish effective metadata
Every REST operation SHALL expose an operation ID, `x-permission` and `x-retry`. Every MCP tool SHALL expose `_meta["com.example/permission"]` and `_meta["com.example/retry"]` using the agreed company prefix. Each permission SHALL be specific and nonempty. Retry metadata SHALL specify boolean `allowed` and integer `maxRetries`, defaulting to `false` and `0` for every operation unless a strictly idempotent REST GET opts in (`allowed: true`, `maxRetries` 1 to 3).

#### Scenario: Compare two ways to read an order
- **WHEN** a reviewer reads metadata for an explicitly opted-in idempotent `GET` route, a default `GET` route without opt-in, and an MCP tool
- **THEN** the opted-in GET advertises `allowed: true` with its declared `maxRetries` (1 to 3)
- **AND** both the default GET and the MCP tool advertise `allowed: false` and `maxRetries: 0`

#### Scenario: Verify the built-in login contract
- **WHEN** the login operation is inspected
- **THEN** it declares `operationId: login`, `security: []`, permission `auth.login` and retry values false and 0

### Requirement: Read the service catalog
The Gateway SHALL read OpenAPI, MCP `tools/list`, upstream `instructions`, and advertised MCP `resources/list` over mutual TLS at startup and periodic refresh into its in-memory catalog, with no CI job, registration endpoint or database. Invalid metadata SHALL quarantine only the affected entry. A transient failure SHALL retain the last valid catalog up to a stale TTL (default ten minutes) with a warning; expiry, an endpoint change or a whole-service non-transient failure SHALL evict it.

#### Scenario: Discover a new tool
- **WHEN** an upstream adds an operation on the second page with no matching Gateway route
- **THEN** discovery reads the definition without executing the tool, changing routes, granting access or publishing it to clients

#### Scenario: Retain catalog across a brief transient refresh blip
- **WHEN** a previously discovered service fails one periodic refresh with a transient network error, timeout, or HTTP 503 while still within the configured stale TTL and with unchanged endpoint configuration
- **THEN** the Gateway retains the last valid catalog for that service, emits a structured warning event indicating retained stale catalog state, and continues serving authorized requests while enforcing live route and permission checks
- **AND** a subsequent successful refresh updates the catalog and resets its freshness timestamp

#### Scenario: Isolate a failed refresh
- **WHEN** a service refresh fails past the configured stale TTL, or fails as a whole service with a non-transient rejection such as HTTP 403, an unreadable OpenAPI document or a failed MCP handshake
- **THEN** the Gateway marks that service catalog unavailable, evicts its entries, and records the failure
- **AND** it omits that service's tools and rejects their direct use while other services remain available
- **AND** a successful later refresh restores only tools that pass the current checks

#### Scenario: Quarantine one invalid operation
- **WHEN** a refresh of `mcp-notes` reads a valid `list_notes` and a `get_note` that has no `_meta["com.example/permission"]`
- **THEN** the Gateway keeps serving `list_notes`, hides `get_note`, rejects direct calls to `get_note`, and emits an `operation_quarantined` warning naming the target and operation
- **AND** a later refresh with valid `get_note` metadata restores it after the normal route and permission checks

#### Scenario: Discover MCP resources and server instructions
- **WHEN** the Gateway refreshes an upstream MCP Apps service over mTLS that advertises `resources` capability, one `ui://` resource and server `instructions`
- **THEN** discovery captures the instructions and all resource definitions in the in-memory service catalog without executing any tool or reading resource contents
- **AND** services that do not advertise `resources` capability continue to succeed with zero `resources/list` requests

### Requirement: Require explicit permission metadata on protected MCP resources
Every MCP resource published by a non-anonymous service SHALL declare a specific, non-empty, non-reserved permission in `_meta["com.example/permission"]` matching its registered handler. Discovery SHALL quarantine any resource of a non-anonymous service whose permission metadata is missing, blank, a wildcard, or reserved. Independent metadata tests SHALL compare registered and published resource permissions in both directions.

#### Scenario: Reject a non-anonymous resource missing permission metadata
- **WHEN** a non-anonymous service publishes an MCP resource without `_meta["com.example/permission"]` or with a reserved permission such as `catalog.read`
- **THEN** Gateway discovery quarantines that resource, does not expose it, and emits an `operation_quarantined` warning, while the service's valid tools and resources stay available
- **AND** an anonymous service configured with `anonymous: true` may continue serving anonymous UI shell resources in `auth: none` groups

#### Scenario: Verify registered and published MCP resources bidirectionally
- **WHEN** an independent local metadata test checks a service with registered MCP resources
- **THEN** a missing, extra, blank, or mismatched resource permission fails the test and identifies the resource URI

### Requirement: Preserve extra tool metadata
During MCP discovery the Gateway SHALL retain non-gateway keys under each tool's `_meta` object (such as `_meta.ui.resourceUri` for MCP Apps) while continuing to enforce the required company permission and retry metadata declarations.

#### Scenario: Discover an MCP Apps tool with UI metadata
- **WHEN** `a2ui` publishes `render_table_view` with `_meta["com.example/permission"] = "a2ui.render"`, `_meta["com.example/retry"] = {"allowed": false, "maxRetries": 0}` and `_meta.ui.resourceUri = "ui://company-a2ui/shell.html"`
- **THEN** discovery validates the permission and retry fields and stores the complete tool definition including `_meta.ui.resourceUri`
- **AND** if `com.example/permission` or `com.example/retry` is missing, discovery quarantines that tool and does not expose it, while other valid tools from `a2ui` stay available
