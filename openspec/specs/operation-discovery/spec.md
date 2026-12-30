# operation-discovery Specification

## Purpose

Discover what each service offers and check its declarations against the operations it actually serves.

## Requirements

### Requirement: Read the service catalog
On startup and refresh the Gateway SHALL skip targets awaiting approval and read OpenAPI, MCP `tools/list`, `instructions` and advertised `resources/list` over mTLS into memory without CI, a registration endpoint or a database. Invalid entries SHALL be quarantined individually in legacy mode and block the affected service in approval mode. On transient failure the Gateway SHALL retain the unchanged source’s last valid catalog with a warning until the stale limit (default ten minutes).

#### Scenario: Discover a new tool
- **WHEN** an upstream in legacy route file mode adds an operation on the second page with no matching Gateway route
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
- **WHEN** a legacy route file deployment refreshes `mcp-notes` and reads a valid `list_notes` and a `get_note` that has no `_meta["com.example/permission"]`
- **THEN** the Gateway keeps serving `list_notes`, hides `get_note`, rejects direct calls to `get_note`, and emits an `operation_quarantined` warning naming the target and operation
- **AND** a later refresh with valid `get_note` metadata restores it after the normal route and permission checks

#### Scenario: Discover MCP resources and server instructions
- **WHEN** the Gateway refreshes an upstream MCP Apps service over mTLS that advertises `resources` capability, one `ui://` resource and server `instructions`
- **THEN** discovery captures the instructions and all resource definitions in the in-memory service catalog without executing any tool or reading resource contents
- **AND** services that do not advertise `resources` capability continue to succeed with zero `resources/list` requests

### Requirement: Publish effective metadata
Every REST operation SHALL expose an operation ID, `x-permission` and `x-retry`. Every MCP tool SHALL expose `_meta["com.example/permission"]` and `_meta["com.example/retry"]` using the agreed company prefix. Each permission SHALL be specific and nonempty. Retry metadata SHALL specify boolean `allowed` and integer `maxRetries`, defaulting to `false` and `0` for every operation unless a strictly idempotent REST GET opts in (`allowed: true`, `maxRetries` 1 to 3).

#### Scenario: Compare two ways to read an order
- **WHEN** a reviewer reads metadata for an explicitly opted-in idempotent `GET` route, a default `GET` route without opt-in, and an MCP tool
- **THEN** the opted-in GET advertises `allowed: true` with its declared `maxRetries` (1 to 3)
- **AND** both the default GET and the MCP tool advertise `allowed: false` and `maxRetries: 0`

#### Scenario: Verify the built-in login contract
- **WHEN** the login operation is inspected
- **THEN** it declares `operationId: login`, `security: []`, permission `auth.login` and retry values false and 0

### Requirement: Match the route to its declaration
A missing or conflicting MCP definition SHALL prevent listing and execution of that tool. A REST permission conflict SHALL block forwarding. Missing or inconsistent REST retry metadata SHALL never enable retries.

#### Scenario: The advertised permission differs
- **WHEN** a configured order operation advertises a different permission on both protocols
- **THEN** the Gateway hides that tool, rejects a direct call and blocks the REST request even for a user with both permissions

#### Scenario: Retry metadata is missing
- **WHEN** a GET configured in a legacy route file lacks its retry declaration and returns 503
- **THEN** the Gateway sends it once and reports the metadata issue

### Requirement: Independent metadata checks
Each service SHALL have a separate local test comparing actual handler registrations and authorization bindings against its published operations in both directions. The test SHALL cover every HTTP method per path and every tool page without a cluster, real credentials or a CI registration step.

#### Scenario: Missing or extra operation
- **WHEN** one method on a shared path is omitted, an unregistered tool is published or an operation is duplicated
- **THEN** the test fails and identifies the affected service and method or tool

#### Scenario: Inconsistent declarations
- **WHEN** a name, permission or retry field is missing, blank, invalid or different from the registered value, or exposure, resource parameter, group membership or authentication modes differ from registration
- **THEN** the test identifies the affected operation even if its business test passes

#### Scenario: Verify built-in OAuth endpoint declarations
- **WHEN** the independent OAuth metadata test compares Gateway OAuth route bindings against `review/oauth.openapi.yaml`
- **THEN** every discovery and `/oauth/*` method matches its registered `operationId`, `x-permission` and `x-retry` policy in both directions

### Requirement: Preserve extra tool metadata
During MCP discovery the Gateway SHALL retain non-gateway keys under each tool's `_meta` object (such as `_meta.ui.resourceUri` for MCP Apps) while continuing to enforce the required company permission and retry metadata declarations.

#### Scenario: Discover an MCP Apps tool with UI metadata
- **WHEN** `a2ui` publishes `render_table_view` with `_meta["com.example/permission"] = "a2ui.render"`, `_meta["com.example/retry"] = {"allowed": false, "maxRetries": 0}` and `_meta.ui.resourceUri = "ui://company-a2ui/shell.html"`
- **THEN** discovery validates the permission and retry fields and stores the complete tool definition including `_meta.ui.resourceUri`
- **AND** if `com.example/permission` or `com.example/retry` is missing, discovery quarantines that tool and does not expose it, while other valid tools from `a2ui` stay available in legacy route file mode

### Requirement: Check retry field names exactly
A retry declaration SHALL contain case-sensitive fields `allowed` of boolean type and `maxRetries` of integer type. A field with different casing SHALL NOT enable retries.

#### Scenario: Read misspelled retry fields
- **WHEN** an operation substitutes `Allowed` or `MaxRetries` for the required field
- **THEN** independent metadata validation fails and MCP discovery rejects an invalid tool declaration
- **AND** legacy REST discovery warns and keeps an otherwise valid operation limited to one attempt. Settings-based discovery withdraws the incomplete contract

### Requirement: Overlap independent metadata reads within a bound
Discovery SHALL allow independent targets to progress concurrently with a fixed concurrency bound. It SHALL retain per-target timeouts, one bounded startup recheck of transient failures and publication of a complete result for each pass. An ordinary refresh SHALL preserve shared connections while honoring certificate rotation.

#### Scenario: Discover slow and healthy services
- **WHEN** several targets include a slow service, a failing service and a healthy service
- **THEN** reads overlap within the bound, the failing target cannot contribute stale definitions and the healthy result is published
- **AND** cancellation stops scheduling work and cannot publish a partial replacement

#### Scenario: Rotate a client certificate
- **WHEN** an ordinary refresh reuses the Gateway client and its TLS identity subsequently changes
- **THEN** later requests use the new identity and temporary discovery clients release their idle connections

### Requirement: Require explicit permission metadata on protected MCP resources
Every MCP resource published by a non-anonymous service SHALL declare a specific, non-empty, non-reserved permission in `_meta["com.example/permission"]` matching its registered handler. Discovery SHALL quarantine any resource of a non-anonymous service whose permission metadata is missing, blank, a wildcard, or reserved. Independent metadata tests SHALL compare registered and published resource permissions in both directions.

#### Scenario: Reject a non-anonymous resource missing permission metadata
- **WHEN** a non-anonymous service publishes an MCP resource without `_meta["com.example/permission"]` or with a reserved permission such as `catalog.read`
- **THEN** legacy discovery quarantines that resource, does not expose it, and emits an `operation_quarantined` warning while keeping the service’s valid operations available. Settings-based discovery rejects the incomplete contract
- **AND** an anonymous service configured with `anonymous: true` may continue serving anonymous UI shell resources in `auth: none` groups

#### Scenario: Verify registered and published MCP resources bidirectionally
- **WHEN** an independent local metadata test checks a service with registered MCP resources
- **THEN** a missing, extra, blank, or mismatched resource permission fails the test and identifies the resource URI

### Requirement: Keep cached views across unchanged refreshes
The Gateway SHALL change its catalog generation only when a refresh changes a service's operations, resources, instructions, endpoint or availability. A refresh that reads identical metadata SHALL keep cached filtered MCP views valid.

#### Scenario: Refresh without changes
- **WHEN** a periodic refresh reads the same metadata from every target
- **THEN** the catalog generation stays the same, and the next `tools/list` reuses the cached view

#### Scenario: Refresh with a changed tool
- **WHEN** an upstream changes a tool description and a refresh reads it under a matching new approval or a legacy route file
- **THEN** the catalog generation changes, and the next `tools/list` returns the new description

### Requirement: Report stateful upstream MCP sessions
When discovery or forwarding finds that an upstream MCP endpoint assigns a session ID, the Gateway SHALL emit a warning event and expose a metric for that target. It SHALL keep isolating each forwarded call in its own session and never share a stateful upstream session between callers.

#### Scenario: Discover a stateful upstream
- **WHEN** discovery connects to an MCP target that returns `Mcp-Session-Id`
- **THEN** the Gateway emits one `mcp_upstream_stateful` warning naming the target and still serves its approved tools

### Requirement: Retain stale catalogs on MCP pagination 503s and expire them promptly on read
Runtime discovery SHALL classify HTTP 502, 503, and 504 responses during MCP `tools/list` and `resources/list` pagination as transient failures eligible for startup retry and stale-catalog retention, while still evicting immediately on HTTP 401 or 403. Catalog entries retained after a transient refresh failure SHALL expire no later than `catalogMaxStale` from their last successful refresh even before the next discovery pass finishes, without expiring healthy services between scheduled refreshes.

#### Scenario: Retain and promptly expire a catalog after an MCP pagination 503
- **WHEN** an already discovered MCP service returns HTTP 503 on page two of `tools/list` within `catalogMaxStale` and time then advances past `catalogMaxStale` before the next discovery tick runs
- **THEN** the Gateway retains the service's previous catalog immediately after the 503 refresh and stops serving its operations and cached MCP views as soon as `catalogMaxStale` elapses on read
- **AND** a healthy service whose `discoveryInterval` exceeds `catalogMaxStale` remains available between normal refreshes

### Requirement: Distinguish interrupted discovery from invalid metadata

A closed connection, truncated HTTP transfer or timeout during OpenAPI or MCP discovery SHALL count as a transient failure. The Gateway SHALL retain an unchanged target's last valid catalog only until its original stale deadline. A complete invalid document or HTTP 403 MUST invalidate the affected service catalog immediately.

#### Scenario: A response is interrupted

- **WHEN** an OpenAPI response or a later MCP listing page is interrupted after a successful discovery
- **THEN** the Gateway keeps the complete previous catalog for the unchanged source and reports retention
- **AND** the failure does not reset the freshness timestamp or publish a partial response

#### Scenario: The service rejects discovery or returns invalid metadata

- **WHEN** an upstream returns HTTP 403 or finishes sending a malformed document
- **THEN** the Gateway removes the service catalog even within the stale interval

### Requirement: Refresh discovery when service sources change
The Gateway SHALL schedule discovery when a valid reload changes services, discovery sources, approvals or operation bindings. It MUST immediately withdraw old routes for a changed approval and never reuse a retired endpoint's catalog for its replacement. Scheduled and change-driven passes SHALL use the latest sources without overlapping. Group-only edits in a legacy route file MUST NOT trigger extra discovery.

#### Scenario: Introduce a new API alongside a working API

- **WHEN** a service adds an operation and the operator adds its route to a legacy route file while keeping existing routes and service addresses unchanged
- **THEN** the existing authorized operations remain available during discovery
- **AND** the new operation becomes available after validation without waiting for the next periodic poll

#### Scenario: Switch to a healthy replacement

- **WHEN** a valid route file switches an active service address with a one-minute discovery interval
- **THEN** the Gateway discovers the replacement without waiting for the next scheduled poll
- **AND** REST requests and MCP calls use the freshly validated destination

#### Scenario: Remove a service

- **WHEN** discovery processes a source set that no longer contains a previously monitored service
- **THEN** the removed service has no visible catalog, zero quarantined operations and no stateful session indicator

#### Scenario: Keep discovery idle for unrelated edits

- **WHEN** a reload fails validation or changes only tool group membership in a legacy route file
- **THEN** the source set stays unchanged and the Gateway does not schedule a discovery pass

### Requirement: Review and activate a service contract
The Gateway SHALL calculate a deterministic, service-bound SHA-256 digest of the discovered metadata that determines publication and authorization. A read-only command SHALL display the contract and candidate digest over mutual TLS without executing business operations or editing approvals. Only an exact match with the trusted digest can publish routes.

#### Scenario: Review the same service twice
- **WHEN** equivalent declarations arrive in a different order
- **THEN** the digest is unchanged
- **AND** changing a path, method, operation ID, tool, permission, retry policy, publication flag, group, authentication mode or resource parameter changes the digest

#### Scenario: Disallow an unapproved change
- **WHEN** a successful refresh no longer matches an approved service
- **THEN** the affected service cannot be reached through an old route or cached view
- **AND** unrelated approved services remain usable and a diagnostic identifies the affected target
- **AND** an approved contract can recover on a later refresh

### Requirement: Derive routes from explicit operation declarations
Approved REST methods SHALL use operation-level `x-gateway-expose`, `x-permission`, `x-retry`, optional `x-resource-param` and `x-auth-modes`. The Gateway SHALL apply existing path, resource, reserved action and collision rules before publishing. A workload-only operation MUST NOT become a user route.

#### Scenario: Discover a protected REST API
- **WHEN** a target publishes an approved GET and an unmarked POST on the same path
- **THEN** only the GET can receive Gateway traffic
- **AND** incomplete, conflicting or invalid publication metadata cannot open a route or grant access
