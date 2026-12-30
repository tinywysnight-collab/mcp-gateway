# Spec Delta

## ADDED Requirements

### Requirement: Bind configured resource parameters generically
For a single-record route, the Gateway SHALL identify the resource parameter from the sole `{param}` path placeholder or an explicit route `resourceParam`. It SHALL validate the value only with generic safety rules (non-empty string without path separators or control characters) before recording it on the audit entry, and SHALL forward MCP tool arguments and results without domain ID formatting or login injection.

#### Scenario: Forward MCP arguments and results without Gateway rewriting
- **WHEN** an authenticated user calls `list_orders` or `get_order` with a valid identifier such as `42` or a service-defined UUID
- **THEN** the Gateway forwards the arguments unmodified to the upstream service and returns the upstream tool result unmodified without adding `<login>-` prefixes or `{"loggedInAs": ...}` blocks
- **AND** arbitrary domain identifier formats such as UUIDs, slugs or alphanumeric codes are accepted by the Gateway without hardcoded service regexes

#### Scenario: Bind a resource parameter on MCP-only and multi-parameter REST routes
- **WHEN** `routes.yaml` configures `resourceParam: noteID` on a protected MCP-only tool or `resourceParam: reportID` on `GET /workspaces/{workspaceID}/reports/{reportID}`
- **THEN** the Gateway extracts that named parameter from the MCP tool arguments or REST path, records it on the audit `resource_id`, and rejects a missing or non-string value before forwarding
- **AND** a collection route with no `{param}` placeholder and no `resourceParam` records an empty resource identifier

#### Scenario: Reject legacy formatting keys and ambiguous paths at route validation
- **WHEN** `routes.yaml` includes `loginPrefixedID` or `includeLogin`, sets `resourceParam` on an anonymous service or on a REST path that lacks `{<resourceParam>}`, or defines a REST path with multiple `{param}` placeholders without `resourceParam`
- **THEN** route loading fails at startup or preserves the previous valid routes table on reload

#### Scenario: Reject unsafe resource identifiers generically
- **WHEN** a REST path parameter or bound MCP `resourceParam` argument is blank, contains `/` or `\` or control characters, or fails path-clean validation
- **THEN** the Gateway rejects the request with HTTP 400 (REST) or JSON-RPC invalid params (MCP) before signing an internal token or contacting the upstream service
- **AND** the rejected input value is excluded from Gateway logs and metrics

### Requirement: Cache filtered MCP server views safely
The Gateway SHALL cache constructed filtered MCP server views in a bounded cache keyed by group, anonymous mode, active routes generation, active catalog generation, and the caller's effective permission fingerprint for that group. Each request SHALL bind its own verified user identity, live route view, and telemetry via request context and SHALL immediately reflect route, policy, account, or catalog updates without serving stale visibility or leaking caller data across requests.

#### Scenario: Reuse cached MCP views across paged tool listings and concurrent callers
- **WHEN** one or more callers with the same effective permissions walk all pages of a 256-tool group or invoke tools concurrently while routes and catalog are unchanged
- **THEN** the Gateway reuses the cached filtered MCP server view instead of reconstructing and re-registering all tools on every HTTP request
- **AND** each caller's tool execution receives only its own verified identity, scoped internal token, and trace context

#### Scenario: Invalidate cached MCP views immediately on policy, route, or catalog change
- **WHEN** a permission reload revokes a tool grant, a route reload removes a tool from a group, or a catalog refresh changes or evicts a service definition
- **THEN** the next `tools/list` or `tools/call` request misses the stale cache entry, omits the revoked or removed tool, and rejects direct calls as unknown tools

## REMOVED Requirements

### Requirement: Format optional login-prefixed tool identifiers
**Reason**: Prefixing returned record IDs with `<login>-`, stripping login prefixes from tool arguments, injecting `{"loggedInAs": ...}` content blocks, and hardcoding `ticketID` (`T` + digits) and numeric order ID formats couple core Gateway code to demo business rules.
**Migration**: Remove `loginPrefixedID` and `includeLogin` from `routes.yaml`. Use `resourceParam` on MCP-only single-record routes or multi-parameter REST routes when resource-ID scoping is needed, and let downstream services read verified user identity (`tid`, `sub`, and `preferred_username`) from the signed internal JWT.
