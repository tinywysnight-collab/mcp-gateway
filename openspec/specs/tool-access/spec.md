# tool-access Specification

## Purpose

Let one MCP client choose a tool group by URL while keeping each user’s permissions in force on every call.

## Requirements

### Requirement: Group selection
The Gateway SHALL use the URL `/mcp/{group}` to select a configured group. A group limits the tool set. It SHALL NOT grant a permission or require a separate group role.

#### Scenario: Use the configured URL
- **WHEN** an authenticated client connects to `/mcp/orders` without a group argument
- **THEN** the Gateway uses only the orders group, regardless of the client’s local server label or tool arguments

#### Scenario: Group is missing or unknown
- **WHEN** an authenticated client uses the public `/mcp` path without a group or requests an unknown group
- **THEN** the Gateway returns HTTP 404 with no tool catalog and makes no upstream call

### Requirement: Visible tools
For `tools/list`, the Gateway SHALL return only group members with an approved derived route or legacy binding and a matching definition from the target. Protected groups SHALL require the effective user permission after any direct client limit. An explicitly configured `auth: none` group SHALL contain only tools from `anonymous: true` targets. The Gateway SHALL preserve full tool definitions, use unique public names and filter before pagination in stable group order.

#### Scenario: E04 Compare both users on group URLs
- **GIVEN** the route, account and grant examples in `review/`
- **WHEN** Alex and Sam each list `orders`, `support` and `all`
- **THEN** Alex sees `get_order, list_orders` in orders, `get_order, get_ticket, list_tickets` in support and all four tools in `all`
- **AND** Sam sees an empty list in orders and `get_ticket, list_tickets` in both `support` and `all`

#### Scenario: Separate directory groups from tool groups
- **WHEN** an Entra user has only the group mapped to `SupportReader` and selects `/mcp/support`
- **THEN** the list contains `get_ticket` and `list_tickets` only, just as for a local user with that role
- **AND** calling `get_order` fails before forwarding even if a token role or caller header names `OrderReader`

#### Scenario: Page through visible tools
- **WHEN** Sam lists support with one visible result per page
- **THEN** page one contains only `get_ticket` and page two only `list_tickets`, with no further cursor
- **AND** each result retains its description, input schema and metadata as supplied by the service

#### Scenario: List tools in an anonymous group
- **WHEN** an unauthenticated client lists `/mcp/a2ui` after Gateway discovery succeeds over mTLS
- **THEN** the Gateway returns `render_a2ui`, `render_form_card` and `render_table_view` in stable order with their schemas and `_meta` preserved
- **AND** if `a2ui` advertises a different permission than the configured route permission, that tool is hidden and direct calls fail as unknown tools

### Requirement: Independent checks on each call
The Gateway SHALL repeat the visibility checks for every `tools/call`. A missing, hidden or out-of-group name SHALL produce the negotiated MCP unknown-tool error without disclosing other groups or contacting the target.

#### Scenario: E05 Call a known name directly
- **WHEN** Alex calls `list_orders` through support or Sam calls `get_order` through support without first listing tools
- **THEN** both calls fail as unknown tools and Orders receives zero business requests

#### Scenario: Remove a shared tool from one group
- **WHEN** the Gateway reloads a configuration that removes `get_order` from support after Alex listed it
- **THEN** a call using that old list fails through support and a fresh support listing omits the tool
- **AND** Alex can still request order 42 through orders

### Requirement: Configure anonymous tool groups
The Gateway SHALL allow operator-owned `toolGroupSettings` in Gateway settings or a legacy `routes.yaml` to mark specific MCP tool groups as unauthenticated (`auth: none`) while requiring authentication on all other MCP groups and all REST routes by default. A legacy route reload SHALL fail if an anonymous group references a tool whose target service lacks `anonymous: true`. In settings-based mode the Gateway SHALL reject publication of the conflicting service.

#### Scenario: Access an anonymous MCP tool group without credentials
- **WHEN** a client without a bearer token connects to `/mcp/a2ui` where `a2ui` is configured with `auth: none` and targets an `anonymous: true` service
- **THEN** the Gateway serves `initialize`, `tools/list`, `tools/call`, `resources/list` and `resources/read` for `a2ui` without returning HTTP 401
- **AND** unauthenticated requests to `/mcp/orders`, `/mcp/support` or any REST route continue to fail with HTTP 401

#### Scenario: Reject mixing user-authenticated tools into an anonymous group
- **WHEN** `routes.yaml` configures `auth: none` on a group that includes `get_order` from the non-anonymous `order` service
- **THEN** configuration validation fails and the Gateway refuses to start or retains the previous valid routes table on reload

### Requirement: Support MCP-only tool routes
The Gateway SHALL accept `routes.yaml` entries that define an MCP tool (`tool`, `target`, `permission`) without requiring a REST `method` or `path`. An MCP-only route SHALL be reachable only through configured MCP tool groups and SHALL NOT register any REST endpoint.

#### Scenario: Configure an MCP-only renderer service
- **WHEN** `routes.yaml` defines `render_table_view`, `render_form_card` and `render_a2ui` with `target: a2ui` and `permission: a2ui.render` and omits `method` and `path`
- **THEN** the Gateway loads the routes table, exposes the tools in the `a2ui` group and returns HTTP 404 for REST requests to unrelated paths

### Requirement: Synthesize group MCP instructions
The Gateway SHALL populate the MCP server `instructions` returned during `initialize` for `/mcp/{group}` by combining discovered upstream `instructions` from services that have at least one visible tool in that group with any group-level `instructions` configured in Gateway settings or the legacy route file.

#### Scenario: Combine upstream and gateway group instructions
- **WHEN** a client initializes `/mcp/orders` where Orders advertises domain rendering hints and `routes.yaml` configures group-level A2UI rendering guidance for `orders`
- **THEN** the Gateway returns both instruction blocks in stable order in the `initialize` response
- **AND** if a user has no visible tools from a service in that group, that service's upstream instructions are omitted

### Requirement: Append optional tool description suffixes
When the operator sets `descriptionSuffix` on `toolGroupSettings.<group>` or on a legacy route, the Gateway SHALL append that suffix to the returned tool `description` in `tools/list` without mutating the cached catalog definition. Route-level `descriptionSuffix` SHALL take precedence over group-level `descriptionSuffix`.

#### Scenario: Append conditional A2UI hint on tools/list
- **WHEN** `routes.yaml` configures a route-level `descriptionSuffix` on `list_orders` and a group-level `descriptionSuffix` on `orders`
- **THEN** `tools/list` on `/mcp/orders` appends the route suffix to `list_orders` and the group suffix to `get_order`
- **AND** listing `get_order` through another group without `descriptionSuffix` returns the unmodified upstream description

### Requirement: Bound the number of tool listing requests
The Gateway SHALL return multiple tools per full page by default with a bounded page size. It SHALL apply current group, permission and discovery checks before pagination and independently on every call. Clients SHALL be able to follow the returned cursor without loss of tool metadata.

#### Scenario: Walk a large group
- **WHEN** a client walks the default pages for an unchanged group of 256 visible tools
- **THEN** at most eight requests return all 256 definitions exactly once in stable order, preserving schemas, extra metadata and effective descriptions

#### Scenario: Recheck grants after listing
- **WHEN** an explicit one-item page returns a cursor and a previously visible tool is revoked
- **THEN** subsequent listings and direct calls honor the new grant set and a hidden name retains the unknown-tool response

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

### Requirement: Reject JSON-RPC batches and pre-2025-06-18 MCP protocol versions
The Gateway SHALL negotiate only MCP protocol versions `2025-06-18`, `2025-11-25`, and `2026-07-28` on public MCP endpoints while allowing downstream MCP services to retain broader protocol version support. On MCP `POST` requests, the Gateway SHALL enforce a 4 MiB request body limit—returning HTTP 413 on overflow—and SHALL reject any JSON-RPC batch array with HTTP 400 and zero upstream calls.

#### Scenario: Reject a JSON-RPC batch before dispatch
- **WHEN** an authenticated or anonymous client sends an MCP `POST` request whose first non-whitespace body character is `[` (with or without an `MCP-Protocol-Version` header)
- **THEN** the Gateway returns HTTP 400 without executing any JSON-RPC message or contacting any upstream service
- **AND** the Gateway records one access entry with `decision` equal to `deny`, `outcome` equal to `denied`, and `reason` equal to `batch_not_supported`

#### Scenario: Enforce the 4 MiB MCP body limit against leading whitespace
- **WHEN** an authenticated or anonymous client streams more than 4 MiB of leading whitespace or JSON payload in an MCP `POST` body
- **THEN** the Gateway aborts reading and returns HTTP 413 without unbounded memory growth or upstream calls

#### Scenario: Negotiate 2025-06-18 or newer at Gateway ingress
- **WHEN** a client sends `initialize` proposing `2025-03-26`, or sends a request carrying header `MCP-Protocol-Version: 2025-03-26`, versus single requests using `2025-06-18`, `2025-11-25`, or `2026-07-28`
- **THEN** `initialize` answers with a supported protocol version (`2025-11-25`) so legacy-only clients disconnect, a request with header `MCP-Protocol-Version: 2025-03-26` is rejected with HTTP 400, and single requests on `2025-06-18`, `2025-11-25`, and `2026-07-28` succeed
- **AND** non-`POST` requests such as `GET` or `DELETE` on `/mcp/{group}` continue to return HTTP 405 with `Allow: POST`

### Requirement: Coalesce concurrent MCP view cache misses
When multiple concurrent requests miss the filtered MCP server view cache for the same group, anonymous mode, route generation, catalog generation, page size, and effective permission fingerprint, the Gateway SHALL coalesce construction so only one filtered MCP server view is built and shared across those requests.

#### Scenario: Coalesce concurrent rebuilds after a route or catalog change
- **WHEN** multiple concurrent requests with the same group and effective permission set arrive right after a route or catalog generation increment
- **THEN** the Gateway constructs the new filtered MCP server view once for that cache key and shares the built view across the waiting requests

### Requirement: Build approved tool groups from discovery
In settings-based routing, the Gateway SHALL derive group membership from approved MCP tool metadata under the company prefix using `toolGroups`, `resourceParam` and `authModes` alongside permission and retry fields. Group endpoints SHALL preserve user filters, broker resource binding and per-call checks. Only operator settings can enable anonymous access.

#### Scenario: Combine two services
- **WHEN** tools from two approved services declare membership in the same group
- **THEN** a user can list and call only authorized members of that group
- **AND** absent memberships, unapproved tools and workload-only tools never authorize a user invocation

#### Scenario: Prevent a public group escalation
- **WHEN** a protected service tries to join an anonymous group or an anonymous service is not approved for that group
- **THEN** the Gateway does not publish that binding, even if the service has an approved digest
