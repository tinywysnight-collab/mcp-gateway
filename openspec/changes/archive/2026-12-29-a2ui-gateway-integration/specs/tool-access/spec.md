# tool-access Spec Delta

## ADDED Requirements

### Requirement: Configure anonymous tool groups
The Gateway SHALL allow `routes.yaml` to mark specific MCP tool groups as unauthenticated (`auth: none`) while requiring authentication on all other MCP groups and all REST routes by default. A configuration reload SHALL fail if an anonymous group references any tool whose target service is not explicitly marked `anonymous: true`.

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
The Gateway SHALL populate the MCP server `instructions` returned during `initialize` for `/mcp/{group}` by combining discovered upstream `instructions` from services that have at least one visible tool in that group with any group-level `instructions` configured in `routes.yaml`.

#### Scenario: Combine upstream and gateway group instructions
- **WHEN** a client initializes `/mcp/orders` where Orders advertises domain rendering hints and `routes.yaml` configures group-level A2UI rendering guidance for `orders`
- **THEN** the Gateway returns both instruction blocks in stable order in the `initialize` response
- **AND** if a user has no visible tools from a service in that group, that service's upstream instructions are omitted

### Requirement: Append optional tool description suffixes
When `routes.yaml` configures `descriptionSuffix` on a route or on `toolGroupSettings.<group>`, the Gateway SHALL append that suffix to the returned tool `description` in `tools/list` without mutating the cached catalog definition. Route-level `descriptionSuffix` SHALL take precedence over group-level `descriptionSuffix`.

#### Scenario: Append conditional A2UI hint on tools/list
- **WHEN** `routes.yaml` configures a route-level `descriptionSuffix` on `list_orders` and a group-level `descriptionSuffix` on `orders`
- **THEN** `tools/list` on `/mcp/orders` appends the route suffix to `list_orders` and the group suffix to `get_order`
- **AND** listing `get_order` through another group without `descriptionSuffix` returns the unmodified upstream description

## MODIFIED Requirements

### Requirement: Visible tools
For `tools/list`, the Gateway SHALL return only group members with a configured route, an available matching definition from that target, and either a permission granted to the current user or—for an explicitly configured `auth: none` group—an `anonymous: true` target service. It SHALL preserve full tool definitions, use unique public names and filter before pagination in stable group order.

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
