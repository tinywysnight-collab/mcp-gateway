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
For `tools/list` the Gateway SHALL return only group members with a configured route, an available matching definition from that target and a permission granted to the current user. It SHALL preserve full tool definitions, use unique public names and filter before pagination in stable group order.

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

### Requirement: Independent checks on each call
The Gateway SHALL repeat the visibility checks for every `tools/call`. A missing, hidden or out-of-group name SHALL produce the negotiated MCP unknown-tool error without disclosing other groups or contacting the target.

#### Scenario: E05 Call a known name directly
- **WHEN** Alex calls `list_orders` through support or Sam calls `get_order` through support without first listing tools
- **THEN** both calls fail as unknown tools and Orders receives zero business requests

#### Scenario: Remove a shared tool from one group
- **WHEN** the Gateway reloads a configuration that removes `get_order` from support after Alex listed it
- **THEN** a call using that old list fails through support and a fresh support listing omits the tool
- **AND** Alex can still request order 42 through orders

### Requirement: Format optional login-prefixed tool identifiers
When a route configures `loginPrefixedID` (and optionally `includeLogin`), the Gateway SHALL prefix returned MCP record IDs with `<login>-` when the authenticated user has a non-empty login name, and SHALL accept either `<login>-<id>` or the canonical `<id>` on `tools/call`. It SHALL strip only the current user's verified prefix and validate the canonical ID before issuing an internal token, recording `resource_id` or calling the service. REST routes SHALL continue to use canonical IDs only.

#### Scenario: Round-trip login-prefixed MCP identifiers safely
- **WHEN** an authenticated user with login `alex` calls `list_orders` (with `loginPrefixedID: orderID` and `includeLogin: true`) and passes `alex-42` or `42` to `get_order`
- **THEN** `list_orders` displays `alex-42` plus a `{"loggedInAs":"alex"}` content block, and `get_order` strips `alex-` so Orders and the internal token receive canonical `42`
- **AND** passing another user's prefix (such as `sam-42`), a bare numeric ticket ID without leading `T`, or a prefixed ID over REST is rejected before forwarding
