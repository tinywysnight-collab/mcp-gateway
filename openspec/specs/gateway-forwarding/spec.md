# gateway-forwarding Specification

## Purpose

Forward approved requests to their configured service with predictable retries and responses for each protocol.

## Requirements

### Requirement: Select an approved destination
The Gateway SHALL match REST by HTTP method and path template and MCP calls by public tool name and group. It SHALL require a route and its current permission before forwarding to the configured target. Only approved request data SHALL reach the service.

#### Scenario: Enforce the same permission across protocols
- **WHEN** Sam requests `GET /orders/77` without `order.read`
- **THEN** the Gateway refuses the request even though Sam owns order 77
- **AND** knowing a group URL or sending a role header does not change the decision

#### Scenario: Forward a permitted request
- **WHEN** Sam requests `GET /tickets/T9`
- **THEN** the Gateway uses the configured Support destination and the operation `get_ticket` with resource ID `T9`

### Requirement: Bound retries
Only the Gateway SHALL retry a bodyless REST GET with valid, enabled metadata after a transport timeout or HTTP 502, 503 or 504. The default SHALL be three additional attempts. The operation can lower or disable this limit. Attempts SHALL share one trace and the original deadline. Services SHALL NOT add retries.

#### Scenario: E09 Count actual sends
- **WHEN** a default GET receives repeated 503 responses with enough time left
- **THEN** the Gateway sends four requests in total and emits one access record with `retry_count` equal to 3
- **AND** an MCP call for the same operation gets one send and zero retries

#### Scenario: Stop early
- **WHEN** a retry succeeds, the configured limit is reached, the client cancels or the original deadline expires
- **THEN** the Gateway makes no further attempts and counts only retries actually sent

#### Scenario: Exclude ineligible requests
- **WHEN** a GET has a body, retries are disabled, a response is 4xx including 429, the method is not GET or the request is an MCP operation
- **THEN** the Gateway makes no retry, including for sign-in and read-only tools

### Requirement: REST responses
REST business responses SHALL carry `X-Trace-Id` matching the access log. JSON successes SHALL use one `data` and `meta.traceId` envelope. Errors SHALL use the actual HTTP 4xx or 5xx status and `application/problem+json` as defined in `docs/API-Responses.html`.

#### Scenario: Preserve a valid success
- **WHEN** a service returns a valid business result
- **THEN** the client gets the result once, with matching trace IDs and a `meta.nextCursor` only if another list page exists
- **AND** an empty list remains an empty array, a 201 retains its Location header and a 204 has no body

#### Scenario: Return a safe problem
- **WHEN** a request fails authentication, authorization or execution
- **THEN** the problem includes `type`, `title`, matching `status`, stable `code`, safe `detail` and matching `traceId`
- **AND** it contains no credentials, internal address, stack trace or raw upstream error

### Requirement: Native protocol formats
The Gateway SHALL preserve the negotiated MCP message format—including tool `structuredContent`, tool and resource `_meta`, and server `instructions`—and original OpenAPI document structure without a REST envelope.

#### Scenario: Distinguish errors at different stages
- **WHEN** a hidden tool is requested or an allowed tool fails its record check
- **THEN** the hidden name yields a JSON-RPC error and the failed record check yields a tool result with `isError` set to true and no protected data

#### Scenario: Preserve MCP Apps structured content on tool calls
- **WHEN** `a2ui` returns a `render_table_view` result containing both text `content` and `structuredContent.a2ui`
- **THEN** the Gateway returns both fields unmodified in the native MCP response

### Requirement: Forward MCP resources for visible group services
For `/mcp/{group}`, the Gateway SHALL expose `resources/list` and proxy `resources/read` over mutual TLS for discovered resources belonging to services that have at least one visible tool in that group. It SHALL reject unknown or hidden resource URIs without contacting any upstream service and SHALL preserve resource `mimeType`, text or blob contents and `_meta`.

#### Scenario: Serve an A2UI MCP App shell resource through Gateway
- **WHEN** a client on `/mcp/a2ui` calls `resources/list` and then `resources/read` for `ui://company-a2ui/shell.html`
- **THEN** the Gateway lists the discovered resource and proxies `resources/read` to `a2ui` over mTLS with trace propagation
- **AND** the response preserves `mimeType`, the HTML shell text and `_meta.ui.csp`

#### Scenario: Isolate resources by tool group
- **WHEN** an authenticated client on `/mcp/orders` requests `resources/list` or `resources/read` for `ui://company-a2ui/shell.html`
- **THEN** the Gateway does not expose the `a2ui` resource on `/mcp/orders` and sends zero requests to `a2ui`

### Requirement: Forward anonymous MCP calls over mTLS without user tokens
When forwarding an approved `tools/call` or `resources/read` for an explicitly configured anonymous MCP group targeting an `anonymous: true` service, the Gateway SHALL authenticate to the upstream over mutual TLS, propagate the trace context, and omit any per-user `Authorization` bearer token.

#### Scenario: Proxy an anonymous A2UI render call over mTLS
- **WHEN** an unauthenticated client calls `render_table_view` on `/mcp/a2ui`
- **THEN** the Gateway connects to `a2ui` over mTLS verifying its configured server name, forwards the call with trace headers and no `Authorization` header, and returns the tool result
