# gateway-forwarding Spec Delta

## ADDED Requirements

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

## MODIFIED Requirements

### Requirement: Native protocol formats
The Gateway SHALL preserve the negotiated MCP message format—including tool `structuredContent`, tool and resource `_meta`, and server `instructions`—and original OpenAPI document structure without a REST envelope.

#### Scenario: Distinguish errors at different stages
- **WHEN** a hidden tool is requested or an allowed tool fails its record check
- **THEN** the hidden name yields a JSON-RPC error and the failed record check yields a tool result with `isError` set to true and no protected data

#### Scenario: Preserve MCP Apps structured content on tool calls
- **WHEN** `a2ui` returns a `render_table_view` result containing both text `content` and `structuredContent.a2ui`
- **THEN** the Gateway returns both fields unmodified in the native MCP response
