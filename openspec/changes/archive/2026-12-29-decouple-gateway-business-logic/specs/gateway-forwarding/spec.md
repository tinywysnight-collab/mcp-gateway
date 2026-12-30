# Spec Delta

## ADDED Requirements

### Requirement: Honor the full REST forwarding deadline
Forwarded REST requests SHALL use a forwarding HTTP client without the fixed five-second discovery client timeout so the per-request REST forwarding deadline (default twenty seconds, configurable) and caller cancellation control upstream completion.

#### Scenario: Complete a slow upstream REST request beyond five seconds
- **WHEN** an approved upstream REST endpoint responds in more than five seconds but within the configured REST forwarding deadline
- **THEN** the Gateway returns the upstream response without timing out at five seconds or triggering unnecessary GET retries
- **AND** a request exceeding the configured REST forwarding deadline or canceled by the caller terminates promptly with HTTP 504 `UPSTREAM_TIMEOUT`

## MODIFIED Requirements

### Requirement: REST responses
Every REST response from the Gateway SHALL carry `X-Trace-Id` matching the access log. For proxied upstream responses, the Gateway SHALL stream 2xx and 4xx/5xx status codes, content types, and bodies as pure passthrough without enforcing a `data`/`meta.traceId` JSON envelope or rewriting domain error codes, SHALL preserve 204 and 304 without bodies, and SHALL strip unsafe headers and internal redirects. Gateway-originated errors SHALL use `application/problem+json` with generic Gateway codes.

#### Scenario: Preserve a valid success
- **WHEN** an upstream REST service returns HTTP 200 with a JSON envelope, another JSON shape, text, or binary data, HTTP 201 with a relative `Location`, HTTP 204, or HTTP 304
- **THEN** the Gateway streams the upstream status, `Content-Type`, safe headers, and unmodified body once with matching `X-Trace-Id`
- **AND** HTTP 204 and HTTP 304 have no body and a relative 201 `Location` is preserved

#### Scenario: Forward upstream REST errors without domain code rewriting
- **WHEN** an upstream REST service returns HTTP 404 with a service-defined code such as `REPORT_NOT_FOUND`, HTTP 409 with a service-defined conflict code such as `INVENTORY_CONFLICT`, or HTTP 422 with field-level validation `errors`
- **THEN** the Gateway forwards the exact HTTP status code, `Content-Type`, safe headers such as `Retry-After`, and unmodified error body with `X-Trace-Id` set to the Gateway trace
- **AND** the Gateway does not rewrite HTTP 409 to `ORDER_CONFLICT` or strip upstream error details

#### Scenario: Filter unsafe upstream headers and internal redirects
- **WHEN** an upstream REST response includes hop-by-hop headers, `Set-Cookie`, `WWW-Authenticate`, `Server`, `X-Powered-By`, `Access-Control-*`, `Strict-Transport-Security`, an absolute internal `Location`, or an HTTP 302 redirect
- **THEN** the Gateway strips hop-by-hop and security-sensitive headers while preserving safe response headers such as `ETag`, `Cache-Control`, `Retry-After`, and relative `Location`
- **AND** an upstream 3xx redirect (other than 304) or an unsafe non-relative `Location` header is rejected with Gateway HTTP 502 `BAD_GATEWAY` in `application/problem+json`

#### Scenario: Return a safe problem
- **WHEN** a REST request fails Gateway authentication, authorization, route lookup, catalog matching, validation, or upstream transport
- **THEN** the problem includes `type`, `title`, matching `status`, a generic Gateway `code`, safe `detail` and matching `traceId` and `X-Trace-Id`
- **AND** it contains no credentials, internal address, stack trace or raw transport error

### Requirement: Forward MCP resources for visible group services
For `/mcp/{group}`, the Gateway SHALL expose `resources/list` and proxy `resources/read` over mTLS for discovered resources of services with visible tools in that group. For non-anonymous services, each resource SHALL require its own declared `_meta["com.example/permission"]` granted to the caller rather than inheriting a tool permission. Unknown or unauthorized URIs SHALL be rejected without contacting any upstream, preserving `mimeType`, contents, and `_meta`.

#### Scenario: Serve an A2UI MCP App shell resource through Gateway
- **WHEN** a client on `/mcp/a2ui` calls `resources/list` and then `resources/read` for `ui://company-a2ui/shell.html`
- **THEN** the Gateway lists the discovered resource and proxies `resources/read` to `a2ui` over mTLS with trace propagation
- **AND** the response preserves `mimeType`, the HTML shell text and `_meta.ui.csp`

#### Scenario: Isolate resources by tool group
- **WHEN** an authenticated client on `/mcp/orders` requests `resources/list` or `resources/read` for `ui://company-a2ui/shell.html`
- **THEN** the Gateway does not expose the `a2ui` resource on `/mcp/orders` and sends zero requests to `a2ui`

#### Scenario: Enforce each non-anonymous resource's own permission
- **WHEN** an authenticated service exposes `get_order` (`order.read`), `refund_order` (`order.admin`), and a resource `ui://orders/audit.html` declaring `_meta["com.example/permission"] = "order.admin"`
- **THEN** a user holding only `order.read` does not see `ui://orders/audit.html` in `resources/list` and receives an unknown-resource error on `resources/read` with zero upstream calls
- **AND** a user holding `order.admin` can read `ui://orders/audit.html` with an internal token whose `permissions` array contains `"order.admin"`
