# Spec Delta

## MODIFIED Requirements

### Requirement: Audit each request
Each process SHALL record one access entry per incoming REST request or MCP operation, including denials, catalog reads, and early rejections. Entries SHALL separate authorization decision from execution outcome, preserve specific failure reasons over missing-group diagnostics, and include the applicable `docs/Observability.html` fields (`trace_id`, `span_id`, `duration_ms`, and verified `username` when present). Trace sampling SHALL NOT suppress access records.

#### Scenario: E10 Follow an allowed call and a denial
- **WHEN** Alex calls `get_note` for `N-101` through `workspace` and Sam tries the same tool
- **THEN** Alex’s Gateway entry links verified tenant and subject, known client, caller, target, group, operation, approved resource ID, permission, policy version, decision, outcome, status, duration, retry count, trace ID, and span ID
- **AND** `mcp-notes` records the same user and `trace_id` with a distinct child `span_id` and the Gateway as caller, while Sam’s denied call has a separate Gateway trace and no `mcp-notes` call

#### Scenario: Trace a user through either mode
- **WHEN** the Gateway authenticates a user and the service verifies the internal token
- **THEN** their access records agree on `trace_id`, `tenant_id`, `user_id`, and verified `username` (when non-empty) using the local tenant and account or the verified Entra tenant, user object ID, and `preferred_username`, while downstream services record their own child `span_id`
- **AND** failed authentication leaves unverified user fields empty and no record includes tokens, passwords or group membership lists

#### Scenario: Distinguish transport success from a tool error
- **WHEN** a permitted call receives HTTP 200 with an MCP execution error
- **THEN** the Gateway records an allow decision and error outcome and uses `mcp_error` zero unless the response contains a JSON-RPC error code

#### Scenario: Audit every early denial and catalog read at a receiving service
- **WHEN** a receiving REST or MCP service handles an allowed or denied `GET /openapi.json`, a catalog-denied MCP `tools/list`, an unknown MCP tool or resource, an invalid `resourceParam`, a missing header, an unverified TLS peer, or an unmatched HTTP path
- **THEN** each case writes exactly one `log_type: "access"` record with the appropriate `decision` (`allow` or `deny`), `outcome`, `reason`, and bounded `operation` (`unverified` or `unmatched` for unauthenticated/unrecognized targets)

#### Scenario: Preserve specific failure reasons for groupless Entra tokens
- **WHEN** an authenticated Entra user whose token lacks `groups` sends a JSON-RPC batch (`batch_not_supported`), requests an unknown MCP group or REST route (`not_found` / `route_not_found`), or hits load shedding (`overloaded`) versus failing a permission check on a valid route
- **THEN** the Gateway access record preserves the specific protocol, routing, or resilience `reason` on non-permission failures while still recording `groups_missing` on permission denials

### Requirement: Trace each request
The Gateway SHALL start a trace before authentication. Services—including standalone per-route or MCP decorators—SHALL continue it only after authenticating the direct caller's mutual TLS certificate chain, using distinct child spans for verified peers and a new root trace otherwise. Each process SHALL send traces to the OpenTelemetry Collector over HTTP using the OpenTelemetry Protocol (OTLP).

#### Scenario: Inspect exported spans
- **WHEN** the trace collector receives spans from an allowed call across two services
- **THEN** the spans share a trace ID and have different span IDs

#### Scenario: Ignore spoofed trace headers from unverified peers
- **WHEN** an unverified TLS caller sends a `traceparent` header to a standalone service middleware or registry handler
- **THEN** the service starts a fresh trace ID rather than adopting the unverified caller's `traceparent`

### Requirement: Protect sensitive telemetry
Logs, spans and metrics SHALL exclude credentials, raw headers, request bodies and tool arguments. Only access logs SHALL carry approved user and resource references. Spans and metric labels SHALL exclude usernames, user IDs, record IDs, raw URLs, query strings, and raw HTTP methods on health endpoints. Metric labels SHALL also exclude tenant and trace IDs, group values and arbitrary client input.

#### Scenario: Verify redaction
- **WHEN** test requests contain distinct markers in credentials, private arguments, headers and queries
- **THEN** no marker appears in captured logs, spans or the scraped response and failed authentication leaves unverified identity fields empty

#### Scenario: Keep metric series bounded under arbitrary methods on health endpoints
- **WHEN** unauthenticated clients send dozens of distinct arbitrary HTTP method names to `/healthz` or `/readyz`
- **THEN** the Gateway returns HTTP 405 with `Allow: GET`, records fixed `operation: "health"` and `reason: "method_not_allowed"`, and creates no per-method Prometheus metric series, span names, or log values
