# request-observability Spec Delta

## ADDED Requirements

### Requirement: Audit anonymous MCP groups and resource operations
The Gateway SHALL emit one structured access log entry and metric observation for every incoming `resources/list`, `resources/read` and anonymous MCP tool group request. Anonymous entries SHALL set `caller` to `"anonymous"` with empty user identity fields, record `tool_group`, `decision`, `outcome`, `status` and `trace_id`, and SHALL exclude unknown resource URIs and resource content from logs, spans and metric labels.

#### Scenario: Audit an anonymous A2UI tool call and resource read
- **WHEN** an unauthenticated client invokes `render_table_view` and `resources/read` for `ui://company-a2ui/shell.html` on `/mcp/a2ui`
- **THEN** the Gateway writes one access entry per request with `caller: "anonymous"`, `tool_group: "a2ui"`, `decision: "allow"`, `outcome: "success"`, `target_service: "a2ui"` and a shared trace ID propagated to `a2ui`
- **AND** neither logs nor Prometheus metrics contain resource HTML payloads or tool arguments

#### Scenario: Redact unknown resource URIs
- **WHEN** a client calls `resources/read` with an unrecognized URI containing a private marker
- **THEN** the Gateway denies the request, records `operation: "unmatched"` and `outcome: "denied"`, and omits the raw URI marker from logs, spans and metrics
