# Spec Delta

## ADDED Requirements

### Requirement: Complete receiver REST response headers, panic auditing, and bounded resource logs
Receiving REST middlewares SHALL set `X-Trace-Id` before invoking business handlers (covering `204 No Content` and streamed responses), support `http.ResponseController` unwrapping, return HTTP 500 Problem Details if response marshaling fails, and finalize spans and access logs on handler panics. Receiver access logs SHALL include bounded `resource_type` and `resource_id` only after token verification, and `event` logs SHALL exclude user identity fields.

#### Scenario: Preserve trace headers, ResponseController access, and panic audit entries at receivers
- **WHEN** a receiving REST handler writes `204 No Content`, flushes via `http.ResponseController`, fails JSON marshaling in `WriteOK`, or panics mid-request
- **THEN** `204` responses include `X-Trace-Id`, `ResponseController` operations succeed, marshal errors return HTTP 500 `application/problem+json`, and panics emit one `log_type: "access"` error entry without logging raw panic values

#### Scenario: Bound logged receiver resource identifiers and keep user identities out of event logs
- **WHEN** a caller sends an oversized or malformed `resourceParam` or triggers a starter-demo REST endpoint returning `200`, `403`, `404`, or `503`
- **THEN** oversized or malformed `resourceParam` values never appear in receiver logs, approved IDs emit bounded `resource_type` and `resource_id`, and `log_type: "event"` lines contain no `tenant_id`, `user_id`, or `username`

### Requirement: Validate MCP element payloads in load-test success accounting
The load test client SHALL validate that non-empty `tools/call` `content` arrays and `tools/list` `tools` arrays contain JSON object elements with their required identifying fields before counting an HTTP 200 MCP response toward successful throughput or success latency.

#### Scenario: Reject malformed MCP array elements in load-test responses
- **WHEN** an HTTP 200 JSON or SSE MCP reply returns `{"content":[null]}` for `tools/call` or `{"tools":[42]}` for `tools/list`
- **THEN** the load test classifies the sample as `invalid_mcp_result` and excludes it from successful throughput and success latency
