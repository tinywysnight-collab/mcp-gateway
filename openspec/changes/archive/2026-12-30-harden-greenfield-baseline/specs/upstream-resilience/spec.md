# Spec Delta

## ADDED Requirements

### Requirement: Classify REST stream truncations and MCP handshake HTTP statuses accurately
For REST responses with bodies, the target circuit breaker SHALL record a failure when an upstream read fails or times out after HTTP 200 headers, and SHALL ignore downstream client cancellations or write disconnects. For shared upstream MCP handshakes, HTTP 4xx and non-502/503/504 HTTP status responses SHALL NOT count as target circuit failures.

#### Scenario: Trip or reopen the circuit on post-200 REST body truncations but not client disconnects
- **WHEN** a half-open or closed REST target flushes HTTP 200 headers and truncates or times out mid-body versus when the downstream client cancels mid-download
- **THEN** the upstream truncation or timeout counts as a circuit failure (reopening a half-open probe), whereas a downstream client cancellation leaves circuit health unchanged

#### Scenario: Exclude upstream HTTP 403 MCP handshake rejections from circuit failures
- **WHEN** an upstream MCP endpoint returns HTTP 403 during `initialize` while its REST endpoints remain healthy
- **THEN** the MCP call fails safely without opening the shared target circuit breaker for REST traffic
