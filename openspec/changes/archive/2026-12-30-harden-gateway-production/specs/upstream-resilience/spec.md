# Spec Delta

## Purpose

Protect the Gateway and its configured targets from cascading failure. The Gateway fails fast when a target is unhealthy, sheds excess load before it exhausts memory, and bounds the connections it opens to each target.

## ADDED Requirements

### Requirement: Break the circuit to an unhealthy target
The Gateway SHALL keep one circuit per configured target in each replica, covering REST forwarding, MCP tool calls and MCP resource reads. Connection failures, timeouts and upstream HTTP 502, 503 or 504 count as failures. Other 4xx or 5xx responses, MCP JSON-RPC errors and tool results with `isError` SHALL NOT count. The circuit SHALL open on a configured consecutive-failure count or failure ratio, and stay open for a configured duration.

#### Scenario: Open after repeated upstream failures
- **WHEN** `rest-reports` returns HTTP 503 for the configured number of consecutive approved requests
- **THEN** the circuit for `rest-reports` opens and the Gateway emits one `circuit_opened` event naming the target
- **AND** circuits for other targets are unaffected

#### Scenario: Ignore business errors
- **WHEN** an upstream returns HTTP 404, 409 or 500, or an MCP tool returns a result with `isError` set to true
- **THEN** the failure count for that target does not increase

### Requirement: Fail fast while a circuit is open
While a circuit is open the Gateway SHALL NOT contact that target for business requests. It SHALL still authenticate and authorize the request first. A REST request SHALL get HTTP 503 `application/problem+json` with code `UPSTREAM_UNAVAILABLE` and a `Retry-After` header. An MCP tool call SHALL get a tool result with `isError` set to true. An MCP resource read SHALL get a JSON-RPC internal error.

#### Scenario: Reject a call to an open circuit
- **WHEN** an authorized user calls `get_note` while the `mcp-notes` circuit is open
- **THEN** the Gateway returns a tool result with `isError` set to true without contacting `mcp-notes`
- **AND** the access record shows decision `allow`, outcome `error` and reason `circuit_open`

#### Scenario: Authorize before failing fast
- **WHEN** a user without `report.read` requests `GET /reports` while the `rest-reports` circuit is open
- **THEN** the Gateway returns its normal authorization denial rather than the circuit error

### Requirement: Probe recovery through a half-open circuit
After the open duration the Gateway SHALL admit a configured small number of concurrent probe requests. A successful probe SHALL close the circuit. A failed probe SHALL reopen it for another open duration. Requests beyond the probe limit SHALL fail fast as if the circuit were open.

#### Scenario: Recover a target
- **WHEN** the open duration for `rest-reports` elapses and the next approved request succeeds
- **THEN** the circuit closes, the Gateway emits `circuit_closed`, and later requests are forwarded normally

#### Scenario: Reopen on a failed probe
- **WHEN** the probe request to a half-open target times out
- **THEN** the circuit reopens and requests keep failing fast for another open duration

### Requirement: Shed load above the in-flight limit
The Gateway SHALL bound concurrent REST requests and MCP HTTP requests per replica with a configured global limit, and concurrent forwarded requests per target with a per-target limit. A request over either limit SHALL be rejected immediately with HTTP 503 and `Retry-After`, without contacting the target or queuing. Health and readiness endpoints SHALL be exempt.

#### Scenario: Reject excess requests at the global limit
- **WHEN** the replica already serves its configured maximum number of requests and another MCP request arrives
- **THEN** the Gateway returns HTTP 503 with `Retry-After` before reading the JSON-RPC body
- **AND** the access record shows reason `overloaded` and the metrics count one shed request

#### Scenario: Isolate a slow target
- **WHEN** `rest-reports` is slow and its per-target limit is full
- **THEN** further `rest-reports` requests get HTTP 503 immediately while `rest-profile` requests continue to be forwarded

### Requirement: Bound upstream connections per target
The Gateway SHALL keep a reusable pool of mutual TLS connections per target. The pool's idle and total connection limits SHALL follow the target's concurrency limit. The Gateway SHALL NOT open more connections to a target than that limit.

#### Scenario: Reuse connections under sustained load
- **WHEN** a load test sends steady concurrent requests to one target below its concurrency limit
- **THEN** the number of new TLS handshakes to that target stops growing after warm-up

### Requirement: Observe resilience state
The Gateway SHALL expose per-target circuit state, circuit rejections, shed requests and retries suppressed by the retry budget as Prometheus metrics, labelled only by configured target ID and protocol. It SHALL emit structured events for every circuit state change.

#### Scenario: Inspect an outage
- **WHEN** an operator scrapes `/metrics` during a `rest-reports` outage
- **THEN** the metrics show the open state and rejection count for target `rest-reports`, with no user, resource or URL labels
