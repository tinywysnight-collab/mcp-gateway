# upstream-resilience Specification

## Purpose

Protect the Gateway and its configured targets from cascading failure. The Gateway fails fast when a target is unhealthy, sheds excess load before it exhausts memory, and bounds the connections it opens to each target.

## Requirements

### Requirement: Break the circuit to an unhealthy target
The Gateway SHALL keep one circuit per configured target in each replica for REST, MCP tool calls and MCP resource reads. Connection failures, timeouts and HTTP 502, 503 or 504 count as failures, including timeouts and broken streams after HTTP 200. Other 4xx or 5xx responses, MCP JSON-RPC errors and tool results with `isError` SHALL NOT count. The circuit SHALL open on a configured consecutive-failure count or failure ratio and stay open for a configured duration.

#### Scenario: Open after repeated upstream failures
- **WHEN** `rest-reports` returns HTTP 503 for the configured number of consecutive approved requests
- **THEN** the circuit for `rest-reports` opens and the Gateway emits one `circuit_opened` event naming the target
- **AND** circuits for other targets are unaffected

#### Scenario: Ignore business errors
- **WHEN** an upstream returns HTTP 404, 409 or 500, or an MCP tool returns a result with `isError` set to true
- **THEN** the failure count for that target does not increase

#### Scenario: Observe the final response after HTTP 200
- **WHEN** a target with a consecutive failure threshold of two flushes HTTP 200 headers and stalls past the deadline twice before a terminal reply
- **THEN** both tool calls return `UPSTREAM_TIMEOUT` and the circuit opens after the second failure
- **AND** an unexpected end of the response stream before the terminal reply counts as one connection failure with `UPSTREAM_FAILURE` when the caller is still waiting and no deadline has expired
- **AND** closing a stream after a valid terminal reply cannot reverse the completed outcome

#### Scenario: Ignore a confirmed cancellation during a probe
- **WHEN** a caller cancels a half-open MCP probe after HTTP 200 headers but before the final response or target deadline
- **THEN** the circuit stays half-open and the probe slot becomes available
- **AND** the cancellation counts as neither a successful probe nor a failure and does not reset a consecutive failure count

### Requirement: Fail fast while a circuit is open
While a circuit is open the Gateway SHALL NOT contact that target for business requests. It SHALL still authenticate and authorize the request first. A REST request SHALL get HTTP 503 `application/problem+json` with code `UPSTREAM_UNAVAILABLE` and a `Retry-After` header. An MCP tool call SHALL get a tool result with `isError` set to true and Gateway code `CIRCUIT_OPEN`. An MCP resource read SHALL get a JSON-RPC internal error.

#### Scenario: Reject a call to an open circuit
- **WHEN** an authorized user calls `get_note` while the `mcp-notes` circuit is open
- **THEN** the Gateway returns a tool result with `isError` set to true without contacting `mcp-notes`
- **AND** the access record shows decision `allow`, outcome `error` and reason `circuit_open`
- **AND** the circuit rejection counter increases once with zero shed requests or retries for this call

#### Scenario: Authorize before failing fast
- **WHEN** a user without `report.read` requests `GET /reports` while the `rest-reports` circuit is open
- **THEN** the Gateway returns its normal authorization denial and discloses no circuit state

#### Scenario: Attribute rejection to the first failed check
- **WHEN** an approved tool call encounters a full target before the circuit check and the circuit is also open
- **THEN** the Gateway reports only `OVERLOADED` and counts only a target shed for that refusal

#### Scenario: Keep tool errors separate from circuit failures
- **WHEN** a downstream returns a business error result or JSON-RPC error, or a caller cancellation is confirmed for a pending operation
- **THEN** no circuit failure is added for that reason
- **AND** a confirmed cancellation leaves any prior failures unchanged, including when it stops a wait for a shared handshake

### Requirement: Probe recovery through a half-open circuit
After the open duration the Gateway SHALL admit a configured small number of concurrent probe requests. A successful probe SHALL close the circuit. A failed probe SHALL reopen it for another open duration. Requests beyond the probe limit SHALL fail fast as if the circuit were open.

#### Scenario: Recover a target
- **WHEN** the open duration for `rest-reports` elapses and the next approved request succeeds
- **THEN** the circuit closes, the Gateway emits `circuit_closed`, and later requests are forwarded normally

#### Scenario: Reopen on a failed probe
- **WHEN** the probe request to a half-open target times out
- **THEN** the circuit reopens and requests keep failing fast for another open duration

### Requirement: Shed load above the in-flight limit
The Gateway SHALL bound concurrent REST requests and MCP HTTP requests per replica with a global limit and concurrent forwarded requests per target per replica with a target limit. It SHALL reject excess requests immediately without queuing or contacting the target. Global and REST target rejections SHALL use HTTP 503 with `Retry-After`. MCP target rejections SHALL use the native operation response. Health and readiness endpoints SHALL be exempt.

#### Scenario: Reject excess requests at the global limit
- **WHEN** the replica already serves its configured maximum number of requests and another MCP request arrives
- **THEN** the Gateway returns HTTP 503 with `Retry-After` before reading the JSON-RPC body
- **AND** the access record shows reason `overloaded` and the metrics count one shed request
- **AND** the response contains no fabricated tool result, request ID or REST envelope and the rejection is counted only at scope `global` with target `none`

#### Scenario: Isolate a slow target
- **WHEN** `rest-reports` is slow and its per-target limit is full
- **THEN** further `rest-reports` requests get HTTP 503 immediately while `rest-profile` requests continue to be forwarded
- **AND** the REST rejection carries `Retry-After` and problem code `OVERLOADED`

#### Scenario: Reject a tool after global admission
- **WHEN** an authorized `get_note` call passes global admission but all `mcp-notes` target slots are occupied
- **THEN** the Gateway returns HTTP 200 with an MCP error result carrying `OVERLOADED` and records `allow/error` with reason `overloaded`
- **AND** one target shed is recorded with zero upstream sends, retries, circuit failures or circuit rejections
- **AND** an authorized call to a healthy target with available global and target capacity still succeeds

#### Scenario: Reject a resource read after global admission
- **WHEN** an authorized `resources/read` encounters a full target
- **THEN** the Gateway returns a safe JSON-RPC internal error, records one target shed and makes no upstream call
- **AND** the rejection contributes no tool result or tool call count

#### Scenario: Exercise two slow targets with spare global capacity
- **WHEN** a replica with five global slots has two slow targets each holding their limit of two slots, with no other traffic
- **THEN** an approved request for a healthy third target can use the fifth slot
- **AND** after that request completes, another call to either saturated target is refused at the target limit without consuming a slot indefinitely

#### Scenario: Exhaust global capacity across targets
- **WHEN** the same four slow operations occupy all four slots of a smaller global limit
- **THEN** a request for the healthy third target gets the global HTTP 503 response with `Retry-After` and no target shed
- **AND** it can be admitted again once a global slot is free

#### Scenario: Restore access when capacity returns
- **WHEN** a target slot is released and the circuit permits a new authorized request
- **THEN** the new request can use that slot and the Gateway never replays the earlier refusal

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

### Requirement: Classify REST stream truncations and MCP handshake HTTP statuses accurately
For REST responses with bodies, the target circuit breaker SHALL record a failure when an upstream read fails or times out after HTTP 200 headers, and SHALL ignore downstream client cancellations or write disconnects. For shared upstream MCP handshakes, HTTP 4xx and non-502/503/504 HTTP status responses SHALL NOT count as target circuit failures.

#### Scenario: Trip or reopen the circuit on post-200 REST body truncations but not client disconnects
- **WHEN** a half-open or closed REST target flushes HTTP 200 headers and truncates or times out mid-body versus when the downstream client cancels mid-download
- **THEN** the upstream truncation or timeout counts as a circuit failure (reopening a half-open probe), whereas a downstream client cancellation leaves circuit health unchanged

#### Scenario: Exclude upstream HTTP 403 MCP handshake rejections from circuit failures
- **WHEN** an upstream MCP endpoint returns HTTP 403 during `initialize` while its REST endpoints remain healthy
- **THEN** the MCP call fails safely without opening the shared target circuit breaker for REST traffic
