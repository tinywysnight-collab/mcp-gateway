# Spec Delta

## ADDED Requirements

### Requirement: Configure forwarding deadlines per target
Operators SHALL be able to override the REST and MCP forwarding deadlines for each configured target, within a fixed upper bound. Targets without an override SHALL use the global REST deadline (default 20 seconds) and the MCP deadline (default 15 seconds). The server write timeout SHALL exceed the largest effective deadline, so the Gateway can always send its own timeout response.

#### Scenario: Allow a slow reporting tool
- **WHEN** `mcp-projects` has an MCP deadline of 60 seconds and an approved tool call takes 40 seconds
- **THEN** the Gateway returns the upstream result instead of a timeout
- **AND** a tool call to `mcp-notes`, which has no override, still ends at 15 seconds

#### Scenario: Reject an out-of-range deadline
- **WHEN** a Gateway configuration sets a target deadline of zero, a negative value or more than the upper bound
- **THEN** startup fails and identifies the setting

### Requirement: Forward negotiation, conditional and idempotency headers
In addition to `Content-Type`, `Accept`, `If-None-Match` and `If-Modified-Since`, the Gateway SHALL forward these client headers on approved REST requests: `Accept-Encoding`, `Content-Encoding`, `Accept-Language`, `If-Match`, `If-Unmodified-Since`, `Range`, `If-Range` and `Idempotency-Key`. It SHALL continue to drop every other client header, including credentials, cookies and forwarding headers.

#### Scenario: Use optimistic concurrency
- **WHEN** a client sends `PUT` with `If-Match: "v3"` and `Idempotency-Key: k1`
- **THEN** the upstream service receives both headers along with the Gateway's internal token
- **AND** it receives no client `Authorization`, `Cookie` or `X-Forwarded-*` header

### Requirement: Pass compressed responses through unchanged
The Gateway SHALL NOT decompress upstream REST responses. A compressed upstream body SHALL reach the client byte-for-byte with its `Content-Encoding`. When the client sends no `Accept-Encoding`, the Gateway SHALL NOT ask the upstream for compression on its behalf.

#### Scenario: Stream a gzip response
- **WHEN** a client sends `Accept-Encoding: gzip` and the upstream returns a gzip body
- **THEN** the client receives the same gzip bytes with `Content-Encoding: gzip`

#### Scenario: Keep identity encoding for plain clients
- **WHEN** a client sends no `Accept-Encoding`
- **THEN** the upstream request carries no `Accept-Encoding` header, and the client receives an uncompressed body

## MODIFIED Requirements

### Requirement: Bound retries
Only the Gateway SHALL retry, and only a bodyless REST GET whose metadata explicitly enables retries (`allowed: true`, `maxRetries` 1 to 3). All operations SHALL default to `allowed: false, maxRetries: 0`. Eligible requests SHALL retry only after a verified pre-send connection failure or HTTP 502 or 503—never after a read timeout, HTTP 504 or post-send reset. Retries SHALL use jittered backoff, honor `Retry-After` and a per-target budget, and share one trace and deadline.

#### Scenario: E09 Count actual sends
- **WHEN** a bodyless GET that explicitly advertises `allowed: true` and `maxRetries: 3` receives repeated 503 responses with enough time left and the retry budget available
- **THEN** the Gateway sends four requests in total and emits one access record with `retry_count` equal to 3
- **AND** an MCP call or a default GET with `allowed: false` gets one send and zero retries

#### Scenario: Never retry ambiguous or post-send failures
- **WHEN** even an explicitly retryable GET hits a read timeout, HTTP 504, or a connection reset after the request bytes were written to the upstream socket
- **THEN** the Gateway makes zero retries so a non-idempotent or slow backend is never hit twice

#### Scenario: Stop early
- **WHEN** a retry succeeds, the configured limit is reached, the client cancels, the original deadline expires, or the target's circuit opens
- **THEN** the Gateway makes no further attempts and counts only retries actually sent

#### Scenario: Exclude ineligible requests
- **WHEN** a GET has a body, retries are not explicitly enabled, a response is 4xx including 429, the method is not GET or the request is an MCP operation
- **THEN** the Gateway makes no retry, including for sign-in and read-only tools

#### Scenario: Retry a verified pre-send connection failure during a rollout
- **WHEN** an explicitly retryable GET fails during DNS lookup, TCP dial (`ECONNREFUSED`), TLS handshake, or before any request bytes are written to the connection
- **THEN** the Gateway retries the GET after a jittered delay and reports `retry_count` equal to the retries sent

#### Scenario: Honor Retry-After
- **WHEN** an explicitly retryable GET receives HTTP 503 with `Retry-After: 1` and more than one second remains before the deadline
- **THEN** the Gateway waits at least one second before the next attempt
- **AND** if the requested delay would pass the deadline, it returns the 503 response without retrying

#### Scenario: Exhaust the retry budget
- **WHEN** retries to one target in the current window already exceed the target's retry budget
- **THEN** the Gateway returns the upstream result without retrying and counts one suppressed retry in its metrics

### Requirement: Honor the full MCP forwarding deadline
Forwarded MCP tool calls and resource reads SHALL enforce the target's effective MCP deadline (default 15 seconds, configurable per target) and caller cancellation, without failing early under a shorter fixed HTTP client timeout.

#### Scenario: Complete a slow upstream MCP operation within budget
- **WHEN** an approved upstream `tools/call` or `resources/read` takes longer than five seconds but finishes within the target's effective MCP deadline
- **THEN** the Gateway returns the upstream result rather than aborting at five seconds
- **AND** an operation exceeding its deadline or canceled by the caller still terminates promptly
