# Spec Delta

## ADDED Requirements

### Requirement: Prevent implicit transport replay and reuse connections across retries
The Gateway's outbound HTTP transport SHALL NOT implicitly replay any request on a reused connection after writing request bytes, including bodyless `GET` requests and bodyless requests carrying `Idempotency-Key`. Before closing an HTTP 502 or 503 response to retry an eligible `GET`, the Gateway SHALL drain up to 4 KiB of the response body so the mutual TLS connection returns to the idle pool.

#### Scenario: Prevent silent transport replay on a reused connection
- **WHEN** a pooled keep-alive connection is closed by the upstream after reading a non-opted-in `GET` (`allowed: false`) or a bodyless request carrying `Idempotency-Key`, or after reading an opted-in `GET` (`allowed: true`)
- **THEN** the non-opted-in request reaches the upstream once with `retry_count` equal to 0 and fails without silent standard-library replay, and an opted-in `GET` never exceeds `1 + maxRetries` upstream invocations with `retry_count` matching the extra invocations

#### Scenario: Reuse the mTLS connection across 502 or 503 retries
- **WHEN** an explicitly retryable `GET` receives an HTTP 502 or 503 response with a small problem body (up to 4 KiB) followed by a retry
- **THEN** the Gateway drains the bounded error body before closing so the retry can reuse the existing mutual TLS connection without an extra handshake

### Requirement: Separate internal token signing failures from client token expiry
When internal token issuance fails after the Gateway has authorized a REST request, the Gateway SHALL return HTTP 401 `UNAUTHENTICATED` if the client's bearer token expired before forwarding, and SHALL return HTTP 500 `INTERNAL` with `decision` set to `allow`, `outcome` set to `error`, and `reason` set to `token_issue_failed` if internal signing fails for any other reason.

#### Scenario: Separate internal signing failures from expired client tokens
- **WHEN** an authorized REST request fails internal token issuance because of an unexpected internal signing error versus because the client's bearer token crossed its expiration timestamp before forwarding
- **THEN** the internal signing error returns HTTP 500 `INTERNAL` with `decision` recorded as `allow`, `outcome` as `error`, and `reason` as `token_issue_failed`, whereas an expired client token returns HTTP 401 `UNAUTHENTICATED`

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
- **WHEN** a retry succeeds, the configured limit is reached, the client cancels, the original deadline expires, or the target's circuit opens during backoff before the next attempt is transmitted
- **THEN** the Gateway makes no further attempts, counts only retries actually sent (0 when only the initial attempt or zero attempts were sent), and refunds any retry-budget token reserved for the unsent attempt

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
