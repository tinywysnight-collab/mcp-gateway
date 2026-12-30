# Spec Delta

## ADDED Requirements

### Requirement: Attribute failed requests safely

Gateway and Go service access records with an error or denial SHALL include a non-empty, bounded reason. Specific reasons SHALL take precedence over generic outcomes. The Gateway SHALL distinguish upstream HTTP responses, transport failures, timeouts, interrupted bodies and confirmed caller cancellations. Diagnostic fields MUST NOT expose raw errors, headers, payloads, query strings, keys or credentials.

#### Scenario: A pooled connection closes before the response

- **WHEN** a forwarded REST request encounters an end of file on a reused connection before response headers
- **THEN** its single access record reports `upstream_disconnect`, the observed cause and connection reuse, HTTP 502, the actual retry count and the response trace ID
- **AND** no field infers that a pod was terminated or that the operation did not run

#### Scenario: A service returns a failure or the response is interrupted

- **WHEN** a service returns an HTTP error response or stops transmitting its response body
- **THEN** the Gateway distinguishes the HTTP result from a failed transfer and preserves the committed status and retry count
- **AND** the service records its own observed outcome for requests that reach the handler

#### Scenario: A retry recovers the request

- **WHEN** a retry-enabled bodyless GET succeeds after an upstream failure
- **THEN** the single successful access record lists the bounded causes of actual retries in order
- **AND** canceled waits and suppressed retries do not count as attempts

#### Scenario: Explain why a connection failure was not retried

- **WHEN** a connection fails before a REST response and the retry policy is disabled or the Gateway has started writing the request
- **THEN** the record distinguishes `policy_disabled` from `request_started` without inferring the business result

#### Scenario: A tool or resource call fails

- **WHEN** a tool returns a business error, a resource handler fails, or the transport disconnects
- **THEN** access records identify the failure without exposing the service error text
- **AND** established tool result codes, metrics and single-send rules stay unchanged

#### Scenario: A caller cancels or access is denied

- **WHEN** the caller cancels a pending request or a specific authorization check fails
- **THEN** the recorded reason preserves cancellation or the authorization failure without reporting an upstream disconnect

### Requirement: Identify operational failures without raw errors

Gateway and Go service failure events SHALL identify the relevant operation or component with a bounded reason for failed startup, failed configuration refresh, failed discovery and timed-out shutdown where applicable. Existing event names, deduplication and retention behavior SHALL be preserved.

#### Scenario: An operator inspects a failed refresh

- **WHEN** a configuration source is unavailable or invalid
- **THEN** the rejection event identifies the component and a safe cause without logging its contents
- **AND** the last valid configuration remains active

#### Scenario: Correlate a connection loss with a rollout

- **WHEN** a server starts shutting down its listeners
- **THEN** it emits `shutdown_started` with a bounded reason and timeout and records `forced_close` and elapsed shutdown time on `stopped`
- **AND** an elapsed shutdown deadline emits `shutdown_timeout`

#### Scenario: Diagnose discovery and lifecycle errors

- **WHEN** a service catalog fails to load or a process fails to start or finish graceful shutdown
- **THEN** the event identifies the target or process, the failure category and applicable retention or timeout information
