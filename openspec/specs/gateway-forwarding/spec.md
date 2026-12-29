# gateway-forwarding Specification

## Purpose

Forward approved requests to their configured service with predictable retries and responses for each protocol.

## Requirements

### Requirement: Select an approved destination
The Gateway SHALL match REST by HTTP method and path template and MCP calls by public tool name and group. It SHALL require a route and its current permission before forwarding to the configured target. Only approved request data SHALL reach the service.

#### Scenario: Enforce the same permission across protocols
- **WHEN** Sam requests `GET /orders/77` without `order.read`
- **THEN** the Gateway refuses the request even though Sam owns order 77
- **AND** knowing a group URL or sending a role header does not change the decision

#### Scenario: Forward a permitted request
- **WHEN** Sam requests `GET /tickets/T9`
- **THEN** the Gateway uses the configured Support destination and the operation `get_ticket` with resource ID `T9`

### Requirement: Bound retries
Only the Gateway SHALL retry a bodyless REST GET with valid, enabled metadata after a transport timeout or HTTP 502, 503 or 504. The default SHALL be three additional attempts. The operation can lower or disable this limit. Attempts SHALL share one trace and the original deadline. Services SHALL NOT add retries.

#### Scenario: E09 Count actual sends
- **WHEN** a default GET receives repeated 503 responses with enough time left
- **THEN** the Gateway sends four requests in total and emits one access record with `retry_count` equal to 3
- **AND** an MCP call for the same operation gets one send and zero retries

#### Scenario: Stop early
- **WHEN** a retry succeeds, the configured limit is reached, the client cancels or the original deadline expires
- **THEN** the Gateway makes no further attempts and counts only retries actually sent

#### Scenario: Exclude ineligible requests
- **WHEN** a GET has a body, retries are disabled, a response is 4xx including 429, the method is not GET or the request is an MCP operation
- **THEN** the Gateway makes no retry, including for sign-in and read-only tools

### Requirement: REST responses
REST business responses SHALL carry `X-Trace-Id` matching the access log. JSON successes SHALL use one `data` and `meta.traceId` envelope. Errors SHALL use the actual HTTP 4xx or 5xx status and `application/problem+json` as defined in `docs/API-Responses.md`.

#### Scenario: Preserve a valid success
- **WHEN** a service returns a valid business result
- **THEN** the client gets the result once, with matching trace IDs and a `meta.nextCursor` only if another list page exists
- **AND** an empty list remains an empty array, a 201 retains its Location header and a 204 has no body

#### Scenario: Return a safe problem
- **WHEN** a request fails authentication, authorization or execution
- **THEN** the problem includes `type`, `title`, matching `status`, stable `code`, safe `detail` and matching `traceId`
- **AND** it contains no credentials, internal address, stack trace or raw upstream error

### Requirement: Native protocol formats
The Gateway SHALL preserve the negotiated MCP message format and original OpenAPI document structure without a REST envelope.

#### Scenario: Distinguish errors at different stages
- **WHEN** a hidden tool is requested or an allowed tool fails its record check
- **THEN** the hidden name yields a JSON-RPC error and the failed record check yields a tool result with `isError` set to true and no protected data
