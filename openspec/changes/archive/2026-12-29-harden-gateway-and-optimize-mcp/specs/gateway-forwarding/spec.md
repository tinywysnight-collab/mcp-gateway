# Spec Delta

## ADDED Requirements

### Requirement: Reuse stateless upstream MCP sessions with isolated call credentials
When forwarding approved MCP tool calls or resource reads to a stateless upstream endpoint, the Gateway SHALL reuse an initialized upstream session instead of repeating the handshake on every call. Each forwarded operation SHALL carry only its own scoped internal token and trace context, send at most one operation request without retrying a sent call, and never share a stateful upstream session.

#### Scenario: Isolate concurrent callers on a shared stateless session
- **WHEN** multiple callers invoke `tools/call` or `resources/read` against the same stateless upstream endpoint
- **THEN** the Gateway reuses the upstream session after one handshake while injecting each call's own internal token and trace headers
- **AND** handshake messages carry no user bearer token and any upstream that assigns a session ID is closed after the single call rather than shared

#### Scenario: Recover from a closed local session without retrying sent calls
- **WHEN** a cached stateless session fails before sending the outbound operation request versus failing after the request was sent
- **THEN** an unsent call reconnects once and sends at most one operation request, whereas a sent call fails without a second upstream attempt

### Requirement: Honor the full MCP forwarding deadline
Forwarded MCP tool calls and resource reads SHALL enforce the Gateway's fifteen-second operation deadline and caller cancellation without failing early under a shorter fixed HTTP client timeout.

#### Scenario: Complete a slow upstream MCP operation within budget
- **WHEN** an approved upstream `tools/call` or `resources/read` takes longer than five seconds but finishes within fifteen seconds
- **THEN** the Gateway returns the upstream result rather than aborting at five seconds
- **AND** an operation exceeding its deadline or canceled by the caller still terminates promptly
