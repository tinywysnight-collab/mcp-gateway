# Spec Delta

## MODIFIED Requirements

### Requirement: Native protocol formats
The Gateway SHALL preserve the negotiated MCP message format, including tool `structuredContent`, tool and resource `_meta`, server `instructions` and original OpenAPI document structure without a REST envelope. The only new exception is the Gateway-owned key `com.example.gateway/errorCode` at the top level of a tool result's `_meta`. The Gateway SHALL remove that key from upstream tool results before forwarding them.

#### Scenario: Distinguish errors at different stages
- **WHEN** a hidden tool is requested or an allowed tool fails its record check
- **THEN** the hidden name yields a JSON-RPC error and the failed record check yields a tool result with `isError` set to true and no protected data
- **AND** neither response contains a Gateway forwarding code

#### Scenario: Preserve MCP Apps structured content on tool calls
- **WHEN** `a2ui` returns a `render_table_view` result containing both text `content` and `structuredContent.a2ui`
- **THEN** the Gateway returns both fields unmodified in the native MCP response

#### Scenario: Reject a forged Gateway code without losing business metadata
- **WHEN** an upstream success or tool error includes `com.example.gateway/errorCode` alongside its own result metadata
- **THEN** the client receives the original outcome, content, structured content and all other metadata without the reserved key
- **AND** the key changes neither the access reason nor the overload, circuit or retry counts
- **AND** the reservation has no effect on tool listings, permission and retry declarations, resource metadata or nested content

### Requirement: Honor the full MCP forwarding deadline
Forwarded MCP tool calls and resource reads SHALL enforce the target's effective MCP deadline (default 15 seconds, configurable per target) and caller cancellation according to the negotiated revision, without failing early under a shorter fixed HTTP client timeout. The deadline SHALL include session acquisition. Each caller, including the one starting a shared handshake, SHALL be able to stop waiting independently.

#### Scenario: Complete a slow upstream MCP operation within budget
- **WHEN** an approved upstream `tools/call` or `resources/read` takes longer than five seconds but finishes within the target's effective MCP deadline
- **THEN** the Gateway returns the upstream result instead of aborting at five seconds
- **AND** an operation exceeding its deadline or canceled by the caller still terminates promptly

#### Scenario: Disconnect on an earlier protocol revision
- **WHEN** a `2025-06-18` or `2025-11-25` HTTP client disconnects without a cancellation matched to the in-flight request
- **THEN** disconnect alone does not establish caller cancellation or a target failure
- **AND** pending work remains bounded by the original deadline, releases its slots on termination and is never replayed
- **AND** a notification on an unrelated stateless request with the same JSON-RPC ID cannot cancel the operation

#### Scenario: Cancel a tool call
- **WHEN** a pending call receives a valid correlated cancellation, including closure of its `2026-07-28` response stream
- **THEN** the Gateway stops waiting, propagates cancellation to any in-flight operation and promptly releases that call's target and global slots
- **AND** it sends no further messages for the canceled call, performs no replay and records no artificial deadline or internal JSON-RPC error

#### Scenario: Leave a shared handshake independently
- **WHEN** two callers share a pending stateless handshake and either the initiating caller or the later caller cancels
- **THEN** the canceled call releases its slots without waiting for the handshake and sends no operation
- **AND** the remaining caller can complete using that handshake and its own credentials and deadline
- **AND** the Gateway closes any unclaimed stateful session and bounds unfinished handshakes even after all callers leave

#### Scenario: Share a handshake timeout
- **WHEN** one shared handshake reaches its deadline while two active tool callers are waiting, including a later caller with time left
- **THEN** both receive `UPSTREAM_TIMEOUT` from that single handshake and neither sends a tool operation
- **AND** an earlier cancellation already recorded for a different caller remains final

## ADDED Requirements

### Requirement: Identify Gateway forwarding failures in MCP tool results
For a target refusal, timeout or other forwarding failure on an approved `tools/call`, the Gateway SHALL return a native error result with `isError: true`, safe text and a string in `result._meta["com.example.gateway/errorCode"]` when the caller can still receive a reply. The forwarding codes SHALL be limited to `OVERLOADED`, `CIRCUIT_OPEN`, `UPSTREAM_TIMEOUT` and `UPSTREAM_FAILURE`. The Gateway SHALL NOT automatically retry a sent call.

#### Scenario: Recognize a refusal before sending
- **WHEN** an authorized tool call is rejected by the target concurrency limit or by an open circuit including a full half-open probe limit
- **THEN** the client receives `OVERLOADED` or `CIRCUIT_OPEN` respectively, with text stating the call was not sent and warning against automatic retries
- **AND** the Gateway sends no operation to the target

#### Scenario: Recognize an expired forwarding deadline
- **WHEN** the effective target deadline expires while waiting for a session or a tool reply and the caller is still connected
- **THEN** the Gateway returns `UPSTREAM_TIMEOUT` without claiming that the operation had no effect
- **AND** it sends at most one tool request, even if the upstream later completes the operation

#### Scenario: Protect details of other upstream failures
- **WHEN** a transport failure, an unusable reply or an upstream JSON-RPC error other than a matched tool parameter rejection prevents a usable tool result before the deadline
- **THEN** the Gateway returns `UPSTREAM_FAILURE` without exposing the raw error, host, service identifiers, credentials, arguments, upstream body or stack trace
- **AND** it never replays a sent operation

#### Scenario: Handle an upstream tool parameter rejection
- **WHEN** the upstream returns a valid JSON-RPC `-32602` response matching the forwarded `tools/call`
- **THEN** the Gateway preserves its external tool error format with `isError: true`, safe parameter guidance and no Gateway forwarding code
- **AND** it exposes no upstream message or error data and sends no second request
- **AND** a session setup error with the same number is a forwarding failure, independent of the tool arguments

#### Scenario: Avoid suggesting an automatic replay
- **WHEN** the Gateway returns either `UPSTREAM_TIMEOUT` or `UPSTREAM_FAILURE`
- **THEN** the text says that the outcome is unconfirmed, directs the caller to check operation status first and warns against automatic retries
- **AND** neither text nor metadata asserts that the operation was unsent or had no effect

#### Scenario: Keep protocol and authorization failures separate
- **WHEN** the Gateway rejects a malformed request, invalid resource identifier, unknown tool or unauthorized call before forwarding
- **THEN** it retains the applicable HTTP or JSON-RPC error and reveals no target capacity, circuit state or forwarding code
- **AND** an internal token issuance failure keeps its generic safe error without a forwarding code

#### Scenario: Serve clients using each supported revision
- **WHEN** the same approved call reaches a full target using MCP `2025-06-18`, `2025-11-25` and `2026-07-28` separately
- **THEN** each reply matches its request ID and uses its revision's result format, including `resultType: "complete"` for `2026-07-28`
- **AND** a client ignoring metadata can identify the failure from `isError` and text alone without decoding any REST fields
