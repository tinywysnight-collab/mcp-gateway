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

### Requirement: REST responses
Every REST response from the Gateway SHALL carry `X-Trace-Id` matching the access log. For proxied upstream responses, the Gateway SHALL stream 2xx and 4xx/5xx status codes, content types, and bodies as pure passthrough without enforcing a `data`/`meta.traceId` JSON envelope or rewriting domain error codes, SHALL preserve 204 and 304 without bodies, and SHALL strip unsafe headers and internal redirects. Gateway-originated errors SHALL use `application/problem+json` with generic Gateway codes.

#### Scenario: Preserve a valid success
- **WHEN** an upstream REST service returns HTTP 200 with a JSON envelope, another JSON shape, text, or binary data, HTTP 201 with a relative `Location`, HTTP 204, or HTTP 304
- **THEN** the Gateway streams the upstream status, `Content-Type`, safe headers, and unmodified body once with matching `X-Trace-Id`
- **AND** HTTP 204 and HTTP 304 have no body and a relative 201 `Location` is preserved

#### Scenario: Forward upstream REST errors without domain code rewriting
- **WHEN** an upstream REST service returns HTTP 404 with a service-defined code such as `REPORT_NOT_FOUND`, HTTP 409 with a service-defined conflict code such as `INVENTORY_CONFLICT`, or HTTP 422 with field-level validation `errors`
- **THEN** the Gateway forwards the exact HTTP status code, `Content-Type`, safe headers such as `Retry-After`, and unmodified error body with `X-Trace-Id` set to the Gateway trace
- **AND** the Gateway does not rewrite HTTP 409 to `ORDER_CONFLICT` or strip upstream error details

#### Scenario: Filter unsafe upstream headers and internal redirects
- **WHEN** an upstream REST response includes hop-by-hop headers, `Set-Cookie`, `WWW-Authenticate`, `Server`, `X-Powered-By`, `Access-Control-*`, `Strict-Transport-Security`, an absolute internal `Location`, or an HTTP 302 redirect
- **THEN** the Gateway strips hop-by-hop and security-sensitive headers while preserving safe response headers such as `ETag`, `Cache-Control`, `Retry-After`, and relative `Location`
- **AND** an upstream 3xx redirect (other than 304) or an unsafe non-relative `Location` header is rejected with Gateway HTTP 502 `BAD_GATEWAY` in `application/problem+json`

#### Scenario: Return a safe problem
- **WHEN** a REST request fails Gateway authentication, authorization, route lookup, catalog matching, validation, or upstream transport
- **THEN** the problem includes `type`, `title`, matching `status`, a generic Gateway `code`, safe `detail` and matching `traceId` and `X-Trace-Id`
- **AND** it contains no credentials, internal address, stack trace or raw transport error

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

### Requirement: Forward MCP resources for visible group services
For `/mcp/{group}`, the Gateway SHALL expose `resources/list` and proxy `resources/read` over mTLS for discovered resources of services with visible tools in that group. For non-anonymous services, each resource SHALL require its own declared `_meta["com.example/permission"]` granted to the caller rather than inheriting a tool permission. Unknown or unauthorized URIs SHALL be rejected without contacting any upstream, preserving `mimeType`, contents, and `_meta`.

#### Scenario: Serve an A2UI MCP App shell resource through Gateway
- **WHEN** a client on `/mcp/a2ui` calls `resources/list` and then `resources/read` for `ui://company-a2ui/shell.html`
- **THEN** the Gateway lists the discovered resource and proxies `resources/read` to `a2ui` over mTLS with trace propagation
- **AND** the response preserves `mimeType`, the HTML shell text and `_meta.ui.csp`

#### Scenario: Isolate resources by tool group
- **WHEN** an authenticated client on `/mcp/orders` requests `resources/list` or `resources/read` for `ui://company-a2ui/shell.html`
- **THEN** the Gateway does not expose the `a2ui` resource on `/mcp/orders` and sends zero requests to `a2ui`

#### Scenario: Enforce each non-anonymous resource's own permission
- **WHEN** an authenticated service exposes `get_order` (`order.read`), `refund_order` (`order.admin`), and a resource `ui://orders/audit.html` declaring `_meta["com.example/permission"] = "order.admin"`
- **THEN** a user holding only `order.read` does not see `ui://orders/audit.html` in `resources/list` and receives an unknown-resource error on `resources/read` with zero upstream calls
- **AND** a user holding `order.admin` can read `ui://orders/audit.html` with an internal token whose `permissions` array contains `"order.admin"`

### Requirement: Forward anonymous MCP calls over mTLS without user tokens
When forwarding an approved `tools/call` or `resources/read` for an explicitly configured anonymous MCP group targeting an `anonymous: true` service, the Gateway SHALL authenticate to the upstream over mutual TLS, propagate the trace context, and omit any per-user `Authorization` bearer token.

#### Scenario: Proxy an anonymous A2UI render call over mTLS
- **WHEN** an unauthenticated client calls `render_table_view` on `/mcp/a2ui`
- **THEN** the Gateway connects to `a2ui` over mTLS verifying its configured server name, forwards the call with trace headers and no `Authorization` header, and returns the tool result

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

### Requirement: Honor the full REST forwarding deadline
Forwarded REST requests SHALL use a forwarding HTTP client without the fixed five-second discovery client timeout so the per-request REST forwarding deadline (default twenty seconds, configurable) and caller cancellation control upstream completion.

#### Scenario: Complete a slow upstream REST request beyond five seconds
- **WHEN** an approved upstream REST endpoint responds in more than five seconds but within the configured REST forwarding deadline
- **THEN** the Gateway returns the upstream response without timing out at five seconds or triggering unnecessary GET retries
- **AND** a request exceeding the configured REST forwarding deadline or canceled by the caller terminates promptly with HTTP 504 `UPSTREAM_TIMEOUT`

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

### Requirement: Abort truncated REST response streams and settle outcomes after body transfer
When streaming an upstream REST response body after committing response headers, the Gateway SHALL wait for the upstream body read to finish before recording final access and circuit outcomes. If the upstream response stream fails or times out mid-body while the client is still connected, the Gateway SHALL abort the downstream HTTP stream without writing a clean chunk terminator or trailing error payload and SHALL record an error outcome.

#### Scenario: Abort a chunked REST response when the upstream disconnects mid-body
- **WHEN** an upstream REST service flushes HTTP 200 chunked headers and closes or stalls past the forwarding deadline before completing the response body
- **THEN** the Gateway aborts the downstream stream so the client observes an incomplete transfer rather than a valid HTTP 200 body, and records `decision: "allow"` and `outcome: "error"` on the access entry

### Requirement: Reclaim stale upstream clients and stateless MCP sessions on route changes
When `routes.yaml` reloads and changes a service's address or MCP path or removes a service, the Gateway SHALL evict and close cached HTTP client idle pools and shared stateless MCP client sessions associated with endpoints no longer present in the active route table without interrupting in-flight calls.

#### Scenario: Evict an old upstream MCP session and HTTP pool after a route address update
- **WHEN** `routes.yaml` updates a service to a new `host:port` or removes the service and discovery completes
- **THEN** the Gateway removes the retired endpoint's cached HTTP clients and shared MCP session, closes them outside the session lock, and keeps unchanged target sessions active

### Requirement: Isolate resource results on shared sessions

The Gateway SHALL forward each authorized MCP resource read with the current request's identity and trace. A shared upstream session MUST NOT satisfy a read from a prior caller's result. The Gateway SHALL preserve the resource cache scope and lifetime for the requesting client.

#### Scenario: Two authorized users read one private resource

- **WHEN** two users with equal permissions read one private resource within its positive cache lifetime through the same Gateway replica
- **THEN** the upstream receives both reads with the corresponding identities
- **AND** each user receives only their own result and the original cache hints

### Requirement: Relay client-driven input requests

For MCP 2026-07-28 the Gateway SHALL relay input requests for tools and resources to the original client. Each continuation MUST pass the usual authorization checks and preserve the client's supported input capabilities, opaque state and answers. The Gateway MUST NOT autonomously repeat a sent operation to fulfill an input request.

#### Scenario: A client confirms a tool or resource operation

- **WHEN** the service requests confirmation and the client returns an answer with the supplied state
- **THEN** the service receives one authenticated request per round and the client receives the completed result
- **AND** the input request and answer do not appear in access logs

#### Scenario: A legacy client cannot continue

- **WHEN** a service requests a continuation for a 2025-06-18 or 2025-11-25 client
- **THEN** the client receives a clear version error and the service receives exactly one request

### Requirement: Allow service responses within forwarding deadlines

The standard Go business listener SHALL allow writes beyond the maximum supported Gateway forwarding deadline of 300 seconds. The dedicated health listener SHALL keep its independent short timeouts.

#### Scenario: Complete a slow report

- **WHEN** a request under a 60-second forwarding deadline produces its response after 46 seconds
- **THEN** the business listener can send the complete response without terminating the connection at 45 seconds
