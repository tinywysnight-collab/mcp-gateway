# request-observability Specification

## Purpose

Allow operators to follow an access decision across services without putting credentials or private data in telemetry.

## Requirements

### Requirement: Structured access and event records
Each process SHALL write one JSON object per line to stdout with UTC `time`, `level`, `service`, `log_type`, `event` and `msg`. It SHALL separate access records from startup, reload, key rotation and discovery events. Field names SHALL be unique and use snake_case. Durations, status codes and counts SHALL be numbers.

#### Scenario: Inspect a policy update and a catalog failure
- **WHEN** a policy loads and a later discovery refresh fails
- **THEN** distinct event records identify the loaded version and unavailable target, with the process that wrote each record in `service`

### Requirement: Audit each request
Each process SHALL record one access entry per incoming REST request or MCP operation, including denials, catalog reads, and early rejections. Entries SHALL separate authorization decision from execution outcome, preserve specific failure reasons over missing-group diagnostics, and include the applicable `docs/Observability.html` fields (`trace_id`, `span_id`, `duration_ms`, and verified `username` when present). Trace sampling SHALL NOT suppress access records.

#### Scenario: E10 Follow an allowed call and a denial
- **WHEN** Alex calls `get_note` for `N-101` through `workspace` and Sam tries the same tool
- **THEN** Alex’s Gateway entry links verified tenant and subject, known client, caller, target, group, operation, approved resource ID, permission, policy version, decision, outcome, status, duration, retry count, trace ID, and span ID
- **AND** `mcp-notes` records the same user and `trace_id` with a distinct child `span_id` and the Gateway as caller, while Sam’s denied call has a separate Gateway trace and no `mcp-notes` call

#### Scenario: Trace a user through either mode
- **WHEN** the Gateway authenticates a user and the service verifies the internal token
- **THEN** their access records agree on `trace_id`, `tenant_id`, `user_id`, and verified `username` (when non-empty) using the local tenant and account or the verified Entra tenant, user object ID, and `preferred_username`, while downstream services record their own child `span_id`
- **AND** failed authentication leaves unverified user fields empty and no record includes tokens, passwords or group membership lists

#### Scenario: Distinguish transport success from a tool error
- **WHEN** a permitted call receives HTTP 200 with an MCP execution error
- **THEN** the Gateway records an allow decision and error outcome and uses `mcp_error` zero unless the response contains a JSON-RPC error code

#### Scenario: Audit every early denial and catalog read at a receiving service
- **WHEN** a receiving REST or MCP service handles an allowed or denied `GET /openapi.json`, a catalog-denied MCP `tools/list`, an unknown MCP tool or resource, an invalid `resourceParam`, a missing header, an unverified TLS peer, or an unmatched HTTP path
- **THEN** each case writes exactly one `log_type: "access"` record with the appropriate `decision` (`allow` or `deny`), `outcome`, `reason`, and bounded `operation` (`unverified` or `unmatched` for unauthenticated/unrecognized targets)

#### Scenario: Preserve specific failure reasons for groupless Entra tokens
- **WHEN** an authenticated Entra user whose token lacks `groups` sends a JSON-RPC batch (`batch_not_supported`), requests an unknown MCP group or REST route (`not_found` / `route_not_found`), or hits load shedding (`overloaded`) versus failing a permission check on a valid route
- **THEN** the Gateway access record preserves the specific protocol, routing, or resilience `reason` on non-permission failures while still recording `groups_missing` on permission denials

### Requirement: Trace each request
The Gateway SHALL start a trace before authentication. Services—including standalone per-route or MCP decorators—SHALL continue it only after authenticating the direct caller's mutual TLS certificate chain, using distinct child spans for verified peers and a new root trace otherwise. Each process SHALL send traces to the OpenTelemetry Collector over HTTP using the OpenTelemetry Protocol (OTLP).

#### Scenario: Inspect exported spans
- **WHEN** the trace collector receives spans from an allowed call across two services
- **THEN** the spans share a trace ID and have different span IDs

#### Scenario: Ignore spoofed trace headers from unverified peers
- **WHEN** an unverified TLS caller sends a `traceparent` header to a standalone service middleware or registry handler
- **THEN** the service starts a fresh trace ID rather than adopting the unverified caller's `traceparent`

### Requirement: Expose Prometheus metrics inside each process
The Gateway SHALL embed a Prometheus exporter exposing only its local registry at `GET /metrics` on a separate internal HTTPS listener without requiring a Prometheus URL, sidecar, or metrics collector, and SHALL NOT push metrics over OTLP. The scrape endpoint SHALL stay outside client listeners, business routes, OpenAPI and MCP discovery. Zero-SDK business services MAY expose metrics using their own language stack and monitoring conventions without depending on Gateway internal packages.

#### Scenario: E17 Scrape the running processes
- **WHEN** a trusted monitoring client scrapes the Gateway with no Prometheus server or trace collector running
- **THEN** the Gateway returns its Prometheus data with HTTP 200 in the native exposition format
- **AND** calling the same path on an application port never returns metrics or forwards the request
- **AND** scraping does not change business request counts, durations or retries

#### Scenario: E17 Restrict who can scrape
- **WHEN** a peer requests metrics in either authentication mode
- **THEN** the listener requires mutual TLS (mTLS) and checks the verified monitoring identity for the receiver's current `metrics.read` grant on every request
- **AND** an absent or untrusted certificate, a user token alone, a catalog grant or a revoked grant on a reused connection yields no metrics
- **AND** the scrape grant alone gives no catalog, business or user access

### Requirement: Count incoming requests and actual retries
Each process SHALL increment `gateway_requests_total` and observe `gateway_request_duration_seconds` once per incoming REST request or MCP operation, including early denials. The Gateway SHALL add only additional sends to `gateway_retries_total`. All three families SHALL use the bounded labels in [the monitoring guide](../../../../../docs/Observability.html). Trace sampling SHALL NOT affect these measurements.

#### Scenario: E17 Distinguish denials and errors
- **WHEN** one tool call succeeds, one is denied at the Gateway and one allowed call returns an MCP tool error over HTTP 200
- **THEN** the Gateway counter and histogram count each increase by three in total
- **AND** the decision and outcome pairs are `allow/success`, `deny/denied` and `allow/error`
- **AND** the denied call adds no request at the target

#### Scenario: E17 Count a retried GET
- **WHEN** one authorized GET reaches Orders four times due to repeated HTTP 503 responses
- **THEN** the Gateway records one request, one duration covering all attempts and three retries
- **AND** Orders records four incoming requests and the equivalent MCP call adds zero retries

### Requirement: Discover individual replicas with ServiceMonitor
In Kubernetes the Gateway SHALL have an internal Service with a named `metrics` port and a ServiceMonitor selected by Prometheus Operator. Prometheus SHALL scrape each matching ready endpoint over mTLS at `/metrics` with server name verification. Only the monitoring workload SHALL be allowed to reach that port.

#### Scenario: E18 Discover a new replica
- **WHEN** the Gateway scales from one ready pod to two and discovery and scraping complete
- **THEN** each Gateway replica has one distinct target with `up=1`
- **AND** no application setting or static target list changes and no application needs Kubernetes discovery permissions

#### Scenario: E18 Check selection and isolation
- **WHEN** the monitor selects no Service or refers to an unknown Service port
- **THEN** no target is discovered for that monitor
- **AND** with valid discovery but an incorrect server name or a revoked scrape grant the target is down, no metrics are returned and normal application traffic continues

### Requirement: Protect sensitive telemetry
Logs, spans and metrics SHALL exclude credentials, raw headers, request bodies and tool arguments. Only access logs SHALL carry approved user and resource references. Spans and metric labels SHALL exclude usernames, user IDs, record IDs, raw URLs, query strings, and raw HTTP methods on health endpoints. Metric labels SHALL also exclude tenant and trace IDs, group values and arbitrary client input.

#### Scenario: Verify redaction
- **WHEN** test requests contain distinct markers in credentials, private arguments, headers and queries
- **THEN** no marker appears in captured logs, spans or the scraped response and failed authentication leaves unverified identity fields empty

#### Scenario: Keep metric series bounded under arbitrary methods on health endpoints
- **WHEN** unauthenticated clients send dozens of distinct arbitrary HTTP method names to `/healthz` or `/readyz`
- **THEN** the Gateway returns HTTP 405 with `Allow: GET`, records fixed `operation: "health"` and `reason: "method_not_allowed"`, and creates no per-method Prometheus metric series, span names, or log values

### Requirement: Audit anonymous MCP groups and resource operations
The Gateway SHALL emit one structured access log entry and metric observation for every incoming `resources/list`, `resources/read` and anonymous MCP tool group request. Anonymous entries SHALL set `caller` to `"anonymous"` with empty user identity fields, record `tool_group`, `decision`, `outcome`, `status` and `trace_id`, and SHALL exclude unknown resource URIs and resource content from logs, spans and metric labels.

#### Scenario: Audit an anonymous A2UI tool call and resource read
- **WHEN** an unauthenticated client invokes `render_table_view` and `resources/read` for `ui://company-a2ui/shell.html` on `/mcp/a2ui`
- **THEN** the Gateway writes one access entry per request with `caller: "anonymous"`, `tool_group: "a2ui"`, `decision: "allow"`, `outcome: "success"`, `target_service: "a2ui"` and a shared trace ID propagated to `a2ui`
- **AND** neither logs nor Prometheus metrics contain resource HTML payloads or tool arguments

#### Scenario: Redact unknown resource URIs
- **WHEN** a client calls `resources/read` with an unrecognized URI containing a private marker
- **THEN** the Gateway denies the request, records `operation: "unmatched"` and `outcome: "denied"`, and omits the raw URI marker from logs, spans and metrics

### Requirement: Record configured targets and groups on access
Gateway access logs SHALL include the configured service identifier in `target_service` when resolved, preserve the address in `target` and include a recognized MCP group in `tool_group` even on early authentication or authorization failure. These fields SHALL exclude unrecognized path segments and client-provided identifiers.

#### Scenario: Audit known targets
- **WHEN** the Gateway forwards an authenticated business request or an anonymous A2UI call
- **THEN** its single access record distinguishes the logging service, target service and target address

#### Scenario: Audit an early denial
- **WHEN** a request to a configured MCP group fails with HTTP 401 or 403 before tool selection
- **THEN** the access record names that group without inventing a target or user identity
- **AND** an unrecognized group does not appear in logs or metric labels

### Requirement: Record the client network address
Each Gateway access record SHALL include `client_ip`. With a configured trusted proxy hop count of N greater than zero, it SHALL be the Nth address from the right of the `X-Forwarded-For` values; otherwise it SHALL be the TCP peer address. Missing or malformed headers SHALL fall back to the peer address. The Gateway SHALL NOT forward the header upstream or use the address for authorization. The address SHALL appear only in access records, never in metric labels or spans.

#### Scenario: Record the address behind a trusted reverse proxy
- **WHEN** the trusted proxy hop count is 1 and the upstream reverse proxy forwards a request with `X-Forwarded-For: 198.51.100.7, 203.0.113.9`
- **THEN** the access record has `client_ip` equal to `203.0.113.9`

#### Scenario: Ignore a spoofed header without a trusted proxy
- **WHEN** the trusted proxy hop count is 0 and a client sends `X-Forwarded-For: 10.0.0.1`
- **THEN** the access record uses the TCP peer address, and no metric or span contains either address

### Requirement: Measure authorized MCP tool outcomes
The Gateway SHALL increment `gateway_mcp_tool_calls_total{target,result}` once per completed authorized `tools/call` with a resolved target, including target refusals and confirmed cancellations. The target SHALL be the configured service ID. The result SHALL be one of `success`, `tool_error`, `overloaded`, `circuit_open`, `upstream_timeout`, `upstream_failure`, `gateway_error`, `invalid_params` or `canceled`. Existing request, duration, shed, circuit and retry metrics SHALL keep their meaning.

#### Scenario: Correlate a target rejection across signals
- **WHEN** an allowed tool call returns HTTP 200 with a Gateway overload error
- **THEN** exactly one access record has the trace ID, actual HTTP status, decision `allow`, outcome `error`, reason `overloaded`, `mcp_error` zero and `retry_count` zero
- **AND** the span indicates error, the generic request and duration count increase once, and the tool result `overloaded` and target shed counters each increase once
- **AND** no trace sampling decision suppresses the access record or counters

#### Scenario: Distinguish failure sources
- **WHEN** the Gateway observes a successful tool result, an upstream `isError` result, an open circuit, a forwarding or shared handshake timeout, another forwarding failure or a local token issuance failure
- **THEN** it records respectively `success`, `tool_error`, `circuit_open`, `upstream_timeout`, `upstream_failure` or `gateway_error`
- **AND** each failure has an error outcome and the matching bounded reason, with `mcp_error` zero for a returned tool result
- **AND** neither arbitrary metadata nor an error message, input, URL, user, trace ID or resource ID becomes a metric label

#### Scenario: Separate parameter errors from availability failures
- **WHEN** an authorized call fails local resource validation or its forwarded tool request receives a matching upstream JSON-RPC `-32602` error
- **THEN** each call contributes one `invalid_params` result and no Gateway availability failure
- **AND** the access record uses `mcp_error=-32602` for an external JSON-RPC error and zero for a sanitized tool result
- **AND** an ordinary upstream `isError` result stays `tool_error` even if its text mentions invalid input

#### Scenario: Observe a confirmed cancellation
- **WHEN** a version-appropriate cancellation ends an authorized pending call before any terminal result or deadline
- **THEN** the Gateway records one `canceled` result, an allow decision, error outcome, reason `canceled`, zero retries and `mcp_error=0`
- **AND** the access record shows `http_status=0` if no response headers were written and preserves the committed status otherwise
- **AND** no synthetic `-32603`, shed, timeout or circuit failure is attributed to this cancellation
- **AND** a legacy disconnect alone cannot produce a `canceled` result

#### Scenario: Keep unrelated operations out of tool traffic
- **WHEN** the Gateway processes global admission failures, authorization denials, unknown tools, pings, discovery, resource reads or REST traffic
- **THEN** those requests retain ordinary audit and request accounting without increasing any authorized tool outcome count

### Requirement: Expose a baseline for every tool outcome
Before accepting traffic for a configured target, each Gateway replica SHALL expose zero-valued time series for all nine results of that target. Initialization SHALL NOT count as a call or reset any existing series when a target remains configured. A missing baseline SHALL NOT be presented as evidence of zero failures.

#### Scenario: Observe the first overload burst
- **WHEN** a fresh Gateway is scraped before traffic and again after 3,840 successes and 2,160 target refusals within one 30-second scrape interval
- **THEN** all nine results for that target exist at zero on the first scrape and the second exposes both increments
- **AND** the first measurable interval shows a 64% success ratio and a 36% overload ratio even if no further calls arrive

#### Scenario: Preserve counters across configuration updates
- **WHEN** routes or permissions reload after traffic has reached a configured target
- **THEN** each existing counter keeps its value and no new series appears for an unconfigured target
- **AND** a rejected update leaves the active target set and its counters unchanged

### Requirement: Display tool outcomes separately from Gateway failures
Both Helm and Minikube dashboards SHALL show successful calls per second and ratios for success, all unsuccessful tool outcomes, `tool_error`, Gateway availability failures and target overload. All ratios SHALL use eligible tool calls summed across replicas per target. Exclude `invalid_params` and `canceled` and show them separately alongside global shedding. The Gateway failure numerator SHALL include only `overloaded`, `circuit_open`, `upstream_timeout`, `upstream_failure` and `gateway_error`.

#### Scenario: Reconcile HTTP success with tool failure
- **WHEN** a fully covered target has 3,840 successes and 2,160 overload refusals in 6,000 HTTP 200 tool replies over a common interval
- **THEN** the success ratio is 64% and the overall failure, Gateway failure and target overload ratios are each 36%
- **AND** overload is counted once in each relevant numerator without adding any generic request, circuit or shed counter to the denominator

#### Scenario: Separate tool errors and invalid parameters
- **WHEN** 70 calls succeed, 30 return upstream `isError`, five receive confirmed tool parameter errors and two callers cancel
- **THEN** 100 calls are eligible, tool failures account for 30%, Gateway failures account for 0% and no availability or overload alert fires
- **AND** the five invalid calls and two cancellations remain visible outside the ratios

#### Scenario: Weight replicas by traffic
- **WHEN** one replica sees 90 successes and another sees ten failures at the same target over the same interval
- **THEN** the combined failure ratio is 10% even with unequal replica traffic
- **AND** with complete coverage a target with only successes shows zero failures and an idle target shows no ratio

### Requirement: Expose monitoring coverage through rollout and rollback
Both dashboards SHALL keep the generic request panels and show, by target, the fraction of successfully scraped ready Gateway pods exporting all nine result series. They SHALL distinguish incomplete coverage, insufficient samples, failed scrapes and no traffic. When rules are enabled, loss of metric coverage SHALL be observable independently of failure alerts. Missing data SHALL NOT establish recovery.

#### Scenario: Run mixed versions
- **WHEN** only two of three ready, successfully scraped pods export all nine results for a target
- **THEN** coverage reads `2/3`, aggregate ratios are withheld as incomplete and the enabled coverage rule detects the gap
- **AND** one sample on a new pod cannot establish a healthy rate

#### Scenario: Roll back every exporter
- **WHEN** all three pods return to the previous build while still scraped successfully
- **THEN** coverage reads `0/3`, tool ratios are unavailable, generic request metrics stay visible and enabled monitoring reports missing coverage
- **AND** losing every successful scrape instead shows unknown coverage and a scrape health problem

### Requirement: Alert on sustained Gateway failures
Helm SHALL offer opt-in rules for sustained Gateway failure and target overload ratios, with configurable thresholds, traffic floor, hold duration and a rate window of at least two effective scrape intervals. Alerts SHALL identify the deployment, target and runbook. An upstream tool error alone SHALL NOT trigger either alert. Operators SHALL be able to verify rule discovery independently of notification delivery.

#### Scenario: Alert only on sustained impact
- **WHEN** a fully covered target exceeds a configured threshold with sufficient traffic for the configured duration even though HTTP 5xx stays zero
- **THEN** the corresponding enabled alert fires and clears on measured recovery
- **AND** a brief spike, low volume or idle target does not trigger a failure or overload alert

#### Scenario: Verify rule discovery
- **WHEN** monitoring rules are enabled for a deployment
- **THEN** the documented selection check identifies the expected rule names in the evaluating Prometheus instance and flags missing rules as an unsuccessful rollout check
- **AND** rendering fails for a configured 30-second scrape interval and a 45-second rate window
- **AND** disabling the rules emits no rule resource and requires no notification service

### Requirement: Reconcile load test results by protocol
The load test report SHALL show total and successful throughput, counts of successes and unsuccessful attempts, and an unsuccessful percentage covering errors and explicit HTTP shedding. It SHALL retain existing JSON totals and distinguish HTTP, JSON-RPC and tool errors. A bounded breakdown of Gateway tool codes SHALL be a subset of tool errors. Missed starts SHALL remain outside completed attempts.

#### Scenario: Compare old and new Gateway responses
- **WHEN** JSON or server-sent event replies include a valid matching tool result with `isError: true` and a recognized Gateway code
- **THEN** each counts once as `mcp_tool_error` with one matching code detail, even in mixed traffic, and never as an HTTP 503 shed
- **AND** missing, unknown or malformed code values remain generic tool errors without copying the value into output
- **AND** the client never infers a Gateway failure from an uncoded parameter, signing or business error or initiates a retry

#### Scenario: Avoid false success and double counting
- **WHEN** a stage has two successes, one explicit REST overload, one HTTP 200 tool error, one JSON-RPC error and one invalid response
- **THEN** it reports six attempts, two successes and four unsuccessful attempts (66.67%), with one `shed503Count` and three `errorCount`
- **AND** positive HTTP status alone never qualifies a malformed, mismatched or failed reply for successful throughput or success latency

#### Scenario: Reconcile the overload fixture
- **WHEN** 6,000 valid HTTP 200 responses include 2,160 tool errors marked `OVERLOADED`
- **THEN** the report shows 3,840 successes, 2,160 unsuccessful attempts, 2,160 tool errors, 2,160 overload details, zero HTTP 503 sheds and 36% unsuccessful attempts
- **AND** a legacy fixture without error metadata yields identical success and failure totals without inferred overload codes

### Requirement: Complete receiver REST response headers, panic auditing, and bounded resource logs
Receiving REST middlewares SHALL set `X-Trace-Id` before invoking business handlers (covering `204 No Content` and streamed responses), support `http.ResponseController` unwrapping, return HTTP 500 Problem Details if response marshaling fails, and finalize spans and access logs on handler panics. Receiver access logs SHALL include bounded `resource_type` and `resource_id` only after token verification, and `event` logs SHALL exclude user identity fields.

#### Scenario: Preserve trace headers, ResponseController access, and panic audit entries at receivers
- **WHEN** a receiving REST handler writes `204 No Content`, flushes via `http.ResponseController`, fails JSON marshaling in `WriteOK`, or panics mid-request
- **THEN** `204` responses include `X-Trace-Id`, `ResponseController` operations succeed, marshal errors return HTTP 500 `application/problem+json`, and panics emit one `log_type: "access"` error entry without logging raw panic values

#### Scenario: Bound logged receiver resource identifiers and keep user identities out of event logs
- **WHEN** a caller sends an oversized or malformed `resourceParam` or triggers a starter-demo REST endpoint returning `200`, `403`, `404`, or `503`
- **THEN** oversized or malformed `resourceParam` values never appear in receiver logs, approved IDs emit bounded `resource_type` and `resource_id`, and `log_type: "event"` lines contain no `tenant_id`, `user_id`, or `username`

### Requirement: Validate MCP element payloads in load-test success accounting
The load test client SHALL validate that non-empty `tools/call` `content` arrays and `tools/list` `tools` arrays contain JSON object elements with their required identifying fields before counting an HTTP 200 MCP response toward successful throughput or success latency.

#### Scenario: Reject malformed MCP array elements in load-test responses
- **WHEN** an HTTP 200 JSON or SSE MCP reply returns `{"content":[null]}` for `tools/call` or `{"tools":[42]}` for `tools/list`
- **THEN** the load test classifies the sample as `invalid_mcp_result` and excludes it from successful throughput and success latency

### Requirement: Expose current reload evidence without traffic
Each monitored process SHALL expose the following Prometheus series on its private listener for every enabled component. Only `config_active_info` SHALL carry a bounded revision and origin. The exporter MUST retire the previous active series on replacement. Counters SHALL be process-local. Pod identity SHALL come from trusted target discovery.

#### Scenario: Read a baseline and a successful update
- **WHEN** a monitoring client scrapes an idle process before and after a successful policy change
- **THEN** the latest scrape contains one `config_active_info{component="policy",revision="v12",origin="reload"} 1` and no old policy revision
- **AND** `config_last_applied_timestamp_seconds` and `config_last_check_timestamp_seconds` report Unix times and `config_last_reload_success` reports 1 for that component
- **AND** `config_reload_total{component="policy",result="success"}` increases from zero to one and the corresponding `result="rejected"` counter remains zero
- **AND** scrapes leave request counts, latency, retries and tool outcomes unchanged

#### Scenario: Follow failures and recovery between scrapes
- **WHEN** a replacement is rejected after the baseline and the next valid check restores the original input
- **THEN** during rejection the success gauge is 0 and the application time and active revision are unchanged
- **AND** after recovery the gauge is 1 and the rejected counter retains the increment even if the failure and recovery both occurred between scrapes

### Requirement: Correlate safe reload events with runtime evidence
Structured load events SHALL identify the component and distinguish startup, changed runtime loads and unchanged refreshes. Rejections SHALL identify the retained state where safe. Existing event names, version fields for approved revisions and file rejection deduplication SHALL remain compatible. Reload logs, traces and metrics MUST exclude file contents, private material, raw errors, remote URLs, user data and arbitrary key IDs.

#### Scenario: Explain a recent activation
- **WHEN** an operator filters events for a pod that started with one policy and later applied another
- **THEN** the two `policy_loaded` records distinguish `startup` and `reload` and retain the corresponding `policy_version` and UTC time
- **AND** routine unchanged file polls emit no load events and an unchanged remote refresh cannot be mistaken for an activation

#### Scenario: Reject sensitive or malformed inputs safely
- **WHEN** an invalid update contains secret markers or an otherwise valid file has an unsafe version string
- **THEN** no marker, unsafe version, rejected content or digest of a secret appears in telemetry, dashboard data or alert labels
- **AND** only approved component, outcome and origin values can create new label combinations outside the current revision field

### Requirement: Reconcile every expected pod with the declared release
For each managed component the rollout view SHALL assign each current in-scope pod exactly one state. Missing or stale runtime evidence is `unknown`. A fresh failed check is `rejected`. Otherwise an unverifiable comparison is `unknown`, a verified match is `applied` and a verified difference is `pending`. Completion SHALL require a nonempty, complete inventory and fresh matches for every expected pod.

#### Scenario: Count each replica once
- **GIVEN** five current policy readers and a declared release of `v12`
- **WHEN** two use `v12` (one at startup), one reports a valid check of `v11`, one rejected the update and one has no scrape target
- **THEN** the view shows 2/5 applied, 1 pending, 1 rejected, 1 unknown and the identity of each pod
- **AND** the rejected row shows its retained revision and the missing row cannot inherit another pod's sample

#### Scenario: A whole rollout stays on the old version
- **WHEN** the declared policy is `v12` and every reader is healthy on `v11`
- **THEN** all readers are pending even if they are Ready and agree with each other
- **AND** missing or conflicting release evidence prevents completion even if all readers report `v12`

#### Scenario: Lose telemetry during a rollout
- **WHEN** a scrape fails, a legacy exporter lacks a required series, a reader stops checking, or the pod inventory disappears
- **THEN** stale samples, missing rows and an empty denominator cannot establish convergence or recovery
- **AND** a newly started process needs its own fresh evidence even when the pod name is unchanged

### Requirement: Display configuration status and recent reload activity
Both Helm and Minikube Grafana dashboards SHALL provide a Configuration & Hot Reload view with workload and component filters, totals by state and one row per relevant pod and component. They SHALL show desired and active revisions, origin, last application and check times, latest result and recent reload activity. The view SHALL retain existing request and tool panels.

#### Scenario: Identify recent hot reloads
- **WHEN** one replica applied a change in the selected time range, another started with that revision and a third only rechecked a month-old file
- **THEN** only the first shows a successful hot reload in that range and the second can still count as applied
- **AND** the third retains its original application time and a current check time
- **AND** insufficient history is marked unavailable

#### Scenario: Inspect an externally managed source
- **WHEN** the operator selects a provider-managed key source without an independent release target
- **THEN** the view shows refresh health and activity separately and excludes it from managed release totals
- **AND** no missing managed revision can silently become a health-only source

### Requirement: Alert on rejected, stalled, unobserved and overdue reloads
Opt-in rules SHALL flag a rejection at the first evaluation with evidence, persistent revision mismatches, overdue checks and missing monitoring evidence. The mismatch delay SHALL be configurable and default to five minutes. An explicitly urgent revocation SHALL bypass that delay. Alerts SHALL identify workload, component, affected pod when known and an operator runbook. No rule SHALL require business traffic.

#### Scenario: Enforce ordinary and urgent release timing
- **WHEN** a normal release remains pending for four minutes and then for five continuous minutes at default settings
- **THEN** the mismatch alert is silent at four minutes and fires at the first evaluation at or after five minutes
- **AND** a rejected update or an urgent revocation with any unconfirmed reader triggers its own alert at the first evaluation with that evidence, including absent coverage for the urgent release

#### Scenario: Change the intended release and verify recovery
- **WHEN** a pending ordinary release is superseded after four minutes by a different ordinary target revision
- **THEN** the mismatch delay starts again for the new revision
- **AND** a fresh match on every expected reader clears the mismatch and the view reports completion
- **AND** loss of a target before the final match keeps completion unverified and raises the appropriate coverage signal

#### Scenario: Distinguish quiet periods from failed checks
- **WHEN** a configuration has stayed unchanged for a month with timely successful checks and a matching revision
- **THEN** no age or mismatch alert fires
- **AND** stopping checks while scrapes continue triggers a stalled-check alert after the configured freshness limit
- **AND** losing targets or the release or inventory feed triggers a coverage alert and cannot establish recovery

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
