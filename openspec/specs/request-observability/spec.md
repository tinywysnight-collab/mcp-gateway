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
Each process SHALL record one access entry per incoming REST request or MCP operation, including denials. Entries SHALL distinguish the authorization decision from the execution outcome and include the applicable fields in `docs/Observability.html`. Trace sampling SHALL NOT suppress access records.

#### Scenario: E10 Follow an allowed call and a denial
- **WHEN** Alex reads order 42 through support and Sam tries the same tool
- **THEN** Alex’s Gateway entry links verified tenant and subject, known client, caller, target, group, operation, approved resource ID, permission, policy version, decision, outcome, status, duration, retry count and trace ID
- **AND** Orders records the same user and trace with the Gateway as caller, while Sam’s denied call has a separate Gateway trace and no Orders call

#### Scenario: Trace a user through either mode
- **WHEN** the Gateway authenticates a user and the service verifies the internal token
- **THEN** their access records agree on `trace_id`, `tenant_id` and `user_id` using the local tenant and account ID or the verified Entra tenant and user object ID
- **AND** failed authentication leaves unverified user fields empty and no record includes tokens, passwords or group membership lists

#### Scenario: Distinguish transport success from a tool error
- **WHEN** a permitted call receives HTTP 200 with an MCP execution error
- **THEN** the Gateway records an allow decision and error outcome and uses `mcp_error` zero unless the response contains a JSON-RPC error code

### Requirement: Trace each request
The Gateway SHALL start a trace before authentication. Services SHALL continue it after authenticating the direct caller, using distinct spans. Each process SHALL send traces to the OpenTelemetry Collector over HTTP using the OpenTelemetry Protocol (OTLP).

#### Scenario: Inspect exported spans
- **WHEN** the trace collector receives spans from an allowed call across two services
- **THEN** the spans share a trace ID and have different span IDs

### Requirement: Expose Prometheus metrics inside each process
The Gateway and each service SHALL embed a Prometheus exporter. They SHALL expose only the local registry at `GET /metrics` on a separate internal HTTPS listener. They SHALL NOT require a Prometheus URL, a sidecar or a metrics collector. They SHALL NOT push metrics over OTLP. The scrape endpoint SHALL stay outside client listeners, business routes, OpenAPI and MCP discovery.

#### Scenario: E17 Scrape the running processes
- **WHEN** a trusted monitoring client scrapes the Gateway, Orders and Support with no Prometheus server or trace collector running
- **THEN** each process returns its own Prometheus data with HTTP 200 in the native exposition format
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
In Kubernetes each workload SHALL have an internal Service with a named `metrics` port and a ServiceMonitor selected by Prometheus Operator. Prometheus SHALL scrape each matching ready endpoint over mTLS at `/metrics` with server name verification. Only the monitoring workload SHALL be allowed to reach that port.

#### Scenario: E18 Discover a new replica
- **WHEN** the Gateway scales from one ready pod to two and discovery and scraping complete
- **THEN** each replica has one distinct target with `up=1` and the Orders and Support targets remain separate
- **AND** no application setting or static target list changes and no application needs Kubernetes discovery permissions

#### Scenario: E18 Check selection and isolation
- **WHEN** the monitor selects no Service or refers to an unknown Service port
- **THEN** no target is discovered for that monitor
- **AND** with valid discovery but an incorrect server name or a revoked scrape grant the target is down, no metrics are returned and normal application traffic continues

### Requirement: Protect sensitive telemetry
Logs, spans and metrics SHALL exclude credentials, raw headers, request bodies and tool arguments. Only access logs SHALL carry approved user and resource references. Spans and metric labels SHALL exclude usernames, user IDs, record IDs, raw URLs and query strings. Metric labels SHALL also exclude tenant and trace IDs, group values and arbitrary client input.

#### Scenario: Verify redaction
- **WHEN** test requests contain distinct markers in credentials, private arguments, headers and queries
- **THEN** no marker appears in captured logs, spans or the scraped response and failed authentication leaves unverified identity fields empty

### Requirement: Audit anonymous MCP groups and resource operations
The Gateway SHALL emit one structured access log entry and metric observation for every incoming `resources/list`, `resources/read` and anonymous MCP tool group request. Anonymous entries SHALL set `caller` to `"anonymous"` with empty user identity fields, record `tool_group`, `decision`, `outcome`, `status` and `trace_id`, and SHALL exclude unknown resource URIs and resource content from logs, spans and metric labels.

#### Scenario: Audit an anonymous A2UI tool call and resource read
- **WHEN** an unauthenticated client invokes `render_table_view` and `resources/read` for `ui://company-a2ui/shell.html` on `/mcp/a2ui`
- **THEN** the Gateway writes one access entry per request with `caller: "anonymous"`, `tool_group: "a2ui"`, `decision: "allow"`, `outcome: "success"`, `target_service: "a2ui"` and a shared trace ID propagated to `a2ui`
- **AND** neither logs nor Prometheus metrics contain resource HTML payloads or tool arguments

#### Scenario: Redact unknown resource URIs
- **WHEN** a client calls `resources/read` with an unrecognized URI containing a private marker
- **THEN** the Gateway denies the request, records `operation: "unmatched"` and `outcome: "denied"`, and omits the raw URI marker from logs, spans and metrics
