# Spec Delta

## MODIFIED Requirements

### Requirement: Audit each request
Each process SHALL record one access entry per incoming REST request or MCP operation, including denials. Entries SHALL distinguish the authorization decision from the execution outcome and include the applicable fields in `docs/Observability.html`, including `trace_id`, `span_id`, `duration_ms`, and the verified `username` when present in the authenticated principal or internal token. Trace sampling SHALL NOT suppress access records.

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
