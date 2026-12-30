# demo-services Specification

## Purpose

Give reviewers a repeatable local example with two independent services, two users and a tool shared by two groups.

## Requirements

### Requirement: Keep starter demo identities and records separate
The four starter demos SHALL use synthetic records keyed by verified `(tid, sub)` and different locally generated passwords for Alex and Sam, with only salted hashes in the Gateway account file and no plaintext credentials in source control, manifests, pods, or logs.

#### Scenario: Compare sample users across starter demos
- **GIVEN** Alex is `local/u-17` with `NotesReader`, `ProjectsReader`, `ProfileReader`, and `ReportsReader` roles and Sam is `local/u-23` with `ProjectsReader`, `ProfileReader`, and `ReportsReader`
- **WHEN** each user accesses notes, projects, profiles, and reports through the Gateway
- **THEN** Alex can read only Alex's owned notes (`N-101`), projects (`PRJ-01`), and reports (`ws-eng` / `RPT-101`), while Sam can read only Sam's owned projects (`PRJ-02`) and reports (`ws-ops` / `RPT-202`) and is denied access to `mcp-notes` (`N-202`)

### Requirement: Provide two standalone MCP HTTP server guides
The repository SHALL include two standalone MCP-only HTTP servers (`demos/mcp-notes` and `demos/mcp-projects`) wired into Gateway routes, permissions, and demo setup. Each server SHALL NOT import any Gateway `internal/` package. It SHALL verify mTLS, check internal JWT `permissions` on user requests, continue W3C traces as OpenTelemetry child spans, and include standalone metadata tests.

#### Scenario: Aggregate and filter tools across two standalone MCP HTTP servers
- **WHEN** an authenticated user connects to the Gateway's `notes`, `projects`, and aggregated `workspace` MCP tool groups
- **THEN** the Gateway discovers each MCP-only server over mTLS, lists only tools permitted for the user's roles, and forwards `tools/call` with generic `resourceParam` validation, W3C `traceparent` propagation, and verified internal JWT claims (`tid`, `sub`, `preferred_username`, and `permissions`)
- **AND** each MCP server creates a distinct OpenTelemetry server child span under the Gateway trace, logs `trace_id`, `span_id`, and `duration_ms`, hot-reloads `permissions.yaml`, and rejects REST paths with HTTP 404 without running any handler

#### Scenario: Verify metadata and user identity on each standalone MCP server
- **WHEN** local independent metadata tests run for `mcp-notes` and `mcp-projects`
- **THEN** each server's published `tools/list` matches its registered handlers, permissions, retry policies and publication declarations in both directions, rejects `catalog.read`-only callers from `tools/call`, rejects expired tokens (zero `exp` leeway) or tokens lacking the tool's permission, and enforces per-user ownership using verified `(tid, sub)`

### Requirement: Provide two standalone REST API server guides
The repository SHALL include two standalone REST-only API servers (`demos/rest-profile` and `demos/rest-reports`) wired into Gateway routes, permissions, and demo setup. Each server SHALL NOT import any Gateway `internal/` package. It SHALL verify mTLS, check internal JWT `permissions` on user requests, continue traces as OpenTelemetry child spans, follow `docs/API-Responses.html`, output the verified login username for user requests, and include standalone metadata tests.

#### Scenario: Return and log verified login username through both REST API servers
- **WHEN** an authenticated user calls `GET /profile` on `rest-profile` and `GET /reports` or `GET /workspaces/{workspaceID}/reports/{reportID}` on `rest-reports` through the Gateway in local or Entra mode
- **THEN** both servers extract the verified `preferred_username` claim from the internal JWT, create an OpenTelemetry child span sharing the Gateway `trace_id` with a distinct `span_id`, return verified `username` inside a valid `data` and `meta.traceId` JSON response with matching `X-Trace-Id`, and write `trace_id`, `span_id`, `duration_ms`, and verified `username` to their structured JSON stdout logs
- **AND** the nested multi-parameter route `GET /workspaces/{workspaceID}/reports/{reportID}` validates `reportID` via `resourceParam: reportID` and succeeds end-to-end, while calling `/mcp` on either REST-only server returns HTTP 404

#### Scenario: Forward service-defined Problem Details errors through Gateway passthrough
- **WHEN** an authorized user requests a nonexistent report from `rest-reports` through the Gateway
- **THEN** `rest-reports` returns HTTP 404 `application/problem+json` with its own code `REPORT_NOT_FOUND` and safe `detail`, and the Gateway passes that response through unmodified with matching `X-Trace-Id`
- **AND** independent local metadata tests verify each REST server's published OpenAPI document matches its registered handlers, permissions, retry policies and publication declarations in both directions

### Requirement: Demonstrate approved discovery and a restricted job
The local demo SHALL run the two MCP and two REST services with reviewed digests, explicit shared audience, no manually maintained route list and the original groups and user outcomes. A separate job credential SHALL demonstrate a workload call to the reports service. Independent metadata tests SHALL compare registration and publication for all four services.

#### Scenario: Start the four targets
- **WHEN** the local stack starts with the supplied demo inputs
- **THEN** the approved notes, projects, profile and reports operations are discovered with correct permissions and resource parameters
- **AND** the notes, projects and workspace groups retain the expected authenticated user views

#### Scenario: Run the reports job
- **WHEN** the job uses its dedicated certificate on the shared report list
- **THEN** it receives only approved job data and cannot access a user-only report detail
- **AND** a user still sees only owned data and cannot use the job path without a token
