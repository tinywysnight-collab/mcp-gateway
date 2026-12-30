# Spec Delta

## REMOVED Requirements

### Requirement: Run three independent processes
**Reason**: Legacy dual-protocol `demos/orders` and `demos/support` coupled to `demos/internal` and `internal/service` are retired so every starter demo demonstrates a clean, zero-SDK single-protocol service integration.
**Migration**: Run the five-process local stack (`cmd/gateway` plus `demos/mcp-notes`, `demos/mcp-projects`, `demos/rest-profile`, and `demos/rest-reports`) documented in `docs/Local-Demo.html`.

### Requirement: Match the demo interfaces
**Reason**: The repository no longer ships a private `sdk/` package or dual-protocol Orders/Support demos.
**Migration**: Build business services directly against the documented wire protocols (mTLS, internal JWT `permissions` verification, OpenAPI/MCP metadata, W3C `traceparent` / OpenTelemetry spans, and structured JSON logs) using the four zero-SDK starter demos and `docs/Service-Onboarding.html`.

### Requirement: Keep demo identities and records separate
**Reason**: Legacy `orders`/`support` fixed `demoOwners` and `autoDemoRecords` fixtures are retired with `demos/orders` and `demos/support`.
**Migration**: Use the synthetic per-user records in the four zero-SDK starter demos keyed by verified `(tid, sub)` (`local/u-17` Alex and `local/u-23` Sam).

## ADDED Requirements

### Requirement: Keep starter demo identities and records separate
The four starter demos SHALL use synthetic records keyed by verified `(tid, sub)` and different locally generated passwords for Alex and Sam, with only salted hashes in the Gateway account file and no plaintext credentials in source control, manifests, pods, or logs.

#### Scenario: Compare sample users across starter demos
- **GIVEN** Alex is `local/u-17` with `NotesReader`, `ProjectsReader`, `ProfileReader`, and `ReportsReader` roles and Sam is `local/u-23` with `ProjectsReader`, `ProfileReader`, and `ReportsReader`
- **WHEN** each user accesses notes, projects, profiles, and reports through the Gateway
- **THEN** Alex can read only Alex's owned notes (`N-101`), projects (`PRJ-101`), and reports (`RPT-101`), while Sam can read only Sam's owned projects (`PRJ-201`) and reports (`RPT-201`) and is denied access to `mcp-notes`

### Requirement: Provide two standalone MCP HTTP server guides
The repository SHALL include two zero-SDK MCP-only HTTP servers (`demos/mcp-notes` and `demos/mcp-projects`) wired into Gateway routes, permissions, and demo setup. Each server SHALL import zero Gateway packages, verify mTLS and internal JWT `permissions`, continue W3C traces as OpenTelemetry child spans, and include standalone metadata tests.

#### Scenario: Aggregate and filter tools across two standalone MCP HTTP servers
- **WHEN** an authenticated user connects to the Gateway's `notes`, `projects`, and aggregated `workspace` MCP tool groups
- **THEN** the Gateway discovers each MCP-only server over mTLS, lists only tools permitted for the user's roles, and forwards `tools/call` with generic `resourceParam` validation, W3C `traceparent` propagation, and verified internal JWT claims (`tid`, `sub`, `preferred_username`, and `permissions`)
- **AND** each MCP server creates a distinct OpenTelemetry server child span under the Gateway trace, logs `trace_id`, `span_id`, and `duration_ms`, hot-reloads `permissions.yaml`, and rejects REST paths with HTTP 404 without running any handler

#### Scenario: Verify metadata and user identity on each standalone MCP server
- **WHEN** local independent metadata tests run for `mcp-notes` and `mcp-projects`
- **THEN** each server's published `tools/list` matches its registered handlers, permissions, and retry policies in both directions, rejects `catalog.read`-only callers from `tools/call`, rejects expired tokens (zero `exp` leeway) or tokens lacking the tool's permission, and enforces per-user ownership using verified `(tid, sub)`

### Requirement: Provide two standalone REST API server guides
The repository SHALL include two zero-SDK REST-only API servers (`demos/rest-profile` and `demos/rest-reports`) wired into Gateway routes, permissions, and demo setup. Each server SHALL import zero Gateway packages, verify mTLS and internal JWT `permissions`, continue traces as OpenTelemetry child spans, follow `docs/API-Responses.html`, output the verified login username, and include standalone metadata tests.

#### Scenario: Return and log verified login username through both REST API servers
- **WHEN** an authenticated user calls `GET /profile` on `rest-profile` and `GET /reports` or `GET /workspaces/{workspaceID}/reports/{reportID}` on `rest-reports` through the Gateway in local or Entra mode
- **THEN** both servers extract the verified `preferred_username` claim from the internal JWT, create an OpenTelemetry child span sharing the Gateway `trace_id` with a distinct `span_id`, return verified `username` inside a valid `data` and `meta.traceId` JSON response with matching `X-Trace-Id`, and write `trace_id`, `span_id`, `duration_ms`, and verified `username` to their structured JSON stdout logs
- **AND** the nested multi-parameter route `GET /workspaces/{workspaceID}/reports/{reportID}` validates `reportID` via `resourceParam: reportID` and succeeds end-to-end, while calling `/mcp` on either REST-only server returns HTTP 404

#### Scenario: Forward service-defined Problem Details errors through Gateway passthrough
- **WHEN** an authorized user requests a nonexistent report from `rest-reports` through the Gateway
- **THEN** `rest-reports` returns HTTP 404 `application/problem+json` with its own code `REPORT_NOT_FOUND` and safe `detail`, and the Gateway passes that response through unmodified with matching `X-Trace-Id`
- **AND** independent local metadata tests verify each REST server's published OpenAPI document matches its registered handlers, permissions, and retry policies in both directions
