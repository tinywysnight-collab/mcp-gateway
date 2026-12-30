# Spec Delta

## ADDED Requirements

### Requirement: Reject JSON-RPC batches and pre-2025-06-18 MCP protocol versions
The Gateway SHALL negotiate only MCP protocol versions `2025-06-18`, `2025-11-25`, and `2026-07-28` on public MCP endpoints while allowing downstream MCP services to retain broader protocol version support. On MCP `POST` requests, the Gateway SHALL enforce a 4 MiB request body limit—returning HTTP 413 on overflow—and SHALL reject any JSON-RPC batch array with HTTP 400 and zero upstream calls.

#### Scenario: Reject a JSON-RPC batch before dispatch
- **WHEN** an authenticated or anonymous client sends an MCP `POST` request whose first non-whitespace body character is `[` (with or without an `MCP-Protocol-Version` header)
- **THEN** the Gateway returns HTTP 400 without executing any JSON-RPC message or contacting any upstream service
- **AND** the Gateway records one access entry with `decision` equal to `deny`, `outcome` equal to `denied`, and `reason` equal to `batch_not_supported`

#### Scenario: Enforce the 4 MiB MCP body limit against leading whitespace
- **WHEN** an authenticated or anonymous client streams more than 4 MiB of leading whitespace or JSON payload in an MCP `POST` body
- **THEN** the Gateway aborts reading and returns HTTP 413 without unbounded memory growth or upstream calls

#### Scenario: Negotiate 2025-06-18 or newer at Gateway ingress
- **WHEN** a client sends `initialize` proposing `2025-03-26`, or sends a request carrying header `MCP-Protocol-Version: 2025-03-26`, versus single requests using `2025-06-18`, `2025-11-25`, or `2026-07-28`
- **THEN** `initialize` answers with a supported protocol version (`2025-11-25`) so legacy-only clients disconnect, a request with header `MCP-Protocol-Version: 2025-03-26` is rejected with HTTP 400, and single requests on `2025-06-18`, `2025-11-25`, and `2026-07-28` succeed
- **AND** non-`POST` requests such as `GET` or `DELETE` on `/mcp/{group}` continue to return HTTP 405 with `Allow: POST`

### Requirement: Coalesce concurrent MCP view cache misses
When multiple concurrent requests miss the filtered MCP server view cache for the same group, anonymous mode, route generation, catalog generation, page size, and effective permission fingerprint, the Gateway SHALL coalesce construction so only one filtered MCP server view is built and shared across those requests.

#### Scenario: Coalesce concurrent rebuilds after a route or catalog change
- **WHEN** multiple concurrent requests with the same group and effective permission set arrive right after a route or catalog generation increment
- **THEN** the Gateway constructs the new filtered MCP server view once for that cache key and shares the built view across the waiting requests
