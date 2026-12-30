# Tasks

## 1. Identity, record scope and audit

- [x] 1.1 Guard local issuance using fresh trusted keys and update the login OpenAPI contract. Test withdrawal, staleness, overlap or recovery, safe 503 responses and unchanged 401 behavior (R1).
- [x] 1.2 Bind supplied canonical IDs on protected MCP-only routes. Test receiver scope, audit IDs, rejected prefixes and collection calls (R3).
- [x] 1.3 Reject noncanonical IDs on paired REST routes. Test zero sends and redaction for invalid order and ticket IDs and retain canonical 404 responses (R4).
- [x] 1.4 Emit target service IDs and known groups on early denial. Check protected and anonymous logs and the absence of unknown input from telemetry (R9).

## 2. Registration, discovery contracts and reload

- [x] 2.1 Enforce the catalog-only grant in registrations, metadata and document authorization. Test negative REST and MCP cases plus successful discovery with a catalog-only identity (R2).
- [x] 2.2 Validate required endpoint paths and service ports before publication. Test startup failure, last-good reload and valid single-protocol routes (R5).
- [x] 2.3 Reject malformed local roles and grants. Test retained policy versions, valid group names and explicit empty-list revocation (R6).
- [x] 2.4 Validate exact retry keys. Test strict REST and MCP rejection and the runtime REST warning with one send (R7).

## 3. Listing, forwarding and refresh performance

- [x] 3.1 Batch filtered listings, reduce repeated group and catalog work and preserve SDK metadata. Test default and one-tool pages, revocation and large-group listing. Compare elapsed time and allocations with the baseline (R12).
- [x] 3.2 Bound parallel reads, retain startup retry and cancellation semantics, and separate shared and temporary client cleanup. Test overlap, failure isolation, cancellation, connection reuse and TLS rotation (R13).
- [x] 3.3 Reuse stateless upstream MCP sessions with per-call token and trace isolation, close stateful sessions per call, and honor the 15-second MCP forwarding deadline without a 5-second HTTP client cutoff. Test handshake reuse, concurrent caller isolation, stateful fallback, unsent-vs-sent failure handling without retries, calls slower than 5 seconds and benchmark improvements (R14).

## 4. Minikube edge

- [x] 4.1 Include only the required A2UI dependencies and readiness checks when enabled. Verify enabled and default paths with offline Helm rendering and a simulated cluster client (R10).

## 5. Integration

- [x] 5.1 Run the independent permission metadata checks, both modules' race suites and vet, deployment checks and strict OpenSpec validation. Compare the final diff with the agreed scope.
