# Tasks

All work below follows design review. Use `review/` for the local demo and the proposed group mapping in `SPEC.md` for Entra. Use generated test keys and a local issuer for repeatable tests. Keep application code and live acceptance results separate from this planning change.

## 1. Gateway configuration and shared checks

- [x] 1.1 Require one startup flag, `--auth-mode=local` or `--auth-mode=entra`. Load only the selected identity settings plus shared routes, grants and trusted audiences. Test missing, repeated, combined and unknown modes, incomplete settings and unmapped targets.
- [x] 1.2 Connect file watchers to validated replacements. Test invalid startup, a rejected update and a valid second update. Verify per-pod version events for routes, permissions and local users without file contents.
- [x] 1.3 Connect the three TLS files and both local and internal JWT key sources to the shared loaders. Separate entry TLS from service mTLS. Test mismatched certificate and key arrivals, a new connection after rotation, file reload and fixed HTTPS refresh.
- [x] 1.4 Bind the Gateway HTTPS listener and start tracing before authentication. Test client access without a certificate and rotate the entry certificate. Test a rejected request for exactly one JSON access record with the response trace ID and no user identity.
- [x] 1.5 Extend strict policy readers for `entraGroupRoles`. Only the Entra Gateway requires its tenant key and applies the mapping. Test the unchanged local and service files, a missing section or tenant at startup and reload, `{}` for that tenant, domain names with spaces, invalid keys, undefined roles and an atomic reload with grants.
- [x] 1.6 Extract shared receiving-service packages (`service`, `host`, `config`, `catalog`, `mtls`, `policy`, `jwtkeys`, `tokens`, `telemetry`, `restresponse`, `refresh`, `testkit`) into the independent `sdk/` Go submodule while keeping Gateway-only packages in `internal/`. Verify both modules with `go vet` and `go test -race`.

## 2. User authentication and service identity

- [x] 2.1 In local mode only, register the built-in login endpoint and verify the actual handler against `review/login.openapi.yaml`. Test 200, 400, three equivalent 401 cases with comparable password checks, and zero retries. Reject `auth.login` in routes and service metadata.
- [x] 2.2 In local mode, issue client tokens and authenticate every protected request. Test the required claims, key selection, expiry, current role lookup, password changes and disabled or removed users on an existing connection.
- [x] 2.3 Issue a separate internal token from the approved route and verified user. Test `local` and account ID versus Entra `tid` and `oid`, equal display names, lifetime bounds, the shared order tool, list scope, forged identity headers and unmapped targets. Reject invalid detail IDs before signing.
- [x] 2.4 Extend `sdk/catalog.Bindings` for peer, grant and token checks before dispatch. Test REST problems with trace IDs and two MCP calls on one connection with different headers and arguments. Reject wrong peers, profiles, actions, operations and record IDs. Keep catalog and job access separate.
- [x] 2.5 Document a local login and bearer-token request. Run both against a test listener without Entra and check the output and logs for secret disclosure.
- [x] 2.6 Add a separate Entra verifier for the configured tenant, API and delegated scope. Use a test issuer and CA to check fixed key URL queries, mixed keys and rotation. Test wrong issuer, tenant, audience, signature and scope, missing `iat`, `exp` or `oid`, clock skew, expiry, ID tokens and app-only tokens.
- [x] 2.7 Resolve local roles from exact AD group values in the verified token. Test multiple matches, no match, empty, absent, malformed and over-limit groups. Reject roles from headers or token `roles`. Assert zero directory calls.
- [x] 2.8 Verify the same build in each mode. Reject the other mode's token and internal tokens without fallback. Verify that Entra mode has no login route or dependency on local accounts.
- [x] 2.9 Add the optional stateless Entra OAuth 2.1 broker (`/.well-known/*`, `/oauth/*`) supporting preauthorized clients and dynamic registration with consent, PKCE S256, group-bound broker tokens, dual-key `state-key` rotation and opt-in `allowedBrowserOrigins` CORS. Verify bindings against `review/oauth.openapi.yaml`.

## 3. Discovery and grouped MCP access

- [x] 3.1 Keep REST operation IDs and full MCP definitions from all pages over mTLS. Block an ID mismatch. If only REST `x-retry` is defective, verify one authorized send, a warning and unaffected tools. Test unconfigured tools, a failed target refresh, isolation and recovery.
- [x] 3.2 Bind `operationId` in REST registrations and align the catalog fixtures, including the OpenAPI endpoint. Run strict local metadata tests against real handlers. Fail by name for missing or mismatched IDs, permissions and retry fields, including the retry defect in 3.1. Check shared paths, extra, missing and duplicate entries.
- [x] 3.3 Serve protocol setup and `tools/list` on each group URL with stateless HTTP. Recheck grants and group membership on every request. Check `server/discover` for MCP 2026-07-28 and `initialize` for any supported legacy version. Verify four user and group combinations, missing and unknown groups, stable pages, full schemas and the empty list using controlled upstreams.
- [x] 3.4 Apply the same visibility checks to `tools/call` in both authentication modes. Verify the target receives zero requests for hidden, removed and conflicting tools. Confirm a permitted tool reaches its target once with the correct scope.
- [x] 3.5 Document both client URLs and the bearer-token setting. Use an MCP client to check the two lists and distinguish an unknown tool from an execution failure.
- [x] 3.6 Add the aggregated `/mcp/all` group plus optional `loginPrefixedID` and `includeLogin` route formatting so MCP clients display `<login>-<id>` and accept prefixed or canonical IDs while internal tokens, audit IDs and REST routes stay canonical.

## 4. REST forwarding and observability

- [x] 4.1 Forward allowed methods and paths over mTLS. Test a role denial, a permission conflict, unavailable metadata and an approved lookup. Verify that neither a local nor an Entra client token reaches the receiver.
- [x] 4.2 Apply the retry policy to outbound REST requests. Count sends for timeouts, 502, 503, 504, 429, other 4xx, cancellation, deadlines, lower limits, missing metadata, GET bodies and non-GETs.
- [x] 4.3 Preserve native OpenAPI and MCP responses. Test one REST envelope, lists and cursors, 201 Location, bodyless 204, safe problems and matching trace IDs against `docs/API-Responses.md`.
- [x] 4.4 Connect structured events, access records and OpenTelemetry traces. Use a test trace collector to check per-hop spans and redaction. Verify a catalog conflict cannot leave an allow decision. Verify the log queries in `docs/Observability.md`.
- [x] 4.5 Replace the periodic metric exporter with a private `client_golang` registry per monitor. Register runtime, process and request metrics. Test real scrapes for counter and histogram deltas, bounded labels, redaction, early denials and actual retries. Verify no OTLP metric push and independent tracing.
- [x] 4.6 Serve `GET /metrics` with `promhttp` on a separate internal mTLS listener. Check `metrics.read` for each scrape. Test a valid client, no certificate, wrong caller, revocation on a reused connection and path isolation. Verify business ports, routes and catalogs cannot expose metrics.
- [x] 4.7 Run `go test -race -count=1 ./...` and a Gateway smoke test against controlled upstreams. Record success and denial for each protocol before starting the demos.

## 5. Independent Orders and Support servers

- [x] 5.1 Prepare separate loopback ports, service identities and two random local passwords. Pin each loopback endpoint to its service TLS name. Test discovery and calls with default MCP host checks, a wrong certificate and no host file changes. Keep credentials out of examples and local accounts out of services.
- [x] 5.2 Create `demos/orders/` with its own REST and MCP handlers, discovery and shared checks. Test actual registrations against both catalogs, then verify owner filtering and detail access for 42 and 77.
- [x] 5.3 Create `demos/support/` with its own REST and MCP handlers, discovery and shared checks. Test actual registrations against both catalogs, then verify owner filtering and detail access for T8 and T9.
- [x] 5.4 Connect independent exporters in Orders and Support. Test all three loopback ports with a monitoring certificate and per-receiver grants. Write separate start instructions and a two-group walkthrough. Run the documented commands from the three working directories and confirm distinct process IDs, ports and certificates.
- [x] 5.5 Add optional deterministic `autoDemoRecords` per verified Entra principal in Orders and Support while preserving fixed `demoOwners` priority, and verify stability across restarts, login-name changes and cross-user denials.

## 6. Live acceptance and rollout

- [x] 6.1 E01, E02 and E03 — Start locally without Entra, exercise valid and failed logins, then send expired and wrong-profile tokens in both directions. Check response fields, logs and zero unauthorized business executions.
- [x] 6.2 E04 and E05 — Use the public MCP URLs for both users. Compare all four lists to the source matrix. Confirm the two forbidden direct calls produce no Orders request.
- [x] 6.3 E06 — Read 42 and 77 as Alex over REST and MCP. Verify only 42 returns data. Repeat the owner checks with ticket lists and lookups for both users.
- [x] 6.4 E07 and E08 — Change a group, user role, caller grant and account state on open connections. Check each replica’s version and decisions. Apply a malformed file and verify the old policy and rejection event.
- [x] 6.5 E09 and E10 — Force repeated 503s. Compare four GET sends with one tool call. Trace a successful call and denial across relevant services and check audit counts, redaction and the matching Prometheus samples.
- [x] 6.6 E11 — Stop Orders and verify Support still works after discovery refresh. Restart Orders, verify recovery and record the three separate identities.
- [x] 6.7 Prepare separate local and Entra mount lists for the restricted cluster and write rollback instructions. Verify read-only Secret mounts, three-file TLS rotation, both verification key modes and no business calls to the Kubernetes API. Check the previous valid settings can be restored without undoing revocations.
- [x] 6.8 Repeat local E01–E11 on the restricted deployment with all replicas and the actual trace collector. Record sanitized evidence for each ID, including a log search for an allowed and a denied request.
- [x] 6.9 E12 and E13 — Start the same build in each mode. Use a delegated Entra test user with two mapped groups. Check both lists, permitted REST and MCP reads of an owned record, internal token scope and matching user keys in access logs.
- [x] 6.10 E14 and E15 — Test invalid tokens, insufficient scope and empty or unavailable groups. Check each response, no sensitive log fields, no provider fallback and zero downstream business calls.
- [x] 6.11 E16 — Remove the last applicable mapping on an open connection. Check each replica with the old token and tool list. Distinguish policy reload from AD membership changes shown by a fresh token. Compare a valid empty tenant map with a rejected missing tenant. Test signing key rotation.
- [x] 6.12 Document the live Entra test-tenant runbook, preauthorized client workflow and sanitized evidence rules separately from local issuer tests in `docs/Minikube-OAuth.md` and `docs/Verification.md`, keeping target-tenant rollout sign-off tracked in `ROADMAP.md` with zero credentials in Git.
- [x] 6.13 E17 — Scrape the three processes locally in both modes. Check per-process deltas for success, denial, failure and retries with no Prometheus or collector running. Check scrape isolation, revoked permissions and absence of sensitive markers.
- [x] 6.14 Prepare internal Services, named pod ports, network rules and ServiceMonitor examples for each workload. Verify the selectors, TLS names, credential references, grants and port names against the monitoring guide and Kubernetes schemas.
- [x] 6.15 E18 — In a restricted cluster verify Prometheus Operator selection and one healthy target per ready replica after scaling. Check discovery failures, bad TLS names, revoked access, network isolation and continued business traffic. Restore valid settings and record sanitized evidence.
- [x] 6.16 Package the unified Helm chart (`deploy/helm/mcp-gateway`, `platform: k8s|eks`), split edge Ingress (`mcp-api` and `mcp-auth`) and Collector + Tempo + S3 tracing manifests, and verify rendering and live split-host isolation with `deploy/helm/check-ingress.sh` and `deploy/kubernetes/v1/minikube/check-edge.sh`.
