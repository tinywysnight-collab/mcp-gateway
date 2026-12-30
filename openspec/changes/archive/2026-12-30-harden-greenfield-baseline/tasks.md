# Tasks

## 1. Public `pkg/gwauth` Security & Contract Hardening

- [x] 1.1 Enforce single-registry `*mcp.Server` binding, idempotent `HTTPHandler` middleware installation, and pre-dispatch caller/JWT/registration checks in `pkg/gwauth/mcp.go` so bypassed or overwritten `srv.AddTool`/`srv.AddResource` callbacks never execute, and verify with unit tests in `pkg/gwauth/hardening_test.go`
- [x] 1.2 Add fail-fast startup registration validation (`panic` on non-canonical paths, invalid/reserved/wildcard permissions, duplicate routes/operationIds/tools/resources, invalid retry rules, and missing REST `{resourceParam}` placeholders) across `pkg/gwauth/gwauth.go` and `pkg/gwauth/mcp.go`, and verify with registration panic tests
- [x] 1.3 Move `VerifyToken` ahead of `resourceParam` extraction, validate all REST `{...}` path placeholders with `validResourceID`, and sanitize logged `resource_type` and `resource_id` using bounded format rules in `pkg/gwauth/gwauth.go` and `pkg/gwauth/mcp.go`, verifying oversized/unauthenticated inputs never enter access logs
- [x] 1.4 Set `X-Trace-Id` before `next.ServeHTTP` in `Guard.Require`, implement `Unwrap()` and `Flush()` on `statusRecorder`, return HTTP 500 Problem Details on `WriteOK` marshal failure, and finalize spans/access logs on handler panics (preserving `http.ErrAbortHandler`) in `pkg/gwauth/gwauth.go`, verifying with unit tests
- [x] 1.5 Tighten `pkg/gwauth` JWKS validation and exact `kid` matching (`parseTokenVerifier` and `VerifyToken`) and add optional `ExpectedDNS []string` SAN checks on initial load and hot-reload in `pkg/gwauth/gwauth.go` (unifying `LoadMTLS` and `ServeWithDrainHealth` nil-TLS checks), verifying with rotation and negative JWKS/SAN tests

## 2. Gateway Forwarding, OAuth Lifetime, Discovery & Startup Probes

- [x] 2.1 Defer REST circuit-breaker settlement until `res.Body` completion in `internal/retry/retry.go` and `internal/gateway/rest.go`, abort truncated post-200 upstream streams via `http.ErrAbortHandler` while recording `outcome="error"` (and ignoring client disconnects for breaker health), and verify with chunked-truncation, timeout, half-open probe, and client-cancel tests
- [x] 2.2 Cap `User.Expires` in `OAuthBroker.Authenticate` (`internal/auth/oauth_broker.go`) to `min(outerBrokerExp, innerEntraExp)` and require `entra.maxKeyAge >= 15m` in `internal/config/config.go`, verifying with short-`expires_in` broker exchange/refresh and config boundary tests
- [x] 2.3 Capture HTTP status codes during MCP catalog pagination (`internal/catalog/operations.go`, `catalog.go`) so HTTP 502/503/504 retain stale catalogs, implement O(1) read-time expiration (`staleUntil`/`nextExpiry`) for `retained` entries only, and verify with fake-clock pagination-503 and read-expiry tests
- [x] 2.4 Propagate HTTP status codes from failed shared MCP handshakes (`internal/gateway/mcp.go`) so HTTP 4xx handshake errors do not trip target circuit breakers, sweep retired `clients`/`forwardClients` and `mcpSessions` when `routes.yaml` updates endpoints, and bind Gateway listeners before initial discovery in `internal/gateway/gateway.go` (guarding `ready` against draining), verifying with startup-probe, handshake-403, and route-reload eviction tests
- [x] 2.5 Delete zero-caller dead code `internal/catalog/document.go` and `(*Catalog).Run` in `internal/catalog/catalog.go` and verify `go vet ./...` and `go test ./internal/catalog` pass

## 3. Starter Demos, Metadata Suites, E2E & Loadtest Hardening

- [x] 3.1 Align `internal/demokit/setup.go`, Helm/Kustomize demo settings, and `demos/{mcp-notes,mcp-projects,rest-profile,rest-reports}/main.go` on strict `KnownFields(true)` + single-document YAML decoding, required-field validation, and `ExpectedDNS` mTLS SAN wiring while removing user identity fields from demo `log_type="event"` logs, verifying with demo unit tests and `e2e`
- [x] 3.2 Harden `TestPermissionMetadata` across all four `demos/*/main_test.go` (duplicate detection across pages/paths, exact `x-retry` JSON key/type validation, `resources/list` bidirectional checks, and missing-cert/wrong-SAN mTLS rejections) and update `internal/testkit/{client.go,prometheus.go}`, verifying `go test -race ./demos/...` passes
- [x] 3.3 Enforce per-method `catalog.read` vs `a2ui.render` checks in `e2e/mcp_apps_test.go` (adding a `catalog.read`-only tool-call denial assertion), remove duplicate `MCPRegistry` wiring in `e2e/resilience_e2e_test.go`, and tighten per-line JSON log assertions in `e2e/walkthrough_test.go`, verifying `go test -race -count=1 ./e2e` passes
- [x] 3.4 Validate non-null object elements in `cmd/loadtest/main.go` MCP `content` and `tools` arrays and verify JSON and SSE negative element tests pass in `cmd/loadtest/main_test.go`

## 4. Kubernetes, Helm, Specifications & Documentation Alignment

- [x] 4.1 Convert `deploy/kubernetes/v1/trial/tracing.yaml` (and `deploy/kubernetes/v1/README*.md` snippets) to Strategic Merge Patches preserving `MCP_GATEWAY_LOCAL_AUTH=development`, raise `mcp-traefik` memory limit to `256Mi` in `deploy/kubernetes/v1/minikube/edge.yaml`, dynamically extract rendered Deployments in `minikube/apply-edge.sh`, and stream login JSON via stdin while gating `a2ui` checks in `minikube/run-loadtest.sh`, verifying with `kubectl kustomize` and script checks
- [x] 4.2 Enforce `terminationGracePeriodSeconds > drainDelay + shutdownTimeout` in `deploy/helm/mcp-gateway/templates/_helpers.tpl` (and add `mcp-gateway.validate` to `ingress.yaml` and `tool-alerts.yaml`), add optional `networkPolicies.gatewayIngressCIDRs` for AWS ALB Ingress, update `Chart.yaml` and `deploy/helm/mcp-gateway/README.md` (Gateway-only EKS flags, ALB CIDR guidance, and Prometheus-free flags), and extend `deploy/helm/check-ingress.sh` assertions
- [x] 4.3 Remove obsolete `output/pdf/mcp-gateway-v1-deployment-zh-CN.pdf`, update `.gitignore`, `README.md`, `ROADMAP.md`, `SPEC.md`, `review/REVIEW.md`, `docs/Local-Demo.html`, `docs/Architecture.html`, `docs/Observability.html`, and `docs/assets/doc.js` to align on 5 processes, Gateway-only Prometheus scraping, and sample IDs (`N-202`, `PRJ-01`/`PRJ-02`, `ws-ops/RPT-202`), and verify links and bilingual parity

## 5. End-to-End Verification

- [x] 5.1 Validate OpenSpec artifacts with `openspec validate --all --strict`, run Helm/Kustomize verification scripts (`deploy/helm/check-ingress.sh`, `deploy/helm/check-tool-alerts.py`), and pass `go vet ./...` and `go test -race -count=1 ./...`
