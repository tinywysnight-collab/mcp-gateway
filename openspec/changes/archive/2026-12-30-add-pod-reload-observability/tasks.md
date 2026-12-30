# Tasks

## 1. Capture reader state and export Gateway evidence

- [x] 1.1 Define the reader snapshot, transition rules and safe revision encoding in the private Gateway packages. Add deterministic fixtures for startup, changed input, unchanged checks, repeated invalid input, restoration and same-ID edits. Verify each transition and public certificate, trust bundle and verification key revision with unit tests.
- [x] 1.2 Instrument policy, routes, local accounts and mTLS at publication. Preserve existing event names, discovery hooks and rejection suppression. Extend startup and reload tests to prove exactly one change per activation, continued access under the last valid snapshot and unchanged readiness.
- [x] 1.3 Instrument local verification, scheduled and on-demand Entra keys and optional OAuth broker reloads. Test coalesced fetches, unchanged refreshes, expiry after failures and absence of private inputs in captured events.
- [x] 1.4 Connect the five families to the private Gateway registry. Test the first scrape before traffic, concurrent reloads, six samples per enabled reader, removal of obsolete revisions and no change to request or tool counters. Run `go test -race -count=1 ./internal/...`.
- [x] 1.5 Update the English runtime contract in `SPEC.md` and the bilingual metric and event reference in `docs/Observability.html`. Compare the documented fields and examples with captured startup, reload and rejection samples.

## 2. Support independently monitored receivers

- [x] 2.1 Add equivalent snapshots and an optional metrics handler in `pkg/gwauth/gwauth.go` without a new mandatory SDK dependency. Use the same fixtures as the Gateway. Verify the two-file boundary, repeated rejection behavior and rotation cases with `go test -race -count=1 ./pkg/gwauth`.
- [x] 2.2 Wire optional `metricsListen` into all four demos and the local test setup. Add explicit receiver grants for the synthetic monitoring identity in the fixture policy. Test disabled, invalid and overlapping listeners, graceful shutdown, authorized scrapes and denial after grant removal on the same connection.
- [x] 2.3 Extend `e2e/metrics_test.go` and `e2e/reload_test.go` in both authentication modes. Test missing and untrusted certificates, catalog-only access, method and path handling, token-only denial, secret exclusion and independent updates with no business traffic. Run `go test -race -count=1 ./e2e`.
- [x] 2.4 Document the portable wire contract in `docs/Service-Onboarding.html` in both languages. Confirm no imports of Gateway `internal/` from demos or `pkg/gwauth`. Run `go test -count=1 ./demos/... -run TestPermissionMetadata` and verify monitoring stays outside the business registries.
- [x] 2.5 Add an isolated Entra-mode test with a local issuer and no Prometheus server. Apply a revocation and reject an invalid update before the first scrape. Check probes, allow and deny outcomes on REST and MCP, and retained events. Pause direct test scrapes across another change and verify the first resumed scrape sees the active revision.

## 3. Deploy private scrapes and independent release information

- [x] 3.1 Add opt-in receiver settings, named ports, Services, ServiceMonitors and network restrictions in Helm and the Kubernetes examples. Update the central example policy explicitly. Render enabled, disabled and mixed workloads for Minikube and EKS. Check client credentials, each server name, private health ports, ready filtering, pod UID relabeling and absence of ingress exposure.
- [x] 3.2 Add the release helper and scoped metadata examples for direct and External Secrets updates. Test unique revisions, safe public rotations, idempotent retries, changed content with a reused ID, rollback, urgent publication and missing or conflicting targets against synthetic inputs and a local monitoring fixture. Verify dry runs emit no protected material.
- [x] 3.3 Configure the minimal kube-state-metrics label allowlist and the workload-to-reader mapping. Verify live and missing feeds, mode-specific components, external services, optional A2UI and independent local and internal key sets with fixture data. Check rendered application pods require no Kubernetes credentials or intent mounts.
- [x] 3.4 Keep the existing EKS monitoring-off overrides sufficient and provide a Kustomize path without monitoring resources. Extend `deploy/helm/check-ingress.sh` and run it with Helm and `kubectl kustomize`. Verify no monitoring custom resources, scraper credentials, extra receiver listeners or release markers, and confirm the Gateway retains its private listener.
- [x] 3.5 Update deployment instructions and the bilingual operator guide for grants, direct and managed publishing, target verification, enrollment and rollback. Test the log-only instructions against per-pod fixtures with a restart and missing history. Verify incomplete evidence remains unconfirmed.

## 4. Reconcile pods, display progress and alert

- [x] 4.1 Add shared recording rules and local `promtool` fixtures for the four mutually exclusive states. Verify the 2/5 mixed case, all replicas on an older version, missing desired metadata, startup, readiness, surge, scale to zero, replica deficit, lost inventory, duplicate targets and same-pod container restart.
- [x] 4.2 Add the Configuration & Hot Reload view to the Helm and Minikube dashboards. Verify matching queries and table fields, filters, state totals, health-only sources, sampled recent activity, resets and insufficient history. Scope existing tool panel checks to their own IDs and rerun `python3 deploy/helm/check-tool-alerts.py`.
- [x] 4.3 Add opt-in rules with validated durations and runbook links. Run `promtool check rules` and `promtool test rules` on rendered rules for immediate rejection, between-scrape recovery, ordinary five-minute delay, new target revision, urgent revocation, traffic-free operation, stalled checks, lost evidence and verified recovery. Confirm disabling alerts retains recording rules when the view is enabled.
- [x] 4.4 Extend `docs/Observability.html` and `docs/Verification.html` with both languages, rule selection checks, alert triage, urgent denial verification and rollback. Check both language toggles and links from `docs/index.html`. Verify the examples distinguish rule evaluation from notification delivery.

## 5. Verify the complete rollout

- [x] 5.1 Run `go test -count=1 ./internal/catalog -run 'TestPermissionMetadata|TestReject|TestCatalogReadCannotRunTool|TestResourcePermissionMetadata'`, `go test -race -count=1 ./e2e` and `go test -race ./...`. Record results and confirm no change to business grants, retry metadata, access logs or tracing.
- [x] 5.2 In an isolated cluster with at least two Gateway replicas and one replicated receiver, compare current pod identities against the dashboard through a staged update, rejected file, scrape loss, recovery and replacement. Verify the existing request panels and enabled rule names remain healthy. Record observed state totals and detection times.
- [x] 5.3 Exercise an urgent synthetic permission withdrawal and restore a safe configuration under a new version. Confirm the alert on an unconfirmed replica, the final match on every relevant pod and an actual denial on each affected replica. Record sanitized results and keep production qualification separate.
