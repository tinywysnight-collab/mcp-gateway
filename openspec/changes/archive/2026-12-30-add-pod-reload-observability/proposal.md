# Proposal

## Why

A ready pod can still enforce yesterday's permissions after rejecting an update. The current logs record loads, but operators cannot tell from one view which Gateway and service pods applied a particular release, which are waiting and which have stopped reporting.

## What Changes

- Report the active revision, last application time, last completed check and its result for each configured reader. Distinguish startup, a real hot reload, an unchanged check and a rejection. Preserve the last valid configuration on failure.
- Cover permissions, routes, local accounts, mutual TLS (mTLS) material and JSON Web Token (JWT) verification keys where each is used. Show refresh health separately for provider-managed keys and sensitive inputs without a safe release identifier.
- Extend private Prometheus scraping to the four starter services and document the same contract for independently deployed services. Retain per-request `metrics.read` checks and keep metrics off business and health listeners.
- Compare each pod with the revision declared by the release owner. Use an independent Kubernetes pod inventory so a missing target stays visible, even when every observed replica agrees.
- Add a **Configuration & Hot Reload** view to the Helm and Minikube Grafana dashboards. Show per-pod details, recent activity and totals for applied, pending, rejected and unknown states.
- Offer opt-in alerts for rejected updates, stalled checks, missing evidence and a mismatch lasting five minutes by default. Flag an explicitly urgent revocation on the first evaluation that cannot confirm it.
- Keep production operation independent of Prometheus. Preserve structured reload events and the existing configuration delivery path when monitoring is disabled or unavailable.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `configuration-reload` defines how each reader reports validated state and check outcomes.
- `request-observability` defines the event and metric contract, rollout status, dashboards and alerts.
- `production-deployment` defines independent release and pod evidence, protected receiver scraping and deployment compatibility.

## Impact

Implementation touches the Gateway's loaders, host and telemetry, standalone `pkg/gwauth`, starter demos, test fixtures, central monitoring grants, Helm, Kubernetes overlays and operator guides. Only the automated cross-pod comparison needs release metadata and kube-state-metrics in the monitoring stack. Existing deployments can adopt it in stages. Application pods need no Kubernetes API access. This adds no database, control service, public API, business permission, automatic restart or change to authorization, readiness or retry behavior.
