# Design

## Context

See [the proposal](proposal.md). Gateway file readers combine directory notifications with polling in `internal/refresh`. The policy, route and account callbacks already log their own loads and return `false` to suppress duplicate completion events. The route callback also wakes discovery. Entra can refresh keys on demand outside its scheduled watcher. The standalone `pkg/gwauth` receiver has its own polling and rejection handling. Counting generic completion logs would miss valid changes and count some unchanged refreshes.

The current ServiceMonitor selects ready Gateway endpoints. The four starter services have business and health listeners. Their deployment examples grant `metrics.read` only at the Gateway. In a read-only Minikube check, kube-state-metrics reported six application pods across five Deployments. Prometheus had two application scrape targets, both Gateways. The cluster exposed pod owners and container start times but no ConfigMap label series.

## Goals / Non-Goals

**Goals**

- Answer two independent questions for each pod. Did it hot reload recently? Is it serving the intended revision now?
- Let operators verify a revocation across the Gateway and all participating receivers without application traffic or privileged access to configuration contents.

**Non-goals**

- No change to the reload cadence, validation, access decisions, key expiry, readiness, traffic routing or discovery. No new business operation, dashboard control that mutates pods, automatic rollback, controller or database.
- No claim that a successful scrape proves all previous connections renegotiated TLS or that a client has refreshed its external identity token.

## Decisions

### Production without Prometheus

Keep every new monitoring integration opt-in. With the current EKS profile, the following Helm overrides must remain sufficient even after this change.

```yaml
monitoring:
  serviceMonitors:
    enabled: false
  grafanaDashboard:
    enabled: false
  toolAlerts:
    enabled: false
```

The Gateway still validates and binds its private `metrics: ":9090"` listener at startup. It serves requests without a scraper. Leave the new receiver port unset and omit collector credentials, recording rules, alerts and release markers. The current Kubernetes base includes `monitors.yaml`, so provide a documented Kustomize variant that omits monitoring resources for clusters without those resource definitions.

The existing Secret and directory updates work without intervention from monitoring. Applications never call Prometheus to approve a startup, load or request. Without collection, compare current pod names and container start times with structured events for the intended release. Missing history leaves a pod unverified. If scraping resumes, export the current state immediately. No configuration replay is required.

### 1. Observe the publication point

Record the [reader state](specs/configuration-reload/spec.md) inside the existing serialized reload path. Capture validated identity, application time and origin with the active snapshot. Update check status and counters in the same short publication step. Let one scrape copy that consistent view per reader without waiting on file reads, network calls or request handlers. Seed this state during the initial load, including loads before the telemetry registry exists. Keep observation independent of logging and route hooks.

| Completed operation | Active identity, time and origin | Check result | Runtime counter |
| --- | --- | --- | --- |
| First valid load | Initialize with `startup` | 1 | Both zero |
| Changed, validated replacement | Replace with `reload` | 1 | Increment success once |
| Valid unchanged input, including restoration after a rejection | Preserve | 1 | No increment |
| Failed read or validation | Preserve | 0 | Increment rejected once per distinct consecutive file failure or actual failed remote fetch |

Advance the check timestamp on every completed attempt. Share file failure suppression with the existing event decision. Keep deduplication material private and clear it on a valid check. Count one actual coalesced Entra fetch, regardless of waiter count. A successful unchanged fetch can renew the verifier's freshness while the activation time stays fixed. Keep `gateway_entra_keys_age_seconds` and existing access audit semantics.

### 2. Give each input a comparable identity where safe

| Component | Readers | Trusted comparison |
| --- | --- | --- |
| `policy` | Gateway and all participating services | One shared `permissions.yaml` version, before filtering rules |
| `routes` | Gateway | `routes.yaml` version |
| `users` | Local Gateway only | `users.yaml` version, never account contents |
| `tls` | Each workload using live TLS | Its own public certificate chain and trust bundle |
| `jwtkeys` | Local Gateway or internal token receivers | Separate local and internal public verification sets |
| `entra_keys` | Entra Gateway | Provider refresh health and public set identity |
| `entra_oauth` | Entra Gateway with the broker enabled | Refresh health only |

Use release-owned, non-sensitive version strings of 1–63 ASCII letters, digits, periods, underscores or hyphens, starting and ending with a letter or digit. Reserve `unavailable` for an unsafe, ambiguous or undisclosable revision. Mask unsafe IDs in version-bearing events and audit fields too. Never truncate to a matching ID. A changed accepted YAML document reusing the active version remains unverifiable until a distinct version loads. A restart loses local history, so the publisher must also enforce unique immutable IDs across releases and rollbacks.

For public material, use a shared encoding with cross-language fixtures. Prefix lowercase unpadded base32 of a SHA-256 digest with `p-`. Hash typed, length-prefixed records with a component tag. For TLS include the ordered public chain and sorted distinct trusted certificate encodings in binary DER. For verification keys sort the accepted public records by their encoded bytes and include the key identifier, pinned algorithm and DER public key. Keep identifiers inside the digest. Exclude private keys, OAuth state, passwords, entire Secret files and internal failure digests. Certificate serial numbers alone miss trust-only changes.

Treat centrally published files and public rotations as managed. Explicitly identify provider-controlled inputs without a release feed, such as automatic issuer rotations, as health-only during enrollment. Display their current safe identity where available. A missing feed for a managed component always means incomplete evidence.

### 3. Use one private telemetry contract

Use the five [metric families](specs/request-observability/spec.md) on the Gateway registry and on each enrolled receiver. Emit six live samples per reader from a snapshot collector. Keep obsolete revision labels out of exporter memory. Export [Unix timestamps](https://prometheus.io/docs/practices/instrumentation/) in seconds. Keep zero counters available before the first request.

| Metric | Labels emitted by the process | Meaning |
| --- | --- | --- |
| `config_active_info` | `component`, `revision`, `origin` | One active sample with value 1, including a reserved revision where comparison is unavailable |
| `config_last_applied_timestamp_seconds` | `component` | First valid load or most recent activated change |
| `config_last_check_timestamp_seconds` | `component` | Last completed check, including failures and unchanged input |
| `config_last_reload_success` | `component` | Last completed check result, including startup and unchanged recovery |
| `config_reload_total` | `component`, `result` | Two counters for `success` and `rejected` since process start |

Preserve existing event names and component spellings. Map the Gateway log component `mtls` to the common metric component `tls`. Add `origin` to activation events, retain `changed=false` on unchanged on-demand completion events and record a safe retained revision on `reload_rejected`. Keep the existing structured UTC event fields and version fields. Use collector-provided pod identity for log correlation.

Give `pkg/gwauth/gwauth.go` a small snapshot accessor and protected exposition handler that work without Gateway internals or a new mandatory metrics framework. Share conformance fixtures with the Gateway. Keep existing listener helper signatures working. For the four starters opt into `metricsListen` on a separate port, bind before serving and shut it down with the other listeners. Use the guard's live TLS configuration and check the verified caller against `metrics.read` on every GET, including reused connections. Return 403 without samples on denied grants, 405 for unsupported methods and 404 for other paths. Keep discovery and request instrumentation out of this listener.

### 4. Publish intent through the monitoring stack

Follow the [deployment contract](specs/production-deployment/spec.md). Use one fixed, unmounted ConfigMap per managed input in the monitoring namespace. Map each exact name to its business namespace, workload set and component in deployment configuration. For example, `mcp-business-policy` supplies all policy readers while `mcp-business-gateway-tls` supplies one workload. Reserve updates to those objects for the release owner. Store only the two allowlisted labels `monitoring.example.com/revision` and `monitoring.example.com/urgency` (`normal` or `urgent`). Replace the example domain at onboarding.

Expose these keys via [kube-state-metrics ConfigMap labels](https://github.com/kubernetes/kube-state-metrics/blob/main/docs/metrics/storage/configmap-metrics.md) using an [explicit allowlist](https://github.com/kubernetes/kube-state-metrics/blob/main/docs/developer/cli-arguments.md). Filter on the trusted exporter, monitoring namespace and exact object names. Normalize the declared scope before joining. No reader mounts these objects. Prometheus needs no access to application Secret contents. A second copy of the target mounted into each pod could be stale along with the input being checked.

For monitored releases, provide an optional helper for direct Kubernetes releases and the existing External Secrets workflow. Derive the safe revision from the approved artifact or public rotation material before distribution. Check version uniqueness against the publisher's release history, update the marker and verify the intended revision and urgency in Prometheus. The helper needs no read access to live Secrets. Make retries for the same immutable release idempotent. Failed verification blocks only the automated success claim. Keep the existing release path available during outages, including for emergency revocation. Clear urgent status only after verification. Keep desired metadata outside Helm ownership so chart rollbacks cannot revert the declared policy.

### 5. Start from all expected readers

Generate a workload and component matrix from enabled Deployments, authentication mode and explicit external service enrollment. Include enabled policy consumers such as an externally supplied A2UI image even before they export data. Use [pod owner and start metrics](https://github.com/kubernetes/kube-state-metrics/blob/main/docs/metrics/workload/pod-metrics.md) and [ReplicaSet owners](https://github.com/kubernetes/kube-state-metrics/blob/main/docs/metrics/workload/replicaset-metrics.md) to enumerate nonterminal pods, including new, unready and still-running draining replicas. Cross-check [desired Deployment counts](https://github.com/kubernetes/kube-state-metrics/blob/main/docs/metrics/workload/deployment-metrics.md). Show a replica deficit separately. A missing owner chain, stale inventory, zero members or deficit cannot yield a green summary.

Keep the existing ready-only scrape filter. Attach the [discovered pod UID](https://prometheus.io/docs/prometheus/latest/configuration/configuration/#kubernetes_sd_config) and normalize the inventory UID to the same label. Join by cluster, business namespace, workload, pod identity and component. Preserve pod names for display. Require current readiness, a successful scrape after the application container's latest start, a complete sample set and a timely reader check. Compare original sample timestamps with `kube_pod_container_state_started` before aggregation. Collapse identical duplicate observations. Conflicting observations are unknown. Never carry a last good sample across a failed scrape or restart.

Use shared recording rules to retain one row for each expected pod and component. First select fresh rejections. Compare only fresh, successful rows with one valid target and a usable revision. Match by exact equality on the normalized scope and revision. Subtract matches from that comparable set to get pending rows. Fill remaining inventory rows as unknown with diagnostic reasons. Derive totals from the same rows. Check each configured workload and input for missing evidence independently of the pod join, so an empty inventory still raises an alert. Keep the existing tool coverage denominator scoped to tool panels.

### 6. Show rollout progress and page on evidence

Use the same recording rules for both dashboards and opt-in alerts. Provide an instant status table and a separate range panel for recent successes and rejections. Show application time and origin even on the first scrape. For history use per-series [counter increases](https://prometheus.io/docs/prometheus/latest/querying/functions/#increase) with reset handling before aggregation. Treat these as sampled activity. Keep incomplete intervals unavailable and use structured events for exact transitions. Keep current state independent of the selected history window.

| Alert condition | Default behavior |
| --- | --- |
| Latest check failed or a new rejection appeared between scrapes | Critical on first evidence. Check the current gauge and counter increase across three scrape intervals. |
| Ordinary release pending | Critical after five continuous minutes for that desired revision. Reset the wait when the target changes. |
| Urgent revocation unconfirmed | Critical on the first evaluation for any unresolved reader or incomplete inventory. Escalate loss of the policy target feed immediately. |
| Scraping works but the check is overdue | Warning after the larger of three expected check periods or two scrape intervals plus timeout |
| Missing target, failed scrape, absent series or missing inventory | Warning after a configurable two-minute startup allowance, subject to the urgent override |

Expose positive duration settings per source and account for the five-minute remote refresh schedule. Expire scrape and inventory evidence after two respective scrape periods plus timeout, immediately on an observed failed scrape. Scope alerts by workload, component and pod where available. Include a runbook link and a separate reason for unavailable evidence. Use [alert hold times](https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/) only for delayed conditions. Verify rule selection and evaluation separately from delivery. Minikube disables Alertmanager.

## Risks / Trade-offs

- **A publisher skips the marker** → Require release verification against the intended artifact. Matching an old marker alone cannot certify an out-of-band change.
- **Deployment delays and transient certificate mismatches** → Keep the prior valid state visible. Tune the ordinary delay to measured distribution times, including External Secrets refresh, mount propagation and scraping. A rejection is evidence even if it clears quickly.
- **Missing telemetry during rotation** → Show unknown coverage and retain the separate alert. Verify a new TLS handshake or a controlled authorization denial directly before closing a sensitive rollout. Monitoring does not revoke access.
- **Revision churn** → Limit release IDs to approved sources, retire replaced series and keep IDs off counters. Historical series still consume retention space. Never create a series per file event, error, token or user.

## Migration Plan

1. Deploy compatible exporters with receiver listeners disabled. Add explicit monitoring grants through the central policy for participating receivers only. Leave existing Gateway alerts and monitors in place.
2. Enable dedicated internal receiver ports, restricted network policies and individual ServiceMonitors in Helm or the optional Kubernetes overlay. Verify both supported certificate layouts and denied scrapes. Keep business and health endpoints unchanged.
3. Enable the inventory and label allowlist. Seed intent from approved releases. Install recording rules and both dashboard variants, confirm expected pod counts and demonstrate mixed and missing data before enabling alerts.
4. Exercise normal and urgent changes in an isolated environment. Verify that every expected reader has applied the intended revision and that the revoked operation is denied. Treat lack of evidence as incomplete.
5. For planned rollback, remove reload alerts before their recording rules. Disable receiver scraping and listeners before reverting to older settings parsers. Withdraw only unnecessary monitoring grants through a new policy version. Preserve business revocations. For an unplanned exporter rollback retain unknown coverage and investigate.
