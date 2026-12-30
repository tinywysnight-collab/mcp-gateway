# Spec Delta

## ADDED Requirements

### Requirement: Expose current reload evidence without traffic
Each monitored process SHALL expose the following Prometheus series on its private listener for every enabled component. Only `config_active_info` SHALL carry a bounded revision and origin. The exporter MUST retire the previous active series on replacement. Counters SHALL be process-local. Pod identity SHALL come from trusted target discovery.

#### Scenario: Read a baseline and a successful update
- **WHEN** a monitoring client scrapes an idle process before and after a successful policy change
- **THEN** the latest scrape contains one `config_active_info{component="policy",revision="v12",origin="reload"} 1` and no old policy revision
- **AND** `config_last_applied_timestamp_seconds` and `config_last_check_timestamp_seconds` report Unix times and `config_last_reload_success` reports 1 for that component
- **AND** `config_reload_total{component="policy",result="success"}` increases from zero to one and the corresponding `result="rejected"` counter remains zero
- **AND** scrapes leave request counts, latency, retries and tool outcomes unchanged

#### Scenario: Follow failures and recovery between scrapes
- **WHEN** a replacement is rejected after the baseline and the next valid check restores the original input
- **THEN** during rejection the success gauge is 0 and the application time and active revision are unchanged
- **AND** after recovery the gauge is 1 and the rejected counter retains the increment even if the failure and recovery both occurred between scrapes

### Requirement: Correlate safe reload events with runtime evidence
Structured load events SHALL identify the component and distinguish startup, changed runtime loads and unchanged refreshes. Rejections SHALL identify the retained state where safe. Existing event names, version fields for approved revisions and file rejection deduplication SHALL remain compatible. Reload logs, traces and metrics MUST exclude file contents, private material, raw errors, remote URLs, user data and arbitrary key IDs.

#### Scenario: Explain a recent activation
- **WHEN** an operator filters events for a pod that started with one policy and later applied another
- **THEN** the two `policy_loaded` records distinguish `startup` and `reload` and retain the corresponding `policy_version` and UTC time
- **AND** routine unchanged file polls emit no load events and an unchanged remote refresh cannot be mistaken for an activation

#### Scenario: Reject sensitive or malformed inputs safely
- **WHEN** an invalid update contains secret markers or an otherwise valid file has an unsafe version string
- **THEN** no marker, unsafe version, rejected content or digest of a secret appears in telemetry, dashboard data or alert labels
- **AND** only approved component, outcome and origin values can create new label combinations outside the current revision field

### Requirement: Reconcile every expected pod with the declared release
For each managed component the rollout view SHALL assign each current in-scope pod exactly one state. Missing or stale runtime evidence is `unknown`. A fresh failed check is `rejected`. Otherwise an unverifiable comparison is `unknown`, a verified match is `applied` and a verified difference is `pending`. Completion SHALL require a nonempty, complete inventory and fresh matches for every expected pod.

#### Scenario: Count each replica once
- **GIVEN** five current policy readers and a declared release of `v12`
- **WHEN** two use `v12` (one at startup), one reports a valid check of `v11`, one rejected the update and one has no scrape target
- **THEN** the view shows 2/5 applied, 1 pending, 1 rejected, 1 unknown and the identity of each pod
- **AND** the rejected row shows its retained revision and the missing row cannot inherit another pod's sample

#### Scenario: A whole rollout stays on the old version
- **WHEN** the declared policy is `v12` and every reader is healthy on `v11`
- **THEN** all readers are pending even if they are Ready and agree with each other
- **AND** missing or conflicting release evidence prevents completion even if all readers report `v12`

#### Scenario: Lose telemetry during a rollout
- **WHEN** a scrape fails, a legacy exporter lacks a required series, a reader stops checking, or the pod inventory disappears
- **THEN** stale samples, missing rows and an empty denominator cannot establish convergence or recovery
- **AND** a newly started process needs its own fresh evidence even when the pod name is unchanged

### Requirement: Display configuration status and recent reload activity
Both Helm and Minikube Grafana dashboards SHALL provide a Configuration & Hot Reload view with workload and component filters, totals by state and one row per relevant pod and component. They SHALL show desired and active revisions, origin, last application and check times, latest result and recent reload activity. The view SHALL retain existing request and tool panels.

#### Scenario: Identify recent hot reloads
- **WHEN** one replica applied a change in the selected time range, another started with that revision and a third only rechecked a month-old file
- **THEN** only the first shows a successful hot reload in that range and the second can still count as applied
- **AND** the third retains its original application time and a current check time
- **AND** insufficient history is marked unavailable

#### Scenario: Inspect an externally managed source
- **WHEN** the operator selects a provider-managed key source without an independent release target
- **THEN** the view shows refresh health and activity separately and excludes it from managed release totals
- **AND** no missing managed revision can silently become a health-only source

### Requirement: Alert on rejected, stalled, unobserved and overdue reloads
Opt-in rules SHALL flag a rejection at the first evaluation with evidence, persistent revision mismatches, overdue checks and missing monitoring evidence. The mismatch delay SHALL be configurable and default to five minutes. An explicitly urgent revocation SHALL bypass that delay. Alerts SHALL identify workload, component, affected pod when known and an operator runbook. No rule SHALL require business traffic.

#### Scenario: Enforce ordinary and urgent release timing
- **WHEN** a normal release remains pending for four minutes and then for five continuous minutes at default settings
- **THEN** the mismatch alert is silent at four minutes and fires at the first evaluation at or after five minutes
- **AND** a rejected update or an urgent revocation with any unconfirmed reader triggers its own alert at the first evaluation with that evidence, including absent coverage for the urgent release

#### Scenario: Change the intended release and verify recovery
- **WHEN** a pending ordinary release is superseded after four minutes by a different ordinary target revision
- **THEN** the mismatch delay starts again for the new revision
- **AND** a fresh match on every expected reader clears the mismatch and the view reports completion
- **AND** loss of a target before the final match keeps completion unverified and raises the appropriate coverage signal

#### Scenario: Distinguish quiet periods from failed checks
- **WHEN** a configuration has stayed unchanged for a month with timely successful checks and a matching revision
- **THEN** no age or mismatch alert fires
- **AND** stopping checks while scrapes continue triggers a stalled-check alert after the configured freshness limit
- **AND** losing targets or the release or inventory feed triggers a coverage alert and cannot establish recovery
