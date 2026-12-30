# Spec Delta

## ADDED Requirements

### Requirement: Declare the expected configuration independently of readers
For monitored releases the publisher SHALL provide a single trusted, non-sensitive target revision and urgency for each managed input, scoped to its readers. The release check MUST verify that monitoring sees the intended target. It SHALL NOT infer the target from pod state, majority agreement, mount timestamps, a Kubernetes resource version or a successful Secret sync.

#### Scenario: Publish before any replica observes the change
- **WHEN** the owner declares policy `v12` for all policy readers while the cluster is still distributing the files
- **THEN** the target is visible independently of every application scrape and is compared with the same policy revision on Gateway and receiver pods
- **AND** the route target applies only to Gateways and a workload's certificate target does not apply to another workload

#### Scenario: Reject ambiguous release evidence
- **WHEN** an operator attempts to publish changed YAML under the same release ID, or monitoring still shows another release
- **THEN** the release check fails and cannot certify the update
- **AND** a rollback of versioned YAML uses a fresh release ID and retains required revocations

#### Scenario: Mark a revocation as urgent
- **WHEN** an authorized publisher marks a policy release urgent
- **THEN** its urgency reaches the alert rules with the target revision without relying on the affected workload to read the change
- **AND** no application pod needs access to the Kubernetes API, release metadata or any additional configuration file

### Requirement: Inventory the pods that read each input
The monitoring deployment SHALL declare participating workloads and applicable readers independently of successful scrapes. It SHALL track current pod identities, readiness and replica coverage from the cluster. Missing or incomplete inventory SHALL prevent an all-applied result. Only a fresh observation for the current process SHALL confirm that pod's state.

#### Scenario: Miss a pod during discovery
- **WHEN** one expected Gateway is Ready but its monitor selects nothing and another pod is starting
- **THEN** both remain in the inventory with unknown status until each has its own fresh evidence
- **AND** failed scrapes, absent targets and missing reader series have distinct diagnostics

#### Scenario: Scale, restart and retire replicas
- **WHEN** a workload scales up, a container restarts, or a rolling update replaces an old pod
- **THEN** new pods and restarted containers cannot reuse prior samples, duplicate scrapes cannot add to the total and a removed pod leaves the current inventory
- **AND** missing desired replicas, a lost inventory source or a workload scaled to zero cannot produce a false complete result

#### Scenario: Include an independently deployed service
- **WHEN** a configured receiver of the shared policy uses its own telemetry stack or an older image
- **THEN** it can provide the documented evidence without importing Gateway code and remains unknown for each missing required reader
- **AND** disabled workloads and inapplicable components are excluded from the denominator

### Requirement: Protect receiver reload metrics
With receiver monitoring enabled, each of the four starter services SHALL offer a dedicated internal HTTPS `GET /metrics` listener. Prometheus SHALL scrape ready replicas individually with verified server identity and mutual TLS. Each receiver SHALL check the current centrally granted `metrics.read` on every request. Network access SHALL be limited to the monitoring workload.

#### Scenario: Restrict the scrape path
- **WHEN** the authorized monitoring identity scrapes each enabled receiver
- **THEN** it receives only that process's Prometheus data and the metrics grant alone permits no catalog or business access
- **AND** a client without a trusted certificate, a catalog-only peer or a user token alone receives no metrics
- **AND** neither the business port, health port, public ingress, OpenAPI document nor tool list exposes monitoring data or a monitoring operation

#### Scenario: Revoke monitoring on an existing connection
- **WHEN** a receiver loads a policy withdrawing the monitoring caller's `metrics.read` while a connection remains open
- **THEN** the next scrape on that connection returns HTTP 403 without metrics, normal authorized business requests continue and the pod becomes unknown in the rollout view

### Requirement: Preserve optional monitoring and staged adoption
Helm and Kubernetes examples SHALL support enabling receiver monitoring without changing existing application contracts. Operators SHALL be able to deploy with reload alerts off, and Helm SHALL retain installs without Prometheus Operator. Missing monitoring dependencies SHALL NOT block normal requests, change readiness or cause automatic restarts.

#### Scenario: Enable monitoring in stages
- **WHEN** the operator deploys compatible workloads before enabling receiver collection and later enables alerts
- **THEN** the existing Gateway scrape stays available, each enabled starter receiver gains one protected target per ready pod and the existing health port remains private to the pod
- **AND** the documented selection check verifies the runtime rules independently of notification delivery

#### Scenario: Deploy in production without Prometheus
- **WHEN** an operator renders the EKS profile with ServiceMonitors, dashboards and tool alerts disabled and no new monitoring options set
- **THEN** the deployment requires no Prometheus Operator resources, scraping credentials, additional grants, release markers, kube-state-metrics or monitoring server URL
- **AND** the existing Gateway metrics listener remains configured and the receivers require no additional ports
- **AND** the documented Kubernetes manifest path can omit all monitoring resources

#### Scenario: Roll back an exporter
- **WHEN** a monitored component returns to an older image without reload metrics
- **THEN** the remaining rollout view shows unknown coverage for that exporter

### Requirement: Keep runtime behavior independent of monitoring
The Gateway and receivers SHALL start, serve requests and reload configuration without a monitoring server. They MUST NOT poll Prometheus, push metrics, wait for a scrape or require release metadata for normal operation. A monitoring outage SHALL NOT affect authentication, authorization, discovery, forwarding, probes or the existing configuration delivery path. Structured reload events SHALL remain available.

#### Scenario: Apply and reject changes without a single scrape
- **WHEN** a production-mode Gateway and receivers start without monitoring and receive a valid policy revocation followed by an invalid replacement before any scrape
- **THEN** the revoked action is denied on the next request after activation, allowed REST and MCP operations continue and the invalid update preserves that denial
- **AND** the processes stay ready and emit the normal startup, activation and rejection events without missing-monitor errors

#### Scenario: Lose and restore the monitoring stack
- **WHEN** scraping stops while pods are serving and a new policy or route takes effect during the gap
- **THEN** the change takes effect independently of scraping and reading telemetry is unnecessary for recovery
- **AND** the first authorized scrape after collection resumes reports the current active state without a restart or another configuration change
- **AND** operators can check retained events per pod during the gap and must treat missing evidence as unverified
