# production-deployment Specification

## Purpose

Define how the Gateway reports liveness and readiness, drains traffic on shutdown, and runs with ingress-agnostic Kubernetes high-availability controls so rolling updates and node maintenance do not drop requests.

## Requirements

### Requirement: Report liveness and readiness
The Gateway SHALL serve unauthenticated HTTPS `GET /healthz` and `GET /readyz` on the main listener. Other methods SHALL return 405 with `Allow: GET` and operation `health`. Liveness SHALL return 200 while running. Readiness SHALL return 200 only after settings load and initial discovery finishes, and 503 while draining. Bodies SHALL be empty or fixed, with no configuration, target or identity details. Both paths SHALL be reserved in both routing modes.

#### Scenario: Probe a starting replica
- **WHEN** a Kubernetes or load balancer probe calls `/readyz` before the first discovery pass completes
- **THEN** the Gateway returns 503, and after the pass it returns 200
- **AND** each probe produces an access record with operation `GET /readyz` and no user fields

#### Scenario: Reject a reserved route
- **WHEN** a `routes.yaml` update declares `GET /readyz`
- **THEN** the update is rejected and the last valid routes stay active

### Requirement: Drain before shutdown
On SIGTERM the Gateway and receiving services SHALL make `/readyz` return 503 at once. Each SHALL keep serving existing and new requests for a configured drain delay, then stop accepting connections and wait up to a configured shutdown timeout for in-flight requests. It SHALL emit `draining` and `stopped` events, and if graceful shutdown times out after signal cancellation it SHALL close remaining connections and emit `shutdown_timeout` instead of `startup_failed`.

#### Scenario: Roll a replica without errors
- **WHEN** a Gateway pod receives SIGTERM during steady traffic
- **THEN** requests that reach the pod during the drain delay still succeed
- **AND** readiness probes fail immediately so upstream proxies stop routing new traffic to the draining pod before the listener closes

#### Scenario: Expire the graceful shutdown deadline during rollout
- **WHEN** an in-flight connection outlives the shutdown timeout after SIGTERM cancellation
- **THEN** the server closes remaining connections, logs a `shutdown_timeout` event instead of `startup_failed`, and does not misreport a startup crash

### Requirement: Keep enough replicas during disruption
The Helm chart SHALL give the Gateway HTTPS HTTP readiness (`/readyz`) and liveness (`/healthz`) probes, a termination grace period longer than the drain delay plus the shutdown timeout, topology spread across nodes and zones, and a PodDisruptionBudget when more than one replica is configured, without coupling to any specific Ingress controller.

#### Scenario: Drain a node
- **WHEN** a node that hosts one of two Gateway replicas is drained
- **THEN** the PodDisruptionBudget keeps one ready replica serving, and readiness probes gate traffic until each replacement pod is ready

### Requirement: Expose a dedicated plain-HTTP health port for mTLS services
Receiving mTLS services SHALL discard raw TLS handshake error lines from standard error and SHALL support an optional dedicated plain-HTTP health listener serving only `GET /healthz` (200) and `GET /readyz` (200 when ready, 503 when draining), returning 405 on other methods and 404 on all other paths so kubelet `httpGet` probes work without client certificates.

#### Scenario: Probe a draining mTLS service over its dedicated health listener
- **WHEN** kubelet sends plain-HTTP `GET /healthz` and `GET /readyz` to a receiving service's dedicated health port and a non-TLS probe connects to its mTLS port
- **THEN** the health port serves 200 on `/healthz` and `/readyz` until draining flips `/readyz` to 503, returns 404 for business/discovery paths, and the mTLS listener writes no unstructured TLS handshake text to stderr

### Requirement: Spread workload pods, isolate demo health probes, and build with patched toolchains
Kubernetes manifests and the Helm chart SHALL configure starter-demo `httpGet` readiness and liveness probes on a Pod-only health port omitted from `Service` definitions and `NetworkPolicy` ingress rules, SHALL match each workload's `topologySpreadConstraints` and termination grace period to that workload (including `a2ui`), and SHALL build container images with Go `1.27.5` or newer and zero reachable known vulnerabilities.

#### Scenario: Spread A2UI replicas and isolate demo health ports
- **WHEN** the Helm chart renders with `a2ui` and starter demos enabled
- **THEN** `a2ui` `topologySpreadConstraints` select `app.kubernetes.io/name: a2ui` and honor `a2ui`'s termination grace period, while starter demo Deployments probe `/readyz` and `/healthz` via `httpGet` on a container port omitted from `Service` definitions and `NetworkPolicy` ingress rules

### Requirement: Serve startup probes before initial catalog discovery finishes
The Gateway SHALL bind its HTTPS listeners before completing the initial catalog discovery pass so `GET /healthz` returns HTTP 200 and `GET /readyz` returns HTTP 503 while slow upstream discovery is in progress, flipping `/readyz` to HTTP 200 only if shutdown draining has not started.

#### Scenario: Probe a starting Gateway while initial catalog discovery is still running
- **WHEN** a slow upstream delays the Gateway's initial discovery pass during `gateway.Run`
- **THEN** `GET /healthz` immediately returns HTTP 200 and `GET /readyz` returns HTTP 503 with access logs rather than refusing TCP connections, and `/readyz` flips to 200 only if shutdown draining has not started

### Requirement: Validate Helm grace-period bounds, Kustomize local tracing, and Minikube scripts
Helm rendering SHALL reject `terminationGracePeriodSeconds` less than or equal to `drainDelay + shutdownTimeout` and support optional ALB ingress CIDRs and Prometheus-disabled installs. Kustomize tracing overlays and Minikube scripts SHALL preserve local-auth variables, wait on actual rendered Deployments, avoid writing credentials to pod disks, and size `mcp-traefik` to at least `256Mi`.

#### Scenario: Validate Helm grace periods, Kustomize tracing patches, and Minikube rollouts
- **WHEN** Helm renders with `terminationGracePeriodSeconds` smaller than `drainDelay + shutdownTimeout`, Kustomize renders `deploy/kubernetes/v1/trial`, or Minikube `apply-edge.sh` and `run-loadtest.sh` execute
- **THEN** Helm fails validation naming the three duration fields, `trial` retains `MCP_GATEWAY_LOCAL_AUTH=development`, `apply-edge.sh` waits on the actual rendered Deployments, and `run-loadtest.sh` streams credentials via stdin without copying password files into pods

### Requirement: Declare the expected configuration independently of readers
For monitored releases the publisher SHALL provide a single trusted, non-sensitive target revision and urgency for each managed input, scoped to its readers. The release check MUST verify that monitoring sees the intended target. It SHALL NOT infer the target from pod state, majority agreement, mount timestamps, a Kubernetes resource version or a successful Secret sync.

#### Scenario: Publish before any replica observes the change
- **WHEN** the owner declares policy `v12` for all policy readers while the cluster is still distributing the files
- **THEN** the target is visible independently of every application scrape and is compared with the same policy revision on Gateway and receiver pods
- **AND** the route target applies only to Gateways and a workload's certificate target does not apply to another workload

#### Scenario: Reject ambiguous release evidence
- **WHEN** an operator attempts to publish changed versioned YAML under the same release ID, or monitoring still shows another release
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

### Requirement: Deploy the approved starter contracts
Starter deployment templates SHALL support settings-based target discovery and render matching internal audiences and reviewed contracts. This configuration SHALL NOT require a manual routes Secret, route volume or external route Secret sync. Credentials for a job SHALL remain separate from regular service and Gateway credentials.

#### Scenario: Render the starters
- **WHEN** operators use the supplied settings-based starter templates
- **THEN** all enabled starter targets have the intended protocol, approval and audience
- **AND** deployment validation does not require a manual route source for those targets

#### Scenario: Migrate from explicit files
- **WHEN** a deployment still uses an explicit routes file
- **THEN** its file watcher, validated activation and failure retention remain available until the operator switches modes
