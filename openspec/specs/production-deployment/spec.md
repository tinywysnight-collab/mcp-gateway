# production-deployment Specification

## Purpose

Define how the Gateway reports liveness and readiness, drains traffic on shutdown, and runs with ingress-agnostic Kubernetes high-availability controls so rolling updates and node maintenance do not drop requests.

## Requirements

### Requirement: Report liveness and readiness
The Gateway SHALL serve unauthenticated `GET /healthz` and `GET /readyz` on its main HTTPS listener, rejecting other methods with HTTP 405 (`Allow: GET`) and operation `health`. `/healthz` SHALL return 200 while running. `/readyz` SHALL return 200 only after active settings load and the first discovery pass finishes, and 503 while draining. Both SHALL return an empty or fixed body with no configuration, target or identity details. `routes.yaml` SHALL NOT use either path.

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
