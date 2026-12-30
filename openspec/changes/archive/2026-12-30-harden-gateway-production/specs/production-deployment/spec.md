# Spec Delta

## Purpose

Define how the Gateway reports liveness and readiness, drains traffic on shutdown, and runs with ingress-agnostic Kubernetes high-availability controls so rolling updates and node maintenance do not drop requests.

## ADDED Requirements

### Requirement: Report liveness and readiness
The Gateway SHALL serve unauthenticated `GET /healthz` and `GET /readyz` on its main HTTPS listener. `/healthz` SHALL return 200 while the process runs. `/readyz` SHALL return 200 only after the active configuration has loaded and the first discovery pass has finished, and 503 while draining. Both SHALL return an empty or fixed body with no configuration, version, target or identity details. `routes.yaml` SHALL NOT use either path.

#### Scenario: Probe a starting replica
- **WHEN** a Kubernetes or load balancer probe calls `/readyz` before the first discovery pass completes
- **THEN** the Gateway returns 503, and after the pass it returns 200
- **AND** each probe produces an access record with operation `GET /readyz` and no user fields

#### Scenario: Reject a reserved route
- **WHEN** a `routes.yaml` update declares `GET /readyz`
- **THEN** the update is rejected and the last valid routes stay active

### Requirement: Drain before shutdown
On SIGTERM the Gateway SHALL make `/readyz` return 503 at once. It SHALL keep serving existing and new requests for a configured drain delay, then stop accepting connections and wait up to a configured shutdown timeout for in-flight requests. It SHALL emit `draining` and `stopped` events.

#### Scenario: Roll a replica without errors
- **WHEN** a Gateway pod receives SIGTERM during steady traffic
- **THEN** requests that reach the pod during the drain delay still succeed
- **AND** readiness probes fail immediately so upstream proxies stop routing new traffic to the draining pod before the listener closes

### Requirement: Keep enough replicas during disruption
The Helm chart SHALL give the Gateway HTTPS HTTP readiness (`/readyz`) and liveness (`/healthz`) probes, a termination grace period longer than the drain delay plus the shutdown timeout, topology spread across nodes and zones, and a PodDisruptionBudget when more than one replica is configured, without coupling to any specific Ingress controller.

#### Scenario: Drain a node
- **WHEN** a node that hosts one of two Gateway replicas is drained
- **THEN** the PodDisruptionBudget keeps one ready replica serving, and readiness probes gate traffic until each replacement pod is ready
