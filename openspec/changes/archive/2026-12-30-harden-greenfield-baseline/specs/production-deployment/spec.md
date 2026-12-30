# Spec Delta

## ADDED Requirements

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
