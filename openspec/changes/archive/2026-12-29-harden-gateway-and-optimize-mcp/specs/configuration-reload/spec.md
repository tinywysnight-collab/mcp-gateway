# Spec Delta

## ADDED Requirements

### Requirement: Check routes and role permissions before publication
Each reader SHALL reject malformed settings at startup and preserve the last valid snapshot on a failed reload. A service needs a decimal port from 1 through 65535. Each REST binding requires an OpenAPI path and each tool requires an MCP path. Role keys and permission names SHALL be nonempty exact values without whitespace or wildcards.

#### Scenario: Validate only the protocols in use
- **WHEN** a replacement removes a required discovery path or supplies an invalid port
- **THEN** publication fails and prior routes keep working
- **AND** a valid single-protocol service or a discovery-only service can still load

#### Scenario: Distinguish errors from revocation
- **WHEN** a grant contains whitespace or a wildcard
- **THEN** the update fails and the active policy version and decisions stay unchanged
- **AND** an explicit empty permission list revokes access and valid Entra group names keep their spaces

### Requirement: Complete the optional Minikube edge deployment
The Minikube edge update SHALL provision an enabled A2UI workload with its internal Service, workload certificate and Gateway-only network policy. It SHALL preserve the existing root of trust, unrelated workload certificates and Services.

#### Scenario: Enable A2UI on the base overlay
- **WHEN** the edge update enables A2UI for the first time
- **THEN** it waits for its certificate before checking the workload Secret, applies the required internal resources and checks the A2UI rollout without adding a public A2UI ingress

#### Scenario: Leave A2UI disabled
- **WHEN** the edge update runs with the default values
- **THEN** it creates no A2UI resources and adds no A2UI waits or Secret requirements
