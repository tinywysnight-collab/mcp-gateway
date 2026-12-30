# Spec Delta

## ADDED Requirements

### Requirement: Review and activate a service contract
The Gateway SHALL calculate a deterministic, service-bound SHA-256 digest of the discovered metadata that determines publication and authorization. A read-only command SHALL display the contract and candidate digest over mutual TLS without executing business operations or editing approvals. Only an exact match with the trusted digest can publish routes.

#### Scenario: Review the same service twice
- **WHEN** equivalent declarations arrive in a different order
- **THEN** the digest is unchanged
- **AND** changing a path, method, operation ID, tool, permission, retry policy, publication flag, group, authentication mode or resource parameter changes the digest

#### Scenario: Disallow an unapproved change
- **WHEN** a successful refresh no longer matches an approved service
- **THEN** the affected service cannot be reached through an old route or cached view
- **AND** unrelated approved services remain usable and a diagnostic identifies the affected target
- **AND** an approved contract can recover on a later refresh

### Requirement: Derive routes from explicit operation declarations
Approved REST methods SHALL use operation-level `x-gateway-expose`, `x-permission`, `x-retry`, optional `x-resource-param` and `x-auth-modes`. The Gateway SHALL apply existing path, resource, reserved action and collision rules before publishing. A workload-only operation MUST NOT become a user route.

#### Scenario: Discover a protected REST API
- **WHEN** a target publishes an approved GET and an unmarked POST on the same path
- **THEN** only the GET can receive Gateway traffic
- **AND** incomplete, conflicting or invalid publication metadata cannot open a route or grant access
