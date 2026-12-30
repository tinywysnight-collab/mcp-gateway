# Spec Delta

## ADDED Requirements

### Requirement: Bind user and workload access to verified caller identities
A receiver SHALL authorize an operation only when the verified certificate identity has the required permission and its configured mode is supported by that operation. Caller rules default to `user`. Only explicit `workload` grants can authorize an unattended job. Unknown, empty or conflicting modes MUST fail validation. A receiver MUST NOT infer a job from a missing or invalid bearer token.

#### Scenario: Share a handler safely
- **WHEN** a method permits both user and workload modes
- **THEN** the user caller still needs a valid internal JWT with the required permission and the correct owner
- **AND** the workload caller uses its own verified certificate and narrowly scoped data access without a user token
- **AND** a workload presenting a user authorization header or an ambiguous caller identity is rejected before dispatch

#### Scenario: Restrict workloads
- **WHEN** a job invokes a user-only operation, or its permission is revoked on an open connection
- **THEN** the receiver denies it without invoking the handler
- **AND** the audit distinguishes the verified job from a user, with no fabricated human identity

#### Scenario: Declare supported modes
- **WHEN** a REST method or MCP tool declares user, workload or both at registration
- **THEN** published modes match the enforced modes and omission defaults to user
- **AND** jobs cannot acquire discovery access from business grants or reach a user route through the Gateway
