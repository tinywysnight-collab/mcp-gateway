# Spec Delta

## ADDED Requirements

### Requirement: Build approved tool groups from discovery
In settings-based routing, the Gateway SHALL derive group membership from approved MCP tool metadata under the company prefix using `toolGroups`, `resourceParam` and `authModes` alongside permission and retry fields. Group endpoints SHALL preserve user filters, broker resource binding and per-call checks. Only operator settings can enable anonymous access.

#### Scenario: Combine two services
- **WHEN** tools from two approved services declare membership in the same group
- **THEN** a user can list and call only authorized members of that group
- **AND** absent memberships, unapproved tools and workload-only tools never authorize a user invocation

#### Scenario: Prevent a public group escalation
- **WHEN** a protected service tries to join an anonymous group or an anonymous service is not approved for that group
- **THEN** the Gateway does not publish that binding, even if the service has an approved digest
