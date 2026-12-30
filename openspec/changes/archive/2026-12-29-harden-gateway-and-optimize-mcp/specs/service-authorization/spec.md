# Spec Delta

## ADDED Requirements

### Requirement: Reserve the catalog grant at registration and discovery
The service and Gateway SHALL reject `catalog.read` as a business permission in handler registrations and published metadata. The only REST use of that grant SHALL be the GET document reader with operation ID `read_openapi`. No callable MCP tool may use this grant.

#### Scenario: Reject a business binding
- **WHEN** a REST business method, a non-GET document method or a callable tool declares `catalog.read`
- **THEN** registration fails and independent validation or discovery of that declaration fails with the operation identified

#### Scenario: Allow legitimate discovery
- **WHEN** a verified caller with only the catalog grant reads the API document and lists all tool pages
- **THEN** the protocol exchanges succeed and a subsequent business call is denied before its handler runs
