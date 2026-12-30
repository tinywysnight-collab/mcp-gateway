# Spec Delta

## ADDED Requirements

### Requirement: Record configured targets and groups on access
Gateway access logs SHALL include the configured service identifier in `target_service` when resolved, preserve the address in `target` and include a recognized MCP group in `tool_group` even on early authentication or authorization failure. These fields SHALL exclude unrecognized path segments and client-provided identifiers.

#### Scenario: Audit known targets
- **WHEN** the Gateway forwards an authenticated business request or an anonymous A2UI call
- **THEN** its single access record distinguishes the logging service, target service and target address

#### Scenario: Audit an early denial
- **WHEN** a request to a configured MCP group fails with HTTP 401 or 403 before tool selection
- **THEN** the access record names that group without inventing a target or user identity
- **AND** an unrecognized group does not appear in logs or metric labels
