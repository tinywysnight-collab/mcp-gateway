# Spec Delta

## ADDED Requirements

### Requirement: Distinguish interrupted discovery from invalid metadata

A closed connection, truncated HTTP transfer or timeout during OpenAPI or MCP discovery SHALL count as a transient failure. The Gateway SHALL retain an unchanged target's last valid catalog only until its original stale deadline. A complete invalid document or HTTP 403 MUST invalidate the affected service catalog immediately.

#### Scenario: A response is interrupted

- **WHEN** an OpenAPI response or a later MCP listing page is interrupted after a successful discovery
- **THEN** the Gateway keeps the complete previous catalog for the unchanged source and reports retention
- **AND** the failure does not reset the freshness timestamp or publish a partial response

#### Scenario: The service rejects discovery or returns invalid metadata

- **WHEN** an upstream returns HTTP 403 or finishes sending a malformed document
- **THEN** the Gateway removes the service catalog even within the stale interval

### Requirement: Refresh discovery when service sources change

The Gateway SHALL schedule discovery when a validated reload changes the service set, changes a discovery source or binds a new operation to a target. It MUST NOT use a retired endpoint's catalog for its replacement. Discovery SHALL apply the latest source set without overlapping scheduled and change-driven passes. Group-only edits MUST NOT trigger extra discovery.

#### Scenario: Introduce a new API alongside a working API

- **WHEN** a service adds an operation and the operator adds its route while keeping existing routes and service addresses unchanged
- **THEN** the existing authorized operations remain available during discovery
- **AND** the new operation becomes available after validation without waiting for the next periodic poll

#### Scenario: Switch to a healthy replacement

- **WHEN** a valid route file switches an active service address with a one-minute discovery interval
- **THEN** the Gateway discovers the replacement without waiting for the next scheduled poll
- **AND** REST requests and MCP calls use the freshly validated destination

#### Scenario: Remove a service

- **WHEN** discovery processes a source set that no longer contains a previously monitored service
- **THEN** the removed service has no visible catalog, zero quarantined operations and no stateful session indicator

#### Scenario: Keep discovery idle for unrelated edits

- **WHEN** a reload fails validation or changes only tool group membership
- **THEN** the source set stays unchanged and the Gateway does not schedule a discovery pass
