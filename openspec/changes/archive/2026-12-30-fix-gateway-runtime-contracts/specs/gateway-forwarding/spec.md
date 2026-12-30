# Spec Delta

## ADDED Requirements

### Requirement: Isolate resource results on shared sessions

The Gateway SHALL forward each authorized MCP resource read with the current request's identity and trace. A shared upstream session MUST NOT satisfy a read from a prior caller's result. The Gateway SHALL preserve the resource cache scope and lifetime for the requesting client.

#### Scenario: Two authorized users read one private resource

- **WHEN** two users with equal permissions read one private resource within its positive cache lifetime through the same Gateway replica
- **THEN** the upstream receives both reads with the corresponding identities
- **AND** each user receives only their own result and the original cache hints

### Requirement: Relay client-driven input requests

For MCP 2026-07-28 the Gateway SHALL relay input requests for tools and resources to the original client. Each continuation MUST pass the usual authorization checks and preserve the client's supported input capabilities, opaque state and answers. The Gateway MUST NOT autonomously repeat a sent operation to fulfill an input request.

#### Scenario: A client confirms a tool or resource operation

- **WHEN** the service requests confirmation and the client returns an answer with the supplied state
- **THEN** the service receives one authenticated request per round and the client receives the completed result
- **AND** the input request and answer do not appear in access logs

#### Scenario: A legacy client cannot continue

- **WHEN** a service requests a continuation for a 2025-06-18 or 2025-11-25 client
- **THEN** the client receives a clear version error and the service receives exactly one request

### Requirement: Allow service responses within forwarding deadlines

The standard Go business listener SHALL allow writes beyond the maximum supported Gateway forwarding deadline of 300 seconds. The dedicated health listener SHALL keep its independent short timeouts.

#### Scenario: Complete a slow report

- **WHEN** a request under a 60-second forwarding deadline produces its response after 46 seconds
- **THEN** the business listener can send the complete response without terminating the connection at 45 seconds
