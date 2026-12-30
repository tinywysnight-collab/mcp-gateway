# Spec Delta

## ADDED Requirements

### Requirement: Check retry field names exactly
A retry declaration SHALL contain case-sensitive fields `allowed` of boolean type and `maxRetries` of integer type. A field with different casing SHALL NOT enable retries.

#### Scenario: Read misspelled retry fields
- **WHEN** an operation substitutes `Allowed` or `MaxRetries` for the required field
- **THEN** independent metadata validation fails and MCP discovery rejects an invalid tool declaration
- **AND** runtime REST discovery warns and keeps an otherwise valid operation limited to one attempt

### Requirement: Overlap independent metadata reads within a bound
Discovery SHALL allow independent targets to progress concurrently with a fixed concurrency bound. It SHALL retain per-target timeouts, one bounded startup recheck of transient failures and publication of a complete result for each pass. An ordinary refresh SHALL preserve shared connections while honoring certificate rotation.

#### Scenario: Discover slow and healthy services
- **WHEN** several targets include a slow service, a failing service and a healthy service
- **THEN** reads overlap within the bound, the failing target cannot contribute stale definitions and the healthy result is published
- **AND** cancellation stops scheduling work and cannot publish a partial replacement

#### Scenario: Rotate a client certificate
- **WHEN** an ordinary refresh reuses the Gateway client and its TLS identity subsequently changes
- **THEN** later requests use the new identity and temporary discovery clients release their idle connections
