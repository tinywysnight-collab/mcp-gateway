# Spec Delta

## ADDED Requirements

### Requirement: Discover targets from trusted settings
When no route file is configured the Gateway SHALL use its own target settings for discovery. Each target declares supported protocols, optional connection and path overrides and a review digest. Missing approval grants no access. A file-based Gateway SHALL keep its existing route checks. A configuration MUST NOT mix the two publication models.

#### Scenario: Register a typical service
- **WHEN** settings declare a target in the business namespace with REST or MCP
- **THEN** the defaults use the service DNS name on port 8443 and only the selected paths at `/openapi.json` and `/mcp`
- **AND** invalid destinations, paths, protocols or malformed approval digests fail validation

#### Scenario: Update approvals
- **WHEN** an operator replaces approved digests in an otherwise unchanged settings file
- **THEN** the Gateway can apply the validated approvals without restarting, including a withdrawal
- **AND** an invalid settings replacement retains the prior approvals

### Requirement: Resolve a single trusted internal audience
A protected target SHALL use an explicit audience override ahead of the shared internal audience. The Gateway MUST NOT derive the audience from service metadata or a request. Anonymous targets SHALL receive no user token. Receivers SHALL continue to check the exact single audience.

#### Scenario: Share a trust boundary
- **WHEN** a deployed group shares an audience but a separate target overrides it
- **THEN** the shared receivers can verify a forwarded user token and the separate target rejects it
- **AND** forwarding preserves the user, effective grants and expiry without exchanging the token
