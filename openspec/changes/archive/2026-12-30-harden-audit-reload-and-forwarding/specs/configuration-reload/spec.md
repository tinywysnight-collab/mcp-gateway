# Spec Delta

## MODIFIED Requirements

### Requirement: Activate only valid settings
Each process SHALL validate required settings before serving and validate each replacement before publishing it, including live TLS certificate, private key, and CA bundle reloads at both the Gateway and receiving services (`serverAuth` usage, chain trust, expiry, and TLS session tickets disabled). An invalid update SHALL leave the last valid settings in use and produce a structured rejection event once per distinct invalid state.

#### Scenario: No valid start
- **WHEN** a required file is invalid at first startup and no valid state exists
- **THEN** the process stops without serving traffic

#### Scenario: E08 Reject a malformed policy
- **WHEN** a pod receives a malformed `permissions.yaml` after a successful load and polling ticks repeat while the invalid content is unchanged
- **THEN** prior allow and deny decisions stay in force and a single structured rejection event identifies the component without exposing its contents or flooding repeated identical errors

#### Scenario: Rotate three independent TLS files
- **WHEN** the certificate, private key and trusted CA bundle arrive as separate files from separate Secrets at either the Gateway or a receiving service (including rotation to a new CA)
- **THEN** the process keeps the previous set while the certificate and key disagree, extended key usage is invalid, or the bundle does not verify the chain
- **AND** once the valid replacement set is present, new TLS handshakes immediately use the new server certificate and verify clients against the new CA pool without restarting the pod or resuming stale session tickets

#### Scenario: Rotate Entra OAuth client and state keys
- **WHEN** `entra.oauth` is enabled and the mounted `client-secret` or one-to-two-line `state-key` file updates
- **THEN** the broker atomically activates valid replacements so line one seals new tickets while a staged second key still unseals in-flight tickets, and rejects malformed updates while preserving the last valid keys

### Requirement: Check routes and role permissions before publication
Each reader SHALL reject malformed settings at startup and preserve the last valid snapshot on a failed reload, rejecting unknown `permissions.yaml` fields and reserved system actions (`catalog.read`, `metrics.read`, `auth.login`) in `roles`. A service needs a decimal port from 1 to 65535. Each REST binding requires an OpenAPI path and each tool requires an MCP path. Role keys, callers, and permissions SHALL be nonempty exact values without whitespace or wildcards.

#### Scenario: Validate only the protocols in use
- **WHEN** a replacement removes a required discovery path or supplies an invalid port
- **THEN** publication fails and prior routes keep working
- **AND** a valid single-protocol service or a discovery-only service can still load

#### Scenario: Distinguish errors from revocation
- **WHEN** a grant contains whitespace or a wildcard, a YAML field name is misspelled (such as `acton` instead of `action`), or a role includes `catalog.read`, `metrics.read`, or `auth.login`
- **THEN** the update fails at both the Gateway and receiving services and the active policy version and decisions stay unchanged
- **AND** an explicit empty permission list revokes access and valid Entra group names keep their spaces
