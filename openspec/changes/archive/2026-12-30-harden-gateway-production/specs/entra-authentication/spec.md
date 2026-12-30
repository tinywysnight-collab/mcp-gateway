# Spec Delta

## MODIFIED Requirements

### Requirement: Trust only the configured issuer's signing keys
The Gateway SHALL select a key by key ID (`kid`) only from the configured tenant's trusted signing keys. It SHALL refresh those keys without a restart and reject tokens it cannot verify. If a refresh fails, it SHALL keep the last successfully fetched key set until that set reaches a configured maximum age (default 24 hours). Each failed refresh SHALL produce an event and a metric. A key SHALL be dropped as soon as a successful refresh no longer lists it.

#### Scenario: Select a trusted signing key
- **WHEN** the configured tenant's OpenID Connect metadata gives a signing key URL with a fixed query and the key set includes other key types
- **THEN** the Gateway checks the issuer and uses only a matching signing key for the allowed algorithm from that trusted source
- **AND** neither the key URL nor its query can come from the request

#### Scenario: Rotate an Entra signing key
- **WHEN** a trusted refresh publishes a new signing key
- **THEN** a valid user token signed with that key passes authentication
- **AND** a token with an unresolved key ID is rejected with HTTP 401 and no business request

#### Scenario: Survive an Entra metadata outage
- **WHEN** Entra metadata is unreachable for two hours after a successful key refresh
- **THEN** tokens signed with keys from the last successful set still pass authentication
- **AND** the Gateway emits a `reload_rejected` event for each failed refresh and exposes the age of its current key set as a metric

#### Scenario: Stop trusting keys past the maximum age
- **WHEN** no refresh has succeeded within the configured maximum key age
- **THEN** the Gateway rejects every Entra token with HTTP 401 until a refresh succeeds

#### Scenario: Drop a retired key immediately
- **WHEN** a successful refresh no longer lists a key ID that the previous set contained
- **THEN** a token signed with the retired key is rejected with HTTP 401
