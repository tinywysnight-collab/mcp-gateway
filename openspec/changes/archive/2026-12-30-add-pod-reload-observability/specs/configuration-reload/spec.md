# Spec Delta

## ADDED Requirements

### Requirement: Report the active state of each configuration reader
Each Gateway and participating receiver SHALL report the revision it actually uses, how and when it became active, and the time and result of its last completed check. Each enabled reader SHALL report independently of requests, other readers and monitoring availability. A report MUST reflect one consistent snapshot. Reading telemetry SHALL NOT trigger a reload.

#### Scenario: Start or replace a pod
- **WHEN** a process accepts its first valid settings, including a replacement pod starting directly on the target revision
- **THEN** each enabled reader reports a successful initial check, its application time and origin `startup` before its first scrape, with zero runtime reloads
- **AND** a process with invalid required settings still fails startup and cannot claim a successful load

#### Scenario: Apply only the changed component
- **WHEN** a running Gateway publishes new routes while its policy stays unchanged
- **THEN** the routes revision and application time change together, the origin becomes `reload` and exactly one successful reload is counted
- **AND** the policy revision, application time and reload counts stay unchanged even if it was checked again

#### Scenario: Observe only readers used by that process
- **WHEN** local and Entra Gateways and a receiving service report their state
- **THEN** all report policy and their own TLS material, only Gateways report routes and only local Gateways report users
- **AND** each reports its configured verification key source and only a Gateway with the Entra OAuth broker enabled reports broker refresh health
- **AND** startup-only signing keys and disabled readers produce no reload status

### Requirement: Distinguish failed checks and unchanged checks from activation
A completed check SHALL advance the last check time. Only a validated change after startup SHALL count as a successful reload or move the application time. A rejected update SHALL leave the prior active state intact and mark the check failed. Repeated checks of the same uninterrupted invalid file state SHALL count as one rejection. Each failed remote refresh SHALL count once.

#### Scenario: Reject a candidate and recover with the original file
- **WHEN** a pod using policy `v11` repeatedly sees the same invalid replacement
- **THEN** it reports `v11` with the original application time and origin, a failed latest check, one rejection and no new successful reload
- **AND** if the original valid file returns, the next successful check clears the failure without a new application or successful reload
- **AND** a later rejection after recovery counts again

#### Scenario: Recover with a different valid revision
- **WHEN** a service keeps its previous certificate while a replacement certificate and private key disagree, then receives the matching key
- **THEN** the previous revision remains visible throughout the failure and one successful reload publishes the new validated TLS revision
- **AND** telemetry does not alter readiness, access checks or the use of the new certificate on subsequent handshakes

#### Scenario: Refresh unchanged public keys
- **WHEN** a scheduled or on-demand refresh successfully verifies the same key set after a failed fetch
- **THEN** the latest check succeeds and the normal key freshness rules still apply, while the original application time and reload success count stay unchanged
- **AND** a failed fetch cannot extend the lifetime of the trusted keys

### Requirement: Use safe comparable release identities
A comparable revision SHALL identify the validated input for the intended reader. Versioned files SHALL use approved release IDs. TLS and verification key identities SHALL be based only on public material. Readers without a safe comparison SHALL expose check health without claiming that a release is applied. An unsafe identifier SHALL NOT change configuration validation or access decisions.

#### Scenario: Compare shared policy across services
- **WHEN** two services use different rule sections of the same published policy
- **THEN** both report the shared release ID even with no application traffic
- **AND** a service that detects changed file contents reusing its active version reports an unverifiable revision until a distinct valid version is applied

#### Scenario: Detect a trust change without exposing secrets
- **WHEN** only the trusted certificate authorities change or an overlapping verification key set loses a retired key
- **THEN** the corresponding public revision changes after validation even if the leaf certificate or the remaining key stays the same
- **AND** no identifier is derived from private keys, password hashes, OAuth secrets or state keys
