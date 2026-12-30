# configuration-reload Specification

## Purpose

Allow operators to rotate keys and change access rules without restarting Gateway or service pods.

## Requirements

### Requirement: Select one authentication mode at startup
The same Gateway build SHALL support `--auth-mode=local` and `--auth-mode=entra`. Each instance SHALL require exactly one selection and use it for all REST and MCP entry points until restart. A header, URL, tool argument, file reload or failed authentication SHALL NOT switch modes.

#### Scenario: E12 Start the same release in each mode
- **WHEN** an operator starts one instance in local mode and another in Entra mode with the required settings for each
- **THEN** the local instance can sign in users without Entra and the Entra instance can accept verified Entra access tokens without local accounts or a local signing key
- **AND** each instance rejects the other mode's token with HTTP 401, without falling back or contacting a business service

#### Scenario: Reject ambiguous or incomplete startup
- **WHEN** the mode is missing, repeated, combined or unknown, or the selected mode lacks required settings or trusted keys
- **THEN** startup fails before any listener serves traffic and the error identifies the setting without exposing secrets

### Requirement: Separate configuration by reader
The Gateway team SHALL own approvals, legacy routes and access policy. Workloads SHALL use distinct TLS credentials and read-only directory mounts without `subPath`. Only the Gateway SHALL mount target settings, legacy routes, the internal signing key and optional Entra OAuth secrets. Only local Gateways SHALL mount local accounts and their signing key. Split ingress SHALL isolate API paths from login and OAuth paths and never expose `/metrics`.

#### Scenario: Inspect the service mounts and edge isolation
- **WHEN** an operator inspects an Orders pod and an optional split-ingress edge deployment
- **THEN** the pod can read its TLS files, the internal verification key in file mode and shared `permissions.yaml` for its own checks, with no Gateway signing keys, OAuth secrets, passwords, hashes, `users.yaml` or `routes.yaml`
- **AND** the API host serves only `/mcp/*`, approved REST routes and protected-resource metadata while the auth host serves only `/auth/login` or OAuth authorization endpoints, and neither host exposes `:9090/metrics`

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

### Requirement: Support two sources of public keys
Local and internal token verifiers SHALL load and refresh trusted public keys from a mounted file by default or from a fixed HTTPS endpoint when configured. Only a validated replacement SHALL become active.

#### Scenario: Rotate a key in either mode
- **WHEN** a file update or a successful configured HTTPS refresh publishes a valid new key
- **THEN** the verifier accepts valid tokens signed by that key under the correct profile without a restart
- **AND** a failed update preserves the last valid key set and records a safe event

### Requirement: Apply access changes per pod
The Gateway SHALL reload routes and permissions, including Entra group mappings and direct client limits in Entra mode. It SHALL reload accounts only in local mode. Receiving services SHALL reload permissions. Each pod SHALL use its latest valid rules on the next request even on an existing connection and report the version it loaded.

#### Scenario: E07 Observe local revocation on every replica
- **WHEN** an operator separately removes a group member, revokes a role and disables an account
- **THEN** after each relevant Gateway pod reloads, old sessions lose the affected listing and call access on that pod
- **AND** the disabled user cannot make protected requests and the operator can verify each replica’s loaded version

#### Scenario: Load one policy format in both modes and at receivers
- **WHEN** `permissions.yaml` has valid roles and service rules but omits `entraGroupRoles` or the configured tenant key
- **THEN** the local Gateway and receiving services can start, while the Entra Gateway rejects the policy at startup or keeps its last valid version on reload
- **AND** all readers validate any mapping supplied, but only the Entra Gateway derives user and application permissions from these bindings

#### Scenario: E16 Reload Entra group mappings and grants together
- **WHEN** a new `permissions.yaml` changes `entraGroupRoles` and local role grants
- **THEN** each Entra request uses both from one validated version on that replica
- **AND** an explicit `{}` for the configured tenant revokes all mapped access on the next request
- **AND** a blank or wildcard group key, a control character or an undefined role rejects the update and preserves the last valid version
- **AND** a domain prefix and spaces inside a group name such as `CORP\Order Readers` are part of the exact key

#### Scenario: Revoke a caller grant
- **WHEN** a service reloads a policy removing the Gateway’s business action
- **THEN** it denies the next affected request on an open mTLS connection even with a valid internal token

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

### Requirement: Complete the optional Minikube edge deployment
The Minikube edge update SHALL provision an enabled A2UI workload with its internal Service, workload certificate and Gateway-only network policy. It SHALL preserve the existing root of trust, unrelated workload certificates and Services.

#### Scenario: Enable A2UI on the base overlay
- **WHEN** the edge update enables A2UI for the first time
- **THEN** it waits for its certificate before checking the workload Secret, applies the required internal resources and checks the A2UI rollout without adding a public A2UI ingress

#### Scenario: Leave A2UI disabled
- **WHEN** the edge update runs with the default values
- **THEN** it creates no A2UI resources and adds no A2UI waits or Secret requirements

### Requirement: Keep local authentication out of production
The Gateway SHALL start in local mode only when the environment variable `MCP_GATEWAY_LOCAL_AUTH` equals `development`; otherwise local-mode startup SHALL fail before any listener serves traffic. Entra mode SHALL NOT need the variable. The Helm chart SHALL default to Entra mode and SHALL refuse to render local mode for `platform: eks`.

#### Scenario: Start local mode without the opt-in
- **WHEN** an operator starts the Gateway with `--auth-mode=local` and `MCP_GATEWAY_LOCAL_AUTH` unset
- **THEN** startup fails with a `startup_failed` event whose component is `auth-mode`, and no listener opens

#### Scenario: Start local mode for development
- **WHEN** the local demo or end-to-end test starts the Gateway with `--auth-mode=local` and `MCP_GATEWAY_LOCAL_AUTH=development`
- **THEN** local sign-in works as specified in `local-authentication`

#### Scenario: Render local mode for EKS
- **WHEN** an operator renders the chart with `platform: eks` and `authMode: local`
- **THEN** rendering fails with a message that local mode is for development only
- **AND** rendering the chart with no `authMode` override selects Entra mode

### Requirement: Verify receiver DNS SANs on mTLS reload and enforce strict service config bounds
When expected DNS names are configured for a receiving service's mTLS listener, initial loading and hot-reload SHALL verify that the server leaf certificate contains every expected DNS Subject Alternative Name before activating the replacement. Starter demo configurations SHALL reject unknown YAML fields and missing required listener, policy, TLS, or verification settings at startup, and Entra Gateway configurations SHALL require `maxKeyAge` to be at least fifteen minutes.

#### Scenario: Reject a hot-reloaded certificate issued for a different service under the same CA
- **WHEN** a receiving service configured with expected DNS names receives a valid certificate-and-key pair signed by the trusted CA for a different service's DNS SAN
- **THEN** the reload is rejected with a structured `reload_rejected` event and existing handshakes keep using the previous valid server certificate

#### Scenario: Reject incomplete demo settings or sub-interval Entra key age at startup
- **WHEN** a starter demo starts with an unknown YAML field or an empty `listen` or `permissions` path, or the Gateway starts in Entra mode with `maxKeyAge` shorter than 15 minutes
- **THEN** startup fails immediately with a structured configuration error before serving traffic

### Requirement: Report the active state of each configuration reader
Each Gateway and participating receiver SHALL report the revision it actually uses, how and when it became active, and the time and result of its last completed check. Each enabled reader SHALL report independently of requests, other readers and monitoring availability. A report MUST reflect one consistent snapshot. Reading telemetry SHALL NOT trigger a reload.

#### Scenario: Start or replace a pod
- **WHEN** a process accepts its first valid settings, including a replacement pod starting directly on the target revision
- **THEN** each enabled reader reports a successful initial check, its application time and origin `startup` before its first scrape, with zero runtime reloads
- **AND** a process with invalid required settings still fails startup and cannot claim a successful load

#### Scenario: Apply only the changed component
- **WHEN** a running Gateway reloads a changed approval set or legacy route file while its policy stays unchanged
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
A revision SHALL identify validated input for its reader. Versioned files SHALL use approved release IDs. The derived routes revision SHALL cover only target names and approved digests. It does not attest to catalog availability. TLS and verification key revisions SHALL use only public material. Readers without a safe comparison SHALL report check health without claiming activation. An unsafe identifier SHALL NOT affect validation or access decisions.

#### Scenario: Compare shared policy across services
- **WHEN** two services use different rule sections of the same published policy
- **THEN** both report the shared release ID even with no application traffic
- **AND** a service that detects changed file contents reusing its active version reports an unverifiable revision until a distinct valid version is applied

#### Scenario: Detect a trust change without exposing secrets
- **WHEN** only the trusted certificate authorities change or an overlapping verification key set loses a retired key
- **THEN** the corresponding public revision changes after validation even if the leaf certificate or the remaining key stays the same
- **AND** no identifier is derived from private keys, password hashes, OAuth secrets or state keys

### Requirement: Validate and reload client role limits
Every shared policy reader SHALL accept an optional `entraClientRoles` map from exact tenant to application client ID to business role names. Only an Entra Gateway SHALL enforce it. Missing mappings grant no direct access. Each request SHALL use one published policy version for the user, client and effective permissions.

#### Scenario: Reject malformed application grants
- **WHEN** a client map contains an invalid tenant key, a null tenant map, a malformed client ID, an empty or null role list, a wildcard or an unknown role
- **THEN** the Gateway and strict service readers reject startup or preserve the last valid version on reload
- **AND** a valid client map never changes the receiving service's own caller rules

#### Scenario: Remove or narrow access with existing credentials
- **WHEN** a replica reloads a policy that removes a client role, removes a client, sets the tenant map to `{}` or omits the client section
- **THEN** the next direct request on an existing connection uses the new limit even with an old bearer token
- **AND** a removed client loses all direct access, regardless of the user's remaining group grants or a previously cached view
- **AND** other clients and the broker continue to use their own applicable rules

### Requirement: Accept individual and grouped permission bindings
Every reader SHALL accept an exact `action`, a nonempty list of known `roles`, or both on a `services` caller rule and in a tenant's `entraGroupRoles` and `entraClientRoles` values. A role list alone in either tenant map SHALL remain shorthand for a binding containing only `roles`. Each binding grants the union of the named action and all referenced permissions. Only an explicit caller action can name a reserved system permission.

#### Scenario: Read old and new entries together
- **WHEN** a policy includes a single-action caller rule, a caller with roles, an AD group with a direct action and a client with a bare role list
- **THEN** all readers accept it and repeated permissions have the same effect as one grant
- **AND** no reader treats a bare list as direct actions or grants rights based on an unreferenced role

#### Scenario: Reject invalid bindings before publication
- **WHEN** any binding is empty, contains an unknown field, supplies a malformed action, supplies a null or empty role list or references an unknown role
- **THEN** every reader refuses startup or keeps the prior version and decisions on reload, including for unrelated services and tenants
- **AND** a null caller entry or a null item in a role definition is invalid, even beside a valid permission
- **AND** a direct user or client action of `catalog.read`, `metrics.read` or `auth.login` fails the same way

#### Scenario: Withdraw a shared role
- **WHEN** a reader reloads a policy setting a role's definition to `[]`
- **THEN** that role contributes no permissions at any reference on that reader, while independent grants in the binding remain active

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
