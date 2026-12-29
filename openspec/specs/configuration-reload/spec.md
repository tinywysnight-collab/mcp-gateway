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
The Gateway team SHALL own route and access policy files. Workloads SHALL use read-only directory mounts without `subPath` and distinct TLS credentials per process. Only the Gateway SHALL mount routes, the internal signing key and optional Entra OAuth secrets; only a local Gateway SHALL mount local accounts and the local signing key. Split edge Ingress deployments SHALL isolate API paths from login and OAuth paths without exposing `/metrics`.

#### Scenario: Inspect the service mounts and edge isolation
- **WHEN** an operator inspects an Orders pod and an optional split-ingress edge deployment
- **THEN** the pod can read its TLS files, the internal verification key in file mode and shared `permissions.yaml` for its own checks, with no Gateway signing keys, OAuth secrets, passwords, hashes, `users.yaml` or `routes.yaml`
- **AND** the API host serves only `/mcp/*`, approved REST routes and protected-resource metadata while the auth host serves only `/auth/login` or OAuth authorization endpoints, and neither host exposes `:9090/metrics`

### Requirement: Activate only valid settings
Each process SHALL validate required settings before serving and validate each replacement before publishing it. An invalid update SHALL leave the last valid settings in use and produce a structured rejection event.

#### Scenario: No valid start
- **WHEN** a required file is invalid at first startup and no valid state exists
- **THEN** the process stops without serving traffic

#### Scenario: E08 Reject a malformed policy
- **WHEN** a pod receives a malformed `permissions.yaml` after a successful load
- **THEN** prior allow and deny decisions stay in force and a rejection event identifies the component without exposing its contents

#### Scenario: Rotate three independent TLS files
- **WHEN** the certificate, private key and trusted CA bundle arrive as separate files from separate Secrets
- **THEN** the process keeps the previous set while the certificate and key disagree or the bundle is invalid
- **AND** new TLS connections use the valid replacement set without restarting the pod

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
The Gateway SHALL reload routes and permissions, including Entra group mappings in Entra mode. It SHALL reload accounts only in local mode. Receiving services SHALL reload permissions. Each pod SHALL use its latest valid rules on the next request even on an existing connection and report the version it loaded.

#### Scenario: E07 Observe local revocation on every replica
- **WHEN** an operator separately removes a group member, revokes a role and disables an account
- **THEN** after each relevant Gateway pod reloads, old sessions lose the affected listing and call access on that pod
- **AND** the disabled user cannot make protected requests and the operator can verify each replica’s loaded version

#### Scenario: Load one policy format in both modes and at receivers
- **WHEN** `permissions.yaml` has valid roles and service rules but omits `entraGroupRoles` or the configured tenant key
- **THEN** the local Gateway and receiving services can start, while the Entra Gateway rejects the policy at startup or keeps its last valid version on reload
- **AND** all readers validate any mapping supplied, but only the Entra Gateway derives roles from it

#### Scenario: E16 Reload Entra group mappings and grants together
- **WHEN** a new `permissions.yaml` changes `entraGroupRoles` and local role grants
- **THEN** each Entra request uses both from one validated version on that replica
- **AND** an explicit `{}` for the configured tenant revokes all mapped access on the next request
- **AND** a blank or wildcard group key, a control character or an undefined role rejects the update and preserves the last valid version
- **AND** a domain prefix and spaces inside a group name such as `CORP\Order Readers` are part of the exact key

#### Scenario: Revoke a caller grant
- **WHEN** a service reloads a policy removing the Gateway’s business action
- **THEN** it denies the next affected request on an open mTLS connection even with a valid internal token
