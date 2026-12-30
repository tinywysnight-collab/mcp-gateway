# Proposal

## Why

Two enterprise agents acting for the same employee currently inherit the same access. The company needs to limit each application independently while retaining the employee's Active Directory (AD) group checks and audit identity.

## What Changes

- **BREAKING** Require every direct Entra caller on protected endpoints to have a registered client ID for the verified tenant and a delegated access token issued to a confidential client. Deny unregistered, missing or public client identities. A missing client map allows no direct clients.
- Add `entraClientRoles` to the shared `permissions.yaml`. Reuse business roles and intersect their permissions with the employee's permissions before checking routes, tools, resources and issuing internal tokens.
- Retain the broker's existing resource-bound personal agent flow and local login. Preserve verified application and user identity in access logs.
- Keep the enterprise agent responsible for Entra sign-in and its own credential. Document the migration and verify revocation without a new login.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `entra-authentication` — distinguish direct delegated clients from broker tickets and authorize both the application and the employee.
- `configuration-reload` — validate tenant client policies across readers and publish changes atomically.

## Impact

Gateway authentication, authorization, audit and tests, the standalone Go receiver's strict policy reader, the deployment example and onboarding documentation change. Existing direct clients need an approved mapping and a confidential flow before rollout. No new endpoint, secret on the Gateway, directory call, device attestation or token exchange service is required.
