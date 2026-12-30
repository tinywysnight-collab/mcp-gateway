# Spec Delta

## MODIFIED Requirements

### Requirement: Map verified groups to local roles
The Gateway SHALL match the verified tenant and exact values of `groups` against `entraGroupRoles` in the current `permissions.yaml`. It SHALL combine the mapped role permissions, apply the direct client limit where applicable and check routes and tool groups. Token `roles`, usernames, unverified group names and caller headers SHALL NOT grant roles.

#### Scenario: E13 Use a mapped group on both protocols
- **GIVEN** `CORP\OrderReaders` maps to `OrderReader` and `CORP\SupportReaders` to `SupportReader` for the configured tenant and an approved direct client permits both reads
- **WHEN** a user with both groups and one unrelated group lists tools in support, calls `get_order` there and requests the same order over REST
- **THEN** the list contains all three configured support tools and both reads go to Orders with the same verified owner identity
- **AND** each approved read gets a scoped internal token and Orders receives no Entra token
- **AND** the Gateway makes no AD lookup

#### Scenario: E15 Empty or unmatched groups
- **WHEN** a valid user token has an empty `groups` array or only groups with no mapping in this tenant
- **THEN** the Gateway uses no local roles and makes no AD lookup, even if `roles` names a local role
- **AND** a known tool group lists no tools, a direct tool call returns the unknown-tool error and protected REST operations return HTTP 403
- **AND** the Gateway sends no downstream business request

#### Scenario: E15 Missing or incomplete group information
- **WHEN** a valid user token omits `groups`, has an invalid group list or signals too many groups with `hasgroups` or `_claim_names.groups`
- **THEN** Phase 1 grants no roles and records a safe reason without logging the token or group values
- **AND** the same list and call denials apply, with no internal token or business request
- **AND** the Gateway never tries local sign-in or follows a directory URL in a token

#### Scenario: E16 Revoke a mapping for an existing token
- **WHEN** a replica loads a policy removing the user's last mapping for `order.read` and the user reuses the same token and connection
- **THEN** the next list omits the order tools, an old tool name fails and the REST read is denied before forwarding
- **AND** a change only in Entra group membership takes effect when a token carrying the new membership is presented

## ADDED Requirements

### Requirement: Admit only registered direct clients
For a direct delegated token on a protected endpoint, the Gateway SHALL require the verified `azp` in the configured tenant's `entraClientRoles` and a verified `azpacr` of `"1"` (secret) or `"2"` (certificate). Only a validated broker ticket SHALL use the existing broker path. Neither request parameters nor a client ID alone SHALL select that path.

#### Scenario: Reject a direct client before business access
- **WHEN** a valid delegated token has no registered application in this tenant, lacks a client ID or uses a missing, public or unknown client authentication method
- **THEN** the Gateway returns HTTP 403 on protected REST and MCP requests without issuing an internal token or contacting a business service
- **AND** a forged header, a token role, a client ID equal to the Gateway's ID or a client registered only in another tenant cannot establish broker access
- **AND** invalid credentials and app-only tokens still fail authentication with HTTP 401

#### Scenario: Preserve other entry paths
- **WHEN** the client map is absent or empty
- **THEN** no direct application is authorized
- **AND** valid broker tickets retain their user group and resource checks, including after refresh
- **AND** local login and explicitly anonymous MCP groups retain their existing behavior

### Requirement: Limit every direct request to the permission intersection
The Gateway SHALL use the intersection of the employee's mapped permissions and the registered application's role permissions for every protected direct request. It SHALL preserve the verified user, client, authentication path, policy version and decision in Gateway access records after successful authentication without recording credentials or group membership.

#### Scenario: Different applications act for the same employee
- **GIVEN** the employee can read notes and projects, one client can read only notes and another can read only projects
- **WHEN** the employee uses both clients on the same group or REST route
- **THEN** tool and resource visibility, direct calls, resource reads and REST checks use only the respective common permissions, including on cache hits
- **AND** a blocked tool remains hidden when called by name and a blocked REST operation returns HTTP 403 without a business request
- **AND** internal tokens retain the employee's identity and carry only the sorted common business permissions

#### Scenario: Do not grant an employee a new right
- **WHEN** the application permits an action but the user has no matching permission, including missing or incomplete group claims
- **THEN** the application cannot grant that action and the existing empty visibility and denial behavior applies
- **AND** different role names that grant the same permission still allow that common action when the route and group checks pass
