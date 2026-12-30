# Spec Delta

## ADDED Requirements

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
