# Spec Delta

## ADDED Requirements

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
