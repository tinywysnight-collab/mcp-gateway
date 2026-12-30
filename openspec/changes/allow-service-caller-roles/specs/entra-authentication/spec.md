# Spec Delta

## ADDED Requirements

### Requirement: Resolve group and Agent grants by business action
For verified Active Directory (AD) groups the Gateway SHALL combine business actions from matching group bindings. For a registered direct Agent it SHALL independently resolve the matching client binding and intersect the two action sets from the same snapshot. The form of the binding SHALL NOT change the tenant, client, user or authentication checks.

#### Scenario: Match a role against a direct action
- **WHEN** the employee has `note.read` through an AD group role and the registered Agent names that action directly
- **THEN** the common permission is available on approved routes and tools
- **AND** the result is the same when the group names the action directly and the Agent references a role containing it

#### Scenario: Limit combined bindings
- **WHEN** both bindings have a direct action and roles but only one business permission is common
- **THEN** only the common permission can appear in the internal user token or authorize a protected operation
- **AND** a missing direct client still denies access, while a broker user gets only the employee's group grants and local accounts retain their own roles
