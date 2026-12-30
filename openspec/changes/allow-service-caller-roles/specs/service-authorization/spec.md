# Spec Delta

## ADDED Requirements

### Requirement: Resolve caller roles at the receiving service
A receiver SHALL check the verified caller against the combined actions of its own matching caller rules on each request. A role reference grants only its current business actions. The receiver MUST still enforce the handler permission, internal user token and ownership checks where required.

#### Scenario: Combine discovery and business grants
- **WHEN** a service grants a caller `action: catalog.read` and `roles: [NotesReader]`, and that role contains `note.read`
- **THEN** the caller passes this service's caller checks for discovery and `note.read` only
- **AND** another caller, another receiver or a user without the required permission gains no access from this rule

#### Scenario: Remove a role permission on an open connection
- **WHEN** a receiver activates a policy removing the only role grant for a business action
- **THEN** the next call on the same connection fails before the handler even with a valid user token
- **AND** an independently granted catalog action remains available
- **AND** a caller whose only rule expands to no actions cannot qualify for connection admission through that rule
