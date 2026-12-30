# Spec Delta

## ADDED Requirements

### Requirement: Deploy the approved starter contracts
Starter deployment templates SHALL support settings-based target discovery and render matching internal audiences and reviewed contracts. This configuration SHALL NOT require a manual routes Secret, route volume or external route Secret sync. Credentials for a job SHALL remain separate from regular service and Gateway credentials.

#### Scenario: Render the starters
- **WHEN** operators use the supplied settings-based starter templates
- **THEN** all enabled starter targets have the intended protocol, approval and audience
- **AND** deployment validation does not require a manual route source for those targets

#### Scenario: Migrate from explicit files
- **WHEN** a deployment still uses an explicit routes file
- **THEN** its file watcher, validated activation and failure retention remain available until the operator switches modes
