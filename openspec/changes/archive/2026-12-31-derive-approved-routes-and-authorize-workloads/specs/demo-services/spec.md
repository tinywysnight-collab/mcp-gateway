# Spec Delta

## ADDED Requirements

### Requirement: Demonstrate approved discovery and a restricted job
The local demo SHALL run the two MCP and two REST services with reviewed digests, explicit shared audience, no manually maintained route list and the original groups and user outcomes. A separate job credential SHALL demonstrate a workload call to the reports service. Independent metadata tests SHALL compare registration and publication for all four services.

#### Scenario: Start the four targets
- **WHEN** the local stack starts with the supplied demo inputs
- **THEN** the approved notes, projects, profile and reports operations are discovered with correct permissions and resource parameters
- **AND** the notes, projects and workspace groups retain the expected authenticated user views

#### Scenario: Run the reports job
- **WHEN** the job uses its dedicated certificate on the shared report list
- **THEN** it receives only approved job data and cannot access a user-only report detail
- **AND** a user still sees only owned data and cannot use the job path without a token
