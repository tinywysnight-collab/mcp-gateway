# Spec Delta

## MODIFIED Requirements

### Requirement: Keep starter demo identities and records separate
The four starter demos SHALL use synthetic records keyed by verified `(tid, sub)` and different locally generated passwords for Alex and Sam, with only salted hashes in the Gateway account file and no plaintext credentials in source control, manifests, pods, or logs.

#### Scenario: Compare sample users across starter demos
- **GIVEN** Alex is `local/u-17` with `NotesReader`, `ProjectsReader`, `ProfileReader`, and `ReportsReader` roles and Sam is `local/u-23` with `ProjectsReader`, `ProfileReader`, and `ReportsReader`
- **WHEN** each user accesses notes, projects, profiles, and reports through the Gateway
- **THEN** Alex can read only Alex's owned notes (`N-101`), projects (`PRJ-01`), and reports (`ws-eng` / `RPT-101`), while Sam can read only Sam's owned projects (`PRJ-02`) and reports (`ws-ops` / `RPT-202`) and is denied access to `mcp-notes` (`N-202`)
