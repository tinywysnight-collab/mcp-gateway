# Tasks

## 1. Shared permissions

- [x] 1.1 Add tenant client roles, validate both policy readers, compute permission intersections from one snapshot and test denial, reload, isolation and revocation in policy and gwauth.
- [x] 1.2 Update the deployment policy example and SPEC.md. Verify the example loads and gives its sample client only the documented actions.

## 2. Enterprise access and audit

- [x] 2.1 Track verified authentication paths and confidential client claims, enforce direct admission before dispatch and record safe audit fields. Update fixtures and run auth, telemetry and Gateway tests including local and broker regressions.
- [x] 2.2 Test two applications for one employee across REST, MCP tools, resources, internal tokens, cached access and policy withdrawal. Verify denial before forwarding and audit identity, including real multi-process coverage with a local Entra issuer.
- [x] 2.3 Document agent-owned login, application limits, migration and audit in bilingual guides and update the roadmap. Check guide links and the sample configuration.

## 3. Integration verification

- [x] 3.1 Verify the complete change with strict OpenSpec validation, metadata tests, race-enabled end-to-end and full Go tests, and diff checks.
