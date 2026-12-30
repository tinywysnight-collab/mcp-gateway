# Proposal

## Why

The same method and tool declarations are currently written in service registration and in Gateway routes. Operators need to approve changes without copying every route, configure a common internal token audience where services share a trust boundary, and let a dedicated scheduled job use an approved API without impersonating a user.

## What Changes

- Let Gateway settings define discovery targets and pin a reviewed per-service metadata digest. Generate routes and MCP tool groups in memory, with a read-only review command. Keep explicit route files usable for migration.
- Support a shared internal audience and per-target overrides. Keep one exact audience per user token. Do not add token exchange.
- Bind user and workload modes at registration, expose them with business metadata, and enforce the verified caller's configured mode on the receiver. Keep user authorization as the default. Never infer workload mode from a missing token.
- Update the four real demos, their generated and deployment settings, local job credentials, authorization policy, tests and guides.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `configuration-reload` covers trusted targets, approval changes and audience defaults.
- `operation-discovery` covers published metadata, review digests and approved routing.
- `tool-access` covers derived groups and per-call checks.
- `service-authorization` covers explicit workload identities, user isolation and audits.
- `demo-services` covers the four starter services and a restricted report job.
- `production-deployment` covers the starter manifests and deployment checks.

## Impact

Changes affect Gateway config, discovery and routing, the standalone middleware, demos, deployment templates, review fixtures and operator guidance. Settings remain the authority for destinations, approval and anonymous access. Services cannot publish themselves or grant identities access. Existing explicit route deployments can upgrade readers before switching.
