# Design

## Context

The Gateway accepts raw Entra tokens even when the OAuth broker is enabled. The broker verifies an encrypted ticket and its embedded delegated token, then replaces the upstream client ID with the MCP client hash. A shared policy snapshot supplies grants to the route view, MCP cache key and internal token issuer. See proposal.md for the audit motivation.

## Goals / Non-Goals

- Preserve the existing entry points and reuse one effective permission set throughout each request.
- Keep application sign-in, credential storage and token renewal with the enterprise agent.
- Exclude client software attestation, changes to PA privileges, app-only identities, Microsoft Graph lookups and on-behalf-of exchange.

## Decisions

1. Distinguish direct tokens and broker tickets at verification. Use signed v2 `azp` and `azpacr` for direct callers. Only the successful ticket verification path may set broker provenance. A prefix, a header and the API audience cannot prove provenance. Log the path and the verified application or broker client identifier. Keep authorization failures distinct from invalid token failures.
2. Place `entraClientRoles` beside `entraGroupRoles` in the shared policy. Match the configured tenant and exact application GUID. Reject malformed mappings during load, including at standalone receivers. Missing maps revoke direct access while allowing a broker-only installation. A compatibility fallback would regrant access when an operator removes the final mapping.
3. Expand employee roles and client roles separately, then intersect actions from the same immutable snapshot. Comparing role names would reject legitimate shared actions. Reuse the existing route view, permission fingerprint and internal token issuer. A second filter applied only to tool lists would leave calls and downstream tokens too broad.
4. Reject unapproved applications at the authenticated HTTP boundary. Keep existing method and tool denials for approved applications with insufficient permissions. Route exposure, discovery metadata, tool groups, service caller grants and record ownership remain independent checks.

## Risks / Trade-offs

- Application identity in a delegated token identifies the Entra client at issue time. It cannot attest the requesting executable. The broker can still be used by a public client that completes the allowed flow. Do not treat this control as PA impersonation protection.
- Multiple agents sharing a client registration share one limit. Use different client applications for independent permissions.
- A role expansion can widen both grants. Review role changes and test with two users and two clients. One shared snapshot prevents a transient mixture of policy versions.
- Strict legacy policy parsers reject unknown fields. Upgrade readers before publishing the new shared policy.

## Migration Plan

1. Inventory existing direct integrations. Configure each confidential client for the Gateway's delegated scope. Ensure the v2 access token identifies the user and client and carries the configured groups.
2. Prepare tenant-specific client role mappings and version the policy. Deploy updated service readers first. Gate direct traffic while upgrading Gateway replicas and activating the policy. An upgraded Gateway with the old policy denies direct calls. Keep broker and local paths available.
3. Verify active policy versions on all replicas, then smoke-test one allowed call and one denial before reopening direct traffic. Revoke clients by removing their entries.
4. To roll back, keep direct ingress closed, restore a compatible policy and roll back readers. Older Gateways lack application limits. Reopen only after equivalent limits are in place.
