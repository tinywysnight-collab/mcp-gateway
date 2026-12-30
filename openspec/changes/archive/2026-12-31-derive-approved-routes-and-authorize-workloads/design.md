# Design

## Context

The Gateway currently builds a table from a routes file, then checks operations in a separate mTLS catalog. User JWTs carry one audience and effective permissions. The standalone Go receivers verify a certificate and a user token on every business call. Four starter services implement independent registrations. Their operational examples still duplicate those declarations in YAML.

## Goals / Non-Goals

Make approval explicit and compact. Preserve the existing permission checks, route validation, anonymous isolation, independent reloads, audit trail and legacy deployments. Support unattended workloads with separate credentials. Keep user and Agent authentication, data ownership and authorization boundaries. Exclude token exchange, app-only Entra entry, automatic approval and new scheduling infrastructure.

## Decisions

- A target selects `protocols` and can override `address`, `serverName`, `openapi` and `mcp`. Default to the business namespace on port 8443 and standard discovery paths. Set `internal.audience` for shared trust, with `targets.<name>.audience` taking precedence. Anonymous services require explicit operator opt-in. Legacy file deployments continue to work.
- Bind metadata to handler registration. REST declares `x-gateway-expose`, `x-resource-param` and `x-auth-modes`. MCP tools declare namespaced `toolGroups`, `resourceParam` and `authModes`. Missing publication flags or groups leave operations private in discovery mode. Legacy declarations default to user only. The service never chooses its own host, trusted audience or anonymous mode.
- A read-only tool prints normalized contracts and service-specific `approvedDigest` candidates. Review the operations before updating settings. Use a sorted, versioned encoding with SHA-256. A service version string alone could be reused after a change. Ignore order and unrelated presentation changes where they have no behavioral effect.
- Derive a validated table from active approvals and catalog snapshots. Invalidate stale views immediately on removal or mismatch. Keep catalog retention for temporary transport failures only. Reuse the existing path, permission, resource, group and anonymous checks. Watch approval changes separately from credentials and policies. Other settings such as trust and addresses require restart. Reject mixed file and settings-based publication.
- Resolve the caller's `mode` with its permission from the same policy snapshot. A verified job uses an explicit workload grant and a workload-enabled handler. Reject ambiguous certificate matches and any Authorization header on this path. User mode still requires a valid internal JWT and record checks. The demo job gets limited non-user report data, separate credentials and explicit audit identity. Requests cannot change mode.
- Supply the actual demo approvals and a common audience in generated and deployment settings. Retain legacy fixtures for regression tests. Preserve standalone middleware packaging. Keep the same checks for both authentication modes and separate access logs from reload events.

## Risks / Trade-offs

- A changed contract may withdraw an entire service. Scope errors to affected services, log rejected targets and make recovery testable.
- A common audience broadens where a token is valid. Restrict sharing to an approved trust boundary, keep per-hop mTLS grants and check the required user permission. Use an override for isolation.
- Workload identity can bypass user ownership only for explicitly designed business operations. Keep the job key out of normal deployments and enforce a fixed data scope in the handler.

## Migration Plan

Upgrade receivers and Gateway with legacy route files first. Review the live metadata, check the diff, update the trusted settings and start in derived mode. Confirm group visibility, denials and audit outcomes. Approve later metadata updates through the settings mount. For rollback restore the compatible route file, settings and policy together before reverting binaries.
