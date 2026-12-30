# Design

## Context

The Gateway and standalone service middleware each read the same file. Today they duplicate validation. Receivers authorize exact certificate identities and actions. The Gateway resolves employee groups and limits direct delegated access by application.

## Goals / Non-Goals

Give all three binding types the same permission fields. Keep the existing list shorthand for tenant mappings and the existing in-memory caller API. Leave local account files, routing, method metadata, authentication, logging and user ownership checks unchanged.

## Decisions

- A scalar `action` and a list of `roles` can coexist. Their union lets a caller use `catalog.read` beside a business role and lets a group or client add one exception. A second permission-group dictionary or guessing whether a name is an action would complicate audits.
- Use a single strict policy parser in the standalone Go middleware file, callable by the Gateway. This avoids maintaining two versions of the schema and keeps services independent of Gateway internals. Validate all tenants and services before publishing. Retain only the current receiver's caller rules and the applicable Gateway mappings.
- Resolve permission sets during reload. Combine a user's matching groups per request and intersect with the direct application limit by action name. Keep an empty registered limit distinct from an unregistered client. Matching by role name would lose common actions with different declarations.
- Reject invalid fields even when a sibling field is valid. A role defined as `[]` is an intentional withdrawal. A binding containing `roles: []` is a configuration error.

## Risks / Trade-offs

- Changing a shared role affects every reference. Use narrowly scoped roles, review all references and keep reserved actions explicit.
- Earlier readers reject new fields or mapping values. Test mixed files and upgrade every reader before publishing the new forms.

## Migration Plan

Roll out readers with existing files first. Convert bindings incrementally, change the policy version and verify activation on all readers. Restore the old policy before rolling back binaries. Extend the earlier direct Agent change without changing its authentication requirements.
