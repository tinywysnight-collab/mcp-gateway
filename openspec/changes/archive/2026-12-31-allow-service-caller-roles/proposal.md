# Proposal

## Why

Operators repeat every business permission for each receiving service and create one-use roles for small Active Directory (AD) group or enterprise Agent grants. The same business permission should be expressible in the same way for all three.

## What Changes

- Allow a single `action`, a nonempty `roles` list, or both in a caller, group or direct application binding. Combine them within that binding.
- Keep existing caller rules and the group and client role-list shorthand. Reuse the top-level `roles` dictionary without adding another grouping concept.
- Validate every binding on every reader. Keep system actions exclusive to explicit caller actions.
- Check user and application permission sets by intersection. Continue checking the verified immediate caller independently at the receiver.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `configuration-reload` defines the shared syntax, validation and reload contract.
- `service-authorization` resolves business roles for callers at the named receiver.
- `entra-authentication` resolves individual and grouped business permissions for users and direct Agents.

## Impact

Update the Gateway policy loader, standalone Go middleware, demo configuration, examples, tests and bilingual guide. Deploy upgraded readers before using new bindings. Keep routes, external operations, authentication flows, audit identity and the internal token format unchanged.
