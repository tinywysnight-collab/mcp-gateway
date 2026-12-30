# Spec Delta

## REMOVED Requirements

### Requirement: Bind configured record identifiers consistently
**Reason**: Superseded by `Bind configured resource parameters generically`; `routes.yaml` rejects `loginPrefixedID` under strict schema validation, creating a direct contradiction inside `tool-access`.
**Migration**: Configure `resourceParam` on single-record MCP-only routes or multi-parameter REST routes and enforce record ownership at the receiving service using verified `(tid, sub)` claims.
