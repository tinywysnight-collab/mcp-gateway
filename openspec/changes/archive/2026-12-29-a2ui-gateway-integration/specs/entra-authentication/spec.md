# entra-authentication Spec Delta

## ADDED Requirements

### Requirement: Exempt anonymous MCP groups from OAuth brokering
When `entra.oauth` is enabled and an MCP tool group is explicitly configured with `auth: none`, the Gateway SHALL serve `/mcp/{group}` without returning HTTP 401 or a `WWW-Authenticate` OAuth challenge and SHALL return HTTP 404 on `/.well-known/oauth-protected-resource/mcp/{group}`.

#### Scenario: Exempt an anonymous MCP group from OAuth discovery and challenges
- **WHEN** an unauthenticated MCP client probes `/.well-known/oauth-protected-resource/mcp/a2ui` or calls `/mcp/a2ui` while `entra.oauth` is enabled and `a2ui` is configured with `auth: none`
- **THEN** the Gateway returns HTTP 404 for the protected-resource metadata path and serves `/mcp/a2ui` directly with no `WWW-Authenticate` challenge
- **AND** `/mcp/orders` and `/.well-known/oauth-protected-resource/mcp/orders` continue to require OAuth authentication
