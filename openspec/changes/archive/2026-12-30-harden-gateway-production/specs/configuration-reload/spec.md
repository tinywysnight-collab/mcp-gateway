# Spec Delta

## ADDED Requirements

### Requirement: Keep local authentication out of production
The Gateway SHALL start in local mode only when the environment variable `MCP_GATEWAY_LOCAL_AUTH` equals `development`; otherwise local-mode startup SHALL fail before any listener serves traffic. Entra mode SHALL NOT need the variable. The Helm chart SHALL default to Entra mode and SHALL refuse to render local mode for `platform: eks`.

#### Scenario: Start local mode without the opt-in
- **WHEN** an operator starts the Gateway with `--auth-mode=local` and `MCP_GATEWAY_LOCAL_AUTH` unset
- **THEN** startup fails with a `startup_failed` event whose component is `auth-mode`, and no listener opens

#### Scenario: Start local mode for development
- **WHEN** the local demo or end-to-end test starts the Gateway with `--auth-mode=local` and `MCP_GATEWAY_LOCAL_AUTH=development`
- **THEN** local sign-in works as specified in `local-authentication`

#### Scenario: Render local mode for EKS
- **WHEN** an operator renders the chart with `platform: eks` and `authMode: local`
- **THEN** rendering fails with a message that local mode is for development only
- **AND** rendering the chart with no `authMode` override selects Entra mode
