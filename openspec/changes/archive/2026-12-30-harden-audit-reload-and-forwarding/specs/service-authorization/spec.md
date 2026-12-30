# Spec Delta

## ADDED Requirements

### Requirement: Enforce canonical paths and safe resource identifiers at receivers
Receiving REST services SHALL reject non-canonical request paths without issuing unauthenticated redirects before caller and token checks. Receiving REST and MCP services SHALL validate any configured resource parameter against the same generic safety rules as the Gateway—non-empty after trimming whitespace, containing no `/` or `\`, and containing no control characters—before executing any business handler.

#### Scenario: Reject non-canonical REST paths without unauthenticated redirects
- **WHEN** an mTLS caller sends a non-canonical REST path such as `//profile` or `/workspaces/a/../b/reports/RPT-101` directly to a receiving REST service
- **THEN** the service rejects the request with `application/problem+json` and `X-Trace-Id` without returning an HTTP 301 redirect or invoking any business handler

#### Scenario: Reject unsafe resource identifiers on direct service calls
- **WHEN** an authorized mTLS caller invokes a receiving REST route or MCP tool directly with a `resourceParam` value that is whitespace-only or contains `/`, `\`, or control characters
- **THEN** the service rejects the request before running the business handler and excludes the unsafe value from spans and metrics

### Requirement: Support multi-key PEM bundles during internal signer rotation
When a receiving service loads internal JWT verification keys from a PEM file, it SHALL parse every `PUBLIC KEY` block in the file, reject unexpected PEM block types or trailing non-PEM bytes, and ignore any single-key default `kid` when multiple PEM keys are present so tokens signed with a rotated `kid` verify without restarting receiver pods.

#### Scenario: Rotate internal signing key and kid with a multi-block PEM file
- **WHEN** an operator publishes both old and new `PUBLIC KEY` blocks in the mounted PEM file and rotates the Gateway internal signing key to a new `kid`
- **THEN** the receiving service hot-reloads both keys and verifies tokens signed by either key without requiring a pod restart
- **AND** a PEM file containing a `CERTIFICATE` or `PRIVATE KEY` block or trailing garbage is rejected while keeping the previous valid keys
