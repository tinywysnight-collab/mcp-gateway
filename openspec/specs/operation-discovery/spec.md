# operation-discovery Specification

## Purpose

Discover what each service offers and check its declarations against the operations it actually serves.

## Requirements

### Requirement: Read the service catalog
The Gateway SHALL read the configured OpenAPI document, all pages of MCP `tools/list`, upstream MCP `InitializeResult.Instructions`, and—when the upstream server advertises resource capability—all pages of MCP `resources/list` over mutual TLS at startup and on refresh, every minute by default. Discovery SHALL update only the in-memory catalog. It SHALL require no CI job, registration endpoint or database.

#### Scenario: Discover a new tool
- **WHEN** an upstream adds an operation on the second page with no matching Gateway route
- **THEN** discovery reads the definition without executing the tool, changing routes, granting access or publishing it to clients

#### Scenario: Isolate a failed refresh
- **WHEN** the Orders refresh fails even though a previous read succeeded
- **THEN** the Gateway marks the Orders catalog unavailable and records the failure
- **AND** it omits Orders tools and rejects their direct use while Support tools remain available
- **AND** a successful later refresh restores only tools that pass the current checks

#### Scenario: Discover MCP resources and server instructions
- **WHEN** the Gateway refreshes an upstream MCP Apps service over mTLS that advertises `resources` capability, one `ui://` resource and server `instructions`
- **THEN** discovery captures the instructions and all resource definitions in the in-memory service catalog without executing any tool or reading resource contents
- **AND** services that do not advertise `resources` capability continue to succeed with zero `resources/list` requests

### Requirement: Publish effective metadata
Every REST operation SHALL expose an operation ID, `x-permission` and `x-retry`. Every MCP tool SHALL expose `_meta["com.example/permission"]` and `_meta["com.example/retry"]` using the agreed company prefix. Each permission SHALL be specific and nonempty. Retry metadata SHALL specify boolean `allowed` and integer `maxRetries`.

#### Scenario: Compare two ways to read an order
- **WHEN** a reviewer reads the metadata for `GET /orders/{orderID}` and the matching tool
- **THEN** both identify `get_order` and `order.read`
- **AND** the default GET advertises true and 3, while the MCP tool advertises false and 0

#### Scenario: Verify the built-in login contract
- **WHEN** the login operation is inspected
- **THEN** it declares `operationId: login`, `security: []`, permission `auth.login` and retry values false and 0

### Requirement: Match the route to its declaration
A missing or conflicting MCP definition SHALL prevent listing and execution of that tool. A REST permission conflict SHALL block forwarding. Missing or inconsistent REST retry metadata SHALL never enable retries.

#### Scenario: The advertised permission differs
- **WHEN** a configured order operation advertises a different permission on both protocols
- **THEN** the Gateway hides that tool, rejects a direct call and blocks the REST request even for a user with both permissions

#### Scenario: Retry metadata is missing
- **WHEN** an otherwise approved GET lacks its retry declaration and returns 503
- **THEN** the Gateway sends it once and reports the metadata issue

### Requirement: Independent metadata checks
Each service SHALL have a separate local test comparing actual handler registrations and authorization bindings against its published operations in both directions. The test SHALL cover every HTTP method per path and every tool page without a cluster, real credentials or a CI registration step.

#### Scenario: Missing or extra operation
- **WHEN** one method on a shared path is omitted, an unregistered tool is published or an operation is duplicated
- **THEN** the test fails and identifies the affected service and method or tool

#### Scenario: Inconsistent declarations
- **WHEN** a name, permission or retry field is missing, blank, invalid or different from the registered value
- **THEN** the test identifies the affected operation even if its business test passes

#### Scenario: Verify built-in OAuth endpoint declarations
- **WHEN** the independent OAuth metadata test compares Gateway OAuth route bindings against `review/oauth.openapi.yaml`
- **THEN** every discovery and `/oauth/*` method matches its registered `operationId`, `x-permission` and `x-retry` policy in both directions

### Requirement: Preserve extra tool metadata
During MCP discovery the Gateway SHALL retain non-gateway keys under each tool's `_meta` object (such as `_meta.ui.resourceUri` for MCP Apps) while continuing to enforce the required company permission and retry metadata declarations.

#### Scenario: Discover an MCP Apps tool with UI metadata
- **WHEN** `a2ui` publishes `render_table_view` with `_meta["com.example/permission"] = "a2ui.render"`, `_meta["com.example/retry"] = {"allowed": false, "maxRetries": 0}` and `_meta.ui.resourceUri = "ui://company-a2ui/shell.html"`
- **THEN** discovery validates the permission and retry fields and stores the complete tool definition including `_meta.ui.resourceUri`
- **AND** if `com.example/permission` or `com.example/retry` is missing, discovery rejects the service catalog and does not expose the tool
