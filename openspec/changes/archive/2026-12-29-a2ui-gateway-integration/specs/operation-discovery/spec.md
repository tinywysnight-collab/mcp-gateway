# operation-discovery Spec Delta

## ADDED Requirements

### Requirement: Preserve extra tool metadata
During MCP discovery the Gateway SHALL retain non-gateway keys under each tool's `_meta` object (such as `_meta.ui.resourceUri` for MCP Apps) while continuing to enforce the required company permission and retry metadata declarations.

#### Scenario: Discover an MCP Apps tool with UI metadata
- **WHEN** `a2ui` publishes `render_table_view` with `_meta["com.example/permission"] = "a2ui.render"`, `_meta["com.example/retry"] = {"allowed": false, "maxRetries": 0}` and `_meta.ui.resourceUri = "ui://company-a2ui/shell.html"`
- **THEN** discovery validates the permission and retry fields and stores the complete tool definition including `_meta.ui.resourceUri`
- **AND** if `com.example/permission` or `com.example/retry` is missing, discovery rejects the service catalog and does not expose the tool

## MODIFIED Requirements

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
