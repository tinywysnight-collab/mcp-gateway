# Spec Delta

## ADDED Requirements

### Requirement: Abort truncated REST response streams and settle outcomes after body transfer
When streaming an upstream REST response body after committing response headers, the Gateway SHALL wait for the upstream body read to finish before recording final access and circuit outcomes. If the upstream response stream fails or times out mid-body while the client is still connected, the Gateway SHALL abort the downstream HTTP stream without writing a clean chunk terminator or trailing error payload and SHALL record an error outcome.

#### Scenario: Abort a chunked REST response when the upstream disconnects mid-body
- **WHEN** an upstream REST service flushes HTTP 200 chunked headers and closes or stalls past the forwarding deadline before completing the response body
- **THEN** the Gateway aborts the downstream stream so the client observes an incomplete transfer rather than a valid HTTP 200 body, and records `decision: "allow"` and `outcome: "error"` on the access entry

### Requirement: Reclaim stale upstream clients and stateless MCP sessions on route changes
When `routes.yaml` reloads and changes a service's address or MCP path or removes a service, the Gateway SHALL evict and close cached HTTP client idle pools and shared stateless MCP client sessions associated with endpoints no longer present in the active route table without interrupting in-flight calls.

#### Scenario: Evict an old upstream MCP session and HTTP pool after a route address update
- **WHEN** `routes.yaml` updates a service to a new `host:port` or removes the service and discovery completes
- **THEN** the Gateway removes the retired endpoint's cached HTTP clients and shared MCP session, closes them outside the session lock, and keeps unchanged target sessions active
