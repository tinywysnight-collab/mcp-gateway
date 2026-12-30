# Spec Delta

## ADDED Requirements

### Requirement: Bind configured record identifiers consistently
For protected MCP-only routes with `loginPrefixedID`, the Gateway SHALL bind a supplied, validated record ID to the internal token, forwarded argument and approved audit ID. For paired REST record routes it SHALL validate the canonical ID before signing or forwarding.

#### Scenario: Call a protected MCP-only tool
- **WHEN** Alex sends `alex-42` or `42` to a protected MCP-only order tool with `loginPrefixedID: orderID`
- **THEN** the receiver can verify a token scoped to `42` and the audit entry records `42`
- **AND** another login prefix is rejected while a collection call without a record field carries no record scope

#### Scenario: Validate record paths before forwarding
- **WHEN** a paired REST order or ticket request supplies a login prefix or an ID outside its canonical format
- **THEN** the Gateway returns HTTP 400 without signing, forwarding or logging that ID
- **AND** a canonical missing record can still return HTTP 404 from the service

### Requirement: Bound the number of tool listing requests
The Gateway SHALL return multiple tools per full page by default with a bounded page size. It SHALL apply current group, permission and discovery checks before pagination and independently on every call. Clients SHALL be able to follow the returned cursor without loss of tool metadata.

#### Scenario: Walk a large group
- **WHEN** a client walks the default pages for an unchanged group of 256 visible tools
- **THEN** at most eight requests return all 256 definitions exactly once in stable order, preserving schemas, extra metadata and effective descriptions

#### Scenario: Recheck grants after listing
- **WHEN** an explicit one-item page returns a cursor and a previously visible tool is revoked
- **THEN** subsequent listings and direct calls honor the new grant set and a hidden name retains the unknown-tool response
