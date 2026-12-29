# REST API response guide

This guide covers JSON business APIs at the Gateway and in internal services. The Gateway forwards a valid response once. It never adds a second wrapper. OpenAPI documents, files, streams and MCP messages keep their native formats.

## One request, one trace ID

The Gateway starts a trace before it checks the user. Internal services continue that trace. Every REST response includes `X-Trace-Id`. Its value is the same 32-character lowercase hexadecimal ID that appears in the access log as `trace_id`. The examples use a sample ID.

## Read one item

`GET /orders/42` returns `200 OK` with `Content-Type: application/json`.

```json
{
  "data": {
    "orderId": "42",
    "status": "shipped"
  },
  "meta": {
    "traceId": "4bf92f3577b34da6a3ce929d0e0e4736"
  }
}
```

Use camelCase for JSON fields. Return IDs as strings. Use UTC timestamps such as `2026-12-28T03:42:00Z`. The HTTP status tells the client whether the request succeeded.

## Read a list

`GET /orders?limit=2` returns `200 OK`.

```json
{
  "data": [
    {"orderId": "42", "status": "shipped"},
    {"orderId": "43", "status": "pending"}
  ],
  "meta": {
    "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
    "nextCursor": "cGFnZTI"
  }
}
```

Pass the cursor back unchanged as `?limit=2&cursor=cGFnZTI`. Omit `nextCursor` on the last page. An empty list is `[]`.

## Create or delete

| Result | HTTP response | Body |
| --- | --- | --- |
| A new order was created | `201 Created` with `Location: /orders/42` | The created item in `data` and the trace ID in `meta` |
| The action succeeded and has no result | `204 No Content` | No body. Read the trace ID from the header. |

## Report a failure

Use the real HTTP error status with `Content-Type: application/problem+json`. We use RFC 9457 Problem Details. The client can branch on `code` and show `detail` to the user. It should never parse a message to decide what to do.

Example of a denied order request, with HTTP status `403`.

```json
{
  "type": "urn:mcp-gateway:problem:access-denied",
  "title": "Forbidden",
  "status": 403,
  "code": "ACCESS_DENIED",
  "detail": "You do not have access to this order.",
  "traceId": "4bf92f3577b34da6a3ce929d0e0e4736"
}
```

Example of a field error, with HTTP status `422`.

```json
{
  "type": "urn:mcp-gateway:problem:validation-failed",
  "title": "Unprocessable Entity",
  "status": 422,
  "code": "VALIDATION_FAILED",
  "detail": "Check the fields below.",
  "errors": [
    {"field": "quantity", "code": "MIN_VALUE", "message": "Enter at least 1."}
  ],
  "traceId": "4bf92f3577b34da6a3ce929d0e0e4736"
}
```

The required fields are `type`, `title`, `status`, `code`, `detail` and `traceId`. The optional `errors` array lists field errors. The body status must match the HTTP status. A code has a stable meaning. Convert it to lowercase and change underscores to hyphens to form the last part of the problem type. Keep private IDs, stack traces, tokens, internal addresses and raw downstream errors out of error messages.

| HTTP | Example code | Meaning |
| --- | --- | --- |
| 400 | INVALID_REQUEST | The request cannot be parsed. |
| 401 | UNAUTHENTICATED | A valid token is required. Send the Bearer challenge. |
| 403 | ACCESS_DENIED | The caller lacks permission. |
| 404 | ORDER_NOT_FOUND | The requested order was not found. |
| 409 | ORDER_CONFLICT | The order changed or its state blocks this action. |
| 422 | VALIDATION_FAILED | A field needs correction. |
| 429 | RATE_LIMITED | The client has sent too many requests. |
| 500 | INTERNAL_ERROR | The service could not complete the request. |
| 502 | BAD_GATEWAY | The upstream service returned an invalid reply. |
| 503 | SERVICE_UNAVAILABLE | The service is temporarily unavailable. |
| 504 | UPSTREAM_TIMEOUT | The upstream service did not respond in time. |

## MCP

Use the official MCP response for the negotiated protocol version. Keep JSON-RPC errors and tool execution errors distinct. Use the tool result’s `isError` field for tool execution failures. Do not add `data`, `meta` or REST problem fields to MCP messages.

## References

[HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110.html) · [Problem Details](https://www.rfc-editor.org/rfc/rfc9457.html) · [MCP tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
