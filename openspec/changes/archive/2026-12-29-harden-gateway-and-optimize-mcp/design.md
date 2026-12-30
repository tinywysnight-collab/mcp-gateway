# Design

## Context

The Gateway verifies users at ingress, reads metadata over mutual TLS and signs one internal token for each authorized action. Routes and policy snapshots can change independently. The reference demo explicitly exercises single-result pages. The edge update runs after the Minikube overlay and must preserve existing trust material.

## Goals / Non-Goals

Keep each decision tied to current trusted inputs, retain the last valid configuration on load errors, and reduce work on normal listing, forwarding and discovery paths. The change excludes login JSON casing (R8), EKS secret provisioning (R11), rate limiting, cross-request authorization caches and private-key hot reload.

## Decisions

1. **Sign-in and discovery grants (R1, R2).** Check credentials first. Check the signer ID, public key and freshness on one active verifier snapshot. A valid key removal takes effect even when signing must stop. A bad replacement keeps the previous valid set until it expires. Keep the catalog exception narrow at registration, metadata ingestion and the service authorization boundary. Only the GET document reader with ID `read_openapi` can use it. The MCP handshake and listing stay separate from tool calls.

2. **Record scope (R3, R4).** Normalize the verified login prefix on MCP calls only. For an MCP-only route, extract the explicitly configured ID when present. Keep collection scope empty. On a matching REST path parameter, use the order or ticket format check before signing and audit assignment. Invalid input gets 400, including the redaction test marker. A valid unknown ID still reaches the receiver for a 404. Other route formats retain their existing behavior.

3. **Configuration and metadata (R5, R6, R7).** Validate decimal ports, required protocol paths, role keys and permission entries before swapping immutable snapshots. Preserve empty grants and exact Entra group names. Check retry keys by exact spelling and type. Retain runtime REST fallback to one send and strict validation for metadata tests and MCP.

4. **Audit (R9).** Resolve group names from configured routes before a denial can occur. Keep the service ID separate from its address. Unknown path segments and raw record inputs never populate the access attributes.

5. **Minikube (R10).** Derive the optional workload from rendered values. Select only its certificate, Service and the applicable policy from the chart. Wait for certificate readiness before checking the Secret. Apply the policy before exposing the workload and check rollout. Keep the default path intact. Verify through local rendering and a fake cluster client.

6. **MCP listing (R12).** The Gateway's `mcpPageSize` setting defaults to 64 when omitted or zero and accepts values from 1 to 256. The generated demo selects 1 explicitly. Use binary search over sorted group names and read instructions and resources without copying the operation map. The SDK retains control of cursors, schemas, header validation and error handling. A second schema representation showed no measurable benefit in the local comparison, so the existing definitions and extensions remain intact.

   For an ordinary JSON POST of known size up to 64 KiB, use the method and requested name only to reduce the set of handlers registered on this request. Replay the body and any read failure to the SDK. Requests with browser origin headers, unknown sizes or larger bodies keep the full handler set. Preserve origin checks before reading browser requests. Keep visibility and execution checks request-local. Sharing a server that captures identity, grants or audit pointers would risk stale decisions and cross-user disclosure.

7. **Discovery (R13).** Use at most four workers for independent targets. Keep per-target deadlines and the single startup grace window. Collect results before publishing one snapshot. Skip publication on parent cancellation. The shared Gateway client owns its connection pool. The existing TLS transport discards old idle connections on certificate generation change. Temporary clients created by standalone discovery still require cleanup.

8. **Upstream MCP forwarding (R14).** Cache stateless upstream MCP client sessions keyed by service name, address and MCP path, coalescing concurrent initial handshakes per endpoint and detaching handshake context values from individual callers. Cache a session only when the upstream assigns no `Mcp-Session-Id`; close stateful sessions after one call. Pass each call's internal token, trace context and single-send atomic guard through the request context to a shared transport wrapper that strips `Authorization` from non-operation messages and reconnects only if the outbound operation was never sent. Use a zero-timeout HTTP client over the shared mTLS transport so the fifteen-second operation context governs slow calls and cancellation, and close cached sessions on Gateway shutdown.

## Risks / Trade-offs

- Larger pages increase individual response sizes. Cap each page, follow SDK cursors and compare full-list allocations and request counts with an identical fixture.
- More simultaneous reads increase peak startup work. Exercise concurrency with synchronization barriers and run the race detector.
- Older configurations can contain invalid grants or incomplete routes. Validate their inputs before rollout and retain the previous release and known-good configuration for rollback. Never restore withdrawn trust material to recover service.
