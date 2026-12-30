# Design

## Context

The Gateway reuses stateless upstream sessions across callers. The pinned MCP client can cache resource results and fulfill input requests automatically. Its transport runs after cache lookup. The YAML parser and MCP SDK may turn failed reads into undifferentiated errors. Route publication and catalog polling currently run on independent schedules.

## Goals / Non-Goals

Preserve one operation per authorized request, use the existing discovery loop and keep the service listener independently reusable. Keep the existing wire formats, permission bindings, retry rules and health endpoints. Server-initiated callbacks, new caches and infrastructure are out of scope.

## Decisions

1. **#3** Suppress positive lifetimes at the shared client's cache decision. Restore the original lifetime from request-local state before responding. A session per user would multiply connections and retain credentials longer.
2. **#4** Read OpenAPI within its existing 8 MiB limit before parsing. Capture transport failures below the MCP decoder. Keep the original timestamp, endpoint equality check and policy enforcement. Treating every parse error as transient would keep invalid catalogs active.
3. **#5** Disable automatic input handling on the upstream client. Forward only input capabilities, state and answers. Reject unsupported continuations before the legacy SDK can replay the handler. Passing arbitrary client metadata upstream would overwrite the Gateway's own protocol identity.
4. **#6** Signal the existing catalog watcher when a validated service map changes or an operation gains a new destination. Keep serving validated existing operations while discovery runs. Coalesce signals and read the latest snapshot. Parallel refreshes could publish stale results last. Clear the two gauges for retired services.
5. **#7** Set the business listener's write limit to the 300-second forwarding ceiling plus ten seconds of margin. Keep the separate health listener unchanged. This avoids a new public configuration option and keeps the two-file package independent.

## Risks / Trade-offs

- Additional reads reach services with cacheable resources. Stateless session reuse still avoids repeated handshakes.
- A new destination stays unavailable until its metadata is verified. A slow discovery pass can delay the next one. Service changes never reuse the previous address's grants or metadata.
- Slow clients can hold a business write open longer. Gateway request deadlines, listener read limits and shutdown bounds still apply.

## Migration Plan

Roll out the Gateway and rebuild services that use the listener. Check an allowed call, a denial, a target switch and trace correlation on a small deployment. If rollback is necessary, restore the previous release and route snapshot together. Disable affected private cache hints and avoid long-running operations on the old release.
