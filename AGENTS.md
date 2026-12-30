# MCP Gateway Development Guide

This guide applies to the Gateway and all onboarded business services. The team maintains v1 within a single Kubernetes cluster.

## Documentation and Specification Language Rules

- All project guides under `docs/` MUST be single-file **bilingual (English/Chinese) HTML** (English by default, with a built-in "English / 中文" toggle reusing `docs/assets/doc.css` and `docs/assets/doc.js`, and registered in `docs/index.html`). Do not add or maintain `.md` files under `docs/`.
- Use plain words and short sentences in English docs and diagrams, and briefly explain acronyms on first use.
- **Keep instructions and specifications in English only**: `AGENTS.md`, `SPEC.md`, and all specs and changes under `openspec/` MUST remain English-only Markdown (keeping English OpenSpec headings and `SHALL`/`MUST` keywords). Do not convert them to Chinese or HTML.

## Permission Metadata Required for Every External Method

Whenever adding, modifying, renaming, or removing a REST operation or MCP (Model Context Protocol) tool, update the handler authorization, published metadata, and independent tests together. Every method must expose its required permission for the Gateway to read. Use stable, non-empty permission names such as `order.read`.

| Type | Unique Identifier | Required Field | Example |
| --- | --- | --- | --- |
| REST | Service, HTTP method, path template | OpenAPI operation-level `x-permission` | `GET /orders/{orderID}` → `order.read` |
| MCP | Service, tool name | `_meta["com.example/permission"]` on each tool in `tools/list` | `get_order` → `order.read` |

- Both fields are team conventions. MCP uses a company-owned reverse-domain prefix. Examples use `com.example`; replace consistently when onboarding.
- Declare permissions per method. Check `GET` and `POST` on the same path separately. Never place permissions only in `description`, path-level fields, or MCP call results. Never use empty strings, wildcards, or meaningless default permissions.
- Bind the permission when registering each handler, and reuse the same value for runtime authorization and published metadata. Route all business methods through a unified registration entry point so checks cannot be bypassed. Tests must be able to enumerate the full route and tool registries.
- Enforce authorization on every call using the verified identity and required permission. Never trust client-supplied headers, parameters, or permission names for authorization. User requests must also verify the JWT (JSON Web Token) and resource ownership. Never invoke the business handler when access is denied.
- Metadata only describes what an operation requires. Services MUST NOT grant roles or callers access on their own or auto-expose routes. `catalog.read` allows only reading OpenAPI documents and protocol interactions needed to list tools; it MUST NOT authorize `tools/call`. Re-authorize every `tools/call` against the specific tool's permission.

## Retry Metadata

- Every REST operation MUST publish `x-retry` at the OpenAPI operation level, and every MCP tool MUST publish `_meta["com.example/retry"]`. Both MUST include boolean `allowed` and integer `maxRetries`. All methods (including `GET`) and MCP tools **default** to `false` and `0` to prevent accidental retries against non-idempotent backends; only strictly idempotent bodyless `GET` operations may explicitly declare `allowed: true` and `maxRetries` (1 to 3). Published docs must reflect actual values.
- Retry ONLY bodyless `GET` operations with retry explicitly enabled, and ONLY on pre-write connection failures confirmed via `httptrace` (DNS, TCP dial refused, TLS handshake failure) or upstream HTTP 502/503. Use full-jitter backoff, obey `Retry-After`, enforce per-target retry budgets, and stop immediately when the circuit breaker is open. Never retry read timeouts, HTTP 504, post-send connection resets, auth failures, bad requests, or HTTP 429. Preserve the original request deadline and trace ID across retries.
- The Gateway owns ingress forwarding retries to prevent multi-tier retry amplification. Rate limiting is Phase 2; do not implement a rate limiter in v1.

## Independent Permission Metadata Tests

Every service MUST have an independent `TestPermissionMetadata` (or equivalent) that runs locally without CI, EKS (Amazon Elastic Kubernetes Service), or real credentials. Keep it separate from business functional tests. After adding or changing methods, run the tests and report the results.

1. Start a local test server using production registration functions. Derive expected operations and authorization bindings from the real route and tool registries. Do not hand-copy an expected list or reverse-engineer expectations from the OpenAPI document or `tools/list` under test.
2. Fetch the actual external OpenAPI document and iterate all REST operations. Call MCP `tools/list` across all pages with a test identity that holds full catalog-read access. Business invocations are not required here.
3. Compare registered operations against published operations in both directions. The test MUST fail and identify the offending method on any missing method, extra method, missing field, empty value, duplicate operation, name mismatch, or mismatch between handler-bound permission/retry policy and published metadata.
4. Keep negative test cases covering at least: missing permission, operation omitted from docs, permission mismatch, and a `catalog.read`-only identity being rejected when attempting a business operation.
5. Reference examples live in `internal/catalog/metadata_test.go` and the four zero-dependency starter demos (`demos/mcp-notes`, `demos/mcp-projects`, `demos/rest-profile`, `demos/rest-reports`). Business repositories must test their own production registration functions rather than relying on sample service coverage.

```sh
go test -count=1 ./internal/catalog -run 'TestPermissionMetadata|TestReject|TestCatalogReadCannotRunTool|TestResourcePermissionMetadata'
go test -race -count=1 ./e2e
go test -race ./...
```

## Configuration and Runtime

- Maintain Gateway target approvals and `permissions.yaml` centrally. Default to `targets.<name>.protocols` and a reviewed `approvedDigest` in Gateway settings. Never approve a digest automatically. Legacy deployments may instead mount their explicit `routes.yaml` only on the Gateway. Mount permissions read-only into both Gateway and business services. Each receiver enforces its own section and denies unmatched calls.
- Bind REST `x-gateway-expose`, `x-resource-param` and `x-auth-modes` and MCP namespaced `toolGroups`, `resourceParam` and `authModes` at registration. Compare these in the independent tests. A missing publication flag or group leaves the method private in discovery mode. Derive group membership only from an exact approved contract. Enforce group membership and current permissions for both `tools/list` and every `tools/call`, and log `tool_group`.
- Keep user calls and workloads separate. Verify the exact mTLS caller and the receiver grant on every call. A job requires a separate certificate, explicit `mode: workload`, a workload-enabled method and a bounded data scope. Never accept an Authorization header on that path or fall back to a job on a missing user JWT. Log `auth_mode` and the caller without fabricating a user. A user token may be forwarded unchanged only between receivers configured with the same audience.
- The Gateway discovers configured services' OpenAPI documents and MCP tool lists at runtime over mTLS (mutual TLS), updating only its in-memory catalog. Report discovery failures or invalid metadata without generating grants. No CI registration, database, or separate permission upload endpoint is required.
- Support hot reload independently for certificates, JWT verification public keys, routes, and permissions. Mount directories, never `subPath`. Publish only validated configs. On reload failure, log an error and keep the last valid config; fail startup if no valid config is available.
- Avoid heavy framework SDK lock-in. Business services integrate via the wire contract in `docs/Service-Onboarding.html` (mTLS, internal JWT `permissions` array + `tid`/`sub`/`preferred_username`, W3C `traceparent` / OpenTelemetry). For Go services, `pkg/gwauth/` provides a zero-internal-dependency two-file middleware (`pkg/gwauth/gwauth.go` for REST; `gwauth.go` + `mcp.go` with official `go-sdk/mcp` for MCP, publishable as a small standalone SDK if needed). **`pkg/gwauth/` and `demos/` MUST NEVER import `internal/`.** Keep all Gateway-private packages in `internal/`. After modifying Gateway routing/auth/forwarding, `pkg/gwauth/`, or `demos/`, run `go test -race -count=1 ./e2e` to verify real multi-process interoperability. Never log private keys, tokens, raw secrets, or sensitive user data.

## Scope

Do not build ahead for low-probability edge cases; address them as bug fixes if they actually occur in production.

## Review Issue Tracking

- Track **confirmed defects** from formal code or architecture reviews (including explicitly deferred items) in GitHub Issues. Do not maintain static issue HTML pages or duplicate ledgers under `docs/`. Do not file issues for ad-hoc coding fixes or spec-drafting wording tweaks.
- **On review completion**: Create issues with `gh issue create`, applying a severity label (`P1` / `P2` / `P3`) and the `review` label. Start the body with 1–2 **plain-language** sentences explaining what is broken and the practical impact, followed by code location and minimal fix direction. Never include exploitable proof-of-concept payloads for unfixed high-severity security issues in a public repository.
- **Commit granularity and linkage**: When fixing review issues, **default to one atomic commit per issue** (compilable, relevant tests passing, independently revertable) with `Closes #<id>` in the commit message. If multiple issues modify the same tightly coupled code such that splitting leaves an untestable intermediate state, combine them into one commit with `Closes #a, Closes #b`. A single OpenSpec `change` may contain multiple per-issue commits.
- **Closing and summary**: After archiving the OpenSpec change (once committed and pushed so a real commit exists), close the issue automatically via `Closes #<id>` or manually via `gh issue close`, with a comment stating: (1) a plain-language explanation of how it was fixed; and (2) the resolving OpenSpec `change` name and linked commit (GitHub records the close timestamp automatically). If not yet committed/pushed at archive time, post a `gh issue comment` with the plain-language fix summary and `change` name first, and let `Closes #<id>` link the commit and close the issue on push. Keep explicitly deferred items open with the `deferred` label, noting the reason and prerequisite.
- **Offline / unauthenticated fallback**: If `gh` is not logged in or GitHub is unreachable, do not block review or development; list pending issue creates/closes in the handoff or summary so they can be synced after `gh auth login`.

## Observability and Audit

- Use structured JSON logging to stdout, one JSON object per line. Fixed fields are `time` (UTC), `level`, `service`, `log_type`, `event`, and `msg`. Use `snake_case` for attributes. Query by `event`; `msg` is for human reading only. Never duplicate keys or concatenate multiline text. Emit durations, status codes, and retry counts as JSON numbers.
- `service` is the service emitting the log; `target` is the downstream target being called. Access logs record `retry_count`, counting only actual retries attempted after the initial call.
- Every REST request and every MCP tool call MUST emit an access log, including auth failures, denials, and downstream failures. The Gateway starts the trace, and internal services continue the same trace after verifying mTLS. Record both the direct caller and the verified original user. Use tenant ID + user object ID as the user primary key; username is display-only.
- Record which application, which user, when, via which method or tool, accessed which resource on which service. Record authorization action, policy version, allow/deny decision, execution outcome, status code, latency, and `trace_id`. Keep authorization outcome separate from business outcome. For MCP, also inspect JSON-RPC errors and tool results.
- Retain all access logs without trace sampling. Event logs record startup, config reloads, certificate/key rotations, and failures. Distinguish them via `log_type`. Metrics track request counts, latency, denials, and failures. Metric labels MUST NOT contain specific user IDs, resource IDs, or raw URLs.
- Log only approved non-sensitive resource identifiers. Never log tokens, request bodies, tool arguments, or raw request headers. Follow `docs/Observability.html` and separately verify cross-service tracing, denial logs, and sensitive-data exclusion.

## API Responses

- Return REST business JSON per `docs/API-Responses.html`: success responses use `data` and `meta.traceId`; errors use real HTTP 4xx/5xx with `application/problem+json`, a stable `code`, and `traceId`; `204` has no body; `X-Trace-Id` matches the access log `trace_id`. Never double-wrap responses.
- MCP follows the negotiated official protocol version. Never wrap MCP responses in the REST envelope. Keep OpenAPI documents in their raw structure so the Gateway can discover them automatically.
- New endpoints must include response tests covering success, auth failure, and business errors.
