# Design

## Context

See [the proposal](proposal.md) and [Phase 1 specification](../../../SPEC.md). The four YAML files in `review/` define the local demo. The Entra mapping in the specification is a proposed extension. The older `deploy/gateway/` example covers a separate order workflow.

The Go packages already exercise individual rules. The live Gateway, sign-in, token issuance, proxy and demo servers remain to be built. The test in `review/review_test.go` compares four lists and sixteen access decisions against fixtures. It does not open either group URL.

| Component | Responsibility | Phase 1 delivery |
| --- | --- | --- |
| `internal/routes`, `sdk/policy` | Match configured operations, groups and roles | Resolve local accounts or map verified Entra groups before matching grants, service definitions and optional client display prefixes |
| `internal/catalog`, `sdk/catalog` | Read OpenAPI and paged tool metadata; bind service handlers | Retain full tool definitions and REST operation IDs. Distinguish a retry defect from a permission conflict |
| `sdk/jwtkeys`, `sdk/mtls`, `sdk/refresh`, `sdk/tokens` | Load credentials and check signed tokens and peers | Validate the selected identity source, issue local and internal tokens as needed, and verify operation and record scope |
| `internal/auth` | Local accounts, Entra v2.0 verifier and optional stateless OAuth 2.1 broker | Verify credentials, seal stateless OAuth state/code/broker tickets with rotating AEAD keys and bind broker tokens to one MCP group |
| `internal/retry`, `sdk/restresponse` | Bound attempts and format replies | Connect them to the real handlers, including all early exits |
| `sdk/telemetry`, `sdk/host`, `sdk/service` | Write structured logs, export traces and run dual TLS listeners | Keep the OTLP trace exporter and expose a private Prometheus registry on a dedicated mTLS `/metrics` listener |

## Goals / Non-Goals

**Goals**

- Place shared receiving-service checks in the independent `sdk/` Go submodule (`example.com/mcp-gateway/sdk`) and keep Gateway-only routing, login, Entra/OAuth and proxy packages in `internal/`, with no network call to a central authorization service.
- Support both local accounts and Microsoft Entra ID in one release. Select one source for the whole instance. Support direct bearer tokens and an optional stateless OAuth 2.1 broker in Entra mode for MCP clients. Keep role mapping at the Gateway and ownership checks next to the business data.
- Make one user request easy to find across services, even after a retry or denial.

**Non-goals**

- The Gateway never collects Entra passwords or mints standalone identity assertions independent of Entra. Even when the optional Entra OAuth broker is enabled, Microsoft Entra ID authenticates the user and enforces one-time upstream code redemption.
- Phase 1 reads Active Directory (AD) groups from the Entra token. A live AD lookup for missing group information is follow-up work.
- No separate tool group entitlement, automatic grants, registration job or live Inventory and Logistics demos. Rate limiting belongs to Phase 2.

## Decisions

### 1. Separate the entry point from the services

The Gateway accepts REST and Model Context Protocol (MCP) requests over HTTPS. Mutual TLS (mTLS) checks the identity of both peers. A signed JSON Web Token (JWT) carries the user and limits the operation. Central routing at the edge keeps user entry points consistent. Sending every internal hop through the Gateway would add a dependency and hide the immediate caller.

```mermaid
flowchart TD
    U["REST or MCP client"] -->|HTTPS| G["Gateway"]
    A["Local accounts or Entra verification keys"] --> G
    R["Routes"] --> G
    P["Read-only permissions"] --> G
    G -->|mTLS and user JWT| O["Orders"]
    G -->|mTLS and user JWT| S["Support"]
    P --> O
    P --> S
    O --> T["Audit logs and OpenTelemetry traces"]
    G --> T
    S --> T
    M["Prometheus"] -->|GET /metrics| G
    M -->|GET /metrics| O
    M -->|GET /metrics| S
```

The Gateway entry listener uses server TLS and accepts clients without a certificate. Add a separate listener configuration to the certificate loader so it can rotate the entry certificate. Keep client certificates mandatory for all service listeners.

For the demo, bind each process to `127.0.0.1`. Use ports 8443 for the Gateway, 9441 for Orders and 9442 for Support. Use distinct certificates from a local test certificate authority (CA). Include the loopback IP in the Gateway certificate. Keep the loopback address in each URL and HTTP `Host` so the MCP library's default host check stays on. In the demo transport, pair each fixed service address with its expected DNS (Domain Name System) name for TLS `ServerName`. Verify the certificate against that name even on loopback. In the cluster, use the service DNS address directly. Each certificate includes the company DNS name and exact Kubernetes service name.

### 2. Choose one identity source per instance

Use one build with a required startup flag. Reject a missing, repeated or unknown value. Require the same mode for replicas behind one endpoint. Change the mode by deploying a new set of instances. Keep the old and new endpoints separate until the switch. Never choose an issuer from a request or try a second verifier after failure.

| Startup flag | Client credential | Local roles |
| --- | --- | --- |
| `--auth-mode=local` | The Gateway issues an access token at `POST /auth/login`. | Read the current enabled account by stable ID in `users.yaml`. |
| `--auth-mode=entra` | The client signs in with Entra and supplies a user access token for the Gateway. | Match verified `groups` to `entraGroupRoles` for the tenant in `permissions.yaml`. |

**Local login.** Use [the login contract](../../../review/login.openapi.yaml). Generate separate demo passwords. Use a maintained password library and a unique salt. The proposed Argon2id settings are 19 MiB of memory, two iterations and one lane. Keep only the hashes in the Gateway Secret. A local instance needs no tenant settings or calls to Entra. Resolve the current account on every request so a role update takes effect after reload.

**Entra sign-in.** Register the Gateway as a protected API. Configure its tenant ID, application ID (audience) and delegated scope, for example `gateway.access`. The client obtains the access token from Entra. Leave `/auth/login` unregistered and return 404 for that path. Do not mount local accounts or the local token signing key.

Use a dedicated Entra access token verifier with the configured tenant's v2.0 OpenID Connect discovery URL (`https://login.microsoftonline.com/<tenant>/v2.0/.well-known/openid-configuration`) over HTTPS. Check the metadata issuer against the expected tenant v2.0 issuer. Use its `jwks_uri` (public key set URL), including any fixed query supplied by the trusted metadata. Select an eligible RS256 signing key (`>= 2048` bits) by `kid` and refresh on rotation. Ignore unrelated key types. Reject unknown keys and never follow key or directory URLs from a token. A local issuer and test CA are for tests only. Keep the existing `sdk/jwtkeys` source restrictions for local and internal tokens.

Require delegated Entra v2.0 access tokens (`ver` equal to `2.0`) with issuer `https://login.microsoftonline.com/<tenant>/v2.0`, sole audience equal to the Gateway application ID, calling application in `azp`, user object ID in `oid` and delegated scopes in `scp`.

Verify signature and time claims before using identity or groups. Require issue time (`iat`) and expiry (`exp`) even if the library treats them as optional. Check the start time (`nbf`) when present. For Entra only, allow up to 30 seconds of clock skew for a future `iat` or `nbf`. Never extend `exp`. Reject missing or unsupported versions, ID tokens, app-only tokens (`idtyp == "app"`) and tokens for other APIs with HTTP 401. A valid user token with other scopes but no exact match gets HTTP 403.

**Optional Entra OAuth 2.1 broker.** When `entra.oauth` is configured in Entra mode, the Gateway also serves OAuth 2.1 protected-resource metadata (`/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp/{group}`), authorization-server metadata (`/.well-known/oauth-authorization-server`), `/oauth/authorize`, `/oauth/callback`, `/oauth/token` and (when dynamic registration is enabled) `/oauth/register`, matching `review/oauth.openapi.yaml`. Unauthenticated MCP requests receive HTTP 401 with `WWW-Authenticate` pointing to the group's protected-resource metadata URL.

- **Preauthorized vs dynamic clients:** When `preauthorizedClients` is configured (for example `vscode-copilot`), `/oauth/register` returns 404, `POST /oauth/authorize` returns 405, and `GET /oauth/authorize` validates the fixed HTTPS callback or portless loopback IP+path (`127.0.0.1` or `[::1]` with an ephemeral runtime port), PKCE S256, `state`, scope (`<api-scope>` plus optional `openid`/`offline_access`) and a concrete `/mcp/{group}` resource before redirecting (`302`) straight to Microsoft Entra. Without `preauthorizedClients`, clients register statelessly via `/oauth/register` (`dcr1.`) and obtain explicit browser consent (`cs1.` + `__Host-mcp-consent` cookie), returning `303` with `error=access_denied` and original `state` to the validated callback on cancellation.
- **Stateless cross-replica tickets and key rotation:** All broker artifacts (`dcr1.`, `cs1.`, `st1.`, `ac1.`, `at1.`, `rt1.`) are AEAD-sealed (`AES-256-GCM` with prefix AAD) using `state-key` so multiple Gateway replicas handle a flow without shared storage. `state-key` supports one or two hex/base64 32-byte keys (line 1 seals, both lines unseal) for zero-downtime key rotation, reloaded alongside `client-secret`. Callback state is bound to the browser with `__Host-mcp-state` and carries only the unredeemed Entra code for 60 seconds; `/oauth/token` verifies client PKCE S256 before redeeming the code once at Entra (surfacing upstream failures as HTTP 502). Broker tokens (`at1.`, `rt1.`) remain bound to the exact approved `/mcp/{group}` URL and client ID hash, while direct Entra v2.0 bearer tokens continue to work on both MCP and REST.
- **Opt-in browser CORS:** `allowedBrowserOrigins` enables strict HTTPS Origin allowlisting and `OPTIONS` preflight only for discovery, registration, token and `/mcp/*` endpoints without sharing cookies or REST responses.

**Group mapping.** The tenant and each exact value in the verified `groups` array select a list of local roles. Combine the matches without duplicates. Use one validated policy version for the mapping and grants. Only the Gateway evaluates the mapping. A group name, such as `CORP\OrderReaders`, must match the value emitted for this application. If Entra emits group object IDs, use those IDs as keys. Do not guess alternate names, use token `roles`, or match a local username. An AD group provides roles. An MCP tool group limits the visible routes.

An empty list or no match gives no roles. Phase 1 expects group information in the token. If it is missing, malformed or incomplete, grant nothing and log a safe reason. A later AD lookup will resolve missing or over-limit membership for the verified user and feed the same mapping. A complete empty list needs no lookup.

**Internal calls.** Both modes use the same approval checks and a separate internal signing key. Never send an incoming bearer token to a service. The service checks the caller certificate, the internal token and ownership.

| Property | Local access token | Entra access token | Internal user token |
| --- | --- | --- | --- |
| Issuer | `https://gateway.example.com/local` | Configured Entra tenant | `https://gateway.example.com/internal` |
| Audience | `mcp-gateway` | Gateway application ID | Trusted service audience |
| Lifetime | Proposed 15 minutes | Set by Entra | Proposed shorter of 60 seconds and remaining client lifetime |
| Verification keys | Local public keys | Tenant public keys | Internal public keys |
| User key | `local` and account `sub` | `tid` and `oid` | Source tenant and user ID in `tid` and `sub` |

Require `iss`, `aud`, `iat` and `exp`. Check `nbf` when present. Pin the algorithm and issuer for each token type. Resolve `kid` only within that type. Use separate keys for local signing, internal signing and TLS. Entra holds its own private keys. Include the action, operation and applicable record ID in the internal token. A username is display text only.

The sample route file has no audience field. Use a separate trusted Gateway setting keyed by the existing service ID. This preserves the review examples and keeps the audience independent of the group URL. Reject an unmapped target. Configure each receiver with its own expected audience.

| Service ID | Audience | Operation | Source of record ID |
| --- | --- | --- | --- |
| `order` | `order-fulfillment-api` | `get_order` | `orderID` |
| `order` | `order-fulfillment-api` | `list_orders` | None, filter by owner |
| `support` | `support-api` | `get_ticket` | `ticketID` |
| `support` | `support-api` | `list_tickets` | None, filter by owner |

Use the registered path variable or validated tool argument as the record ID. For a detail call, reject a missing, empty or non-string ID before signing or sending. Derive the operation from the matched REST operation ID or tool name. Ignore caller-supplied identity, grant and routing headers.

Extend `sdk/catalog.Bindings` (via `sdk/service`) to check each request before the business handler. Use stateless Streamable HTTP for these MCP endpoints. Verify the peer on each service request. Pass the current call to the check so it can read the internal token and trace from `CallToolRequest.Extra.Header` and compare `Params.Name` and `Params.Arguments` to the signed scope. Never reuse a previous call's identity or grants. For REST, compare the registered operation and path values and use `restresponse.Fail` with the current trace ID on denial. The service still checks ownership before returning data.

For synthetic Entra trials where users are not pre-listed in `demoOwners`, each demo service optionally supports `autoDemoRecords: true`, deriving one deterministic 18-digit order ID or `T`-prefixed 18-digit ticket ID from `SHA-256(service + "\x00" + tenant + "\x00" + subject)` without database state while keeping fixed `demoOwners` (`42`, `77`, `T8`, `T9`) authoritative when present.

### 3. Use one tool filter for listing and calling

Read each configured service over mTLS at startup and once a minute by default. Keep complete tool definitions keyed by service and name. Fetch every page before publishing a service catalog. Read only configured endpoints. The `catalog.read` grant covers the required protocol setup, documents and enumeration. Business calls need separate grants.

Bind each REST `operationId` at handler registration. On a paired route it must match the configured tool name. Missing or conflicting IDs block the affected REST call before signing. Reject `auth.login` on business routes and service declarations. In the independent metadata test, compare IDs, permissions and retry values with registrations in both directions. During discovery, a defect limited to REST `x-retry` disables retries only for that operation. Keep its verified ID and permission and leave other tools available.

Intersect the selected group, routes, available definitions with matching permissions and current user grants. An aggregated group such as `all` can combine tools from Orders and Support under one MCP URL while applying the same per-user permission filter. Filter in stable order before making pages. Resolve this intersection again on every call. This prevents an old list or a guessed name from granting access. Clients need no custom group argument.

Routes may optionally set `loginPrefixedID` (and `includeLogin` on list routes) to aid human inspection in MCP clients: when a verified login name exists, the Gateway prefixes returned MCP record IDs with `<login>-` (and appends `{"loggedInAs": "<login>"}` when `includeLogin` is true) and accepts either `<login>-<id>` or canonical `<id>` on `tools/call`, stripping the verified user's own prefix before issuing the internal token or recording `resource_id`. Another user's prefix or a malformed ID fails validation before forwarding, and REST endpoints always use canonical IDs.

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant E as Microsoft Entra ID
    participant O as Orders
    alt Instance started in local mode
        C->>G: Sign in over HTTPS
        G-->>C: Return local token
    else Instance started in Entra mode
        C->>E: Sign in for the Gateway API
        E-->>C: Return access token with groups
    end
    C->>G: Call get_order for 42 through support
    G->>G: Verify token for the selected mode
    G->>G: Read local roles or map verified groups
    G->>G: Check group, route, catalog and grants
    alt Tool is hidden
        G-->>C: Unknown tool
    else Tool is visible
        G->>O: Send scoped token over mTLS
        O->>O: Verify caller, token and owner
        O-->>G: Return record or safe tool error
        G-->>C: Return MCP result
    end
```

Use the following failure rules for review. They keep an upstream outage separate from a bad local configuration file.

| Condition | Gateway decision |
| --- | --- |
| Missing or conflicting tool definition | Hide it and reject direct calls |
| Service catalog refresh fails | Mark that catalog unavailable. Keep other services available. Retry discovery on the next refresh |
| REST operation or permission cannot be verified | Block forwarding. Proposed response for unavailable metadata is HTTP 503 |
| Only the REST retry declaration is missing or inconsistent | Report the defect. Permit one otherwise authorized send. Fail the independent metadata test |
| Invalid local file update | Keep the last valid settings and record the rejection |

### 4. Keep retry and response rules at the protocol boundary

Use the effective retry values published at registration. A matching bodyless GET can make up to three additional sends for a timeout or 502, 503 or 504. Proposed waits are 100, 200 and 400 milliseconds. Stop at the original deadline or cancellation. Keep one trace and count actual sends. Disable additional retry loops in service clients. An MCP call gets one send even when the same operation has a REST GET.

Forward valid business envelopes once. Convert unsafe REST failures to Problem Details. Keep OpenAPI and MCP payloads in their native formats. Separate a hidden name from a failure after dispatch. See `specs/gateway-forwarding/spec.md` and `docs/API-Responses.md`.

### 5. Distribute files and apply updates per replica

Use AWS Secrets Manager and External Secrets Operator (on EKS) or direct Kubernetes Secrets and cert-manager (on Kubernetes/Minikube) via either the Kustomize overlays (`deploy/kubernetes/v1/`) or the unified Helm chart (`deploy/helm/mcp-gateway/`, `platform: k8s|eks`) to populate read-only Secret directories. Optional split edge Ingress resources (`mcp-api` for `/mcp/*`, approved REST prefixes and protected-resource metadata; `mcp-auth` for `/auth/login` in local mode or `/oauth/*` and authorization-server metadata in Entra mode) isolate authentication paths from business traffic and never expose `:9090/metrics`. Watch the mounted directories and reopen the files by path. Avoid `subPath`. Validate each candidate before swapping it into memory. Treat the certificate, key and trusted CA bundle as one TLS set even if three Secrets deliver them separately. New connections use the new certificate. Existing connections still check the latest grants on every request.

For local and internal tokens, use a mounted verification key at launch. The alternative is a configured HTTPS source. Select exactly one source per profile. Publish new verification keys before changing the signing key. Keep old verification keys until outstanding tokens expire during routine rotation.

Read `entraGroupRoles` and `roles` from one `permissions.yaml` snapshot. All strict readers validate the mapping when present. Only an Entra Gateway requires the section and its configured tenant key. For that tenant, `{}` revokes all mapped access. A missing tenant key fails startup or rejects a reload. Preserve domain prefixes and spaces inside group names. Local Gateways and services accept the original file without this section. Services apply only their own caller rules.

A distributed file update takes time. A replica still using old data can allow a revoked user. Verify loaded versions per pod. Local password changes affect future sign-ins. To end a session early, keep the account disabled until its previous client tokens expire. An already issued internal token remains bounded by its own expiry and the receiver's current grants.

### 6. Record decisions and outcomes separately

Start tracing before authentication and finish one Gateway access record after the last send or an early denial. Pass trace context across authenticated hops. Record the final decision after the route and catalog checks. Only use a client ID if a trusted source supplies one. Each service records the direct caller and verified user separately. An allowed call can fail, including an MCP error over HTTP 200.

Log `tenant_id` and `user_id` from the verified user key, never a raw group list. Keep access logs independent of trace sampling. Use separate JSON events for configuration and discovery. Send traces to the OpenTelemetry Collector over HTTP using the OpenTelemetry Protocol (OTLP). Use approved resource IDs in access logs only. Follow `docs/Observability.md` for fields and checks.

### 7. Let Prometheus scrape each process

Use the official Go client `prometheus/client_golang`. Give each monitor a private registry and expose it with `promhttp.HandlerFor`. Register the Go runtime and process collectors explicitly. This keeps multiple monitors in one test process independent. Replace the periodic OTLP metric reader and its shutdown path. Keep the trace exporter independent. A failed scrape or an unavailable trace collector must not block requests.

Record the request counter and duration histogram together when the access record is complete. Include authentication failures, the final outcome of all attempts and MCP errors returned over HTTP 200. Add actual retries only at the Gateway. See [the metric names and labels](../../../docs/Observability.md#request-metrics). Keep scrape traffic off this path to avoid measuring the monitor itself.

Use a dedicated mTLS listener for `GET /metrics` only. Reuse the receiver's rotating certificate. Check the monitoring certificate and the receiver's current `metrics.read` rule in `permissions.yaml` on every scrape. A missing rule denies access without changing business permissions. Keep this action exclusive to the monitoring listener. Reserve the path on every application listener. Scrapes never use the local or Entra login flow. Test the management handler separately from business metadata.

For local runs use separate loopback ports, proposed as 9090, 9091 and 9092 for Gateway, Orders and Support. Verify each certificate against its service name. Add the monitoring grants to a test copy of the demo policy and generate a separate test client certificate. No cluster, Prometheus server or live collector is needed to test a scrape.

In Kubernetes use port 9090 on each pod and name the internal Service port `metrics`. Use one ServiceMonitor per workload so each can pin its own service name when scraping pod addresses. Follow [the ServiceMonitor example](../../../docs/Observability.md#kubernetes-discovery). Restrict network access to the monitoring pods. Prometheus discovers endpoints and pulls their data. The applications have no Prometheus URL, exporter sidecar or Kubernetes discovery client.

## Risks / Trade-offs

- **Missing metrics** → Compare discovered targets with ready replicas. A missing target suggests a selector or port mismatch. For a down target, check connectivity, the certificate and the grant. Keep access logs even when monitoring is unavailable.
- **Membership changes** → Local mapping and grant changes apply on the next request after a pod reloads. AD changes alone do not modify issued tokens. Use a fresh access token to observe a directory change.
- **Local login exposure** → Keep login on loopback or a restricted internal network. Review abuse controls before widening access.
- **Catalog outage** → A failed read can hide a healthy operation. Limit the effect to that target and record when the catalog becomes available again.
- **Stale replicas** → Compare versions after a revocation. Keep an outdated replica out of traffic until it has the intended version.
- **Shared order audience** → An audience alone cannot authorize a different operation. Require the caller grant, action, operation and record checks. The optional Inventory and Logistics example needs its own delegation design before use. A job certificate is valid only for its assigned endpoint.

## Migration Plan

1. After review, connect the Gateway to its internal packages and test it against controlled upstreams. Keep the existing fixtures for regression tests.
2. Add the two demo processes separately. Run E01–E11 in local mode. Run E12–E16 with the same build and a controlled test issuer. Run E17 against each mode with a local scrape client. Record results without credentials.
3. For a restricted cluster trial, replace sample domains and the metadata prefix, provision separate keys, mount the files, configure trace collection and run E18 with Prometheus Operator. Repeat applicable checks across replicas in each mode. Verify Entra sign-in with a test tenant and record any missing live evidence.
4. If the trial fails, remove it from traffic. Restore the prior compatible deployment and valid configuration, retaining all revocations. Verify the loaded versions and a denial before restoring traffic. For a first deployment with no working predecessor, keep the trial offline.

## Open Questions

- Which company DNS names, metadata prefix and key IDs will replace the demo values?
- What token lifetimes, password cost, retry delays and local ports should the team use after measuring the trial?
- Which approved fields and retention period should the cluster log collector use?
