# MCP Gateway specification

**Phase 1 · Internal use in one Kubernetes cluster**

**Review goal**  Check whether the Gateway can expose the right tools to each user, protect every call and show what happened in the logs. See the review questions before the appendix.

The Gateway team manages routes and permissions. Services call each other directly. Each service checks who called it and whether the request is allowed.

The Go Gateway and four zero-SDK starter demo services run on loopback or in Kubernetes. See [the local demo](docs/Local-Demo.html), [deployment and rollback](deploy/kubernetes/v1/README.md) and [test evidence](docs/Verification.html). A local OpenID issuer exercises the Entra profile. A real Entra test tenant is still required for live sign-in verification.

## Delivery and review scope

Phase 1 ships one Gateway build with both local login and Microsoft Entra ID. Each instance uses one mode. Both protect HTTP APIs (REST) and Model Context Protocol (MCP) tools. Four zero-SDK starter services live under `demos/mcp-notes/`, `demos/mcp-projects/`, `demos/rest-profile/`, and `demos/rest-reports/`. Keep business rules and sample records out of Gateway code. Business services integrate over documented wire contracts (mTLS, internal JWT `permissions` verification, OpenTelemetry tracing, and OpenAPI/MCP metadata) with zero Gateway SDK dependency.

| Decision | Status |
| --- | --- |
| Local and Entra authentication, group mapping, internal token issuance, MCP group URLs and four zero-SDK starter demos | Required for Phase 1 |
| One team, one cluster, file-based configuration and direct service calls | Required for Phase 1 |
| Embedded Prometheus exporter and ServiceMonitor discovery for the Gateway, plus official OpenTelemetry child spans across services | Required for Phase 1 |
| Wire-protocol service onboarding (no required SDK), four zero-SDK starter demos, and optional stateless Entra OAuth 2.1 broker for MCP clients | Delivered in Phase 1 |
| Token lifetimes, sample roles, key names, error codes and retry delays | Defaults for the demo |
| Active Directory (AD) groups | Read verified groups from the token in Phase 1. Query AD for missing membership in a later change. |
| Rate limiting | Phase 2 |

Tests cover policy and route reloads, group filtering, mutual TLS (mTLS), JSON Web Token (JWT) verification, metadata, retries, responses and telemetry. The five-process integration test (`TestFiveProcesses`) also exercises login, forwarding, ownership, child spans, and discovery over HTTPS. Keep live tenant and cluster evidence separate.

### Architecture

```mermaid
flowchart TD
    C["REST or MCP client"] -->|HTTPS| G["Gateway"]
    A["Local accounts"] -.->|Local mode| G
    E["Entra signing keys"] -.->|Entra mode| G
    R["Routes"] --> G
    P["Shared permissions file"] --> G
    G -->|mTLS and user JWT| MN["mcp-notes (MCP)"]
    G -->|mTLS and user JWT| MP["mcp-projects (MCP)"]
    G -->|mTLS and user JWT| RP["rest-profile (REST)"]
    G -->|mTLS and user JWT| RR["rest-reports (REST)"]
    P --> MN
    P --> MP
    P --> RP
    P --> RR
    G --> D["JSON logs and OpenTelemetry traces"]
    MN --> D
    MP --> D
    RP --> D
    RR --> D
    M["Prometheus"] -->|GET /metrics| G
```

The Gateway calls each demo server on its own port. Mutual TLS (mTLS) checks the immediate caller using certificates. A short-lived JSON Web Token (JWT) carries the verified user identity and `permissions` array. A tool group can aggregate tools across multiple MCP servers.

## 1. Select one authentication mode

The operator must pass exactly one startup flag. The Gateway fails to start if the selection is missing, repeated, unsupported or incomplete. Changing the mode requires a restart. Requests and configuration reloads cannot change it. Authentication failure never triggers a second provider.

| Startup option | How the client gets a token | How the Gateway resolves permissions |
| --- | --- | --- |
| `--auth-mode=local` | Send local credentials to `POST /auth/login`. | Look up the current account in `users.yaml`. |
| `--auth-mode=entra` | Sign in with Entra and request a user access token for the Gateway API. | Map verified AD groups through `entraGroupRoles`. Limit direct applications through `entraClientRoles`. |

Use the selected token on every REST and MCP request. Both modes check the current permission policy and routes. The URL selects an MCP tool group. It cannot select an identity provider. Service identity still comes from mTLS.

### Local mode

A local instance runs without Entra settings or network calls to Entra. It rejects Entra tokens.

1. The client sends `POST /auth/login` over HTTPS. The JSON body has `username` and `password`. Do not require an existing access token for this request.
2. The Gateway checks the enabled account and the password hash stored in a Gateway-only Secret. The account has a stable user ID and a list of role names. Role grants stay in `permissions.yaml`.
3. On success, return a short-lived access token. Store no plaintext password in Git, server logs or Kubernetes manifests. Demo setup generates different random passwords locally. The local password hash uses Argon2id with a unique salt per user. Use a maintained library. Start with 19 MiB of memory, two iterations and one lane.
4. The client sends `Authorization: Bearer <accessToken>` on each REST or MCP request. In local mode, look up the current account by stable ID and load its current roles for each request. An account removal or disablement takes effect on the next request after the change reaches that Gateway pod.
5. On expiry the client signs in again. The first release uses no refresh token. A password update affects future logins. To invalidate an existing session before expiry, disable the account and leave it disabled until prior tokens expire.

The login endpoint is a project REST API. A client that supports a preconfigured bearer token can use it. This endpoint alone does not provide automatic OAuth sign-in for OAuth-only MCP clients. No public tool, service doc or route can register another anonymous endpoint. The reserved metadata value `auth.login` identifies only this built-in login action.

```mermaid
sequenceDiagram
    participant U as Client
    participant G as Gateway
    participant A as Local accounts
    participant S as Orders
    U->>G: Sign in over HTTPS
    G->>A: Check account and password hash
    A-->>G: Return verified user ID and roles
    G-->>U: Short-lived access token
    U->>G: Call get_order for order 42
    G->>G: Check account, group and permission
    G->>S: Send a scoped user token over mTLS
    S->>S: Check Gateway identity, token and order owner
    S-->>G: Return order 42
    G-->>U: Return the MCP tool result
```

**Login success** · HTTP 200, `Cache-Control: no-store`. This example uses a placeholder token. The full contract is in `review/login.openapi.yaml`.

```json
{
  "data": {
    "accessToken": "<signed-access-token>",
    "tokenType": "Bearer",
    "expiresIn": 900
  },
  "meta": {"traceId": "4bf92f3577b34da6a3ce929d0e0e4736"}
}
```

Malformed input returns 400. Unknown account, wrong password and disabled account all return the same 401 with `INVALID_CREDENTIALS`. The login endpoint never retries. Log the trace ID and outcome. Leave user identity blank on a failed login. Never log credentials or the response token.

### Entra mode

Register the Gateway API in the chosen tenant. Configure its tenant ID, application ID and required delegated scope, for example `gateway.access`. Request v2 user access tokens with the `groups` claim. Clients can supply these tokens directly, or MCP clients can authenticate through the optional stateless Entra OAuth 2.1 broker (`entra.oauth`, documented in `docs/Minikube-OAuth.html` and `review/oauth.openapi.yaml`). The Gateway never collects Entra passwords or loads `users.yaml` or local signing keys. `POST /auth/login` returns 404.

1. Use the configured tenant's OpenID Connect metadata and public signing keys. Verify the signature, allowed algorithm, issuer, tenant, audience, version, issue time, expiry and any start time before using claims. The expected audience is the Gateway API application ID. Use only the signing key URL from trusted metadata, including any fixed query. Do not use key URLs from a token.
2. Require a user object ID (`oid`) and delegated scopes (`scp`). Reject missing, invalid, expired, local, internal, ID and app-only tokens with HTTP 401 and a Bearer challenge. For a valid delegated token without the required scope, return HTTP 403.
3. Use the verified tenant ID (`tid`) and `oid` as the user key. Match the signed `groups` values exactly within that tenant. Combine the actions granted by every matching group, including role permissions. Never take roles from the token's `roles` claim, an account with the same name or client headers.
4. A direct client owns its Entra authorization code flow and credentials. For every direct delegated request, require a registered `azp` (application client ID) for this tenant and a signed `azpacr` of `"1"` (client secret) or `"2"` (client certificate). Return HTTP 403 for a valid delegated token with no approved client or authentication method. Only a validated broker ticket bound to its exact MCP resource uses the broker's group checks without this mapping. A raw token for the Gateway app has no broker privileges.
5. Resolve user and client bindings separately and intersect the resulting sets of business permissions. Use this set for REST, MCP tool and resource visibility, every invocation and the internal token. Keep all route, group, metadata and ownership checks. Record the verified path and client alongside the user. Public broker clients have no software attestation.

#### Entra mapping in `permissions.yaml`

A service caller, an Active Directory group and a direct application each accept a single `action`, a nonempty `roles` list, or both. Take the union of the explicit action and every referenced role's business permissions. The shorthand `[OrderReader]` for a group or application means `{roles: [OrderReader]}`. The sample tenant and application IDs are synthetic.

```yaml
version: orders-1
roles:
  OrderReader: [order.read]
services:
  order:
    - {caller: gateway.business.svc.cluster.local, action: catalog.read, roles: [OrderReader]}
entraGroupRoles:
  "11111111-1111-4111-8111-111111111111":
    'CORP\OrderReaders': {roles: [OrderReader]}
    'CORP\SupportReaders': {action: ticket.read}
entraClientRoles:
  "11111111-1111-4111-8111-111111111111":
    "33333333-3333-4333-8333-333333333333": {action: order.read}
```

The example client can read orders only if the employee also has `order.read`. A user in both groups cannot use this client to read support tickets. Use a distinct application registration for each independent access limit. Keep the secret or private key with the client.

The group values above are domain-qualified AD account names. If the application emits group object IDs, configure those exact IDs instead. Keep spaces inside a group name and any domain prefix. The Gateway never guesses a group by display name.

| Verified group information | Phase 1 behavior |
| --- | --- |
| One or more matches | Combine mapped permissions. Ignore unrelated groups. No AD lookup. |
| Empty array or no match | Give no group permissions. A complete empty array does not need an AD lookup. |
| Claim absent, malformed or incomplete, including `hasgroups` or `_claim_names.groups` | Grant no group permissions and record the reason without recording membership. Never use a partial list. |

With no effective permissions, a known tool group lists no tools. A direct call to a hidden tool returns the negotiated unknown-tool error. A protected REST read returns 403. No business request reaches the target.

Phase 1 assumes group membership is in the access token. A later change will query AD when group information is missing or exceeds the token limit. That lookup must use the verified user, apply the same mapping and grant nothing if membership cannot be verified. A missing mapping for a known group is a policy decision and never triggers lookup.

### Incoming and internal tokens

| Property | Local access token | Entra access token | Internal user token |
| --- | --- | --- | --- |
| Accepted by | Local Gateway | Entra Gateway | Target service |
| Issuer | `https://gateway.example.com/local` | Configured Entra tenant | `https://gateway.example.com/internal` |
| Audience | `mcp-gateway` | Gateway application ID | `order-fulfillment-api` or `support-api` |
| Lifetime | 15 minutes | Set by Entra | Shorter of 60 seconds and remaining client lifetime |
| Signing key | Gateway local key | Held by Entra | Gateway internal key |

Derive the internal audience from the approved route. Keep local and internal signing keys separate from each other and from TLS keys. A username is only for display.

Never forward the client token to a service. A user with access to both groups can request `get_order` through support, but the target and audience are still the Order service. For list operations return only records visible to that user. A token for one order cannot access another order or a ticket. For the order workflow, resolve downstream item and shipment IDs against the authorized order before returning any data.

### Token contract

Use the configured verification key for the chosen token profile. Select the key by `kid` and pin the expected asymmetric algorithm. Internal tokens support `ES256` (recommended default for low per-call latency), `EdDSA`, and `RS256`; Entra tokens use `RS256`. Require `iat` and `exp` in every profile. For Entra, allow up to 30 seconds of clock skew for a future `iat` or `nbf` if present. Always reject at or after `exp`. Ignore any key URL supplied by a caller.

| Field | Local access token | Entra access token | Internal token |
| --- | --- | --- | --- |
| `iss`, `aud`, `exp`, `iat` | Local profile | Configured tenant and Gateway API | Target service profile (at most 60s) |
| User key | `tid=local` and stable account `sub` | `tid` and `oid` | Verified tenant in `tid`, user ID in `sub`, and optional verified `preferred_username` |
| Permission source | Current account | Verified groups and current mapping | No group or role list |
| `permissions` | Must be absent | Not used | Required sorted array of granted business permissions (for example `["inventory.read","order.read"]`); reserved system permissions (`catalog.read`, `auth.login`, `metrics.read`) are never included |

The four starters use one explicit `internal.audience` of `business-internal-api`. A target's `audience` overrides that setting. Without either, a configured discovery target defaults to `<name>-api`. An anonymous target never receives a user token. Each protected receiver sets the expected audience locally. Forward an unchanged token only inside the same trust boundary. V1 does not exchange tokens across boundaries. Both entry services and downstream hops (`Service A → Service B` sharing an audience domain) verify the same short-lived internal JWT with any standard JOSE library (no Gateway SDK required) by checking signature, pinned algorithm, `iss`, sole `aud`, timestamps (zero `exp` leeway, <=30s skew only on `iat`/`nbf`), and membership of the operation's required permission in `permissions`, alongside mTLS caller checks and `(tid, sub)` record ownership.

### Configuration ownership

| Configuration | Readers | Behavior |
| --- | --- | --- |
| `users.yaml` | Local Gateway only | Holds password hashes, enabled flags, user IDs and role membership. Hot reload the full valid file. |
| Gateway settings | Gateway only | Pin target endpoints, protocol, trust, group policy and the reviewed metadata digest. |
| `permissions.yaml` | Gateway and receiving services, read-only | The Gateway resolves groups and direct client limits in Entra mode and role permissions in both modes. Receivers apply their own caller grants. |
| Signing keys | Gateway only | Internal key in both modes. A separate client signing key only in local mode. Distribute only public verification keys. |
| Entra tenant, API audience, scope and issuer metadata | Entra Gateway only | Restrict verification to the configured tenant and API. Refresh trusted public keys on rotation. |

Use synthetic data and loopback listeners for the first demo. Keep local login on a restricted network while request rate limiting is deferred. Treat external exposure and abuse controls as deployment review items.

## 2. Run four zero-SDK starter servers

| Demo server | Protocol | Methods / Routes | Required permission | Sample resource |
| --- | --- | --- | --- | --- |
| `mcp-notes` | MCP only | `list_notes`, `get_note` (`resourceParam: noteID`) | `note.read` | Note `N-101` belongs to Alex; `N-202` belongs to Sam (who lacks `note.read`). |
| `mcp-projects` | MCP only | `list_projects`, `get_project` and `get_project_metrics` (`resourceParam: projectID` for both single-project tools) | `project.read` | Project `PRJ-01` belongs to Alex; `PRJ-02` belongs to Sam. |
| `rest-profile` | REST only | `GET /profile` | `profile.read` | Returns verified `username`, `tenantId`, and `userId`. |
| `rest-reports` | REST only | `GET /reports`, `GET /workspaces/{workspaceID}/reports/{reportID}` (`resourceParam: reportID`) | `report.read` | Report `ws-eng/RPT-101` belongs to Alex; `ws-ops/RPT-202` belongs to Sam. |

Each starter server runs as an independent process on its own port (`8443` for Gateway, `9443`–`9446` for the four demos), imports zero Gateway `internal/` packages (using only the standalone two-file `pkg/gwauth` middleware, Go stdlib, `go-jose/v4`, `go-sdk/mcp`, and OpenTelemetry), verifies mTLS and internal JWT `permissions`, continues W3C `traceparent` as an official OpenTelemetry server child span, and reloads `permissions.yaml` live. The Gateway uses mTLS for both discovery and calls, and never forwards the user's password or client token.

The following table is the local demo. An Entra user with equivalent mapped roles sees the same tools. Equal usernames never imply shared ownership: each service enforces resource ownership using verified `(tid, sub)`.

| User | Roles | `/mcp/notes` | `/mcp/projects` | `/mcp/workspace` |
| --- | --- | --- | --- | --- |
| Alex | NotesReader, ProjectsReader, ProfileReader, ReportsReader | `get_note`, `list_notes` | `get_project`, `get_project_metrics`, `list_projects` | `get_note`, `get_project`, `get_project_metrics`, `list_notes`, `list_projects` |
| Sam | ProjectsReader, ProfileReader, ReportsReader | Empty list | `get_project`, `get_project_metrics`, `list_projects` | `get_project`, `get_project_metrics`, `list_projects` |
| Missing or invalid token | None | HTTP 401 | HTTP 401 | HTTP 401 |

A valid user with no visible tools gets an empty list on a known endpoint. An unknown group returns HTTP 404. For a valid MCP request, a hidden or out-of-group name is unavailable, even if the caller knows it. Return the standard unknown-tool error without listing other groups. An allowed tool whose resource check fails returns a tool execution error with no protected record.

## 3. Connect to a tool group

Set the MCP server URL once in the client. For example, use `https://gateway.example.com/mcp/workspace`. The URL selects the group. The client sends standard single-message MCP requests without a group parameter. Public Gateway MCP endpoints negotiate MCP protocol versions `2025-06-18`, `2025-11-25`, and `2026-07-28` (compatible with VS Code `1.102+`) and reject JSON-RPC batch arrays (`[...]`) with HTTP `400` (`reason="batch_not_supported"`) under a 4 MiB body limit (`413` on overflow) so every MCP call maps 1:1 to one authorization decision and one access record.

The Gateway derives these groups in memory from the two approved MCP contracts. This is the resulting membership.

```yaml
toolGroups:
  notes: [get_note, list_notes]
  projects: [get_project, get_project_metrics, list_projects]
  workspace: [get_note, list_notes, get_project, get_project_metrics, list_projects]
```

A tool can belong to more than one group. `notes` exposes only note tools, `projects` exposes only project tools, and `workspace` aggregates tools from both independent MCP servers. MCP-only single-record routes and multi-parameter REST routes configure a business-agnostic `resourceParam` to validate the named parameter and record `resource_id` in access logs without Gateway payload rewriting. Adding a group does not create a new service or grant a role.

| Request | Gateway behavior |
| --- | --- |
| `tools/list` on `/mcp/orders` | Return only tools in orders that this caller may use. Preserve the full tool definitions. |
| `tools/list` on a known group with no permitted tools | Return an empty list. |
| `tools/call` on `/mcp/orders` | Check the current group and permission again. Reject a tool outside the group before calling a service. |
| Unknown group or missing group | Do not expose a full tool list or forward a call. |
| A tool is removed from support | After the update loads, old clients cannot call it through support. Its orders entry still works. |

For example, a Codex client can use this entry in `~/.codex/config.toml`. Replace the sample host with your Gateway host. `MCP_GATEWAY_TOKEN` names an environment variable holding a valid access token for the Gateway.

```toml
[mcp_servers.orders]
url = "https://gateway.example.com/mcp/orders"
bearer_token_env_var = "MCP_GATEWAY_TOKEN"
```

The name after `mcp_servers.` is a local label. The URL path selects the group. A user who knows another URL must still pass the permission checks. Use a different permission for a restricted tool. Both order tools require `order.read` and only return orders the user may read.

Filter before returning results or creating pages. Keep the order stable. Use a unique public name for each tool across the Gateway. Never treat `tools/list` as proof that the next call is allowed.

```mermaid
flowchart TD
    C["Client using /mcp/orders"] --> G["Gateway checks identity"]
    G --> S["Find tools in orders"]
    R["Approved contracts"] --> S
    S --> F["Keep tools allowed for this caller"]
    P["permissions.yaml"] --> F
    F --> L["tools/list returns visible tools"]
    F --> Q{"Is the requested tool allowed?"}
    Q -->|Yes| T["Forward tools/call"]
    Q -->|No| D["Reject the call"]
```

## 4. Publish routes and permissions

| File | Who reads it | What it controls |
| --- | --- | --- |
| `gateway.yaml` or mounted `settings.yaml` | Gateway only | Discovery targets, group settings, trusted audience and exact service approvals |
| `permissions.yaml` | Gateway and receiving services | User grants and application limits at the Gateway and caller grants at each service |

The Gateway verifies the access token for its startup mode. It reads current local roles or maps verified Entra groups before checking permissions. A verified `OrderReader` role allows `order.read`. Both `get_order` and `GET /orders/{orderID}` require this permission. A successful role check still requires a matching route and, for MCP, a matching group.

The Gateway reads OpenAPI and all pages of MCP tool and resource lists over mutual TLS at startup and every minute by default. It never invokes business operations during discovery. Set `targets.<name>.protocols` to `[rest]`, `[mcp]` or both. Defaults are `<name>.business.svc.cluster.local:8443`, the same TLS host, `/openapi.json` and `/mcp`. Override only the necessary fields with `address`, `serverName`, `openapi` or `mcp`.

Run `go run ./cmd/review-metadata --config=gateway.yaml --auth-mode=entra` against the proposed settings. Check all targets together for route and tool conflicts. A review limited to one service checks only its own bindings. Inspect each contract. Only a trusted operator can set `targets.<name>.approvedDigest`. SHA-256 covers the versioned normalized JSON, service name, operation keys and IDs, permissions, retry, publication, groups, resource parameters, allowed modes and MCP definitions, instructions and resources. Approval never grants an action. Do not automatically copy a candidate digest.

Generate routes only for declared, approved user methods. Require `x-gateway-expose: true` for REST and nonempty namespaced tool groups for MCP. Apply the same route and group checks as file mode. Require `anonymous: true` and a matching `toolGroupSettings.<group>.auth: none` for anonymous MCP. Recheck the current group, service and permissions on every call. Reject both parties to a route conflict. Missing or changed approvals and invalid metadata withdraw the whole affected service, including cached views. Only transient transport failures can retain a previously approved catalog, up to `catalogMaxStale`.

A legacy deployment may still set `routes` to its central route file and omit discovery fields from targets. It keeps its independent route watcher and per-operation isolation. A missing or invalid REST retry declaration in this mode disables retries. Never mix file-based publication with discovery-based publication.

## 5. Declare each operation

Every published operation must show its required permission and effective retry policy. The field names below are team conventions. Replace `com.example` with a company prefix.

**REST operation in OpenAPI**

```yaml
paths:
  /orders/{orderID}:
    get:
      operationId: get_order
      x-permission: order.read
      x-gateway-expose: true
      x-resource-param: orderID
      x-auth-modes: [user]
      x-retry:
        allowed: true
        maxRetries: 3
```

**MCP tool returned by tools/list**

```json
{
  "name": "get_order",
  "inputSchema": {
    "type": "object",
    "properties": {"orderID": {"type": "string"}},
    "required": ["orderID"]
  },
  "_meta": {
    "com.example/permission": "order.read",
    "com.example/toolGroups": ["orders"],
    "com.example/resourceParam": "orderID",
    "com.example/authModes": ["user"],
    "com.example/retry": {"allowed": false, "maxRetries": 0}
  }
}
```

A separate local test must compare every registered method and tool with its published metadata in both directions. Check each method on a shared path. Fail on missing, extra or duplicate entries. Compare each REST `operationId` or MCP tool name, permission, retry, publication, groups, resource parameter and authentication modes with its registration. A REST retry defect must fail this test even when the Gateway can send once. Use the service’s actual registration code as the source of expected values.

## 6. Retry a failed call

| Operation | allowed | maxRetries | Maximum sends |
| --- | --- | --- | --- |
| Default REST GET (no explicit opt-in) | false | 0 | 1 |
| Explicitly opted-in idempotent bodyless GET | true | 1–3 | 2–4 |
| Other HTTP methods | false | 0 | 1 |
| MCP tool calls, including read-only tools | false | 0 | 1 |

The first send does not count as a retry. Every operation defaults to `allowed: false` and `maxRetries: 0` so non-idempotent backends are never hit twice by accident. Only a bodyless REST GET whose upstream OpenAPI `x-retry` explicitly declares `allowed: true` (`maxRetries` 1 to 3) may retry, and only after a verified pre-send connection failure (`httptrace` confirms no request bytes were written) or HTTP 502 or 503. Never retry read timeouts, HTTP 504, post-send connection resets, or any 4xx response including 429. Retries use full-jitter exponential backoff capped at 1s, honor `Retry-After` within the remaining deadline, obey a per-target sliding-window retry budget, stop immediately if the target circuit opens or the original deadline expires, and share one trace ID.

Only the Gateway retries the outbound REST request in this design. Downstream services do not start another retry loop. The Gateway disables automatic Go `net/http` transport replay on bodyless requests so non-opted-in methods and post-send connection closes never replay, drains up to 4 KiB of HTTP 502/503 bodies so TLS connections remain reusable, and sets pooled `IdleConnTimeout` to `45s` (upstream HTTP servers must configure keep-alive / idle timeouts above `45s`, recommended `75s–90s`). If retry metadata is missing or inconsistent, do not retry. Log the actual number of retries in `retry_count`. Phase 2 will add rate limiting.

## 7. Protect each call

Each service has its own certificate and key. Mutual TLS (mTLS) verifies the immediate caller. The certificate lists both the company DNS name and the exact Kubernetes service name in its Subject Alternative Name (SAN) field. Check the certificate chain, dates and TLS roles.

Combine all matching caller rules under the receiving service only. Resolve role names against the top-level `roles` in the same version of `permissions.yaml`. Check the required permission on every call. A role defined as `[]` contributes nothing. A caller needs at least one resulting action for admission. Reserve `catalog.read`, `metrics.read` and `auth.login` for explicit caller actions. Discovery access never authorizes business operations.

The Gateway signs a short-lived (at most 60s) JWT carrying verified `tid`, `sub`, optional `preferred_username`, target `aud`, and the user's granted `permissions` array. For the optional order workflow, Order, Inventory and Logistics share the audience `order-fulfillment-api`. Each hop verifies mTLS caller authorization and checks the JWT signature, issuer, audience, expiry, and that `permissions` contains its own required permission (for example `order.read`, `inventory.read`, `shipment.read`). Use the verified tenant and stable subject ID to identify the user and enforce record ownership. Business requests do not call the Kubernetes API.

| Caller | Receiver | Required action | Additional check |
| --- | --- | --- | --- |
| Gateway | Support | ticket.read | The user may read this ticket. |
| Gateway | Order | order.read | The user may read order 42. |
| Order | Inventory | inventory.read | Return only items for order 42. |
| Inventory | Logistics | shipment.read | The shipment belongs to order 42. |
| Order job | Inventory | inventory.snapshot.read | Use the job certificate and the snapshot endpoint only. |
| Gateway | Each service | catalog.read | Read the OpenAPI document or list tools. Never run a tool with this grant. |
| Prometheus | Gateway | metrics.read | Scrape only the Gateway's internal metrics listener (`:9090`) with a dedicated client certificate. |

A caller defaults to `mode: user`. Only a verified, separately provisioned caller with explicit `mode: workload` can act as a job. Reject conflicting caller modes, ambiguous certificate matches and any Authorization header in workload mode. Require the method to allow that mode as well. The default is `[user]`. Workload-only methods stay private. A dual-mode handler receives a verified mode, caller and optional user. It MUST apply independent job data restrictions. Record `auth_mode`, the direct caller and the decision with no human identity for a job. The reports job calls `GET /reports` directly and sees the count in `ws-eng` only. The user sees owned records. Report detail stays user-only even though it requires the same action.

No matching grant means no access. Missing user tokens cannot turn a user request into a scheduled job. If shipment L9 belongs to order 77, Logistics denies the request for order 42 and returns no shipment details.

## 8. Load changes without restarting pods

Watch the Gateway settings directory for changes to approved digests. Reject invalid settings or changes to unrelated fields without replacing active approvals. Changes to destinations, trust or group policy require a restart. Revoke changed approvals before requesting new discovery. Compare the public set of target names and approvals using the `routes` revision from `cmd/reload-intent`. Only accepted settings changes count as reloads. Individual discovery outcomes are recorded separately.

For EKS, the team stores secret values in AWS Secrets Manager. External Secrets Operator syncs them to Kubernetes Secrets. Mount read-only directories without subPath. Use separate files for the certificate, private key and trusted CA bundle.

For local and internal tokens, read the JWT public key from the mounted file at launch. The alternate mode downloads keys from a fixed HTTPS endpoint. Only the Gateway holds the signing key. Validate each update before swapping it into memory. A certificate and key must match. An invalid update leaves the last valid settings in place and creates an event. Startup requires valid settings.

Only an Entra Gateway requires `entraGroupRoles` and a key for its configured tenant. If either is missing, fail startup or reject the update and keep the previous version. An explicit `{}` for that tenant revokes all mapped access. Local Gateways and services accept files without this section. All readers validate any supplied mapping and reject blank keys, wildcards, control characters and undefined roles.

The optional `entraClientRoles` map uses exact tenant and application GUIDs. Each client must have a valid binding. A null tenant map or malformed entry rejects the file. Omitting this section, tenant or client denies the corresponding direct access. An empty tenant map revokes every direct client in that tenant. Local authentication and broker tickets need no client entry.

Reject unknown fields and roles, missing grants, null or empty role references, invalid actions and reserved business grants across the file. A valid field does not override an invalid sibling. Existing single-action caller rules and group and application role lists remain valid. Upgrade all readers before publishing the new forms. Restore a compatible policy under a fresh version before rolling back readers.

Publish both mappings and grants as one version. Only the Entra Gateway applies the mappings, on every request. Changes to AD membership alone appear in new tokens. A token already issued can still carry the old groups.

Each pod loads changes independently. New TLS connections use the new certificate immediately (`pkg/gwauth` and the Gateway disable TLS session tickets and reload mounted `tls.crt`, `tls.key`, and `ca.crt` live, as well as strictly validated `permissions.yaml`; Gateway local token verification supports JWKS key sets for overlapping keys during rotation while `pkg/gwauth` receivers support both JWKS and multi-block `PUBLIC KEY` PEM bundles). Access rules apply to each request after that pod reloads, including calls on an open connection. Check the loaded version on every replica when revoking access.

## 9. Return the result and record the decision

REST uses `data` and `meta.traceId` on success. Errors use HTTP 4xx or 5xx with Problem Details, `code` and `traceId`. Return `X-Trace-Id` even on a 204 with no body. Keep MCP messages in the official format for the negotiated protocol version.

For MCP, check the matching JSON-RPC reply and `result.isError` even on HTTP 200. Before body parsing, global overload returns an empty HTTP 503 with `Retry-After`. At a busy target, REST uses an `OVERLOADED` problem with HTTP 503, a resource read uses JSON-RPC `-32603`, and an approved tool call uses a native error result. Only the Gateway can set `result._meta["com.example.gateway/errorCode"]` on a tool result. Strip this member from upstream results. Preserve other metadata, structured content and business errors.

| Tool code | What the host can conclude |
| --- | --- |
| `OVERLOADED` or `CIRCUIT_OPEN` | Target admission refused the call before sending it. |
| `UPSTREAM_TIMEOUT` or `UPSTREAM_FAILURE` | The outcome is unknown. Check the operation status first. |

Hosts must stop automatic retries for all four codes. Text or a missing key never grants replay permission. A matched upstream `-32602` becomes a safe uncoded tool error. A local invalid resource identifier keeps the JSON-RPC error.

Use cancellation correlated to the current call. With `2025-06-18` and `2025-11-25` a bare disconnect leaves work bounded by its original deadline. Never match IDs across stateless requests. With `2026-07-28` a closed response stream or propagated request cancellation stops pending work. Release both permits, ignore the canceled breaker probe and log `canceled` with `mcp_error=0`. Record `http_status=0` if no headers were committed. Otherwise preserve the committed status. A completed result stands. A stalled or broken stream after HTTP 200 headers counts as a failure.

Write one JSON object per line to stdout. Use UTC `time`, `level`, `service`, `log_type`, `event` and `msg` on each record.

- Access logs record user and client IDs, caller, target, group, operation, approved resource ID, permission, policy version, decision, outcome, status, duration, retry count and trace ID. Record denied requests too.
- Event logs record policy versions, file reloads, key changes and discovery failures. Do not log credentials, raw headers, tool arguments or request bodies.
- Trace each hop with the same trace ID and its own span ID. Send traces to the OpenTelemetry Collector. Keep user and resource IDs out of metric labels and traces.

### Prometheus metrics

Embed a Prometheus exporter with the official Go client in the Gateway. The Gateway serves only its own registry on a separate internal HTTPS port (`:9090`) at `GET /metrics`, outside client REST and MCP interfaces. Check the monitoring certificate and current `metrics.read` grant on each scrape. Zero-SDK business services may expose metrics using their own language stack and conventions without coupling to Gateway internal packages.

Use a named `metrics` Service port and a ServiceMonitor for the Gateway. Prometheus scrapes each ready endpoint over mTLS. The application needs no Prometheus URL or separate exporter. Only traces go to the OpenTelemetry Collector. See [the monitoring guide](docs/Observability.html#kubernetes-discovery) for port, selector and certificate examples.

Each enabled reader MUST publish [current reload evidence](docs/Observability.html#configuration-reload) before traffic. Export one `config_active_info{component,revision,origin}`, the gauges `config_last_applied_timestamp_seconds`, `config_last_check_timestamp_seconds`, `config_last_reload_success`, and two `config_reload_total{component,result}` counters. Report Unix seconds. Only the active gauge carries a revision. Use `policy`, `tls`, Gateway `routes`, local `users`, local or internal `jwtkeys`, Entra `entra_keys` and optional `entra_oauth` as applicable. Exclude signing keys. Receivers may enable a dedicated private listener with the same contract.

Start with origin `startup` and zero counters. Only a new validated activation sets `reload` and increments `success`. Check every input independently. A repeated uninterrupted invalid file counts once under `rejected`. Count each failed remote refresh once. Keep the last valid state and its original activation time on failure. An unchanged valid check clears a failure. A failed refresh never extends key lifetime. Report safe revisions and origins in existing activation events and the retained revision in `reload_rejected`. Keep check status separate from readiness and authorization. Monitoring outages MUST NOT block startup, requests or updates.

Use unique non-sensitive release IDs for YAML and rollbacks. Allow 1–63 ASCII letters, digits, dots, underscores and hyphens with alphanumeric ends. Report `unavailable` for unsafe, reused or undisclosable revisions. Compute public identities from the ordered certificate chain and distinct trust roots, or the accepted verification set with key IDs and algorithm pins. Never expose private input digests. Compare against independently published intent and a complete inventory of current pod identities. Missing or stale evidence cannot prove convergence.

Count each incoming operation once in `gateway_requests_total` and measure its full duration in `gateway_request_duration_seconds`. Include denied requests and execution errors, even when MCP returns HTTP 200. The Gateway counts actual extra sends in `gateway_retries_total`. Exclude scrapes. Use only [bounded labels](docs/Observability.html#request-metrics).

The Gateway preinitializes nine `gateway_mcp_tool_calls_total{target,result}` series per configured service. Count each completed authorized tool callback once. See [tool outcome accounting](docs/Observability.html#tool-outcomes) for the fixed result list, exclusions and coverage checks.

## 10. Acceptance checks

### End-to-end tests required for release

| ID | Test | Expected result |
| --- | --- | --- |
| E01 | Start with `--auth-mode=local` and no Entra settings | Local login works with no Entra network calls. |
| E02 | Try an unknown name, wrong password and disabled account | Same 401 response. No user data, password or token in logs. |
| E03 | Send an expired token, a service token to the Gateway or a client token directly to a service | Reject each before executing any tool. |
| E04 | Connect as both users to the three MCP group URLs (`/mcp/notes`, `/mcp/projects`, `/mcp/workspace`) | The six tool lists match the table in section 2. |
| E05 | Alex calls `list_notes` through `/mcp/projects`. Sam calls `get_note` through `/mcp/workspace`. | Both fail before reaching `mcp-notes`. |
| E06 | Alex requests note `N-101` then `N-202`, and report `ws-eng/RPT-101` then `ws-ops/RPT-202`. | Only Alex's owned records (`N-101`, `ws-eng/RPT-101`) return data; unowned records are denied across both MCP and REST. |
| E07 | Remove a group entry, revoke a role and disable an account | After each pod reloads, listings and calls reflect the change without a restart. |
| E08 | Publish a malformed permission file | Keep the last good rules and emit a structured rejection event. |
| E09 | Force the upstream GET to return 503 repeatedly | Four requests maximum and one access record with retry_count 3. A tool call gets one attempt. |
| E10 | Trace a successful call and a denial | Link the user, group, target, resource and decision across the relevant services. No credentials appear. |
| E11 | Run the four starter services and the Gateway independently | The five processes use distinct identities and directories. Stop one demo and verify the remaining services still serve requests. |
| E12 | Run the same build with each mode. Omit, repeat or mistype the flag. Present the other mode's token. | Invalid startup fails. A wrong token gets 401 without fallback. Entra mode has no local login and needs no local account file. |
| E13 | Use two approved confidential clients for one Entra employee with mapped groups. List tools and read owned records (`N-101`, `ws-eng/RPT-101`) through MCP and REST. | Each client sees only its intersection with the employee's permissions. Approved reads preserve the same tenant and user ID. Only the restricted internal token reaches services. |
| E14 | Try invalid credentials, wrong tenant or API, missing `iat`, insufficient delegated scope, an unresolved signing key, a public client and an unregistered client. | Invalid credentials get 401. A valid delegated token with insufficient scope or a disallowed direct client gets 403. No business calls. A rotated trusted key works after refresh. |
| E15 | Try empty, absent, malformed, over-limit and unmapped groups, including a token with a matching `roles` claim. | No permissions, no tools, no business calls and no AD lookup in Phase 1. A verified display name alone grants nothing. |
| E16 | Remove one direct client, clear the tenant group map, and test a missing group tenant key in separate updates. Retry with an existing token. Change AD membership separately. | Each updated pod denies the next affected request. Removing one client preserves other clients. A rejected update preserves the prior mapping. A fresh token reflects changed AD membership. |
| E17 | Scrape the Gateway locally in both modes. Exercise E09, E10 and an allowed tool that fails. | The authorized client sees one count and one duration per incoming operation, three retries on the four-send GET and distinct denial and error results. A revoked caller sees no metrics. No sensitive labels or metric pushes. |
| E18 | Select the Services with ServiceMonitors in a trial cluster and scale the Gateway. | One healthy target per ready replica. Wrong selectors yield no target. Invalid server names or grants fail the scrape. Non-monitoring pods cannot reach the port. Business calls still work. |
| E19 | Withdraw and restore a reviewed service while clients reuse open connections. | Its old routes and cached tools cannot be used. Other services remain available. Matching discovery restores access. |
| E20 | Compare a user and a separate reports job on the same list and detail operations. | The job sees only the fixed count. Reject a job carrying a bearer token, a user without one, a wrong audience and a revoked job. |

### Automated checks

`TestVisibilityMatrix` checks tool visibility and direct-call decisions in the sample configuration. `TestFiveProcesses` starts Gateway plus the four zero-SDK starter demos and checks the public URLs and actual calls with the Go MCP client and HTTP client, including both protocol versions, page boundaries, denied calls, child-span correlation, and recovery after restart.

| Scenario | Expected result | Local test |
| --- | --- | --- |
| Tool moves out of a group | Listing and direct calls respect the updated group | TestToolGroups |
| A handler has no matching document entry | The metadata test fails | TestRejectUndocumentedHandler |
| A permission or retry limit differs | The metadata test fails | TestRejectMismatchedPermission, TestRetryMetadata |
| GET keeps returning 503 | Four sends and three retries | TestRetryCounts |
| A role or service grant is revoked | The next request after reload is denied | TestRoutesAndPermissions, TestPolicyRevocationOnOpenConnection |
| Certificate files arrive separately | Keep the old set until the new one is valid | TestSeparateSecrets |
| A request fails | The response exposes its trace ID | TestResponseContract |
| A user accesses an order through the Gateway | Access logs link the user, resource and trace across services | TestEndToEndAudit, TestStructuredEvents |

Run `go test -race -count=1 ./...` in the reference project. Run E01–E11 in local mode. For E12–E16 use a controlled test issuer first and verify actual Entra sign-in separately with a test tenant. Run E17 with a local monitoring client and E18 with Prometheus Operator. Check both modes across replicas, including allowed and denied calls, Secret rotation and logs. Keep credentials out of the evidence.

## Related files

The review package includes `ROADMAP.md`, `AGENTS.md`, `docs/API-Responses.html` and `docs/Observability.html`. See [the architecture](docs/Architecture.html) for both sign-in modes. The extended order workflow is separate from the two demos.

[Codex MCP configuration](https://developers.openai.com/codex/mcp/) describes the sample client settings. Protocol references include [MCP tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools), [OpenAPI extensions](https://spec.openapis.org/oas/latest.html) and [HTTP Problem Details](https://www.rfc-editor.org/rfc/rfc9457.html).

The demo uses the four-service configuration in `review/`. The order workflow in `deploy/gateway/` remains a separate module fixture.

Security references include [password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [token validation profiles](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.12) and [MCP HTTP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).

Microsoft documents [finding signing keys](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens), [validating token claims](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation), [configuring AD group values](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-group-claims) and [group limits](https://learn.microsoft.com/en-us/security/zero-trust/develop/configure-tokens-group-claims-app-roles). Phase 1 denies access when group information is unavailable.

Two gateway designs informed this plan. [Kong's Entra integration](https://developer.konghq.com/cookbooks/secure-mcp-entra-id/) uses delegated user access tokens for MCP. [Amazon Bedrock AgentCore Gateway](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/use-gateway-with-policy.html) filters tool lists and checks each call separately. This Gateway uses the team's own group mapping and permission files.

## Review questions

1. Can a user list or directly call a tool outside the selected group? Does a shared tool keep the correct target and audience?
2. Can a service or a different account use the wrong type of token? Check access-token and internal-token separation, resource scope and disabled accounts.
3. Do credentials or sensitive values reach other pods, discovery results, logs or responses?
4. What is the impact of a stale pod during revocation or rotation? Can a connection keep old permissions after its service reloads?
5. Are retries bounded to the selected operation? Does a GET allow at most three additional attempts? Is duplication possible across tiers?
6. Does each ready pod have one scrape target? Can only the monitoring identity read metrics? Do retries and sensitive labels affect the results?
7. Can a reviewer verify each requirement in E01–E20? Identify missing normal cases and gaps between the examples and the text.

For each finding, give the severity, exact section or file, a short example of the impact, and the smallest fix. Separate confirmed problems from assumptions. Keep rate limiting in Phase 2 and live AD fallback lookups on the roadmap. Do not report the absence of those future features as Phase 1 defects.

## Appendix · Sample configuration and login contract

The following files are included here so the design can be reviewed as one document. The YAML files in the review package have the same content. The credential fields contain placeholders only.

### review/gateway-targets.yaml

```yaml
# Reviewed excerpt of Gateway settings for the four demo binaries.
internal:
  audience: business-internal-api
targets:
  mcp-notes:
    protocols: [mcp]
    approvedDigest: sha256:0ce8c2d395926329c84de042c97f8d6861f20a147ebda33ca2dce66d62d1ff08
  mcp-projects:
    protocols: [mcp]
    approvedDigest: sha256:bbe5b471686bbae721be27be1c1760540d51f85ac09b2888229557a611f49969
  rest-profile:
    protocols: [rest]
    approvedDigest: sha256:1e5c6a48eb793aa29c966f15866760e3447f827fdd636b7d03ab6081dd6521f8
  rest-reports:
    protocols: [rest]
    approvedDigest: sha256:c3a7bce97bf49312d2246cef29f9dbff97ce8a2a3c2d8a3f3fef3e8297b510b8
```

### review/permissions.yaml

```yaml
version: v1
roles:
  NotesReader: [note.read]
  ProjectsReader: [project.read]
  ProfileReader: [profile.read]
  ReportsReader: [report.read]
services:
  mcp-notes:
    - caller: gateway.business.svc.cluster.local
      action: catalog.read
      roles: [NotesReader]
  mcp-projects:
    - caller: gateway.business.svc.cluster.local
      action: catalog.read
      roles: [ProjectsReader]
  rest-profile:
    - caller: gateway.business.svc.cluster.local
      action: catalog.read
      roles: [ProfileReader]
  rest-reports:
    - caller: gateway.business.svc.cluster.local
      action: catalog.read
      roles: [ReportsReader]
    - caller: report-job.business.svc.cluster.local
      mode: workload
      roles: [ReportsReader]
```

### review/users.example.yaml

```yaml
# Template only. Replace the placeholders with separately salted hashes.
# Only the Gateway mounts this file. Do not put it in permissions.yaml.
version: v1
users:
  alex:
    id: u-17
    enabled: true
    roles: [NotesReader, ProjectsReader, ProfileReader, ReportsReader]
    passwordHash: "<generated-hash-for-alex>"
  sam:
    id: u-23
    enabled: true
    roles: [ProjectsReader, ProfileReader, ReportsReader]
    passwordHash: "<generated-hash-for-sam>"
```

### review/login.openapi.yaml

```yaml
openapi: 3.1.0
info:
  title: Gateway local login
  version: 1.0.0
paths:
  /auth/login:
    post:
      operationId: login
      summary: Sign in with a local account
      description: Only enabled in local mode. The Gateway checks the credentials itself.
      security: []
      x-permission: auth.login
      x-retry: {allowed: false, maxRetries: 0}
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              required: [username, password]
              properties:
                username: {type: string, minLength: 1}
                password: {type: string, format: password, writeOnly: true, minLength: 1}
      responses:
        '200':
          description: Signed in
          headers:
            X-Trace-Id: {$ref: '#/components/headers/Trace'}
            Cache-Control:
              required: true
              schema: {type: string, const: no-store}
          content:
            application/json:
              schema:
                type: object
                required: [data, meta]
                properties:
                  data:
                    type: object
                    required: [accessToken, tokenType, expiresIn]
                    properties:
                      accessToken: {type: string, minLength: 1}
                      tokenType: {const: Bearer}
                      expiresIn: {type: integer, minimum: 1, examples: [900]}
                  meta:
                    type: object
                    required: [traceId]
                    properties:
                      traceId: {$ref: '#/components/schemas/TraceId'}
        '400':
          description: Malformed login request
          headers:
            X-Trace-Id: {$ref: '#/components/headers/Trace'}
          content:
            application/problem+json:
              schema: {$ref: '#/components/schemas/Problem'}
        '401':
          description: The credentials are invalid or the account is disabled
          headers:
            X-Trace-Id: {$ref: '#/components/headers/Trace'}
            WWW-Authenticate: {required: true, schema: {type: string}}
          content:
            application/problem+json:
              schema: {$ref: '#/components/schemas/Problem'}
              example:
                type: urn:mcp-gateway:problem:invalid-credentials
                title: Unauthorized
                status: 401
                code: INVALID_CREDENTIALS
                detail: Sign-in failed.
                traceId: 4bf92f3577b34da6a3ce929d0e0e4736
components:
  headers:
    Trace:
      required: true
      schema: {$ref: '#/components/schemas/TraceId'}
  schemas:
    TraceId:
      type: string
      pattern: '^[0-9a-f]{32}$'
    Problem:
      type: object
      required: [type, title, status, code, detail, traceId]
      properties:
        type: {type: string}
        title: {type: string}
        status: {type: integer, enum: [400, 401]}
        code: {enum: [INVALID_REQUEST, INVALID_CREDENTIALS]}
        detail: {type: string}
        traceId: {$ref: '#/components/schemas/TraceId'}
```
