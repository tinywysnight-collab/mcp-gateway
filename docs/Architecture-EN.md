# MCP Gateway architecture and request flows

Phase 1 runs in one Kubernetes cluster. The same Gateway build accepts local accounts or Microsoft Entra ID. Use exactly one startup flag per instance. Both modes serve HTTP APIs (REST) and Model Context Protocol (MCP) tools.

## 1. How the Gateway checks the user

The operator selects the mode before the Gateway accepts traffic. The client cannot switch it. On failure, the request stops. The Gateway never retries authentication in the other mode.

```mermaid
flowchart TD
    C["Client sends a bearer token"] --> M{"Mode set at startup"}
    M -->|"--auth-mode=local"| L["Verify local token and read current account"]
    M -->|"--auth-mode=entra"| E["Verify Entra user token for this Gateway"]
    L --> A["Read local roles from users.yaml"]
    E --> B["Map verified AD groups to local roles"]
    A --> P["Check permissions, route and MCP tool group"]
    B --> P
    P --> D{"Allowed?"}
    D -->|No| X["Stop before any business call"]
    D -->|Yes| G["Sign a scoped internal user token"]
    G -->|mTLS| O["Orders or Support checks caller and owner"]
```

**Local mode.** The client first calls `POST /auth/login`. The Gateway verifies the password and returns a short-lived token. Each request uses the current account and roles. This mode works without Entra.

**Entra mode.** The client signs in with Entra. The Gateway checks an access token for its own API. It maps Active Directory (AD) group values from `groups` using the tenant's `entraGroupRoles` in `permissions.yaml`. For example, `CORP\OrderReaders` maps to `OrderReader`, which grants `order.read`. An MCP tool group such as `support` limits available tools and grants no role.

An empty group list grants no roles. Phase 1 also grants nothing if group information is missing or incomplete. A later change will query AD for missing membership. Changes to the local mapping apply after each replica reloads. A directory change appears in a new token.

**Service calls.** Mutual TLS (mTLS) checks both peers' certificates. A JSON Web Token (JWT) carries the approved operation, record scope and verified user. The user key is `local` and the account ID in local mode, or the tenant and user object IDs in Entra mode. The service never receives the client token.

```mermaid
flowchart TD
    A["AWS Secrets Manager"] --> E["External Secrets Operator"]
    E --> K["Kubernetes Secrets"]
    K --> T["Three TLS files per service"]
    K --> F["JWT public key file at launch"]
    K --> D["routes.yaml for the Gateway only"]
    K --> U["users.yaml and local signing key for local mode only"]
    K --> P["One shared permissions.yaml file"]
    P --> R["Each service checks its own rules"]
    T --> M["Local mTLS checks"]
    F --> V["Local JWT checks"]
    H["Optional HTTPS key source"] -.-> V
```

Each service has its own private key. Only the Gateway holds the internal JWT signing key. Entra keeps its own signing keys. The service name in a certificate is a DNS name in the Subject Alternative Name (SAN) field. A CA is a certificate authority. Services check requests locally, without calling the Kubernetes API.

## 2. How the Gateway finds required permissions

The local demo uses Orders and Support. The following examples also show the separate order workflow in `deploy/gateway/`. Inventory and Logistics are outside the two-server demo.

The Gateway reads the API documents and tool lists at startup and once a minute. It never runs a tool to learn its permissions.

```mermaid
sequenceDiagram
    autonumber
    participant P0 as Route file
    participant P1 as Gateway
    participant P2 as Order REST API
    participant P3 as Order MCP server
    participant P4 as Local catalog
    P1->>P0: Read service addresses and paths
    P0-->>P1: Return the Order endpoints
    P1->>P2: Get /openapi.json over mTLS
    P2-->>P1: GET /orders/{orderID} requires order.read
    P1->>P3: Request all pages of tools/list over mTLS
    P3-->>P1: The get_order tool requires order.read
    Note over P1: Check that every listed operation names a permission
    P1->>P4: Record both operations under order.read
    Note over P1: Keep the configured routes and grants unchanged
```

Discovery tells us what an operation requires. The Gateway team decides who can use it. A separate test checks every registered operation against its published permission. Missing entries fail the test.

### Example route and permission metadata

The Gateway reads this file. Other services do not mount it.

```yaml
version: v1
services:
  order:
    address: order.business.svc.cluster.local:8443
    openapi: /openapi.json
    mcp: /mcp
  inventory:
    address: inventory.business.svc.cluster.local:8443
    openapi: /openapi.json
  logistics:
    address: logistics.business.svc.cluster.local:8443
    openapi: /openapi.json
routes:
  - method: GET
    path: /orders/{orderID}
    tool: get_order
    target: order
    permission: order.read
  - method: GET
    path: /orders
    tool: list_orders
    target: order
    permission: order.read
toolGroups:
  orders: [get_order, list_orders]
  support: [get_order]
```

| Source | Operation | Team field | Required permission |
| --- | --- | --- | --- |
| OpenAPI | `GET /orders/{orderID}` | `x-permission` | `order.read` |
| MCP tools/list | `get_order` | `_meta["com.example/permission"]` | `order.read` |

The Gateway can serve different tool lists at `/mcp/orders` and `/mcp/support`. It checks both the group and current role on each call. Group membership does not grant a permission.

REST operations also publish `x-retry`. GET allows three retries by default. Each MCP tool publishes `com.example/retry` in its metadata with retries disabled.

These fields are a team convention. Replace com.example with your own prefix. The Gateway can read the catalog with catalog.read. That permission does not allow it to run a tool. The local test compares the complete handler list to the published operations and checks that the permissions match.

## 3. How a user checks order 42

This optional workflow illustrates several hops. It needs a separate design for delegated calls before rollout. In the Phase 1 demo the Gateway contacts Orders directly and scopes the token to the requested operation.

```mermaid
sequenceDiagram
    autonumber
    participant P0 as Client
    participant P1 as Gateway
    participant P2 as Order
    participant P3 as Inventory
    participant P4 as Logistics
    P0->>P1: Get order 42 with the selected mode's access token
    Note over P1: Verify the user, resolve roles and require order.read
    Note over P1: Sign a short-lived JWT for order 42
    P1->>P2: Read order 42 over mTLS with the JWT
    Note over P2: Check Gateway’s access, the JWT and the order owner
    P2->>P3: Find items for order 42 over mTLS with the same JWT
    Note over P3: Check Order’s access and the JWT. Find shipment L9.
    P3->>P4: Track L9 over mTLS with the same JWT
    Note over P4: Check Inventory’s access, the JWT and the order for L9
    P4-->>P3: Return delivery status
    P3-->>P2: Return items and delivery status
    P2-->>P1: Return allowed order details
    P1-->>P0: Show the order status
```

The caller certificate changes at each step. The user and order number stay the same. Each service checks the token signature, issuer, audience, expiry and access to the requested data.

## 4. How the order job reads a stock snapshot

The job uses a separate certificate. It can read the stock report without a user signing in.

```mermaid
sequenceDiagram
    autonumber
    participant P0 as Scheduler
    participant P1 as Order job
    participant P2 as Inventory
    participant P3 as Stock records
    P0->>P1: Start the scheduled job
    Note over P1: Load the job certificate, private key and trusted CA file
    P1->>P2: Request the stock snapshot over mTLS
    Note over P2: Check the job certificate and its exact service name
    Note over P2: Allow this job to read the snapshot only
    P2->>P3: Read the fields needed for the report
    P3-->>P2: Return the stock counts
    P2-->>P1: Return the snapshot
    Note over P1: Record the result and exit
```

The Order API and the order job use different keys and certificates. The job needs no user token. A user request with a missing token must never switch to the job policy.

## 5. Why shipment L9 is blocked

Inventory links order 42 to L9 by mistake. Logistics has the correct record, which links L9 to order 77.

```mermaid
sequenceDiagram
    autonumber
    participant P0 as Client
    participant P1 as Gateway
    participant P2 as Order
    participant P3 as Inventory
    participant P4 as Logistics
    P0->>P1: Ask for order 42
    P1->>P2: Send the signed JWT for order 42
    P2->>P3: Find the items for order 42
    P3->>P4: Request shipment L9 with the same JWT
    Note over P4: The caller and token are valid
    Note over P4: L9 belongs to order 77. The token only covers order 42.
    P4-->>P3: 403 Forbidden. Return no shipment data.
    P3-->>P2: Stop and return the error
    P2-->>P1: Return access denied
    P1-->>P0: Show a generic error
```

Log the trace ID, user ID, caller, action, policy version and decision. Keep raw tokens, private keys and the other order’s details out of the response.

## 6. How a pod loads a new certificate

Three Secrets supply three files. They can arrive at different times. The service checks them together.

```mermaid
sequenceDiagram
    autonumber
    participant P0 as Team
    participant P1 as Secrets Manager
    participant P2 as Operator
    participant P3 as Pod volume
    participant P4 as Service
    P0->>P1: Publish the updated certificate and key
    P2->>P1: Read the latest values on a schedule
    P1-->>P2: Return the current versions
    P2->>P3: Update Kubernetes Secrets. Kubelet refreshes the files.
    P3->>P4: A directory change triggers a reload
    Note over P4: Read the certificate chain, private key and trusted CA file
    Note over P4: If the key does not match, keep the valid set and wait
    P3->>P4: The matching file arrives
    Note over P4: Check the key, chain, service names, dates and TLS roles
    Note over P4: Switch all three in memory at once
    Note over P4: Use the new files for new connections
```

Mount the directory without subPath. The service also reads the files every 30 seconds. Open connections keep their current TLS session. Renew the files before the old certificate expires.

## 7. Where each service gets the public key

For the internal JWT, choose one public key source. Both options keep a local copy. The internal signing key stays at the Gateway. Entra token verification uses the configured tenant's own public keys at the Gateway.

```mermaid
sequenceDiagram
    autonumber
    participant P0 as Mounted file
    participant P1 as HTTPS endpoint
    participant P2 as Service
    participant P3 as Request handler
    Note over P0,P3: A    /    FILE MODE AT LAUNCH
    P2->>P0: Read the public key when the service starts
    P0-->>P2: Return a PEM public key or a JWKS file
    Note over P2: Watch the folder and check again every 30 seconds
    Note over P0,P3: B    /    HTTPS MODE IF CONFIGURED
    P2->>P1: Fetch keys on startup and every five minutes
    P1-->>P2: Return the public key or key set over HTTPS
    Note over P0,P3: BOTH MODES    /    REQUEST CHECKS
    P3->>P2: Check the JWT using the key ID in its header
    Note over P2: Check signature, issuer, audience and expiry locally
    P2-->>P3: Return the verified user details or reject the token
    Note over P3: Check the user’s access to this resource
```

JWKS means a JSON Web Key Set. It can hold both the old and the new public key during a change. Publish both first. Start signing with the new key after all pods refresh. Retire the old key after old tokens expire.

## 8. How one file controls access across services

The Gateway team manages permissions.yaml. Each pod checks its own rules on every request.

```mermaid
sequenceDiagram
    autonumber
    participant P0 as Gateway team
    participant P1 as Secrets Manager
    participant P2 as Operator
    participant P3 as Inventory
    participant P4 as Order
    P4->>P3: Read stock for order 42
    P3-->>P4: Policy v1 allows the request. Return 200.
    P0->>P1: Publish v2 without the inventory.read rule for Order
    P2->>P1: Check for an update
    P1-->>P2: Return permissions.yaml v2
    P2->>P3: Update the Secret. Kubernetes refreshes the file.
    Note over P3: Check the file and load the Inventory rules for v2
    P4->>P3: Try again on the same connection
    Note over P3: Order no longer has permission to read stock
    P3-->>P4: Return 403 Forbidden
```

A pod uses the new rules as soon as it loads them. Other pods may still be using the old version. If a file is invalid, keep the last valid rules and log the error. Without a valid file at startup, stop.

### Shared permissions file

The team publishes one file. Each receiver looks up the caller’s DNS name in the verified client certificate and checks the action for this route. A missing rule means access is denied. User requests also need a valid JWT and access to the requested order. A job can call only its own endpoint.

| Receiver | Direct caller | Allowed action | User check |
| --- | --- | --- | --- |
| All three services | Gateway | `catalog.read` | List tools and read API documents only. |
| Order | Gateway | `order.read` | The user may read this order. |
| Inventory | Order | `inventory.read` | The items belong to this order. |
| Inventory | Order job | `inventory.snapshot.read` | No user token. Return the snapshot only. |
| Logistics | Inventory | `shipment.read` | The shipment belongs to this order. |

```yaml
version: v1
roles:
  OrderReader: [order.read]
services:
  order:
    - caller: gateway.business.svc.cluster.local
      action: catalog.read
    - caller: gateway.business.svc.cluster.local
      action: order.read
  inventory:
    - caller: gateway.business.svc.cluster.local
      action: catalog.read
    - caller: order.business.svc.cluster.local
      action: inventory.read
    - caller: order-job.business.svc.cluster.local
      action: inventory.snapshot.read
  logistics:
    - caller: gateway.business.svc.cluster.local
      action: catalog.read
    - caller: inventory.business.svc.cluster.local
      action: shipment.read
```

The roles section controls entry through the Gateway. The services section lists what each direct caller may do. The catalog.read rule only allows the Gateway to read API documents and list tools. The application checks order ownership against its own data. To revoke all access to Inventory, publish a new version with `inventory: []`. Log the version each pod has loaded.

## 9. Who used the Gateway to read order 42?

Start with the Gateway access log. Use its trace ID to find the same request in each service.

```mermaid
sequenceDiagram
    autonumber
    participant P0 as Client
    participant P1 as Gateway
    participant P2 as Order
    participant P3 as Access logs
    participant P4 as OpenTelemetry Collector
    P0->>P1: GET /orders/42
    Note over P1: Verify the user and check order.read
    P1->>P2: Send the user JWT and trace context over mTLS
    Note over P2: Check the caller and the order owner
    P2->>P3: Log user u-17, caller Gateway, order 42 and result
    P2-->>P1: Return the order and the trace ID
    P1->>P3: Log the user, client app, target, decision and result
    P1-->>P0: Return the order with meta.traceId
    P1->>P4: Export the Gateway span
    P2->>P4: Export the Order span
```

A span shows the time spent on one step. Each step shares the trace ID. Access logs also record denied calls. Keep system events such as policy updates in the event log. Keep user IDs out of metrics and traces.

### How Prometheus collects metrics

Each process has its own Prometheus exporter. The Prometheus Operator uses ServiceMonitor resources to configure discovery. Prometheus pulls data directly from each ready pod. Scaling a workload adds targets without changing the application.

```mermaid
flowchart TD
    M["ServiceMonitor per workload"] -->|Select Services by label| S["Internal Services with a metrics port"]
    M --> O["Prometheus Operator"]
    O -->|Configure discovery| P["Prometheus"]
    S -.->|Identify pod endpoints| P
    P -->|GET /metrics over mTLS| A["Gateway replica 1"]
    P -->|GET /metrics over mTLS| B["Gateway replica 2"]
    P -->|GET /metrics over mTLS| C["Orders"]
    P -->|GET /metrics over mTLS| D["Support"]
```

Each monitoring listener verifies the client certificate and checks `metrics.read`. The port is private. Users cannot reach it through a tool or a business route. A request that takes four sends adds one Gateway request and three retries. See [the monitoring guide](Observability.md#request-metrics) for labels and queries.

### Follow one request

Search the Gateway access log by tenant ID and user ID. Then follow the trace ID across services. An access decision of `allow` can still have an outcome of `error` if a service times out. For MCP, check the tool result as well as the HTTP status.

REST clients receive `X-Trace-Id` on every response. The same value is in `meta.traceId` for a JSON success and `traceId` for a problem response. A 204 response has no body. MCP keeps its standard message format.
