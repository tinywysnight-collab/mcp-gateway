# Gateway verification record

Run dates 2026-12-28 to 2026-12-29. The repeatable checks below use synthetic accounts, records and short-lived keys. No production endpoints or credentials are stored in this repository. See [the acceptance table](../SPEC.md) and [the split-ingress and Entra OAuth guide](Minikube-OAuth.md).

## Repeatable tests

From the repository root, run the independent registration checks and the full suite.

```sh
(cd sdk && go test -count=1 ./catalog -run 'TestPermissionMetadata|TestReject|TestCatalogReadCannotRunTool')
go test -count=1 ./internal/gateway ./demos/orders ./demos/support -run TestPermissionMetadata
(cd sdk && go vet ./... && go test -race -count=1 ./...)
go test -race -count=1 ./...
go vet ./...
openspec validate --all --strict --no-interactive
```

- `TestThreeProcesses` starts three processes in separate directories for each mode. It compares both pages of Sam's support list with the original Support tool definitions. It uses the production handlers, real TLS connections, the Go Model Context Protocol (MCP) client and a local OpenID issuer for the Entra profile. The two Gateway test processes use the same executable. Only the test executable can direct identity requests to loopback.
- The [local walkthrough](Local-Demo.md) was also run with the standalone binaries. It produced three different process IDs, three certificate identities and six loopback listeners. Login, REST reads, both tool groups, both log queries and three authenticated scrapes worked. No tokens, passwords or private keys appeared in the logs.
- `TestForwarding` uses a controlled Orders receiver to induce repeated 503 responses. In both modes one Gateway request produced one duration measurement and three additional sends. The receiver counted four requests. A tool call produced one send. A missing REST retry policy disabled retries for that operation and left MCP available.
- File and HTTPS verification keys were tested with `TestMountedFileRotation`, `TestHTTPSCache` and `TestHTTPSKeyRefresh`. The Entra tests separately cover its fixed v2.0 issuer, key discovery, key rotation, signature, required claims, expiry and 30-second clock tolerance for future timestamps.
- `TestPermissionMetadataOAuth` and `oauth_test.go` / `oauth_broker_test.go` verify the stateless Entra OAuth 2.1 broker against `review/oauth.openapi.yaml`, covering protected-resource and authorization-server discovery, preauthorized clients (`vscode-copilot`), dynamic registration with explicit consent and cancel redirects, PKCE S256, single-group broker token binding, two-key `state-key` rotation, opt-in browser CORS and upstream 502 error handling.
- `TestLoginPrefixedTicketID`, `TestLoginPrefixedOrderID` and `checkAutoRecords` verify `/mcp/all`, `loginPrefixedID`, `includeLogin` and deterministic `autoDemoRecords` across restarts, login-name changes and cross-user denials. `deploy/helm/check-ingress.sh` verifies unified Helm chart rendering and split-ingress (`mcp-api` / `mcp-auth`) rules across local, Minikube and EKS profiles.

## Controlled identity tests

| ID | Observed result |
| --- | --- |
| E12 | Invalid or missing mode choices stopped startup. Each mode rejected the other mode's token. Entra had no local user files or login route. |
| E13 | Two verified groups yielded the two local reader roles. REST and MCP reads kept the tenant and object ID through the internal token. |
| E14 | Invalid credentials and unresolved keys returned 401. Insufficient delegated scope returned 403. A new trusted signing key worked after refresh. |
| E15 | Empty, absent, invalid, over-limit and unmapped groups yielded no tools or business access. No directory lookup occurred. |
| E16 | A missing tenant rejected the update. An empty tenant map removed access from an old token and an open session. A membership change was visible in a newly issued token. |
| E17 | Real scrapes in both modes counted three client tool calls and two Orders calls for success, denial and tool failure. Support stayed unchanged. Revocation returned 403 on reused connections. The retry fixture checked the four-send case. |

The Entra checks above used tokens signed by a local test issuer.

## Restricted cluster

A disposable, single-node K3s cluster ran Kubernetes v1.37.4, Prometheus Operator v0.96.0, Prometheus v3.17.0 and OpenTelemetry Collector v0.167.0. [The trial overlay](../deploy/kubernetes/v1/README.md) used local authentication, private TLS certificates, a five-second scrape interval and an HTTPS trace receiver. Logs were checked directly at the pods. The trial did not exercise an external log store or a managed Kubernetes control plane.

### E18 · Discovery and isolation

| Change in the isolated trial | Observed result |
| --- | --- |
| Apply the three ServiceMonitors | One healthy target each for Gateway, Orders and Support. |
| Scale Gateway from one to two | Four distinct healthy targets for four ready pods. No change to target lists or application settings. |
| Select an absent Orders Service and set the wrong Support TLS name | No Orders target. The Support target was down with a certificate name error. Both Gateway targets stayed up. |
| Restore the selectors and TLS name | All four targets returned to healthy. |
| Revoke only the Gateway scrape grant | Both Gateway targets returned HTTP 403. Orders and Support stayed healthy. Both Gateways still served both business services. |
| Restore the grant | Four healthy targets after all pods loaded the new version. |
| Connect from a normal client pod | Gateway port 8443 was reachable. All three Services blocked connections to 9090. |

Across three consecutive rolling updates, all six new Gateway pods logged a temporary network error or timeout on their first discovery pass. Each rechecked missing metadata after a one-second delay. Each reported both catalogs available before starting its listeners. All four monitoring targets became healthy after each rollout. `TestStartupDiscovery` checks this separately from scheduled refreshes and forbidden requests.

The cluster API accepted both authentication overlays and the trial overlay. It also accepted 18 ExternalSecret definitions in a strict server dry run. The references matched all application and monitoring files for Entra (14), local (17) and the local trial (18). The trial mounted temporary Secrets directly. It did not test a live AWS Secrets Manager sync. The check matched Service selectors, pod ports, certificate references, TLS names, monitoring grants and the readiness filter. Application pods had read-only directory mounts and no Kubernetes service account token.

During a three-file rotation, every pod first loaded a bundle containing both test CAs. Support rejected a mismatched certificate and key. A new connection still saw the original certificate. After the matching key arrived, a new connection saw the replacement certificate. Both Gateways could read tickets throughout. Support did not restart.

### Local authentication in the cluster

The cluster ran two Gateway replicas and one replica of each demo. The client addressed each Gateway pod separately. For port forwarding the HTTP host stayed on loopback so the MCP client's local host checks remained active. The two services used their Kubernetes DNS names.

| ID | Observed result |
| --- | --- |
| E01 | Both Gateways started without Entra settings. Both accounts authenticated locally. |
| E02 | Unknown names, incorrect passwords and a disabled account all produced the same 401 code and detail. Rejections included a trace ID. No password or bearer token was present in pod logs. |
| E03 | Each Gateway rejected an expired local token and a valid internal token. Orders rejected missing, expired and client tokens from an authenticated service peer before dispatch. |
| E04 | All four lists, including the empty list and the second page of the support group, matched the user and group table on each replica. |
| E05 | The two forbidden direct calls returned unknown-tool errors. The Orders business request count did not increase. |
| E06 | The order owner could read 42 and received a denial for 77 through REST and MCP. Both users could list and read only their own tickets. |
| E07 | Removing a group entry and a user role affected old sessions on both replicas. Revoking the caller grant blocked Orders without affecting Support. Disabling an account stopped its existing session and new logins. |
| E08 | All four pods recorded a rejection for malformed permissions. The previous rules stayed active. Rolling back to a valid version retained both revocations. The test changes were then explicitly cleared. |
| E09 | A temporary Orders test image returned 503 after authorizing an owned read. Each replica made four GET attempts under one trace and recorded one request and three retries. Prometheus returned 3 for each replica's retry counter. Each equivalent failed MCP tool ran once with zero retries. The fault was confined to the disposable test image. |
| E10 | The documented log searches found both an allowed read and an ownership denial. Each had one Gateway record, one Orders record and two corresponding spans in the real collector. For a shared order tool through support, the permitted call had two spans and the hidden call had one Gateway span and no Orders record. |
| E11 | Scaling Orders to zero removed the order tools on both Gateways after discovery. Both still served Support over REST and MCP. After Orders returned, both rediscovered it and served owned REST and shared MCP reads. |

## Pre-release acceptance

Repeatable tests in Git intentionally exclude real Microsoft Entra tenant IDs, client secrets and user tokens.

Before production rollout, sign in against the target organization's Microsoft Entra test tenant (see [Minikube split-ingress and Entra login](Minikube-OAuth.md)) and repeat the applicable E12–E16 checks on each Gateway replica. Verify the application registration, v2.0 access token configuration, signing key discovery, delegated scope and mapping of actual group claims to local roles. Check both allowed and denied requests over REST and MCP.

Record the date, build, results and any gaps separately from the local issuer tests in your deployment change ticket. Omit passwords, tokens, signing keys and sensitive user or group identifiers.
