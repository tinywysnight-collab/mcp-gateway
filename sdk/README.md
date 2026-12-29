# MCP Gateway Go SDK (`example.com/mcp-gateway/sdk`)

Independent Go submodule providing the shared runtime, authorization, metadata, telemetry, and test helpers for services integrating with MCP Gateway.

## Packages

- `service`: Turnkey receiving-service wrapper (mTLS peer checks, per-operation internal JWT scope verification, REST + MCP routing, `/metrics`).
- `host`: Process lifecycle, business/metrics TLS listeners, and graceful shutdown.
- `config`: Service startup settings validation (`Service`, `Server`, `TLS`, `Verification`).
- `catalog`: Unified REST/MCP handler registration (`Bindings`), OpenAPI generation, retry policy metadata (`RetryPolicy`), and strict metadata verification (`Read`, `Check`).
- `mtls`: Mutual TLS identity loader, dual-SAN + `serverAuth`/`clientAuth` validator, and hot-reload watcher.
- `policy`: `permissions.yaml` hot-reloading store and per-request peer caller authorization.
- `jwtkeys`: Internal JWT verification key loader/watcher (local PEM/JWKS file or HTTPS JWKS).
- `tokens`: Internal Gateway user token parsing and scope verification (`VerifyInternal`, `Bearer`).
- `telemetry`: Single-line JSON access/event logging, OTLP trace propagation, and embedded mTLS Prometheus `/metrics`.
- `restresponse`: Standard REST JSON envelope (`data` + `meta.traceId`) and RFC 9457 `application/problem+json` errors.
- `refresh`: Directory watch + 30s fallback reloader.
- `testkit`: Local test helpers for mTLS clients, synthetic OpenID providers, MCP sessions, and Prometheus scrape assertions.

## Local verification

```sh
cd sdk
go test -race -count=1 ./...
```

## Publishing to Artifactory (Azure DevOps)

1. Replace the placeholder module path `example.com/mcp-gateway/sdk` and metadata prefix `com.example/` with your organization's domain.
2. Tag the submodule release (e.g. `sdk/v0.1.0`) and publish from `sdk/` via JFrog CLI (`jf go-publish v0.1.0`).
3. Consumers configure Artifactory as `GOPROXY` and set `GONOSUMDB` (do not set `GOPRIVATE`, which bypasses `GOPROXY`).
