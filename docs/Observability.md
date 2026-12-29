# Who accessed what through the Gateway?

Start with the Gateway access log. Search by tenant ID and user ID, then use the trace ID to follow the call through downstream services. A username can change, so use it only as a display label.

In local mode, record `local` in `tenant_id` and the stable account ID in `user_id`. In Entra mode, use the verified tenant (`tid`) and user object ID (`oid`). Downstream services use `tid` and `sub` from the verified internal token for the same two fields. Record the decision and a short reason for unavailable group data. Never log token contents, group lists or passwords. `tool_group` identifies the selected MCP URL group.

Use `client_id` only for a verified calling application, such as the `azp` claim in a verified Entra v2 access token. Leave it empty if unknown, including local login without a verified application. Ignore client-supplied identity headers.

## Four signals

The Gateway, Orders and Support each serve their own metrics. Set `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` to export traces over the OpenTelemetry Protocol (OTLP). Without an endpoint, the applications still create trace IDs, write logs and serve metrics. See [the local run](Local-Demo.md) and [the deployment guide](../deploy/kubernetes/v1/README.md).

| Signal | What it tells you | Where it goes |
| --- | --- | --- |
| Trace | Which services handled a request and how long each step took | OTLP over HTTPS to OpenTelemetry Collector, then Tempo with Amazon S3 storage |
| Metrics | Request count, duration, denied requests, errors and retries | Prometheus scrapes each replica over mutual TLS (mTLS) at `GET /metrics` |
| Access log | Who requested what, which rule applied and what happened | JSON on stdout with `log_type=access` |
| Event log | When a service started, changed its rules, rotated keys or rejected an update | JSON on stdout with `log_type=event` |

Follow the [trace deployment guide](../deploy/kubernetes/v1/README.md#trace-storage-and-collection) to configure the Collector address and certificate authority (CA) in all three workloads. The Collector accepts traces on port 4318. It batches and retries exports to the Tempo receiver on port 4318. Only Tempo needs access to the private S3 bucket. Grafana queries Tempo on port 3200. Check both a recent trace and an older trace read from storage. The Collector queue is in memory. The example uses a temporary write-ahead log (WAL) in one Tempo pod. Replacing a pod can lose data still in that queue or WAL.

Use a log agent for standard output. Route the two log types to separate destinations. Limit audit access and apply your organization’s retention policy. Keep all access records even if trace sampling changes. Prometheus and Prometheus Operator handle application metrics independently.

## Request metrics

Each process embeds a Prometheus exporter using [the Go client](https://prometheus.io/docs/guides/go-application/). Use one private registry per process with explicit Go runtime and process collectors. Serve that registry with [promhttp](https://pkg.go.dev/github.com/prometheus/client_golang/prometheus/promhttp). The application records the following metrics itself. It needs no Prometheus address, sidecar or OTLP metrics pipeline.

| Family | Type | When to record | Application labels |
| --- | --- | --- | --- |
| `gateway_requests_total` | Counter | Once per incoming REST request or MCP operation, including early denials | `protocol`, `operation`, `target`, `decision`, `outcome` |
| `gateway_request_duration_seconds` | Histogram | Once for the same request, through the final response or denial, including retries | Same as the request counter |
| `gateway_retries_total` | Counter | Gateway only. Add one per extra send. Exclude the first send and canceled waits | `protocol`, `operation`, `target` |

Use the same family names on all receivers. Prometheus identifies the service and replica from the scrape target. Filter by service when measuring ingress so a downstream hop does not inflate client traffic. Keep histogram bucket boundaries consistent across replicas. A classic histogram exports `_bucket`, `_sum` and `_count` series.

- Use `REST` or `MCP`. Use a registered method and path template, a known tool name or a fixed protocol operation. For a denied tool, use its configured name even when the caller receives an unknown-tool error. Use `unmatched` for names outside the route table. Set `target` to a configured service ID or `none` before routing.
- Use `allow` or `deny` for the local decision and `success`, `denied` or `error` for the result. A failed authentication counts as `deny/denied`. A permitted tool that fails over HTTP 200 counts as `allow/error`.
- Keep tokens, names, tenant, user, group and resource values, trace IDs, raw paths, queries and unknown tool names out of labels. See [Prometheus naming guidance](https://prometheus.io/docs/practices/naming/).
- Each receiver counts the requests it receives. Four GET sends for one client request add one Gateway request, three Gateway retries and four downstream requests if all four arrive. Scrapes do not contribute to these measurements.

For example, query the request rate and the 95th percentile of request time in seconds for the Gateway. The queries assume the Service is named `gateway` in `business`. The histogram query combines buckets across replicas before estimating the percentile.

```promql
sum by (protocol, operation, decision, outcome) (
  rate(gateway_requests_total{namespace="business", service="gateway"}[5m])
)
```

```promql
histogram_quantile(0.95, sum by (le, protocol, operation) (
  rate(gateway_request_duration_seconds_bucket{namespace="business", service="gateway"}[5m])
))
```

## Protect the metrics endpoint

Use a separate internal listener for `GET /metrics` only. Serve native Prometheus data. Keep it off application ports, external ingress, business OpenAPI documents, MCP catalogs and `routes.yaml`. Never wrap it in a REST response. Check the verified monitoring certificate and the current `metrics.read` grant on each scrape. This operation requires no user login. A user token or `catalog.read` cannot grant access. A monitoring client cannot use its grant to run business operations.

Add this rule to each receiver's existing list in `permissions.yaml`, under `services.gateway`, `services.order` and `services.support`. Create the Gateway list if absent. Keep existing caller rules and user roles. The example caller is a name on the dedicated Prometheus client certificate. The demo setup adds this grant to the generated copies automatically.

```yaml
- caller: prometheus.observability.svc.cluster.local
  action: metrics.read
```

For local testing, use a copy of the demo policy with these additions. Bind the three metrics listeners to `127.0.0.1` on separate ports. Suggested ports are 9090 for Gateway, 9091 for Orders and 9092 for Support. Use a local CA and test certificate. Verify each server name even on loopback. The original demo files alone grant no scrape access.

## Kubernetes discovery

The cluster runs [Prometheus Operator](https://prometheus-operator.dev/docs/developer/getting-started/). Use a separate ServiceMonitor for each workload. The operator configures discovery. Prometheus sends the requests directly to the endpoints. No application needs to read the Kubernetes API.

1. The Prometheus resource must select the ServiceMonitor's namespace through `serviceMonitorNamespaceSelector` and labels through `serviceMonitorSelector`. In this example both monitoring resources are in `observability` and the monitor has `team: gateway`.
2. The ServiceMonitor selects Services in `business` by **Service labels**. Its endpoint names the **Service port** `metrics`. The Service selects pods and sends that port to their named `metrics` container port, 9090 here.
3. Allow discovery of Services, pods and endpoints in the target namespace. Keep the CA, client certificate and key Secrets in the monitor's namespace. Allow the operator to read them. Use each Service's verified DNS name in `tlsConfig.serverName` even when Prometheus connects to a pod address.
4. Limit the metrics port to the Prometheus pods with a Kubernetes NetworkPolicy. Preserve normal application traffic. Keep the port off public Services and Ingress. A ServiceMonitor configures scraping and grants no network or application access.

This example shows the internal Gateway Service and its monitor. Preserve existing business ports and selectors when adapting it. The pod declares `https` on 8443 and `metrics` on 9090. Repeat for `order` and `support`, changing the names, selectors and server name together. Adjust the monitoring labels, Secrets and interval to the cluster.

```yaml
apiVersion: v1
kind: Service
metadata:
  name: gateway
  namespace: business
  labels:
    app.kubernetes.io/name: gateway
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: gateway
  ports:
    - {name: https, port: 8443, targetPort: https}
    - {name: metrics, port: 9090, targetPort: metrics}
---
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: gateway
  namespace: observability
  labels:
    team: gateway
spec:
  namespaceSelector:
    matchNames: [business]
  selector:
    matchLabels:
      app.kubernetes.io/name: gateway
  endpoints:
    - port: metrics
      scheme: https
      path: /metrics
      interval: 30s
      scrapeTimeout: 10s
      relabelings:
        - sourceLabels: [__meta_kubernetes_pod_ready]
          regex: "true"
          action: keep
      tlsConfig:
        serverName: gateway.business.svc.cluster.local
        ca:
          secret: {name: enterprise-ca, key: ca.crt}
        cert:
          secret: {name: prometheus-scrape-cert, key: tls.crt}
        keySecret: {name: prometheus-scrape-key, key: tls.key}
```

Use the [ServiceMonitor API reference](https://prometheus-operator.dev/docs/api-reference/api/) to check the installed version. If no targets appear, check both namespace and label selections, the Service port name and the ready endpoints. If `up=0`, check network policy, server name, trust chain, client certificate and current scrape grant. Keep server verification enabled.

## Structured logs

Write one JSON object per line to stdout. The examples below use extra line breaks for reading. All records have a UTC timestamp in `time`, a `level`, a `service`, a `log_type`, an `event` name and a short `msg`. Search by event name and other fields. A field name appears only once. Use numbers for status, duration and retries.

| log_type | event | Fields to check |
| --- | --- | --- |
| access | request_completed | User, caller, target, operation, resource, decision, outcome, trace_id, retry_count |
| event | policy_loaded | component, policy_version |
| event | reload_completed or reload_rejected | component and loaded version on success, or a safe reason for rejection |
| event | catalog_loaded | `target` identifies a newly available or recovered catalog |
| event | catalog_unavailable | `service` identifies the writer, `target` names the upstream and `reason` gives a short code such as `dns` or `http_503` |
| event | watch_unavailable or watch_failed | component |

One request produces one Gateway access record. `retry_count` counts additional requests actually sent, from 0 to 3. A later success keeps the original trace ID.

## Example event record

```json
{"time":"2026-12-28T03:41:59Z","level":"INFO","service":"gateway","log_type":"event","event":"policy_loaded","msg":"policy loaded","component":"policy","policy_version":"v1"}
```

## Example access record

```json
{
  "time": "2026-12-28T03:42:00Z",
  "level": "INFO",
  "log_type": "access",
  "event": "request_completed",
  "msg": "request completed",
  "service": "gateway",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "span_id": "00f067aa0ba902b7",
  "tenant_id": "tenant-A",
  "user_id": "u-17",
  "username": "alex",
  "client_id": "portal",
  "caller": "portal",
  "target": "order.business.svc.cluster.local:8443",
  "protocol": "MCP",
  "tool_group": "orders",
  "operation": "get_order",
  "resource_type": "order",
  "resource_id": "42",
  "permission": "order.read",
  "policy_version": "v1",
  "decision": "allow",
  "outcome": "success",
  "http_status": 200,
  "mcp_error": 0,
  "reason": "",
  "retry_count": 0,
  "duration_ms": 18.4
}
```

The Order service keeps the same trace ID and user ID. Its caller is now the Gateway. Inventory logs Order as the caller. For scheduled jobs, leave user fields empty and record the verified job identity. For invalid tokens, leave unverified identity fields empty. Record the reason with a short code.

## Find a user's requests

Run these commands in the temporary directory from [the local demo](Local-Demo.md) or use an exported `access.jsonl` with the same fields. The first search finds Alex's local requests. The next search selects a successful order read, then follows the trace. Change `200` to `403` for the denied read.

```sh
jq -c 'select(.log_type=="access" and .service=="gateway" and .tenant_id=="local" and .user_id=="u-17") | {time,operation,resource_type,resource_id,decision,outcome,trace_id}' access.jsonl
TRACE_ID=$(jq -sr 'map(select(.service=="gateway" and .user_id=="u-17" and .operation=="GET /orders/{orderID}" and .http_status==200)) | last.trace_id // empty' access.jsonl)
[ -n "$TRACE_ID" ] && jq -c --arg id "$TRACE_ID" 'select(.trace_id==$id) | {service,caller,target,operation,decision,outcome,duration_ms}' access.jsonl
```

## Integrate the request handler

Use one monitor per process. Call `slog.SetDefault(monitor.Events())` before starting file watchers. On shutdown, call `monitor.Shutdown` with a fresh timeout context to flush pending exports. The following fragment shows the order of calls after the monitor and Gateway are ready.

```go
ctx, finish := monitor.Begin(r.Context(), nil)
var access telemetry.Access
defer func() { finish(access) }()
// Authenticate inside this scope. Record a denial before any early return.
// Fill user fields from verified claims only. Use an approved resource ID.
route, ok := gateway.HTTP(r, verifiedRoles, &access)
if !ok {
    access.HTTPStatus = 403
    return restresponse.Fail(ctx, w, 403, "ACCESS_DENIED", "Access denied.")
}
next := downstreamRequest.WithContext(ctx)
telemetry.Inject(ctx, next.Header)
// The client is pinned to route.Target over mTLS. Use one request deadline.
policy := directory.RetryFor(route.Service, route)
res, attempts, err := retry.Do(client, next, policy)
access.RetryCount = attempts
// Record the final status and outcome. Close the response body after use.
// For MCP, call gateway.Tool(group, name, verifiedRoles, &access) and send the tool request once.
```

At a trusted internal hop use `monitor.Begin(r.Context(), r.Header)` after verifying mTLS. Pass the returned context to all calls. Record one access entry for each MCP operation, even if more than one shares a transport connection. Use the tool name for a tool call. Log a tool failure as `outcome=error` even when HTTP returns 200. Use `mcp_error` for the JSON-RPC error number. Zero means there is no JSON-RPC error. The authorization decision is separate from the result. An allowed request can still time out.

Keep usernames, user IDs, resource IDs, request bodies, credentials and query strings out of metric labels and spans. Only log approved non-sensitive resource references. Never log raw tokens, tool arguments, private keys or request headers.

## Verification

Run both commands from the repository root.

```sh
(cd sdk && go test -race -count=1 ./telemetry ./mtls)
go test -race -count=1 ./internal/gateway ./demos/integration
```

The tests cover trace delivery, redaction, per-request checks, real scrapes and retry counts. Use [the trial overlay](../deploy/kubernetes/v1/trial/) to test replica discovery and network isolation.

- **E17, local** — Scrape before and after a success, denial, tool failure and retried GET in both modes. Compare counter and histogram deltas per process. Verify repeated scrapes add no request, no private marker appears and a revoked caller loses access on the same connection. Check that traces still reach a test OTLP receiver and that it receives no metric pushes.
- **E18, cluster** — Compare healthy targets with ready pods before and after scaling. Check `up{namespace="business",service="gateway"}` per instance. A mismatched selector removes targets. A bad server name or revoked rule causes a failed scrape. Verify that a non-monitoring pod cannot reach the metrics port, restore the valid settings and check recovery. Run these checks in an isolated trial.

[OTLP configuration](https://opentelemetry.io/docs/specs/otel/protocol/exporter/) · [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
