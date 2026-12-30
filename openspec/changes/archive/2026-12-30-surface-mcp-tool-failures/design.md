# Design

## Context

See [the incident and scope](proposal.md#why). The single-Gateway test used a 500 ms delay at `mcp-notes`, 400 requests per second for 15 seconds and 128 target slots. The 2,160 unsuccessful traces had no downstream operation. The [current resilience spec](../../specs/upstream-resilience/spec.md) promises HTTP 503 at both limits. In practice, `internal/gateway/gateway.go` can reject an HTTP request before reading it, while `internal/gateway/mcp.go` handles a full target inside the tool callback. The latter already returns a tool error. The [resilience delta](specs/upstream-resilience/spec.md) reconciles that difference.

The Gateway already logs the overload reason. Its generic counter includes other MCP methods, and the shed counter combines REST, tool and resource requests. The load generator already checks `isError`. It cannot determine the cause from the generic text. HTTP monitoring alone misses this class of failure, as illustrated in [Google SRE's monitoring guidance](https://sre.google/sre-book/monitoring-distributed-systems/).

## Goals / Non-Goals

**Goals**

- Give existing clients a useful error message and newer clients a stable way to classify it.
- Let operators reconcile one call across the response, trace, access record, counters and load report.

**Non-goals**

- No change to authorization, discovery, protocol negotiation, transport selection, timeouts, circuit thresholds or retry policy.
- No global admission queue, rate limiter, persistent session store, capacity promise or automatic tuning.

## Decisions

### 1. Keep the error at the layer that detects it

Both the [2025 tools specification](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#error-handling) and [2026 revision](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#error-handling) distinguish protocol errors from tool execution errors. The mapping below is a Gateway compatibility policy. MCP defines no standard error code for this target limit.

| Detection point | Client response | Upstream operation |
| --- | --- | --- |
| Global capacity exhausted | HTTP 503 with `Retry-After`, empty body for MCP | None |
| Invalid or hidden tool at the public endpoint | Existing JSON-RPC error | None |
| REST target full | HTTP 503, `OVERLOADED` problem and `Retry-After` | None |
| Approved resource read, target full or circuit open | Safe JSON-RPC internal error | None |
| Approved tool, target full or circuit open | Native tool error, `OVERLOADED` or `CIRCUIT_OPEN` | None |
| Matched upstream tool parameter rejection | Safe native tool error without Gateway code | One |
| Forwarding deadline or other upstream failure | Native tool error, `UPSTREAM_TIMEOUT` or `UPSTREAM_FAILURE` | At most one |
| Upstream returned a valid tool result | Forward the result subject to the key reservation | One |

Switching all target failures to HTTP 503 would discard the expected tool result for existing clients and could invite replays. Global admission cannot safely invent a request ID or a target. Check target capacity before the breaker and report only the first rejection.

### 2. Keep diagnostic data separate from tool output

Use the Go SDK's result metadata support and the [MCP vendor key rules](https://modelcontextprotocol.io/specification/2026-07-28/basic#_meta). `com.example.gateway/` follows the repository's example naming convention. Replace the example prefix consistently with the organization's owned reverse domain when adopting the contract. This key belongs to the project. No MCP-reserved name, tool output schema or retry declaration changes.

Example for a `2025-11-25` client receiving HTTP 200

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "result": {
    "isError": true,
    "content": [{"type": "text", "text": "The service is busy. The tool call was not sent. Do not retry automatically."}],
    "_meta": {"com.example.gateway/errorCode": "OVERLOADED"}
  }
}
```

Let the SDK serialize revision-specific fields, including [the 2026 result type](https://modelcontextprotocol.io/specification/2026-07-28/basic#resulttype). For `CIRCUIT_OPEN`, state temporary unavailability, that the call was unsent and that it must not be retried automatically. For `UPSTREAM_TIMEOUT` and `UPSTREAM_FAILURE`, use “The outcome is unknown. Check the operation status first. Do not retry automatically.” No code grants retry permission. The client guide must tell hosts to stop automatic retry loops for all four codes and never infer replay safety from text or missing metadata. The Gateway cannot enforce the behavior of external agents.

Trust local control flow only. On an upstream result with a conflicting key, copy the result and its metadata map, remove only that top-level member, and keep every other member. Avoid mutating shared state. Blind passthrough would let a service claim that the Gateway never sent an operation. Do not parse error text, arguments or client metadata for attribution.

### 3. Resolve cancellation and completion per call

Use the validated protocol revision and the SDK's request context. The pinned Go SDK v1.9.1 gates `PropagateRequestCancellation` in `mcp/streamable.go` on the new protocol. A client returning early proves only that its own wait ended. Test the Gateway's slots, the operation seen by the upstream and the audit record.

| HTTP revision | Evidence of cancellation | Handling |
| --- | --- | --- |
| [2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports) and [2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) | An explicit cancellation correlated to the active operation | A bare disconnect does not establish cancellation. Do not wire raw HTTP disconnects directly to legacy work. Keep the target deadline and record the actual outcome. |
| [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#cancellation) | Closure of the request's event stream, or request cancellation propagated by the SDK for the current single-response handler | Observe the SDK and originating request contexts for that operation. Stop pending work, release both slots promptly and send no further response. |

Legacy stateless POSTs have independent sessions. A separate cancellation notification cannot reliably address an earlier POST by ID alone. Never match across sessions or callers. Legacy work may occupy a slot until completion or the original deadline. A real upstream timeout still counts. Test an explicit matched cancellation at the handler boundary where the stateless transport cannot deliver it.

Keep the original per-call deadline through session acquisition and the operation. Run a shared handshake under a bounded Gateway-owned context without caller credentials. Give the initiator and every waiter the same choice between its own cancellation, deadline and handshake completion. A departing caller cannot cancel other waiters. Recheck cancellation before sending. Share only stateless sessions, close orphaned stateful sessions and stop outstanding handshakes on shutdown. A typed shared handshake timeout gives every still-waiting caller `upstream_timeout` even if its own timer has time left. Keep the one reconnect for a failed cached session only before an operation leaves the Gateway and within its original budget.

Resolve the first terminal cause once, before deferred cleanup. A late cancel cannot revise a completed reply. A confirmed cancellation of pending work takes precedence over errors caused by aborting that work. Record `allow/error`, reason `canceled`, `mcp_error=0` and no retries. Suppress the generic conversion of canceled handlers to `-32603`. Ignore canceled breaker probes while releasing their permits. Propagate cancellation where supported without assuming the backend can undo a sent operation.

### 4. Separate the external result, audit and circuit decisions

Classify only a resolved, authorized tool callback, including explicitly allowed anonymous calls. Carry the result in request-local telemetry through the existing finalizer. Keep cached handlers and shared sessions free of caller state. Take the cause from typed errors, operation phase and actual HTTP and JSON-RPC outcomes. Exclude raw error details from diagnostics.

| Event | Counter result | External response |
| --- | --- | --- |
| Valid success or upstream `isError` | `success` or `tool_error` | Preserve the result with the key reservation |
| Local resource parameter rejection | `invalid_params` | Existing JSON-RPC `-32602` |
| Matching upstream tool reply with `-32602` | `invalid_params` | Sanitized tool error with no Gateway code |
| Local signing failure | `gateway_error` | Generic safe tool error with no Gateway code |
| Capacity or breaker refusal | `overloaded` or `circuit_open` | Corresponding refusal code |
| Target or shared handshake deadline | `upstream_timeout` | `UPSTREAM_TIMEOUT` if deliverable |
| Other failed forward, including a setup error or another upstream JSON-RPC error | `upstream_failure` | `UPSTREAM_FAILURE` if deliverable |
| Confirmed caller cancellation | `canceled` | No further reply |

Record the actual external HTTP status when written. On confirmed MCP cancellation before headers, record `http_status=0` to indicate no response was committed. Keep any committed status. Only a JSON-RPC error returned to the client supplies a nonzero `mcp_error`. Keep the generic request, duration and access observations once per incoming operation. The client sees fewer causes than the Gateway. In particular, it cannot infer a signing failure or parameter rejection from an uncoded tool result.

Update `classifyMCPOutcome` to wait for the terminal outcome of tools and resource reads. HTTP 200 headers alone cannot close a circuit or reset a failure streak. Failure to complete a stream due to a timeout or connection loss counts as a breaker failure. Treat confirmed caller cancellation as neutral. Keep HTTP 502, 503 and 504 as failures. Other completed HTTP errors, valid JSON-RPC errors and business tool errors do not count as breaker failures. An admission refusal produces no upstream attempt. Complete each granted breaker permit exactly once.

### 5. Measure outcomes across replicas

Initialize `gateway_mcp_tool_calls_total{target,result}` in the Gateway registry alongside target resilience state, using only configured IDs and the nine fixed results above. Materialize all nine zero values before serving. Never reset live counters on route or policy reload. This follows [Prometheus guidance on missing series](https://prometheus.io/docs/practices/instrumentation/#avoid-missing-metrics). An initial scrape is still necessary. Without a sample before a first burst, a later rate cannot reconstruct the missing interval.

Use one deployment's Gateway scrape targets. Apply [rate before aggregation](https://prometheus.io/docs/prometheus/latest/querying/functions/#rate) so resets are handled per series. [Sum before division](https://prometheus.io/docs/practices/rules/#aggregation) to weight pods by traffic. Keep cluster identity in the selector or grouping for a shared Prometheus. Example eligible calls per second for the default namespace

```promql
sum by (namespace, service, target) (
  rate(gateway_mcp_tool_calls_total{
    namespace="business",service="gateway",result!~"invalid_params|canceled"
  }[5m])
)
```

Use the same scope and window for all rates. Let `S` be success, `B` be `tool_error`, `O` be overload and `G` be the sum of `overloaded`, `circuit_open`, `upstream_timeout`, `upstream_failure` and `gateway_error`. The denominator is `D = S + B + G`. Show successful throughput, success `S/D`, all failed tool calls `(B+G)/D`, tool errors `B/D`, Gateway failures `G/D` and overload `O/D`. Overload is already in `G`. Do not infer the cause of `isError` from text. Show invalid parameters, cancellations and global shedding separately. Suppress ratios at zero traffic or insufficient coverage. Never replace an absent failure series with zero.

### 6. Make missing data visible and verify alert delivery

- Keep the generic request panels alongside tool panels in both dashboards. For each configured target, count distinct ready Gateway pods with successful scrapes (`up == 1`) in the same deployment. Use the existing per-target `gateway_upstream_circuit_state` inventory to retain target identities on older builds. Join by deployment and pod identity. Count a pod as covered only when its current scrape exposes all nine distinct results. Use zero for a missing **coverage count** against a known inventory. Two upgraded pods out of three show `2/3`. A full rollback shows `0/3`. No successful scrapes means unknown coverage. Show failed scrapes separately.
- Require complete coverage, healthy scrapes, two or more samples per series in the rate window and positive eligible traffic before presenting healthy ratios. Mark partial data and warm-up explicitly. Enable a separate missing-coverage warning alongside the outcome rules, independent of traffic. Monitor scrape failures or missing targets through scrape health. A disappearing ratio alert during data loss is not evidence of recovery.
- Render opt-in Helm `PrometheusRule` resources for sustained `G/D` and `O/D`. Require thresholds, minimum eligible traffic, a hold duration and a window at least twice the effective scrape interval. A five-minute window works with the chart's 30-second interval. Verify the actual interval if Prometheus is managed separately. Follow [low-traffic alert guidance](https://sre.google/workbook/alerting-on-slos/#low-traffic-services-and-error-budget-alerting). A high `B/D` alone warrants investigation by tool owners and cannot page the Gateway team.
- Check both namespace and label selectors for rules. ServiceMonitor discovery alone says nothing about rules. For Minikube match the installed stack's release labels or configure an explicit [rule selector](https://prometheus-operator.dev/docs/api-reference/api/). Provide Trial rule and namespace selectors as an optional example patch in `docs/Observability.html`. Leave the default Trial manifest unchanged. Verify each rule by name and evaluation health at [`/api/v1/rules`](https://prometheus.io/docs/prometheus/latest/querying/api/). Test alerts over full windows. The local Minikube stack disables Alertmanager, so it can demonstrate rule evaluation only. Route and [group or inhibit notifications](https://prometheus.io/docs/alerting/latest/alertmanager/) by deployment and target in Alertmanager where enabled. Test that path separately.

### 7. Reconcile client and server observations

Carry the issued method and request ID through the mixed workload. Validate the HTTP response, then the matching JSON-RPC envelope and final result. For [server-sent events](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports), ignore notifications and match the response ID. Do not infer success from the last data line. Treat missing, malformed or contradictory replies as failures.

Keep `errorReasons.mcp_tool_error` and `errorRatePct` backward compatible. Add a bounded `mcpToolErrorCodes` breakdown, `unsuccessfulCount = errorCount + shed503Count` and `unsuccessfulRatePct` over total completed attempts. Show successful and total throughput on every stage. Keep missed starts separate. An empty MCP 503 alone cannot prove where shedding occurred. Keep it as an HTTP failure and correlate with the global counter. Never count it as a known target overload.

Use deterministic fixtures for exact counts. For live runs compare aligned counter deltas and traces across all replicas after drain. Take direct before and after readings over the authorized metrics listener for short bursts. A pre-scraped counter retains increments between scrapes, while rate windows can smooth the peak. Exercise sustained alerts separately over full windows.

### 8. Separate local checks from production qualification

During Apply, use deterministic fixtures for exact counts, a single isolated Gateway for the slow demo and small concurrency limits for the multi-target cases. Verify that two slow targets with two slots each leave room for a healthy call at a global limit of five and exhaust a limit of four. Demo delays validate accounting and protection behavior. They cannot establish database capacity.

Before production rollout, qualify the intended limits separately. Keep the defaults of 512 global and 128 per target per Gateway until measurements support an override. Apply all three checks to each candidate.

1. **Protect healthy traffic.** For each set of targets expected to saturate together, require `sum(slow target limits) + reserved slots <= global limit` per Gateway. Include positive headroom for healthy traffic, requests still before target selection and bursts. Two limits of 256 exhaust 512 and fail this check. This is a sizing test, with no new runtime reservation mechanism or startup rejection.
2. **Measure peak demand on the busiest replica.** At 400 calls per second and 0.5 seconds mean occupancy, 200 calls are in flight on average. A 65% share implies 130 on one pod, above 128. This is an example. CPU imbalance alone cannot prove traffic skew. In an isolated production-like environment use three Gateway replicas at two CPU cores and 2 GiB each, then drain to two. Measure per-pod request share, peak concurrency, successful throughput and P99 latency, failures, throttling and memory under steady and burst traffic. Test simultaneous slow targets and healthy probes through the intended ingress with realistic connections. Check ingress headroom and endpoint distribution before attributing saturation to the Gateway.
3. **Protect each downstream.** Test loss of a downstream replica separately. Compare the aggregate limits of all concurrently forwarding Gateways with measured safe downstream concurrency after headroom and other callers. Include [surge and draining work](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#terminating-pods), connection reuse, mutual TLS pool limits and real dependencies. With three replicas and one surge, four active replicas at 128 permit up to 512 calls to a target before accounting for older draining work. Record the observed overlap. If downstream and Gateway bounds conflict, document the capacity gap. Do not infer a safe `workloads.gateway.targets.<id>.resilience.maxConcurrentRequests` value from sleeping demo handlers.

Record thresholds and resource assumptions before the run. Stop on unexpected restarts, readiness loss outside a planned drain or generator saturation. Record missing evidence as unqualified capacity. These are release checks outside Apply and archival.

## Risks / Trade-offs

- **Metadata collision** → Check service contracts and move any conflicting field before rollout. Preserve all other metadata.
- **Legacy disconnects** → Keep the original deadline, document the stateless limitation and observe actual resource release.
- **Partial telemetry** → Keep the existing panels available. Treat missing samples, unavailable rules and an actual recovery as distinct states.
- **Unknown production capacity** → Require recorded results from representative downstream services before approving limits.

## Migration Plan

1. Publish the key reservation and compatibility guide. Update the load generator to accept both formats. Verify the release checks above before production.
2. Roll out the Gateway and dashboards together under the existing dashboard switch. Keep the generic panels and show coverage immediately. Keep the new alert rules off during the first rollout.
3. Confirm every serving replica exports the series and enough samples exist. Compare counters and access records. Verify selectors and thresholds, enable rules in a separate release step and check rule evaluation and notification routing.
4. For planned rollback, disable the rules first and verify removal, then restore the previous Gateway and chart. For emergency image-only rollback keep the coverage warning visible while old pods return. Check generic metrics and scrape health before declaring recovery. Remove incompatible rules deliberately. Clients must tolerate absent codes throughout.
