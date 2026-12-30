# Spec Delta

## ADDED Requirements

### Requirement: Measure authorized MCP tool outcomes
The Gateway SHALL increment `gateway_mcp_tool_calls_total{target,result}` once per completed authorized `tools/call` with a resolved target, including target refusals and confirmed cancellations. The target SHALL be the configured service ID. The result SHALL be one of `success`, `tool_error`, `overloaded`, `circuit_open`, `upstream_timeout`, `upstream_failure`, `gateway_error`, `invalid_params` or `canceled`. Existing request, duration, shed, circuit and retry metrics SHALL keep their meaning.

#### Scenario: Correlate a target rejection across signals
- **WHEN** an allowed tool call returns HTTP 200 with a Gateway overload error
- **THEN** exactly one access record has the trace ID, actual HTTP status, decision `allow`, outcome `error`, reason `overloaded`, `mcp_error` zero and `retry_count` zero
- **AND** the span indicates error, the generic request and duration count increase once, and the tool result `overloaded` and target shed counters each increase once
- **AND** no trace sampling decision suppresses the access record or counters

#### Scenario: Distinguish failure sources
- **WHEN** the Gateway observes a successful tool result, an upstream `isError` result, an open circuit, a forwarding or shared handshake timeout, another forwarding failure or a local token issuance failure
- **THEN** it records respectively `success`, `tool_error`, `circuit_open`, `upstream_timeout`, `upstream_failure` or `gateway_error`
- **AND** each failure has an error outcome and the matching bounded reason, with `mcp_error` zero for a returned tool result
- **AND** neither arbitrary metadata nor an error message, input, URL, user, trace ID or resource ID becomes a metric label

#### Scenario: Separate parameter errors from availability failures
- **WHEN** an authorized call fails local resource validation or its forwarded tool request receives a matching upstream JSON-RPC `-32602` error
- **THEN** each call contributes one `invalid_params` result and no Gateway availability failure
- **AND** the access record uses `mcp_error=-32602` for an external JSON-RPC error and zero for a sanitized tool result
- **AND** an ordinary upstream `isError` result stays `tool_error` even if its text mentions invalid input

#### Scenario: Observe a confirmed cancellation
- **WHEN** a version-appropriate cancellation ends an authorized pending call before any terminal result or deadline
- **THEN** the Gateway records one `canceled` result, an allow decision, error outcome, reason `canceled`, zero retries and `mcp_error=0`
- **AND** the access record shows `http_status=0` if no response headers were written and preserves the committed status otherwise
- **AND** no synthetic `-32603`, shed, timeout or circuit failure is attributed to this cancellation
- **AND** a legacy disconnect alone cannot produce a `canceled` result

#### Scenario: Keep unrelated operations out of tool traffic
- **WHEN** the Gateway processes global admission failures, authorization denials, unknown tools, pings, discovery, resource reads or REST traffic
- **THEN** those requests retain ordinary audit and request accounting without increasing any authorized tool outcome count

### Requirement: Expose a baseline for every tool outcome
Before accepting traffic for a configured target, each Gateway replica SHALL expose zero-valued time series for all nine results of that target. Initialization SHALL NOT count as a call or reset any existing series when a target remains configured. A missing baseline SHALL NOT be presented as evidence of zero failures.

#### Scenario: Observe the first overload burst
- **WHEN** a fresh Gateway is scraped before traffic and again after 3,840 successes and 2,160 target refusals within one 30-second scrape interval
- **THEN** all nine results for that target exist at zero on the first scrape and the second exposes both increments
- **AND** the first measurable interval shows a 64% success ratio and a 36% overload ratio even if no further calls arrive

#### Scenario: Preserve counters across configuration updates
- **WHEN** routes or permissions reload after traffic has reached a configured target
- **THEN** each existing counter keeps its value and no new series appears for an unconfigured target
- **AND** a rejected update leaves the active target set and its counters unchanged

### Requirement: Display tool outcomes separately from Gateway failures
Both Helm and Minikube dashboards SHALL show successful calls per second and ratios for success, all unsuccessful tool outcomes, `tool_error`, Gateway availability failures and target overload. All ratios SHALL use eligible tool calls summed across replicas per target. Exclude `invalid_params` and `canceled` and show them separately alongside global shedding. The Gateway failure numerator SHALL include only `overloaded`, `circuit_open`, `upstream_timeout`, `upstream_failure` and `gateway_error`.

#### Scenario: Reconcile HTTP success with tool failure
- **WHEN** a fully covered target has 3,840 successes and 2,160 overload refusals in 6,000 HTTP 200 tool replies over a common interval
- **THEN** the success ratio is 64% and the overall failure, Gateway failure and target overload ratios are each 36%
- **AND** overload is counted once in each relevant numerator without adding any generic request, circuit or shed counter to the denominator

#### Scenario: Separate tool errors and invalid parameters
- **WHEN** 70 calls succeed, 30 return upstream `isError`, five receive confirmed tool parameter errors and two callers cancel
- **THEN** 100 calls are eligible, tool failures account for 30%, Gateway failures account for 0% and no availability or overload alert fires
- **AND** the five invalid calls and two cancellations remain visible outside the ratios

#### Scenario: Weight replicas by traffic
- **WHEN** one replica sees 90 successes and another sees ten failures at the same target over the same interval
- **THEN** the combined failure ratio is 10% even with unequal replica traffic
- **AND** with complete coverage a target with only successes shows zero failures and an idle target shows no ratio

### Requirement: Expose monitoring coverage through rollout and rollback
Both dashboards SHALL keep the generic request panels and show, by target, the fraction of successfully scraped ready Gateway pods exporting all nine result series. They SHALL distinguish incomplete coverage, insufficient samples, failed scrapes and no traffic. When rules are enabled, loss of metric coverage SHALL be observable independently of failure alerts. Missing data SHALL NOT establish recovery.

#### Scenario: Run mixed versions
- **WHEN** only two of three ready, successfully scraped pods export all nine results for a target
- **THEN** coverage reads `2/3`, aggregate ratios are withheld as incomplete and the enabled coverage rule detects the gap
- **AND** one sample on a new pod cannot establish a healthy rate

#### Scenario: Roll back every exporter
- **WHEN** all three pods return to the previous build while still scraped successfully
- **THEN** coverage reads `0/3`, tool ratios are unavailable, generic request metrics stay visible and enabled monitoring reports missing coverage
- **AND** losing every successful scrape instead shows unknown coverage and a scrape health problem

### Requirement: Alert on sustained Gateway failures
Helm SHALL offer opt-in rules for sustained Gateway failure and target overload ratios, with configurable thresholds, traffic floor, hold duration and a rate window of at least two effective scrape intervals. Alerts SHALL identify the deployment, target and runbook. An upstream tool error alone SHALL NOT trigger either alert. Operators SHALL be able to verify rule discovery independently of notification delivery.

#### Scenario: Alert only on sustained impact
- **WHEN** a fully covered target exceeds a configured threshold with sufficient traffic for the configured duration even though HTTP 5xx stays zero
- **THEN** the corresponding enabled alert fires and clears on measured recovery
- **AND** a brief spike, low volume or idle target does not trigger a failure or overload alert

#### Scenario: Verify rule discovery
- **WHEN** monitoring rules are enabled for a deployment
- **THEN** the documented selection check identifies the expected rule names in the evaluating Prometheus instance and flags missing rules as an unsuccessful rollout check
- **AND** rendering fails for a configured 30-second scrape interval and a 45-second rate window
- **AND** disabling the rules emits no rule resource and requires no notification service

### Requirement: Reconcile load test results by protocol
The load test report SHALL show total and successful throughput, counts of successes and unsuccessful attempts, and an unsuccessful percentage covering errors and explicit HTTP shedding. It SHALL retain existing JSON totals and distinguish HTTP, JSON-RPC and tool errors. A bounded breakdown of Gateway tool codes SHALL be a subset of tool errors. Missed starts SHALL remain outside completed attempts.

#### Scenario: Compare old and new Gateway responses
- **WHEN** JSON or server-sent event replies include a valid matching tool result with `isError: true` and a recognized Gateway code
- **THEN** each counts once as `mcp_tool_error` with one matching code detail, even in mixed traffic, and never as an HTTP 503 shed
- **AND** missing, unknown or malformed code values remain generic tool errors without copying the value into output
- **AND** the client never infers a Gateway failure from an uncoded parameter, signing or business error or initiates a retry

#### Scenario: Avoid false success and double counting
- **WHEN** a stage has two successes, one explicit REST overload, one HTTP 200 tool error, one JSON-RPC error and one invalid response
- **THEN** it reports six attempts, two successes and four unsuccessful attempts (66.67%), with one `shed503Count` and three `errorCount`
- **AND** positive HTTP status alone never qualifies a malformed, mismatched or failed reply for successful throughput or success latency

#### Scenario: Reconcile the overload fixture
- **WHEN** 6,000 valid HTTP 200 responses include 2,160 tool errors marked `OVERLOADED`
- **THEN** the report shows 3,840 successes, 2,160 unsuccessful attempts, 2,160 tool errors, 2,160 overload details, zero HTTP 503 sheds and 36% unsuccessful attempts
- **AND** a legacy fixture without error metadata yields identical success and failure totals without inferred overload codes
