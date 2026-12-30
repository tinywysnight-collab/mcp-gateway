// Package telemetry records access and event logs, exports OTLP traces and
// serves Prometheus metrics. Share one Monitor per process.
package telemetry

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/refresh"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	tracesdk "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

type Monitor struct {
	traces              *tracesdk.TracerProvider
	registry            *prometheus.Registry
	requests, retries   *prometheus.CounterVec
	toolCalls           *prometheus.CounterVec
	toolTargets         map[string]map[ToolResult]prometheus.Counter
	duration            *prometheus.HistogramVec
	circuitState        *prometheus.GaugeVec
	circuitRejections   *prometheus.CounterVec
	requestsShed        *prometheus.CounterVec
	retriesSuppressed   *prometheus.CounterVec
	catalogQuarantined  *prometheus.GaugeVec
	mcpUpstreamStateful *prometheus.GaugeVec
	entraKeysAge        prometheus.Gauge
	trustedProxyHops    atomic.Int32
	log                 *slog.Logger
}

// New always creates local spans. Export traces when a collector is configured.
func New(ctx context.Context, service string, out io.Writer) (*Monitor, error) {
	if service == "" {
		return nil, errors.New("service name is required")
	}
	r := resource.NewSchemaless(attribute.String("service.name", service))
	opts := []tracesdk.TracerProviderOption{tracesdk.WithResource(r)}
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") != "" {
		te, err := otlptracehttp.New(ctx)
		if err != nil {
			return nil, err
		}
		opts = append(opts, tracesdk.WithBatcher(te))
	}
	labels := []string{"protocol", "operation", "target", "decision", "outcome"}
	m := &Monitor{
		traces: tracesdk.NewTracerProvider(opts...), log: newLogger(service, out),
		registry: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gateway_requests_total", Help: "Incoming REST requests and MCP operations."}, labels),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "gateway_request_duration_seconds", Help: "Time to finish a request including retries."}, labels),
	}
	m.registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}), m.requests, m.duration)
	if service == "gateway" {
		m.toolCalls = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gateway_mcp_tool_calls_total", Help: "Completed authorized MCP tool calls by configured target and outcome."}, []string{"target", "result"})
		m.toolTargets = make(map[string]map[ToolResult]prometheus.Counter)
		m.registry.MustRegister(m.toolCalls)
		m.retries = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gateway_retries_total", Help: "Additional downstream sends after the first attempt."}, labels[:3])
		m.circuitState = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "gateway_upstream_circuit_state", Help: "Upstream circuit breaker state (0 closed, 1 half_open, 2 open)."}, []string{"target"})
		m.circuitRejections = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gateway_upstream_circuit_rejections_total", Help: "Requests rejected because the target circuit breaker is open."}, []string{"target", "protocol"})
		m.requestsShed = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gateway_requests_shed_total", Help: "Requests rejected immediately because a concurrency limit was reached."}, []string{"scope", "target"})
		m.retriesSuppressed = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gateway_retries_suppressed_total", Help: "Eligible retries skipped because the per-target retry budget was exhausted."}, []string{"target"})
		m.catalogQuarantined = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "gateway_catalog_quarantined_operations", Help: "Number of quarantined operations or resources per target."}, []string{"target"})
		m.mcpUpstreamStateful = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "gateway_mcp_upstream_stateful", Help: "Whether discovery observed a stateful Mcp-Session-Id from the target (1 yes, 0 no)."}, []string{"target"})
		m.entraKeysAge = prometheus.NewGauge(prometheus.GaugeOpts{Name: "gateway_entra_keys_age_seconds", Help: "Age in seconds of the currently active Entra signing key set."})
		m.registry.MustRegister(
			m.retries,
			m.circuitState,
			m.circuitRejections,
			m.requestsShed,
			m.retriesSuppressed,
			m.catalogQuarantined,
			m.mcpUpstreamStateful,
			m.entraKeysAge,
		)
	}
	return m, nil
}

// SetTrustedProxyHops configures how many rightmost X-Forwarded-For entries
// belong to trusted reverse proxies. Zero disables X-Forwarded-For parsing.
func (m *Monitor) SetTrustedProxyHops(hops int) {
	if hops < 0 {
		hops = 0
	}
	m.trustedProxyHops.Store(int32(hops))
}

func (m *Monitor) SetCircuitState(target string, state int) {
	if m != nil && m.circuitState != nil && target != "" {
		m.circuitState.WithLabelValues(target).Set(float64(state))
	}
}

func (m *Monitor) IncCircuitRejection(target, protocol string) {
	if m != nil && m.circuitRejections != nil {
		if target == "" {
			target = "none"
		}
		if protocol == "" {
			protocol = "REST"
		}
		m.circuitRejections.WithLabelValues(target, protocol).Inc()
	}
}

func (m *Monitor) IncRequestShed(scope, target string) {
	if m != nil && m.requestsShed != nil {
		if target == "" {
			target = "none"
		}
		m.requestsShed.WithLabelValues(scope, target).Inc()
	}
}

func (m *Monitor) IncRetrySuppressed(target string) {
	if m != nil && m.retriesSuppressed != nil && target != "" {
		m.retriesSuppressed.WithLabelValues(target).Inc()
	}
}

func (m *Monitor) SetCatalogQuarantined(target string, count int) {
	if m != nil && m.catalogQuarantined != nil && target != "" {
		m.catalogQuarantined.WithLabelValues(target).Set(float64(count))
	}
}

func (m *Monitor) SetMCPUpstreamStateful(target string, stateful bool) {
	if m != nil && m.mcpUpstreamStateful != nil && target != "" {
		if stateful {
			m.mcpUpstreamStateful.WithLabelValues(target).Set(1)
		} else {
			m.mcpUpstreamStateful.WithLabelValues(target).Set(0)
		}
	}
}

func (m *Monitor) SetEntraKeysAge(seconds float64) {
	if m != nil && m.entraKeysAge != nil {
		if seconds < 0 {
			seconds = 0
		}
		m.entraKeysAge.Set(seconds)
	}
}

func (m *Monitor) Shutdown(ctx context.Context) error { return m.traces.Shutdown(ctx) }

// Metrics is for the private mTLS listener only. A handshake is not a grant.
func (m *Monitor) Metrics(p *policy.Store) http.Handler {
	h := promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if _, ok := p.Check(r.TLS, "metrics.read"); !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// Use one JSON handler for both streams so concurrent records share a writer lock.
func newLogger(service string, out io.Writer) *slog.Logger {
	if out == nil {
		out = os.Stdout
	}
	opts := &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
			return slog.Time(slog.TimeKey, a.Value.Time().UTC())
		}
		return a
	}}
	return slog.New(slog.NewJSONHandler(out, opts)).With("service", service)
}

// Events is for lifecycle events only. Use fixed codes and non-secret fields.
func (m *Monitor) Events() *slog.Logger { return m.log.With("log_type", "event") }

// ToolResult is set only by a resolved and authorized tool callback.
type ToolResult string

const (
	ToolSuccess         ToolResult = "success"
	ToolError           ToolResult = "tool_error"
	ToolOverloaded      ToolResult = "overloaded"
	ToolCircuitOpen     ToolResult = "circuit_open"
	ToolTimeout         ToolResult = "upstream_timeout"
	ToolUpstreamFailure ToolResult = "upstream_failure"
	ToolGatewayError    ToolResult = "gateway_error"
	ToolInvalidParams   ToolResult = "invalid_params"
	ToolCanceled        ToolResult = "canceled"
)

// InitToolTarget materializes the baseline during startup. The finalizer
// only looks up these counters, so a request cannot add a label value.
func (m *Monitor) InitToolTarget(target string) {
	if m.toolCalls == nil || m.toolTargets[target] != nil {
		return
	}
	counters := make(map[ToolResult]prometheus.Counter)
	for _, r := range []ToolResult{ToolSuccess, ToolError, ToolOverloaded, ToolCircuitOpen, ToolTimeout, ToolUpstreamFailure, ToolGatewayError, ToolInvalidParams, ToolCanceled} {
		counters[r] = m.toolCalls.WithLabelValues(target, string(r))
	}
	m.toolTargets[target] = counters
}

func (a *Access) SetToolResult(r ToolResult) {
	a.toolResult = r
	a.Outcome, a.Reason = "error", string(r)
	if r == ToolSuccess {
		a.Outcome, a.Reason = "success", ""
	}
}

// Access is an allowlist. Only store IDs from verified identity and parsed,
// approved resource fields. Never store headers, raw URLs, bodies or arguments.
type Access struct {
	toolResult ToolResult
	// TargetService is the configured service ID, never a URL or host:port.
	TargetService                                   string
	TenantID, UserID, Username, ClientID, ToolGroup string
	AuthSource                                      string
	Caller, Target, Protocol, Operation, Permission string
	ResourceType, ResourceID, PolicyVersion         string
	Decision, Outcome, Reason, ClientIP             string
	HTTPStatus, MCPError, RetryCount                int
	UpstreamError, UpstreamConnection               string
	UpstreamStatus                                  int
	RetryReasons                                    []string
	RetrySuppressed                                 string
}

// Begin starts a new root at ingress. Internal services accept trace context
// only when the caller has been authenticated over mTLS.
func (m *Monitor) Begin(ctx context.Context, trustedParent http.Header) (context.Context, func(Access)) {
	opts := []trace.SpanStartOption{trace.WithSpanKind(trace.SpanKindServer)}
	if trustedParent == nil {
		opts = append(opts, trace.WithNewRoot())
	} else {
		ctx = propagation.TraceContext{}.Extract(ctx, propagation.HeaderCarrier(trustedParent))
	}
	ctx, span := m.traces.Tracer("gateway.access").Start(ctx, "request", opts...)
	start := time.Now()
	finish := func(a Access) {
		defer span.End()
		elapsed := time.Since(start)
		if a.Operation == "" {
			a.Operation = "unmatched"
		}
		if a.Decision == "" {
			a.Decision = "deny"
		}
		if a.Outcome == "" {
			a.Outcome = "error"
		}
		a.completeReason()
		target := a.TargetService
		if target == "" {
			target = "none"
		}
		labels := []attribute.KeyValue{
			attribute.String("protocol", a.Protocol), attribute.String("operation", a.Operation),
			attribute.String("target", target), attribute.String("decision", a.Decision),
			attribute.String("outcome", a.Outcome),
		}
		span.SetName(a.Operation)
		span.SetAttributes(labels...)
		if a.Outcome == "error" {
			span.SetStatus(codes.Error, "request failed")
		}
		if a.toolResult != "" && a.Protocol == "MCP" && a.Decision == "allow" {
			if counter := m.toolTargets[target][a.toolResult]; counter != nil {
				counter.Inc()
			}
		}
		m.requests.WithLabelValues(a.Protocol, a.Operation, target, a.Decision, a.Outcome).Inc()
		m.duration.WithLabelValues(a.Protocol, a.Operation, target, a.Decision, a.Outcome).Observe(elapsed.Seconds())
		if m.retries != nil {
			m.retries.WithLabelValues(a.Protocol, a.Operation, target).Add(float64(a.RetryCount))
		}
		sc := span.SpanContext()
		version := a.PolicyVersion
		if version != "" {
			version = refresh.SafeVersion(version)
		}
		log := m.log
		if a.AuthSource != "" {
			log = log.With("auth_source", a.AuthSource)
		}
		if len(a.RetryReasons) > 0 {
			log = log.With("retry_reasons", a.RetryReasons)
		}
		if a.RetrySuppressed != "" {
			log = log.With("retry_suppressed", a.RetrySuppressed)
		}
		if a.UpstreamError != "" {
			log = log.With("upstream_error", a.UpstreamError)
			if a.UpstreamConnection != "" {
				log = log.With("upstream_connection", a.UpstreamConnection)
			}
		}
		if a.UpstreamStatus >= 400 {
			log = log.With("upstream_status", a.UpstreamStatus)
		}
		log.InfoContext(ctx, "request completed", "log_type", "access", "event", "request_completed", "trace_id", sc.TraceID().String(), "span_id", sc.SpanID().String(),
			"tenant_id", a.TenantID, "user_id", a.UserID, "username", a.Username, "client_id", a.ClientID, "client_ip", a.ClientIP,
			"caller", a.Caller, "target_service", a.TargetService, "target", a.Target, "protocol", a.Protocol, "tool_group", a.ToolGroup, "operation", a.Operation,
			"resource_type", a.ResourceType, "resource_id", a.ResourceID, "permission", a.Permission,
			"policy_version", version, "decision", a.Decision, "outcome", a.Outcome, "reason", a.Reason,
			"retry_count", a.RetryCount, "http_status", a.HTTPStatus, "mcp_error", a.MCPError, "duration_ms", float64(elapsed.Microseconds())/1000)
	}
	return ctx, finish
}

// Inject puts the server's trace context on a new downstream request.
func Inject(ctx context.Context, h http.Header) {
	propagation.TraceContext{}.Inject(ctx, propagation.HeaderCarrier(h))
}
