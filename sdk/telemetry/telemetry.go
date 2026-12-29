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
	"time"

	"example.com/mcp-gateway/sdk/policy"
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
	traces            *tracesdk.TracerProvider
	registry          *prometheus.Registry
	requests, retries *prometheus.CounterVec
	duration          *prometheus.HistogramVec
	log               *slog.Logger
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
		m.retries = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gateway_retries_total", Help: "Additional downstream sends after the first attempt."}, labels[:3])
		m.registry.MustRegister(m.retries)
	}
	return m, nil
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

// Access is an allowlist. Only store IDs from verified identity and parsed,
// approved resource fields. Never store headers, raw URLs, bodies or arguments.
type Access struct {
	// TargetService is the configured service ID, never a URL or host:port.
	TargetService                                   string
	TenantID, UserID, Username, ClientID, ToolGroup string
	Caller, Target, Protocol, Operation, Permission string
	ResourceType, ResourceID, PolicyVersion         string
	Decision, Outcome, Reason                       string
	HTTPStatus, MCPError, RetryCount                int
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
		m.requests.WithLabelValues(a.Protocol, a.Operation, target, a.Decision, a.Outcome).Inc()
		m.duration.WithLabelValues(a.Protocol, a.Operation, target, a.Decision, a.Outcome).Observe(elapsed.Seconds())
		if m.retries != nil {
			m.retries.WithLabelValues(a.Protocol, a.Operation, target).Add(float64(a.RetryCount))
		}
		sc := span.SpanContext()
		m.log.InfoContext(ctx, "request completed", "log_type", "access", "event", "request_completed", "trace_id", sc.TraceID().String(), "span_id", sc.SpanID().String(),
			"tenant_id", a.TenantID, "user_id", a.UserID, "username", a.Username, "client_id", a.ClientID,
			"caller", a.Caller, "target", a.Target, "protocol", a.Protocol, "tool_group", a.ToolGroup, "operation", a.Operation,
			"resource_type", a.ResourceType, "resource_id", a.ResourceID, "permission", a.Permission,
			"policy_version", a.PolicyVersion, "decision", a.Decision, "outcome", a.Outcome, "reason", a.Reason,
			"retry_count", a.RetryCount, "http_status", a.HTTPStatus, "mcp_error", a.MCPError, "duration_ms", float64(elapsed.Microseconds())/1000)
	}
	return ctx, finish
}

// Inject puts the server's trace context on a new downstream request.
func Inject(ctx context.Context, h http.Header) {
	propagation.TraceContext{}.Inject(ctx, propagation.HeaderCarrier(h))
}
