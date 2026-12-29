package telemetry

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"go.opentelemetry.io/otel/trace"
)

func EventLogger(service string, out io.Writer) *slog.Logger {
	return newLogger(service, out).With("log_type", "event")
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
		w.ResponseWriter.WriteHeader(code)
	}
}
func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}
func (w *statusWriter) Flush() {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

type requestKey struct{}

func Current(ctx context.Context) *Access {
	a, _ := ctx.Value(requestKey{}).(*Access)
	return a
}

// HTTP starts the trace before authentication. Pass internal=true only behind
// the service mTLS listener. The separate monitoring listener never uses HTTP.
func (m *Monitor) HTTP(internal bool, next func(http.ResponseWriter, *http.Request, *Access)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var parent http.Header
		if internal && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
			parent = r.Header
		}
		ctx, finish := m.Begin(r.Context(), parent)
		a := Access{Protocol: "REST"}
		if r.URL.Path == "/mcp" || strings.HasPrefix(r.URL.Path, "/mcp/") {
			a.Protocol = "MCP"
		}
		sw := &statusWriter{ResponseWriter: w}
		w.Header().Set("X-Trace-Id", trace.SpanContextFromContext(ctx).TraceID().String())
		defer func() {
			a.HTTPStatus = sw.status
			if a.HTTPStatus == 0 {
				a.HTTPStatus = 200
			}
			if a.Decision == "" {
				a.Decision = "deny"
			}
			if a.Outcome == "" {
				switch {
				case a.Decision == "deny":
					a.Outcome = "denied"
				case a.HTTPStatus >= 400 || a.MCPError != 0:
					a.Outcome = "error"
				default:
					a.Outcome = "success"
				}
			}
			finish(a)
		}()
		next(sw, r.WithContext(context.WithValue(ctx, requestKey{}, &a)), &a)
	})
}
