package telemetry

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"go.opentelemetry.io/otel/trace"
)

func EventLogger(service string, out io.Writer) *slog.Logger {
	return newLogger(service, out).With("log_type", "event")
}

type statusWriter struct {
	http.ResponseWriter
	status      int
	writeFailed bool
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
	n, err := w.ResponseWriter.Write(p)
	if err != nil || n != len(p) {
		w.writeFailed = true
	}
	return n, err
}
func (w *statusWriter) Flush() {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if err := http.NewResponseController(w.ResponseWriter).Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		w.writeFailed = true
	}
}

type requestKey struct{}

func Current(ctx context.Context) *Access {
	a, _ := ctx.Value(requestKey{}).(*Access)
	return a
}

func parseIPCandidate(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String(), true
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap().String(), true
		}
	}
	return "", false
}

func resolveClientIP(r *http.Request, trustedHops int) string {
	if trustedHops > 0 {
		var entries []string
		for _, val := range r.Header.Values("X-Forwarded-For") {
			for _, part := range strings.Split(val, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					entries = append(entries, trimmed)
				}
			}
		}
		if len(entries) >= trustedHops {
			if ip, ok := parseIPCandidate(entries[len(entries)-trustedHops]); ok {
				return ip
			}
		}
	}
	if ip, ok := parseIPCandidate(r.RemoteAddr); ok {
		return ip
	}
	return ""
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
		a := Access{
			Protocol: "REST",
			ClientIP: resolveClientIP(r, int(m.trustedProxyHops.Load())),
		}
		if r.URL.Path == "/mcp" || strings.HasPrefix(r.URL.Path, "/mcp/") {
			a.Protocol = "MCP"
		}
		sw := &statusWriter{ResponseWriter: w}
		w.Header().Set("X-Trace-Id", trace.SpanContextFromContext(ctx).TraceID().String())
		defer func() {
			p := recover()
			switch {
			case p == http.ErrAbortHandler:
				a.Outcome = "error"
				if a.Reason == "" {
					a.Reason = "aborted"
				}
			case p != nil:
				a.Outcome, a.Reason = "error", "handler_panic"
			case sw.writeFailed && (a.Outcome == "" || a.Outcome == "success"):
				a.Outcome, a.Reason = "error", "client_write_error"
				if r.Context().Err() != nil {
					a.Reason = "canceled"
				}
			}
			a.HTTPStatus = sw.status
			if sw.status == 0 && p == nil && a.Reason != "canceled" {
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
			if p != nil {
				panic(p)
			}
		}()
		next(sw, r.WithContext(context.WithValue(ctx, requestKey{}, &a)), &a)
	})
}
