package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"example.com/mcp-gateway/internal/resilience"
	"example.com/mcp-gateway/internal/testkit"
)

func accessForTrace(t *testing.T, f *fixture, h http.Header) map[string]any {
	t.Helper()
	id := h.Get("X-Trace-Id")
	if id == "" {
		t.Fatal("missing response trace ID")
	}
	var found map[string]any
	for _, entry := range parseAccessLogs(t, f.out.Text()) {
		if entry["trace_id"] == id {
			if found != nil {
				t.Fatal("duplicate access record")
			}
			found = entry
		}
	}
	if found == nil {
		t.Fatal("access record missing for response trace")
	}
	return found
}

func TestAccessPooledDisconnect(t *testing.T) {
	for _, stop := range []string{"policy_disabled", "request_started"} {
		t.Run(stop, func(t *testing.T) {
			checkAccessPooledDisconnect(t, stop)
		})
	}
}

func checkAccessPooledDisconnect(t *testing.T, stop string) {
	t.Helper()
	f := setup(t, "local")
	if stop == "policy_disabled" {
		f.upstream.document.Store(strings.ReplaceAll(openapi, "\"allowed\":true,\"maxRetries\":3", "\"allowed\":false,\"maxRetries\":0"))
		f.refresh(t)
	}
	token := f.token(t)
	var hits atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer api.Close()

	// Shut down the idle upstream exactly when the Gateway selects the pooled
	// connection. No sleeps, background polling or deployment assumptions.
	client := f.g.forwardClient("order", f.g.routes.Services()["order"])
	base := api.Client().Transport
	client.Transport = testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			if info.Reused {
				if err := api.Config.Shutdown(r.Context()); err != nil {
					t.Error(err)
				}
			}
		}}
		req := r.Clone(httptrace.WithClientTrace(r.Context(), trace))
		req.URL.Host = api.Listener.Addr().String()
		return base.RoundTrip(req)
	})
	path := f.url + "/orders/42?secret=private-marker"
	h, _ := testkit.Request(t, f.c, "GET", path, token, nil, 204)
	if log := accessForTrace(t, f, h); log["reason"] != "" || log["upstream_error"] != nil || log["upstream_connection"] != nil {
		t.Fatal("healthy request contains failure diagnostics")
	}
	h, body := testkit.Request(t, f.c, "GET", path, token, nil, 502)
	log := accessForTrace(t, f, h)
	if hits.Load() != 1 || log["http_status"] != float64(502) || log["retry_count"] != float64(0) ||
		log["decision"] != "allow" || log["outcome"] != "error" || log["reason"] != "upstream_disconnect" ||
		log["upstream_connection"] != "reused" || log["upstream_error"] == nil || log["retry_suppressed"] != stop {
		t.Fatalf("unexpected disconnect record: %+v", log)
	}
	if !strings.Contains(string(body), "BAD_GATEWAY") || strings.Contains(string(body), "upstream_disconnect") ||
		strings.Contains(f.out.Text(), "private-marker") || strings.Contains(f.out.Text(), token) {
		t.Fatal("unsafe or changed wire response or access log")
	}
}

func TestRESTFailureReasons(t *testing.T) {
	f := setup(t, "local")
	f.upstream.document.Store(strings.ReplaceAll(openapi, "\"allowed\":true,\"maxRetries\":3", "\"allowed\":false,\"maxRetries\":0"))
	f.refresh(t)
	token := f.token(t)
	client := f.g.forwardClient("order", f.g.routes.Services()["order"])
	for _, tc := range []struct {
		err            error
		status         int
		reason, detail string
	}{
		{io.EOF, 502, "upstream_disconnect", "eof"},
		{&net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)}, 502, "upstream_disconnect", "connection_reset"},
		{syscall.EPIPE, 502, "upstream_disconnect", "broken_pipe"},
		{syscall.ECONNREFUSED, 502, "upstream_transport_error", "connection_refused"},
		{&net.DNSError{Err: "private-marker"}, 502, "upstream_transport_error", "dns"},
		{&tls.CertificateVerificationError{Err: errors.New("private-marker")}, 502, "upstream_transport_error", "tls"},
		{context.DeadlineExceeded, 504, "upstream_timeout", "timeout"},
		{errors.New("private-marker"), 502, "upstream_transport_error", "other"},
	} {
		// A burst of simulated failures must exercise logging, not circuit rejection.
		f.g.initTargetResilience("order")
		client.Transport = testkit.RoundTrip(func(*http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("private-marker: %w", tc.err)
		})
		h, _ := testkit.Request(t, f.c, "GET", f.url+"/orders/42", token, nil, tc.status)
		log := accessForTrace(t, f, h)
		if log["reason"] != tc.reason || log["upstream_error"] != tc.detail || log["upstream_connection"] != nil || log["retry_count"] != float64(0) {
			t.Fatalf("want %s/%s, got %+v", tc.reason, tc.detail, log)
		}
	}
	if strings.Contains(f.out.Text(), "private-marker") {
		t.Fatal("raw transport error in logs")
	}
}

func TestAccessUpstreamHTTPError(t *testing.T) {
	f := setup(t, "local")
	f.g.budgets["order"] = resilience.NewRetryBudget(resilience.RetryBudgetConfig{MinRetries: 1})
	f.upstream.status.Store(http.StatusBadGateway)
	h, _ := testkit.Request(t, f.c, "GET", f.url+"/orders/42", f.token(t), nil, 502)
	log := accessForTrace(t, f, h)
	reasons, _ := log["retry_reasons"].([]any)
	if log["retry_suppressed"] != "budget_exhausted" || len(reasons) != 1 || reasons[0] != "http_502" ||
		log["reason"] != "upstream_http_error" || log["upstream_status"] != float64(502) || log["upstream_error"] != nil ||
		log["retry_count"] != float64(f.upstream.rest.Load()-1) || f.upstream.rest.Load() < 2 {
		t.Fatalf("upstream response confused with a lost connection: %+v", log)
	}
}

func TestAccessMCPDisconnect(t *testing.T) {
	f := setup(t, "local")
	token := f.token(t)
	client := f.g.client("order", f.g.routes.Services()["order"])
	base := client.Transport
	var calls atomic.Int32
	client.Transport = testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") == "" {
			return base.RoundTrip(r)
		}
		r.Body.Close()
		switch calls.Add(1) {
		case 1:
			return nil, fmt.Errorf("private-marker: %w", syscall.ECONNRESET)
		case 2:
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Request: r, Body: &faultBody{payload: []byte("private-marker"), fail: io.ErrUnexpectedEOF}}, nil
		default:
			return &http.Response{StatusCode: 503, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("private-marker")), Request: r}, nil
		}
	})
	for i, want := range []any{"connection_reset", "unexpected_eof", nil} {
		res, err := f.c.Do(toolPost(t.Context(), f.url, token, "2026-07-28", "42"))
		testkit.Check(t, err)
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		testkit.Check(t, err)
		log := accessForTrace(t, f, res.Header)
		if res.StatusCode != 200 || !strings.Contains(string(body), "UPSTREAM_FAILURE") || log["reason"] != "upstream_failure" || log["upstream_error"] != want || calls.Load() != int32(i+1) ||
			(want == nil && log["upstream_status"] != float64(503)) || log["retry_count"] != float64(0) {
			t.Fatalf("MCP attempt %d result or access record mismatch: %+v", i, log)
		}
		if strings.Contains(string(body), "private-marker") || strings.Contains(f.out.Text(), "private-marker") {
			t.Fatal("raw MCP transport details exposed")
		}
	}
}

func TestAccessCredentialRejections(t *testing.T) {
	f := setup(t, "local")
	for token, reason := range map[string]string{"": "missing_token", "private-invalid-marker": "invalid_token"} {
		h, _ := testkit.Request(t, f.c, "GET", f.url+"/orders/42", token, nil, 401)
		log := accessForTrace(t, f, h)
		if log["reason"] != reason || log["decision"] != "deny" || log["outcome"] != "denied" ||
			log["upstream_error"] != nil || strings.Contains(f.out.Text(), "private-invalid-marker") {
			t.Fatalf("unexpected rejection record for %s", reason)
		}
	}
}

func TestAccessRecoveredRetries(t *testing.T) {
	f := setup(t, "local")
	client := f.g.forwardClient("order", f.g.routes.Services()["order"])
	base := client.Transport
	var calls atomic.Int32
	client.Transport = testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
		switch calls.Add(1) {
		case 1:
			r.Body.Close()
			return nil, fmt.Errorf("private-marker: %w", syscall.ECONNREFUSED)
		case 2:
			r.Body.Close()
			return &http.Response{StatusCode: 503, Header: http.Header{}, Request: r, Body: http.NoBody}, nil
		default:
			return base.RoundTrip(r)
		}
	})
	h, _ := testkit.Request(t, f.c, "GET", f.url+"/orders/42", f.token(t), nil, 200)
	log := accessForTrace(t, f, h)
	reasons, _ := log["retry_reasons"].([]any)
	if calls.Load() != 3 || log["outcome"] != "success" || log["reason"] != "" || log["retry_count"] != float64(2) ||
		len(reasons) != 2 || reasons[0] != "connection_refused" || reasons[1] != "http_503" ||
		log["upstream_error"] != nil || log["upstream_status"] != nil || strings.Contains(f.out.Text(), "private-marker") {
		t.Fatalf("unexpected recovered request: %+v", log)
	}
}
