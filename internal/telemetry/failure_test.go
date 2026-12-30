package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type brokenWriter struct{ *httptest.ResponseRecorder }

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("private-write-error") }

func TestFailureReasonFinalization(t *testing.T) {
	var logs bytes.Buffer
	mon, err := New(t.Context(), "gateway", &logs)
	if err != nil {
		t.Fatal(err)
	}
	defer mon.Shutdown(context.Background())
	for _, tc := range []struct {
		mode   string
		reason string
	}{
		{"deny", "access_denied"}, {"known", "scope_denied"}, {"rpc", "rpc_error"},
		{"http", "http_error"}, {"write", "client_write_error"}, {"cancel", "canceled"},
		{"abort", "aborted"}, {"panic", "handler_panic"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			logs.Reset()
			h := mon.HTTP(false, func(w http.ResponseWriter, r *http.Request, a *Access) {
				a.Decision = "allow"
				switch tc.mode {
				case "deny":
					a.Decision = "deny"
				case "known":
					a.Decision, a.Reason = "deny", "scope_denied"
				case "rpc":
					a.MCPError = -32603
				case "http":
					w.WriteHeader(503)
				case "write", "cancel":
					_, _ = w.Write([]byte("private-write-data"))
				case "abort":
					panic(http.ErrAbortHandler)
				case "panic":
					panic("private-handler-message")
				}
			})
			req := httptest.NewRequest("GET", "https://test.invalid/", nil)
			if tc.mode == "cancel" {
				ctx, cancel := context.WithCancel(req.Context())
				cancel()
				req = req.WithContext(ctx)
			}
			var p any
			func() {
				defer func() { p = recover() }()
				h.ServeHTTP(brokenWriter{httptest.NewRecorder()}, req)
			}()
			if (p != nil) != (tc.mode == "abort" || tc.mode == "panic") {
				t.Fatal("panic behavior changed")
			}
			var l map[string]any
			if err := json.Unmarshal(logs.Bytes(), &l); err != nil || l["reason"] != tc.reason || l["outcome"] == "success" || strings.Contains(logs.String(), "private-") {
				t.Fatalf("bad access record: %s", logs.String())
			}
		})
	}
}
