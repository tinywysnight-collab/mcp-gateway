package retry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/sdk/testkit"
)

func TestRetryCounts(t *testing.T) {
	for _, tc := range []struct {
		name, method            string
		status, successAt, want int
		policy                  Policy
	}{
		{"bounded GET", "GET", 503, 0, 4, Default("GET")},
		{"GET recovers", "GET", 502, 3, 3, Default("GET")},
		{"lower limit", "GET", 504, 0, 2, Policy{Allowed: true, MaxRetries: 1}},
		{"disabled", "GET", 503, 0, 1, Policy{}},
		{"post", "POST", 503, 0, 1, Default("POST")},
		{"unsafe override", "DELETE", 503, 0, 1, Default("GET")},
		{"bad input", "GET", 400, 0, 1, Default("GET")},
		{"authentication", "GET", 401, 0, 1, Default("GET")},
		{"authorization", "GET", 403, 0, 1, Default("GET")},
		{"rate limited", "GET", 429, 0, 1, Default("GET")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Traceparent") != "same-trace" {
					t.Error("trace lost")
				}
				if int(calls.Add(1)) == tc.successAt {
					w.WriteHeader(200)
					return
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			r, err := http.NewRequestWithContext(t.Context(), tc.method, srv.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Traceparent", "same-trace")
			res, count, err := do(srv.Client(), r, tc.policy, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if int(calls.Load()) != tc.want || count != tc.want-1 || (tc.successAt != 0 && res.StatusCode != 200) {
				t.Fatalf("calls=%d retries=%d status=%d", calls.Load(), count, res.StatusCode)
			}
		})
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "MCP"} {
		if Default(m) != (Policy{}) {
			t.Fatal("unexpected retries for " + m)
		}
	}
}

func TestStopAtDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	r, _ := http.NewRequestWithContext(ctx, "GET", srv.URL, nil)
	_, n, err := do(srv.Client(), r, Default("GET"), time.Second)
	if err == nil || n != 0 {
		t.Fatalf("unexpected retry after deadline: %v %d", err, n)
	}
}

func TestTransportAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		cancel     bool
		want       int
	}{
		{"timeout", "", false, 4}, {"GET body", "body", false, 1}, {"cancel", "", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			sends := 0
			c := http.Client{Transport: testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
				sends++
				if tc.cancel {
					stop()
				}
				return nil, context.DeadlineExceeded
			})}
			r, err := http.NewRequestWithContext(ctx, "GET", "https://order.test", strings.NewReader(tc.body))
			testkit.Check(t, err)
			_, retries, err := do(&c, r, Default("GET"), 0)
			if err == nil || retries != tc.want-1 || sends != tc.want {
				t.Fatal("wrong timeout count", sends, retries, err)
			}
		})
	}
}
