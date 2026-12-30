package retry

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/resilience"
)

func TestRetryCounts(t *testing.T) {
	zeroJitter := func(time.Duration) time.Duration { return 0 }
	for _, tc := range []struct {
		name, method            string
		status, successAt, want int
		policy                  Policy
	}{
		{"opted-in GET 503", "GET", 503, 0, 4, IdempotentGET(3)},
		{"opted-in GET 502 recovers", "GET", 502, 3, 3, IdempotentGET(3)},
		{"opted-in lower limit", "GET", 503, 0, 2, IdempotentGET(1)},
		{"opted-in GET 504 never retries", "GET", 504, 0, 1, IdempotentGET(3)},
		{"default GET never retries", "GET", 503, 0, 1, Default("GET")},
		{"disabled GET", "GET", 503, 0, 1, Policy{}},
		{"post", "POST", 503, 0, 1, Default("POST")},
		{"unsafe override", "DELETE", 503, 0, 1, IdempotentGET(3)},
		{"bad input", "GET", 400, 0, 1, IdempotentGET(3)},
		{"authentication", "GET", 401, 0, 1, IdempotentGET(3)},
		{"authorization", "GET", 403, 0, 1, IdempotentGET(3)},
		{"rate limited", "GET", 429, 0, 1, IdempotentGET(3)},
		{"internal server error", "GET", 500, 0, 1, IdempotentGET(3)},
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
			res, count, err := DoWithOptions(srv.Client(), r, tc.policy, Options{Jitter: zeroJitter})
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if int(calls.Load()) != tc.want || count != tc.want-1 || (tc.successAt != 0 && res.StatusCode != 200) {
				t.Fatalf("calls=%d retries=%d status=%d", calls.Load(), count, res.StatusCode)
			}
		})
	}
	for _, m := range []string{"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "MCP"} {
		if Default(m) != (Policy{}) {
			t.Fatal("unexpected default retries for " + m)
		}
	}
}

func TestBodyGETExcluded(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, strings.NewReader("payload"))
	res, n, err := DoWithOptions(srv.Client(), r, IdempotentGET(3), Options{Jitter: func(time.Duration) time.Duration { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if calls.Load() != 1 || n != 0 {
		t.Fatalf("body GET was retried: calls=%d retries=%d", calls.Load(), n)
	}
}

func TestPreSendDialRefusedRetries(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // Guaranteed ECONNREFUSED before any request bytes are written.

	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/test", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, count, err := DoWithOptions(&http.Client{}, r, IdempotentGET(2), Options{
		Jitter: func(time.Duration) time.Duration { return 0 },
	})
	if err == nil {
		t.Fatal("expected connection error")
	}
	if count != 2 {
		t.Fatalf("expected 2 retries on pre-send ECONNREFUSED, got %d (err=%v)", count, err)
	}
}

func TestPostSendResetNeverRetries(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		// Hijack and close the TCP connection AFTER request headers were received.
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("hijack unsupported")
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer srv.Close()

	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	_, count, err := DoWithOptions(srv.Client(), r, IdempotentGET(3), Options{
		Jitter: func(time.Duration) time.Duration { return 0 },
	})
	if err == nil {
		t.Fatal("expected EOF/reset error")
	}
	if calls.Load() != 1 || count != 0 {
		t.Fatalf("post-send reset was retried: calls=%d retries=%d", calls.Load(), count)
	}
}

func TestReadTimeoutNeverRetries(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case <-time.After(300 * time.Millisecond):
			w.WriteHeader(200)
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	client := &http.Client{Timeout: 40 * time.Millisecond}
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	_, count, err := DoWithOptions(client, r, IdempotentGET(3), Options{
		Jitter: func(time.Duration) time.Duration { return 0 },
	})
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if calls.Load() != 1 || count != 0 {
		t.Fatalf("read timeout was retried: calls=%d retries=%d", calls.Load(), count)
	}
}

func TestRetryAfterWithinAndBeyondDeadline(t *testing.T) {
	t.Run("beyond deadline returns 503 immediately", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(503)
		}))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		start := time.Now()
		res, n, err := DoWithOptions(srv.Client(), r, IdempotentGET(3), Options{
			Jitter: func(time.Duration) time.Duration { return 0 },
		})
		if err != nil || res.StatusCode != 503 {
			t.Fatalf("expected immediate 503, got res=%v err=%v", res, err)
		}
		res.Body.Close()
		if calls.Load() != 1 || n != 0 || time.Since(start) > 150*time.Millisecond {
			t.Fatalf("expected 1 call without sleeping: calls=%d retries=%d elapsed=%v", calls.Load(), n, time.Since(start))
		}
	})

	t.Run("within deadline waits Retry-After", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(200)
		}))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		start := time.Now()
		res, n, err := DoWithOptions(srv.Client(), r, IdempotentGET(2), Options{
			Jitter: func(time.Duration) time.Duration { return 0 },
		})
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("expected 200 after Retry-After, got res=%v err=%v", res, err)
		}
		res.Body.Close()
		if calls.Load() != 2 || n != 1 || time.Since(start) < 900*time.Millisecond {
			t.Fatalf("Retry-After not respected: calls=%d retries=%d elapsed=%v", calls.Load(), n, time.Since(start))
		}
	})
}

func TestRetryBudgetAndCircuitIntegration(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()

	// Budget allows only 1 retry.
	budget := resilience.NewRetryBudget(resilience.RetryBudgetConfig{Ratio: 0.1, MinRetries: 1, Window: 10 * time.Second})
	var suppressed atomic.Int32
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	res, n, err := DoWithOptions(srv.Client(), r, IdempotentGET(3), Options{
		Budget:            budget,
		OnBudgetExhausted: func() { suppressed.Add(1) },
		Jitter:            func(time.Duration) time.Duration { return 0 },
	})
	if err != nil || res.StatusCode != 503 {
		t.Fatalf("got res=%v err=%v", res, err)
	}
	res.Body.Close()
	if calls.Load() != 2 || n != 1 || suppressed.Load() != 1 {
		t.Fatalf("budget enforcement mismatch: calls=%d retries=%d suppressed=%d", calls.Load(), n, suppressed.Load())
	}

	// Breaker with threshold=2 opens after 2 failures (1st attempt + 1st retry), stopping further retries.
	calls.Store(0)
	breaker := resilience.NewBreaker(resilience.BreakerConfig{ConsecutiveFailures: 2, OpenDuration: 30 * time.Second})
	r2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	res2, n2, err2 := DoWithOptions(srv.Client(), r2, IdempotentGET(3), Options{
		Breaker: breaker,
		Jitter:  func(time.Duration) time.Duration { return 0 },
	})
	if err2 != nil || res2.StatusCode != 503 {
		t.Fatalf("got res=%v err=%v", res2, err2)
	}
	res2.Body.Close()
	if calls.Load() != 2 || n2 != 1 || breaker.State() != resilience.StateOpen {
		t.Fatalf("breaker did not stop retries: calls=%d retries=%d state=%v", calls.Load(), n2, breaker.State())
	}

	// Next request while circuit is open fails fast without contacting upstream.
	var rejected atomic.Int32
	r3, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	_, _, err3 := DoWithOptions(srv.Client(), r3, IdempotentGET(3), Options{
		Breaker:           breaker,
		OnCircuitRejected: func() { rejected.Add(1) },
	})
	var openErr *CircuitOpenError
	if !errors.As(err3, &openErr) || rejected.Load() != 1 || calls.Load() != 2 {
		t.Fatalf("expected fast CircuitOpenError with 0 new calls, got err=%v rejected=%d calls=%d", err3, rejected.Load(), calls.Load())
	}
}

func TestReusedConnPostSendCloseNoStdlibReplay(t *testing.T) {
	zeroJitter := func(time.Duration) time.Duration { return 0 }

	t.Run("disabled GET on warm connection is never replayed by stdlib", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 2 {
				c, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = c.Close()
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		c := srv.Client()
		r1, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
		res1, _, err := DoWithOptions(c, r1, Policy{}, Options{Jitter: zeroJitter})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res1.Body)
		_ = res1.Body.Close()

		r2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
		res2, retries, err := DoWithOptions(c, r2, Policy{}, Options{Jitter: zeroJitter})
		if res2 != nil {
			_ = res2.Body.Close()
		}
		if err == nil || calls.Load() != 2 || retries != 0 {
			t.Fatalf("stdlib replayed disabled GET: calls=%d (want 2) retries=%d err=%v", calls.Load(), retries, err)
		}
	})

	t.Run("opted-in GET on warm connection does not retry post-send reset", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 2 {
				c, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = c.Close()
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		c := srv.Client()
		r1, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
		res1, _, err := DoWithOptions(c, r1, IdempotentGET(2), Options{Jitter: zeroJitter})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res1.Body)
		_ = res1.Body.Close()

		r2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
		res2, retries, err := DoWithOptions(c, r2, IdempotentGET(2), Options{Jitter: zeroJitter})
		if res2 != nil {
			_ = res2.Body.Close()
		}
		if err == nil || calls.Load() != 2 || retries != 0 {
			t.Fatalf("post-send reset on warm connection was replayed: calls=%d (want 2) retries=%d err=%v", calls.Load(), retries, err)
		}
	})

	t.Run("bodyless POST with Idempotency-Key on warm connection is never replayed", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 2 {
				c, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = c.Close()
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		c := srv.Client()
		r1, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, http.NoBody)
		r1.Header.Set("Idempotency-Key", "idem-1")
		res1, _, err := DoWithOptions(c, r1, Policy{}, Options{Jitter: zeroJitter})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res1.Body)
		_ = res1.Body.Close()

		r2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, http.NoBody)
		r2.Header.Set("Idempotency-Key", "idem-2")
		res2, retries, err := DoWithOptions(c, r2, Policy{}, Options{Jitter: zeroJitter})
		if res2 != nil {
			_ = res2.Body.Close()
		}
		if err == nil || calls.Load() != 2 || retries != 0 {
			t.Fatalf("stdlib replayed Idempotency-Key POST: calls=%d (want 2) retries=%d err=%v", calls.Load(), retries, err)
		}
	})

	t.Run("non-empty GET body remains intact and non-retryable", func(t *testing.T) {
		var calls atomic.Int32
		var gotBody string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, strings.NewReader("search-payload"))
		res, retries, err := DoWithOptions(srv.Client(), r, IdempotentGET(3), Options{Jitter: zeroJitter})
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if calls.Load() != 1 || retries != 0 || gotBody != "search-payload" {
			t.Fatalf("calls=%d retries=%d body=%q, want 1/0/\"search-payload\"", calls.Load(), retries, gotBody)
		}
	})
}

func TestRetryDrains503BodyForConnReuse(t *testing.T) {
	var newConns, calls atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"type":"urn:mcp-gateway:problem:unavailable","title":"Service Unavailable","status":503,"code":"SERVICE_UNAVAILABLE","detail":"` + strings.Repeat("x", 3000) + `"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
	res, retries, err := DoWithOptions(srv.Client(), r, IdempotentGET(2), Options{
		Jitter: func(time.Duration) time.Duration { return 0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || retries != 1 || newConns.Load() != 1 {
		t.Fatalf("status=%d retries=%d newConns=%d, want 200/1/1 (pooled connection reused)", res.StatusCode, retries, newConns.Load())
	}

	// Also verify synchronously that up to 4 KiB of the 503 body is drained BEFORE Close().
	var drainedBeforeClose atomic.Int64
	var rtCalls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if rtCalls.Add(1) == 1 {
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Header:     make(http.Header),
				Body: &drainTrackBody{
					r:       strings.NewReader(strings.Repeat("z", 8192)),
					onClose: func(n int64) { drainedBeforeClose.Store(n) },
				},
			}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}, nil
	})}
	r2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://upstream.test/orders/1", http.NoBody)
	res2, retries2, err2 := DoWithOptions(client, r2, IdempotentGET(1), Options{
		Jitter: func(time.Duration) time.Duration { return 0 },
	})
	if err2 != nil {
		t.Fatal(err2)
	}
	_ = res2.Body.Close()
	if retries2 != 1 || drainedBeforeClose.Load() != 4<<10 {
		t.Fatalf("retries=%d drainedBeforeClose=%d, want 1 and 4096", retries2, drainedBeforeClose.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type drainTrackBody struct {
	r       io.Reader
	read    int64
	closed  bool
	onClose func(int64)
}

func (b *drainTrackBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.read += int64(n)
	return n, err
}

func (b *drainTrackBody) Close() error {
	if !b.closed {
		b.closed = true
		if b.onClose != nil {
			b.onClose(b.read)
		}
	}
	return nil
}

func TestRetryBreakerOpensDuringBackoffCountAndRefund(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	// 1. Breaker opens during backoff before retry #1 is sent: retries sent must be 0 and budget refunded.
	breaker := resilience.NewBreaker(resilience.BreakerConfig{ConsecutiveFailures: 2, OpenDuration: 30 * time.Second})
	budget := resilience.NewRetryBudget(resilience.RetryBudgetConfig{Ratio: 0.01, MinRetries: 1, Window: 10 * time.Second})

	r1, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
	_, retries, err := DoWithOptions(srv.Client(), r1, IdempotentGET(3), Options{
		Breaker: breaker,
		Budget:  budget,
		Jitter: func(time.Duration) time.Duration {
			// Concurrent request trips the breaker while r1 is in backoff.
			done, _, ok := breaker.Allow()
			if ok {
				done(resilience.OutcomeFailure)
			}
			return time.Millisecond
		},
	})
	var openErr *CircuitOpenError
	if !errors.As(err, &openErr) {
		t.Fatalf("expected CircuitOpenError, got %v", err)
	}
	if calls.Load() != 1 || retries != 0 {
		t.Fatalf("calls=%d retries=%d, want 1 call and 0 retries actually sent", calls.Load(), retries)
	}
	if !budget.AllowRetry() {
		t.Fatal("expected reserved retry-budget token to be refunded when breaker blocked the retry")
	}

	// 2. Initial attempt rejected when breaker is already open: count == 0 returns 0 retries.
	rInit, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
	_, initRetries, initErr := DoWithOptions(srv.Client(), rInit, IdempotentGET(3), Options{
		Breaker: breaker,
		Budget:  budget,
	})
	if !errors.As(initErr, &openErr) || initRetries != 0 {
		t.Fatalf("initial open-circuit rejection returned retries=%d err=%v, want 0 and CircuitOpenError", initRetries, initErr)
	}

	// 3. Caller context canceled during backoff sleep refunds the reserved retry-budget token.
	budgetCancel := resilience.NewRetryBudget(resilience.RetryBudgetConfig{Ratio: 0.01, MinRetries: 1, Window: 10 * time.Second})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	rCancel, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, http.NoBody)
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	_, cancelRetries, cancelErr := DoWithOptions(srv.Client(), rCancel, IdempotentGET(3), Options{
		Budget: budgetCancel,
		Jitter: func(time.Duration) time.Duration { return 250 * time.Millisecond },
	})
	if !errors.Is(cancelErr, context.Canceled) || cancelRetries != 0 {
		t.Fatalf("expected context.Canceled with 0 retries, got retries=%d err=%v", cancelRetries, cancelErr)
	}
	if !budgetCancel.AllowRetry() {
		t.Fatal("expected reserved retry-budget token to be refunded when ctx canceled during backoff")
	}
}

func TestRetryBreakerTripInterruptsWaitAndOpenDenialsDoNotInflateBudget(t *testing.T) {
	// 1. Breaker trip 40ms into a 1s Retry-After wait interrupts immediately (even when OpenDuration=200ms < 1s)
	// and never allows the waiting request to become a half-open probe.
	for _, openDur := range []time.Duration{30 * time.Second, 200 * time.Millisecond} {
		breaker := resilience.NewBreaker(resilience.BreakerConfig{ConsecutiveFailures: 2, OpenDuration: openDur})
		budget := resilience.NewRetryBudget(resilience.RetryBudgetConfig{Ratio: 0.01, MinRetries: 1, Window: 10 * time.Second})
		var sends atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if sends.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
		start := time.Now()
		res, retries, err := DoWithOptions(srv.Client(), req, IdempotentGET(1), Options{
			Breaker: breaker,
			Budget:  budget,
			Jitter: func(time.Duration) time.Duration {
				go func() {
					time.Sleep(40 * time.Millisecond)
					done, _, ok := breaker.Allow()
					if ok {
						done(resilience.OutcomeFailure)
					}
				}()
				return 0
			},
		})
		elapsed := time.Since(start)
		if res != nil {
			_ = res.Body.Close()
		}
		srv.Close()
		var openErr *CircuitOpenError
		if !errors.As(err, &openErr) || retries != 0 || sends.Load() != 1 || elapsed >= 500*time.Millisecond {
			t.Fatalf("openDur=%v: err=%v retries=%d sends=%d elapsed=%v, want CircuitOpenError/0/1/<500ms",
				openDur, err, retries, sends.Load(), elapsed)
		}
		if !budget.AllowRetry() {
			t.Fatalf("openDur=%v: expected reserved retry token to be refunded on mid-wait breaker trip", openDur)
		}
	}

	// 2. Open-circuit fast-fail denials must not inflate RetryBudget's request denominator.
	now := time.Unix(1798500000, 0)
	clock := func() time.Time { return now }
	bOpen := resilience.NewBreaker(resilience.BreakerConfig{ConsecutiveFailures: 1, OpenDuration: 30 * time.Second, Now: clock})
	done, _, _ := bOpen.Allow()
	done(resilience.OutcomeFailure)
	now = now.Add(29 * time.Second)
	budgetRec := resilience.NewRetryBudget(resilience.RetryBudgetConfig{Ratio: 0.2, MinRetries: 10, Window: 10 * time.Second, Now: clock})
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv2.Close()
	opts := Options{Breaker: bOpen, Budget: budgetRec, Now: clock, Jitter: func(time.Duration) time.Duration { return 0 }}
	for range 100 {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv2.URL, http.NoBody)
		if res, n, err := DoWithOptions(srv2.Client(), req, IdempotentGET(1), opts); err == nil || n != 0 || res != nil {
			t.Fatalf("expected fast-fail open circuit, got res=%v n=%d err=%v", res, n, err)
		}
	}
	now = now.Add(2 * time.Second)
	reqOK, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv2.URL, http.NoBody)
	resOK, _, errOK := DoWithOptions(srv2.Client(), reqOK, IdempotentGET(1), opts)
	if errOK != nil {
		t.Fatal(errOK)
	}
	_ = resOK.Body.Close()
	slots := 0
	for budgetRec.AllowRetry() {
		slots++
	}
	if slots != 10 {
		t.Fatalf("post-recovery retry budget slots = %d, want 10 (uninflated by 100 open-circuit denials)", slots)
	}

	// 3. Canceled retry while queued in MaxConnsPerHost=1 pool before dial/write refunds budget and reports 0 retries.
	held := make(chan struct{})
	release := make(chan struct{})
	var upCalls atomic.Int32
	srvQueue := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			close(held)
			<-release
			w.WriteHeader(http.StatusNoContent)
			return
		}
		upCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srvQueue.Close()
	tr := &http.Transport{MaxConnsPerHost: 1}
	defer tr.CloseIdleConnections()
	qClient := &http.Client{Transport: tr}
	qCtx, qCancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer qCancel()
	var getConns atomic.Int32
	qCtx = httptrace.WithClientTrace(qCtx, &httptrace.ClientTrace{
		GetConn: func(string) {
			if getConns.Add(1) == 2 {
				go func() { <-held; time.Sleep(10 * time.Millisecond); qCancel() }()
			}
		},
	})
	qBudget := resilience.NewRetryBudget(resilience.RetryBudgetConfig{Ratio: 0.01, MinRetries: 1, Window: 10 * time.Second})
	holdDone := make(chan struct{})
	qReq, _ := http.NewRequestWithContext(qCtx, http.MethodGet, srvQueue.URL, http.NoBody)
	qRes, qRetries, qErr := DoWithOptions(qClient, qReq, IdempotentGET(1), Options{
		Budget:  qBudget,
		OnRetry: func(int, error) { t.Error("reported a retry canceled in the connection queue") },
		Jitter: func(time.Duration) time.Duration {
			go func() {
				defer close(holdDone)
				if hr, herr := qClient.Get(srvQueue.URL + "/hold"); herr == nil {
					_ = hr.Body.Close()
				}
			}()
			return 80 * time.Millisecond
		},
	})
	close(release)
	<-holdDone
	if qRes != nil {
		_ = qRes.Body.Close()
	}
	if !errors.Is(qErr, context.Canceled) || qRetries != 0 || upCalls.Load() != 1 || !qBudget.AllowRetry() {
		t.Fatalf("queued cancel got err=%v retries=%d upCalls=%d refunded=%v, want Canceled/0/1/true",
			qErr, qRetries, upCalls.Load(), false)
	}

	// 4. Both HTTP 502 and 503 honor Retry-After against remaining deadline.
	for _, code := range []int{http.StatusBadGateway, http.StatusServiceUnavailable} {
		var raCalls atomic.Int32
		srvRA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if raCalls.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(code)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		raCtx, raCancel := context.WithTimeout(t.Context(), 350*time.Millisecond)
		raReq, _ := http.NewRequestWithContext(raCtx, http.MethodGet, srvRA.URL, http.NoBody)
		raRes, raRetries, raErr := DoWithOptions(srvRA.Client(), raReq, IdempotentGET(1), Options{
			Jitter: func(time.Duration) time.Duration { return 0 },
		})
		raCancel()
		srvRA.Close()
		if raErr != nil || raRes.StatusCode != code || raRetries != 0 || raCalls.Load() != 1 {
			t.Fatalf("HTTP %d Retry-After>deadline got status=%d retries=%d calls=%d err=%v, want %d/0/1/nil",
				code, raRes.StatusCode, raRetries, raCalls.Load(), raErr, code)
		}
		_ = raRes.Body.Close()
	}

	// 5. Breaker trip while a retry is waiting in MaxConnsPerHost (or during a stalled 503 body drain)
	// aborts before transmission and refunds the retry budget token; canceled initial queue waits
	// roll back their initial request count so post-contention retry budget is never inflated.
	bPool := resilience.NewBreaker(resilience.BreakerConfig{ConsecutiveFailures: 2, OpenDuration: 30 * time.Second})
	budgetPool := resilience.NewRetryBudget(resilience.RetryBudgetConfig{MinRetries: 1, Ratio: 0.01, Window: 10 * time.Second})
	var openSends, poolAttempts atomic.Int32
	holdCh, relCh := make(chan struct{}), make(chan struct{})
	srvPool := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			close(holdCh)
			<-relCh
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if bPool.State() == resilience.StateOpen {
			openSends.Add(1)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srvPool.Close()
	trPool := &http.Transport{MaxConnsPerHost: 1}
	defer trPool.CloseIdleConnections()
	cliPool := &http.Client{Transport: trPool}
	poolCtx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GetConn: func(string) {
			if poolAttempts.Add(1) == 2 {
				go func() {
					<-holdCh
					time.Sleep(15 * time.Millisecond)
					if d, _, ok := bPool.Allow(); ok {
						d(resilience.OutcomeFailure)
					}
					time.Sleep(15 * time.Millisecond)
					close(relCh)
				}()
			}
		},
	})
	holdFinished := make(chan struct{})
	poolReq, _ := http.NewRequestWithContext(poolCtx, http.MethodGet, srvPool.URL, http.NoBody)
	poolRes, poolRetries, poolErr := DoWithOptions(cliPool, poolReq, IdempotentGET(1), Options{
		Breaker: bPool,
		Budget:  budgetPool,
		Jitter: func(time.Duration) time.Duration {
			go func() {
				defer close(holdFinished)
				if hr, herr := cliPool.Get(srvPool.URL + "/hold"); herr == nil {
					_ = hr.Body.Close()
				}
			}()
			return 60 * time.Millisecond
		},
	})
	<-holdFinished
	if poolRes != nil {
		_ = poolRes.Body.Close()
	}
	var openErr2 *CircuitOpenError
	if !errors.As(poolErr, &openErr2) || poolRetries != 0 || openSends.Load() != 0 || !budgetPool.AllowRetry() {
		t.Fatalf("queued retry during open circuit: err=%v retries=%d openSends=%d", poolErr, poolRetries, openSends.Load())
	}

	// Stalled 503 body drain interrupted immediately on breaker trip.
	bDrain := resilience.NewBreaker(resilience.BreakerConfig{ConsecutiveFailures: 2, OpenDuration: 30 * time.Second})
	budgetDrain := resilience.NewRetryBudget(resilience.RetryBudgetConfig{MinRetries: 1, Ratio: 0.01, Window: 10 * time.Second})
	srvStall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "20")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("x"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srvStall.Close()
	stallCtx, stallCancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
	defer stallCancel()
	stallReq, _ := http.NewRequestWithContext(stallCtx, http.MethodGet, srvStall.URL, http.NoBody)
	stallStart := time.Now()
	stallRes, stallRetries, stallErr := DoWithOptions(srvStall.Client(), stallReq, IdempotentGET(1), Options{
		Breaker: bDrain,
		Budget:  budgetDrain,
		Jitter: func(time.Duration) time.Duration {
			go func() {
				time.Sleep(15 * time.Millisecond)
				if d, _, ok := bDrain.Allow(); ok {
					d(resilience.OutcomeFailure)
				}
			}()
			return 100 * time.Millisecond
		},
	})
	if stallRes != nil {
		_ = stallRes.Body.Close()
	}
	if !errors.As(stallErr, &openErr2) || stallRetries != 0 || time.Since(stallStart) >= 350*time.Millisecond || !budgetDrain.AllowRetry() {
		t.Fatalf("stalled drain trip: err=%v retries=%d elapsed=%v", stallErr, stallRetries, time.Since(stallStart))
	}

	// 100 queue-canceled initial requests roll back their request count so budget stays at floor 10.
	budgetInit := resilience.NewRetryBudget(resilience.RetryBudgetConfig{MinRetries: 10, Ratio: 0.2, Window: 10 * time.Second})
	initHold, initRel, initDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	srvInit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			close(initHold)
			<-initRel
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srvInit.Close()
	trInit := &http.Transport{MaxConnsPerHost: 1}
	defer trInit.CloseIdleConnections()
	cliInit := &http.Client{Transport: trInit}
	go func() {
		defer close(initDone)
		if hr, herr := cliInit.Get(srvInit.URL + "/hold"); herr == nil {
			_ = hr.Body.Close()
		}
	}()
	<-initHold
	for range 100 {
		cctx, cstop := context.WithCancel(t.Context())
		cctx = httptrace.WithClientTrace(cctx, &httptrace.ClientTrace{
			GetConn: func(string) { time.AfterFunc(time.Millisecond, cstop) },
		})
		creq, _ := http.NewRequestWithContext(cctx, http.MethodGet, srvInit.URL, http.NoBody)
		cres, cn, cerr := DoWithOptions(cliInit, creq, IdempotentGET(1), Options{Budget: budgetInit})
		cstop()
		if cres != nil || cn != 0 || !errors.Is(cerr, context.Canceled) {
			t.Fatalf("unexpected initial cancel result: res=%v n=%d err=%v", cres, cn, cerr)
		}
	}
	close(initRel)
	<-initDone
	okReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srvInit.URL, http.NoBody)
	okRes, _, okErr := DoWithOptions(cliInit, okReq, IdempotentGET(1), Options{Budget: budgetInit})
	if okErr != nil {
		t.Fatal(okErr)
	}
	_ = okRes.Body.Close()
	initSlots := 0
	for budgetInit.AllowRetry() {
		initSlots++
	}
	if initSlots != 10 {
		t.Fatalf("available retries after 100 queue-canceled initial calls = %d, want 10", initSlots)
	}
}
