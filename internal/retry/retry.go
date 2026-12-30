// Package retry implements bounded, opt-in idempotent retries for the Gateway's
// outbound REST GET forwarding.
package retry

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/internal/resilience"
)

const (
	defaultBaseDelay = 100 * time.Millisecond
	defaultMaxDelay  = time.Second
	maxDrainBytes    = 4 << 10
)

type eofBody struct{}

func (eofBody) Read([]byte) (int, error) { return 0, io.EOF }
func (eofBody) Close() error             { return nil }

type cancelOnCloseBody struct {
	io.ReadCloser
	once   sync.Once
	cancel context.CancelFunc
}

func (b *cancelOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.cancel)
	return err
}

func (b *cancelOnCloseBody) settle(out resilience.Outcome) {
	if s, ok := b.ReadCloser.(outcomeSettler); ok {
		s.settle(out)
	}
}

type outcomeSettler interface {
	settle(resilience.Outcome)
}

type deferredOutcomeBody struct {
	io.ReadCloser
	defaultOut resilience.Outcome
	sawEOF     atomic.Bool
	once       sync.Once
	done       func(resilience.Outcome)
}

func (b *deferredOutcomeBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) {
		b.sawEOF.Store(true)
	}
	return n, err
}

func (b *deferredOutcomeBody) settle(out resilience.Outcome) {
	b.once.Do(func() {
		if b.done != nil {
			b.done(out)
		}
	})
}

func (b *deferredOutcomeBody) Close() error {
	err := b.ReadCloser.Close()
	out := b.defaultOut
	if !b.sawEOF.Load() && out == resilience.OutcomeSuccess {
		out = resilience.OutcomeFailure
	}
	b.settle(out)
	return err
}

// ClassifyStatusOutcome maps an HTTP status code (with no transport error) to
// its circuit-breaker Outcome.
func ClassifyStatusOutcome(status int) resilience.Outcome {
	if status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout {
		return resilience.OutcomeFailure
	}
	return resilience.OutcomeSuccess
}

// SettleResponse finalizes a deferred circuit-breaker reservation attached to
// res.Body when Options.DeferBodySettlement is true. Safe to call multiple times
// or on responses without a deferred reservation.
func SettleResponse(res *http.Response, out resilience.Outcome) {
	if res == nil || res.Body == nil {
		return
	}
	if s, ok := res.Body.(outcomeSettler); ok {
		s.settle(out)
	}
}

func wrapResponseBodyLifecycle(res *http.Response, cancel context.CancelFunc, done func(resilience.Outcome), defaultOut resilience.Outcome) {
	if res == nil {
		if done != nil {
			done(defaultOut)
		}
		if cancel != nil {
			cancel()
		}
		return
	}
	body := res.Body
	if body == nil {
		body = http.NoBody
	}
	if done != nil {
		body = &deferredOutcomeBody{ReadCloser: body, defaultOut: defaultOut, done: done}
	}
	if cancel != nil {
		body = &cancelOnCloseBody{ReadCloser: body, cancel: cancel}
	}
	res.Body = body
}

func disableTransportReplay(req *http.Request, bodyless bool) {
	req.GetBody = nil
	if !bodyless {
		return
	}
	switch req.Method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace, http.MethodDelete:
		req.Body = eofBody{}
		req.ContentLength = 0
		req.TransferEncoding = []string{"identity"}
	default:
		if req.Header.Get("Idempotency-Key") != "" || req.Header.Get("X-Idempotency-Key") != "" {
			req.Body = eofBody{}
			req.ContentLength = 0
		}
	}
}

// CircuitOpenError reports that the target's circuit breaker rejected the call
// before any upstream attempt was made.
type CircuitOpenError struct {
	RetryAfter time.Duration
}

func (e *CircuitOpenError) Error() string { return "upstream circuit open" }

// Options customizes retry backoff, budget, and circuit-breaker coordination.
type Options struct {
	Breaker             *resilience.Breaker
	Budget              *resilience.RetryBudget
	DeferBodySettlement bool
	// OnRetry receives the preceding failure only after another attempt
	// counted toward the retry total. Canceled waits do not count.
	OnRetry           func(status int, err error)
	OnRetryStop       func(reason string)
	OnBudgetExhausted func()
	OnCircuitRejected func()
	Now               func() time.Time
	BaseDelay         time.Duration
	MaxDelay          time.Duration
	Jitter            func(capDelay time.Duration) time.Duration
}

// Do returns the final response and the number of retries sent after the first
// call, using default jittered backoff with no circuit breaker or retry budget.
// Use one context deadline for the entire operation. The caller closes the final body.
func Do(client *http.Client, req *http.Request, p Policy) (*http.Response, int, error) {
	return DoWithOptions(client, req, p, Options{})
}

func currentCircuitOpenError(b *resilience.Breaker) *CircuitOpenError {
	var rem time.Duration
	if b != nil {
		_, rem, _ = b.TripNotify()
	}
	if rem < time.Second {
		rem = time.Second
	}
	return &CircuitOpenError{RetryAfter: rem}
}

// DoWithOptions executes req with opt-in idempotent GET retries, httptrace
// pre-send detection, full-jitter backoff, Retry-After handling, per-target
// retry budget, and circuit-breaker coordination.
func DoWithOptions(client *http.Client, req *http.Request, p Policy, opts Options) (*http.Response, int, error) {
	bodyless := req.Body == nil || req.Body == http.NoBody
	if !p.Valid(req.Method) || !bodyless {
		p = Policy{}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	baseDelay := opts.BaseDelay
	if baseDelay <= 0 {
		baseDelay = defaultBaseDelay
	}
	maxDelay := opts.MaxDelay
	if maxDelay <= 0 {
		maxDelay = defaultMaxDelay
	}
	jitterFn := opts.Jitter
	if jitterFn == nil {
		jitterFn = func(capDelay time.Duration) time.Duration {
			if capDelay <= 0 {
				return 0
			}
			return time.Duration(rand.Int64N(int64(capDelay) + 1))
		}
	}

	ctx := req.Context()

	reportStop := func(reason string) {
		if opts.OnRetryStop != nil {
			opts.OnRetryStop(reason)
		}
	}
	var previousStatus int
	var previousError error
	var pendingRefund func()
	var rollbackInitialReq func()
	for count := 0; ; count++ {
		var done func(resilience.Outcome)
		if opts.Breaker != nil {
			var retryAfter time.Duration
			var ok bool
			done, retryAfter, ok = opts.Breaker.Allow()
			if !ok {
				if pendingRefund != nil {
					pendingRefund()
					pendingRefund = nil
				}
				if opts.OnCircuitRejected != nil {
					opts.OnCircuitRejected()
				}
				sentRetries := 0
				if count > 0 {
					sentRetries = count - 1
				}
				return nil, sentRetries, &CircuitOpenError{RetryAfter: retryAfter}
			}
		}
		if count == 0 && opts.Budget != nil {
			rollbackInitialReq = opts.Budget.RecordRequestWithRollback()
		}

		attemptCtx, cancelAttempt := context.WithCancel(ctx)
		var (
			dialStarted, wroteAny atomic.Bool
			gateMu                sync.Mutex
			committed             bool
			abortedByTrip         bool
			watchStop             chan struct{}
			watchDone             chan struct{}
		)

		if count > 0 && opts.Breaker != nil {
			attemptTripCh, rem, st := opts.Breaker.TripNotify()
			if st == resilience.StateOpen {
				cancelAttempt()
				if done != nil {
					done(resilience.OutcomeIgnore)
				}
				if pendingRefund != nil {
					pendingRefund()
					pendingRefund = nil
				}
				if opts.OnCircuitRejected != nil {
					opts.OnCircuitRejected()
				}
				if rem < time.Second {
					rem = time.Second
				}
				return nil, count - 1, &CircuitOpenError{RetryAfter: rem}
			}
			watchStop = make(chan struct{})
			watchDone = make(chan struct{})
			go func() {
				defer close(watchDone)
				select {
				case <-watchStop:
				case <-attemptTripCh:
					gateMu.Lock()
					if !committed {
						abortedByTrip = true
						cancelAttempt()
					}
					gateMu.Unlock()
				}
			}()
		}

		gateOnProgress := func(isDial, isWrite bool) {
			if count > 0 && opts.Breaker != nil {
				gateMu.Lock()
				if !committed && !abortedByTrip {
					if opts.Breaker.State() == resilience.StateOpen {
						abortedByTrip = true
						cancelAttempt()
						gateMu.Unlock()
						return
					}
					committed = true
				}
				aborted := abortedByTrip
				gateMu.Unlock()
				if aborted {
					return
				}
			}
			if isDial {
				dialStarted.Store(true)
			}
			if isWrite {
				wroteAny.Store(true)
			}
		}

		trace := &httptrace.ClientTrace{
			GotConn:           func(httptrace.GotConnInfo) { gateOnProgress(false, false) },
			DNSStart:          func(httptrace.DNSStartInfo) { gateOnProgress(true, false) },
			ConnectStart:      func(string, string) { gateOnProgress(true, false) },
			TLSHandshakeStart: func() { gateOnProgress(true, false) },
			TLSHandshakeDone:  func(tls.ConnectionState, error) { gateOnProgress(true, false) },
			WroteHeaderField:  func(string, []string) { gateOnProgress(false, true) },
			WroteHeaders:      func() { gateOnProgress(false, true) },
			WroteRequest:      func(httptrace.WroteRequestInfo) { gateOnProgress(false, true) },
		}
		attemptReq := req.Clone(httptrace.WithClientTrace(attemptCtx, trace))
		disableTransportReplay(attemptReq, bodyless)
		res, err := client.Do(attemptReq)

		if watchStop != nil {
			close(watchStop)
			<-watchDone
		}

		gateMu.Lock()
		trippedPreSend := abortedByTrip && !wroteAny.Load()
		gateMu.Unlock()

		if trippedPreSend {
			if res != nil {
				_ = res.Body.Close()
			}
			cancelAttempt()
			if done != nil {
				done(resilience.OutcomeIgnore)
			}
			if pendingRefund != nil {
				pendingRefund()
				pendingRefund = nil
			}
			if opts.OnCircuitRejected != nil {
				opts.OnCircuitRejected()
			}
			return nil, count - 1, currentCircuitOpenError(opts.Breaker)
		}

		attemptOut := classifyBreakerOutcome(ctx, res, err)
		finalizeFinalResponse := func() (*http.Response, int, error) {
			if err == nil && res != nil && opts.DeferBodySettlement && done != nil {
				wrapResponseBodyLifecycle(res, cancelAttempt, done, attemptOut)
				return res, count, nil
			}
			if done != nil {
				done(attemptOut)
			}
			wrapResponseBodyLifecycle(res, cancelAttempt, nil, attemptOut)
			return res, count, err
		}

		// If an initial or retry attempt was canceled while waiting for a pooled
		// connection before any dial or wire write occurred, roll back its budget
		// accounting and report only the retries that actually ran.
		if err != nil && ctx.Err() != nil && !dialStarted.Load() && !wroteAny.Load() {
			if done != nil {
				done(attemptOut)
			}
			cancelAttempt()
			if count == 0 {
				if rollbackInitialReq != nil {
					rollbackInitialReq()
					rollbackInitialReq = nil
				}
				return nil, 0, err
			}
			if pendingRefund != nil {
				pendingRefund()
				pendingRefund = nil
			}
			return nil, count - 1, err
		}
		rollbackInitialReq = nil
		pendingRefund = nil
		if count > 0 && opts.OnRetry != nil {
			opts.OnRetry(previousStatus, previousError)
		}

		wrote := wroteAny.Load()
		canRetry := retryable(res, err, wrote)
		if count >= p.MaxRetries || ctx.Err() != nil || !canRetry {
			// Only explain transport errors and potentially retryable HTTP
			// responses. Successful calls and ordinary 4xx need no extra field.
			if ctx.Err() == nil && (err != nil || canRetry) {
				switch {
				case !p.Allowed:
					reportStop("policy_disabled")
				case count >= p.MaxRetries:
					reportStop("max_retries")
				case wrote:
					reportStop("request_started")
				}
			}
			return finalizeFinalResponse()
		}
		if done != nil {
			done(attemptOut)
			done = nil
		}
		var tripCh <-chan struct{}
		if opts.Breaker != nil {
			var st resilience.State
			tripCh, _, st = opts.Breaker.TripNotify()
			if st == resilience.StateOpen {
				reportStop("circuit_open")
				wrapResponseBodyLifecycle(res, cancelAttempt, nil, attemptOut)
				return res, count, err
			}
		}

		capDelay := min(maxDelay, baseDelay<<count)
		delay := jitterFn(capDelay)
		if delay < 0 {
			delay = 0
		}

		now := nowFn()
		if res != nil && (res.StatusCode == http.StatusBadGateway || res.StatusCode == http.StatusServiceUnavailable) {
			if ra, ok := parseRetryAfter(res.Header.Get("Retry-After"), now); ok {
				if deadline, hasDeadline := ctx.Deadline(); hasDeadline && now.Add(ra).After(deadline) {
					reportStop("deadline")
					wrapResponseBodyLifecycle(res, cancelAttempt, nil, attemptOut)
					return res, count, err
				}
				if ra > delay {
					delay = ra
				}
			}
		}
		if deadline, hasDeadline := ctx.Deadline(); hasDeadline && now.Add(delay).After(deadline) {
			reportStop("deadline")
			wrapResponseBodyLifecycle(res, cancelAttempt, nil, attemptOut)
			return res, count, err
		}

		if opts.Budget != nil {
			var ok bool
			pendingRefund, ok = opts.Budget.ReserveRetry()
			if !ok {
				reportStop("budget_exhausted")
				if opts.OnBudgetExhausted != nil {
					opts.OnBudgetExhausted()
				}
				wrapResponseBodyLifecycle(res, cancelAttempt, nil, attemptOut)
				return res, count, err
			}
		}

		if res != nil {
			var trippedDuringDrain atomic.Bool
			var stopDrain chan struct{}
			var drainDone chan struct{}
			if tripCh != nil {
				stopDrain = make(chan struct{})
				drainDone = make(chan struct{})
				go func() {
					defer close(drainDone)
					select {
					case <-stopDrain:
					case <-tripCh:
						trippedDuringDrain.Store(true)
						cancelAttempt()
					}
				}()
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxDrainBytes))
			_ = res.Body.Close()
			if stopDrain != nil {
				close(stopDrain)
				<-drainDone
			}
			cancelAttempt()
			if trippedDuringDrain.Load() {
				if pendingRefund != nil {
					pendingRefund()
					pendingRefund = nil
				}
				if opts.OnCircuitRejected != nil {
					opts.OnCircuitRejected()
				}
				return nil, count, currentCircuitOpenError(opts.Breaker)
			}
		} else {
			cancelAttempt()
		}

		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				if pendingRefund != nil {
					pendingRefund()
					pendingRefund = nil
				}
				return nil, count, ctx.Err()
			case <-tripCh:
				timer.Stop()
				if pendingRefund != nil {
					pendingRefund()
					pendingRefund = nil
				}
				if opts.OnCircuitRejected != nil {
					opts.OnCircuitRejected()
				}
				return nil, count, currentCircuitOpenError(opts.Breaker)
			case <-timer.C:
			}
		} else if tripCh != nil {
			select {
			case <-tripCh:
				if pendingRefund != nil {
					pendingRefund()
					pendingRefund = nil
				}
				if opts.OnCircuitRejected != nil {
					opts.OnCircuitRejected()
				}
				return nil, count, currentCircuitOpenError(opts.Breaker)
			default:
			}
		}
		if ctx.Err() != nil {
			if pendingRefund != nil {
				pendingRefund()
				pendingRefund = nil
			}
			return nil, count, ctx.Err()
		}
		previousStatus, previousError = 0, err
		if res != nil {
			previousStatus = res.StatusCode
		}
	}
}

func classifyBreakerOutcome(ctx context.Context, res *http.Response, err error) resilience.Outcome {
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return resilience.OutcomeIgnore
		}
		return resilience.OutcomeFailure
	}
	if res.StatusCode == http.StatusBadGateway || res.StatusCode == http.StatusServiceUnavailable || res.StatusCode == http.StatusGatewayTimeout {
		return resilience.OutcomeFailure
	}
	return resilience.OutcomeSuccess
}

// retryable enforces Option B: only verified pre-send connection failures
// (!wroteAny) or HTTP 502/503 are retryable. Read timeouts, HTTP 504, and any
// connection reset after writing request bytes are never retried.
func retryable(res *http.Response, err error, wroteAny bool) bool {
	if err != nil {
		return !wroteAny
	}
	return res.StatusCode == http.StatusBadGateway || res.StatusCode == http.StatusServiceUnavailable
}

func parseRetryAfter(raw string, now time.Time) (time.Duration, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(s); err == nil {
		if secs <= 0 {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(s); err == nil {
		d := t.Sub(now)
		if d <= 0 {
			return 0, false
		}
		return d, true
	}
	return 0, false
}
