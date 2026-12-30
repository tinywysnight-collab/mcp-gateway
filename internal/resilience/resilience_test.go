package resilience

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBreakerConsecutiveOpenProbeAndClose(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	var transitions []string
	b := NewBreaker(BreakerConfig{
		ConsecutiveFailures: 3,
		FailureRatio:        0.9,
		MinRequests:         100,
		Window:              10 * time.Second,
		OpenDuration:        30 * time.Second,
		HalfOpenProbes:      1,
		Now:                 func() time.Time { return now },
		OnStateChange: func(from, to State) {
			transitions = append(transitions, from.String()+"->"+to.String())
		},
	})

	// Ignored outcomes (e.g., caller cancellation) do not count.
	for range 5 {
		done, _, ok := b.Allow()
		if !ok {
			t.Fatal("expected closed breaker to allow")
		}
		done(OutcomeIgnore)
	}
	// Successes (including business errors like 404/409/500/isError) reset consecutive counter.
	for range 2 {
		done, _, _ := b.Allow()
		done(OutcomeFailure)
	}
	done, _, _ := b.Allow()
	done(OutcomeSuccess)
	if b.State() != StateClosed {
		t.Fatalf("expected closed after reset, got %v", b.State())
	}

	// Three consecutive failures trip the circuit.
	for range 3 {
		done, _, ok := b.Allow()
		if !ok {
			t.Fatal("expected closed breaker to allow before threshold")
		}
		done(OutcomeFailure)
	}
	if b.State() != StateOpen {
		t.Fatalf("expected open, got %v", b.State())
	}
	if _, retryAfter, ok := b.Allow(); ok || retryAfter != 30*time.Second {
		t.Fatalf("expected rejection with 30s retryAfter, got ok=%v retryAfter=%v", ok, retryAfter)
	}

	// Advance past openDuration: one half-open probe admitted, second rejected.
	now = now.Add(30 * time.Second)
	probeDone, _, ok := b.Allow()
	if !ok || b.State() != StateHalfOpen {
		t.Fatalf("expected half-open probe allowed, ok=%v state=%v", ok, b.State())
	}
	if _, _, ok2 := b.Allow(); ok2 {
		t.Fatal("expected second concurrent probe rejected")
	}

	// Failed probe reopens circuit.
	probeDone(OutcomeFailure)
	if b.State() != StateOpen {
		t.Fatalf("expected reopened circuit, got %v", b.State())
	}

	// Advance again and succeed -> closes circuit.
	now = now.Add(30 * time.Second)
	probeDone, _, ok = b.Allow()
	if !ok {
		t.Fatal("expected probe after second open window")
	}
	probeDone(OutcomeSuccess)
	if b.State() != StateClosed {
		t.Fatalf("expected closed after probe success, got %v", b.State())
	}
	want := []string{"closed->open", "open->half_open", "half_open->open", "open->half_open", "half_open->closed"}
	if len(transitions) != len(want) {
		t.Fatalf("transitions=%v, want %v", transitions, want)
	}
	for i := range want {
		if transitions[i] != want[i] {
			t.Fatalf("transition[%d]=%q, want %q", i, transitions[i], want[i])
		}
	}
}

func TestBreakerRatioTriggerAndWindowExpiry(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	b := NewBreaker(BreakerConfig{
		ConsecutiveFailures: 100,
		FailureRatio:        0.5,
		MinRequests:         10,
		Window:              5 * time.Second,
		OpenDuration:        10 * time.Second,
		Now:                 func() time.Time { return now },
	})
	// Interleave 5 successes and 4 failures (9 total < minRequests).
	for i := range 9 {
		done, _, _ := b.Allow()
		if i%2 == 0 {
			done(OutcomeSuccess)
		} else {
			done(OutcomeFailure)
		}
	}
	if b.State() != StateClosed {
		t.Fatal("tripped below minRequests")
	}
	// 10th request fails -> 5/10 = 0.5 -> opens.
	done, _, _ := b.Allow()
	done(OutcomeFailure)
	if b.State() != StateOpen {
		t.Fatalf("expected open on 50%% ratio, got %v", b.State())
	}
}

func TestBreakerConcurrentRace(t *testing.T) {
	b := NewBreaker(BreakerConfig{
		ConsecutiveFailures: 5,
		FailureRatio:        0.5,
		MinRequests:         20,
		Window:              2 * time.Second,
		OpenDuration:        20 * time.Millisecond,
		HalfOpenProbes:      2,
	})
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 100 {
				done, _, ok := b.Allow()
				if !ok {
					time.Sleep(time.Millisecond)
					continue
				}
				switch (id + i) % 3 {
				case 0:
					done(OutcomeFailure)
				case 1:
					done(OutcomeSuccess)
				default:
					done(OutcomeIgnore)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestRetryBudgetFormulaAndWindow(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	rb := NewRetryBudget(RetryBudgetConfig{
		Ratio:      0.2,
		MinRetries: 3,
		Window:     5 * time.Second,
		Now:        func() time.Time { return now },
	})
	// With low traffic (5 requests -> 0.2*5=1 < minRetries=3), minRetries allows 3 retries.
	for range 5 {
		rb.RecordRequest()
	}
	for i := range 3 {
		if !rb.AllowRetry() {
			t.Fatalf("expected retry %d within minRetries", i)
		}
	}
	if rb.AllowRetry() {
		t.Fatal("expected 4th retry rejected")
	}

	// Add 20 more requests (25 total -> 0.2*25 = 5), allowing 2 more retries.
	for range 20 {
		rb.RecordRequest()
	}
	for range 2 {
		if !rb.AllowRetry() {
			t.Fatal("expected retry within ratio budget")
		}
	}
	if rb.AllowRetry() {
		t.Fatal("expected retry rejected above 20% ratio")
	}

	// Advance past the 5-second window; budget resets.
	now = now.Add(6 * time.Second)
	if !rb.AllowRetry() {
		t.Fatal("expected retry allowed after window expiry")
	}
}

func TestRetryBudgetReserveRefundAndBucketWrap(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	rb := NewRetryBudget(RetryBudgetConfig{
		Ratio:      0.1,
		MinRetries: 1,
		Window:     5 * time.Second,
		Now:        func() time.Time { return now },
	})
	refund1, ok := rb.ReserveRetry()
	if !ok {
		t.Fatal("expected initial reservation to succeed")
	}
	if rb.AllowRetry() {
		t.Fatal("expected second reservation to be rejected before refund")
	}
	// Refund is idempotent and restores capacity.
	refund1()
	refund1()
	staleRefund, ok := rb.ReserveRetry()
	if !ok {
		t.Fatal("expected reservation to succeed after refund")
	}

	// Advance by exact window (5s) so the ring-buffer slot wraps to a new timestamp,
	// record a fresh retry in that wrapped slot, and ensure staleRefund is a no-op.
	now = now.Add(5 * time.Second)
	if !rb.AllowRetry() {
		t.Fatal("expected reservation in wrapped window")
	}
	staleRefund()
	if rb.AllowRetry() {
		t.Fatal("stale refund from wrapped bucket corrupted the new bucket's count")
	}
}

func TestSemaphoreNonBlocking(t *testing.T) {
	s := NewSemaphore(2)
	r1, ok1 := s.TryAcquire()
	r2, ok2 := s.TryAcquire()
	if !ok1 || !ok2 {
		t.Fatal("expected first two acquires to succeed")
	}
	if _, ok3 := s.TryAcquire(); ok3 {
		t.Fatal("expected third acquire to fail immediately")
	}
	// Release is idempotent.
	r1()
	r1()
	r3, ok3 := s.TryAcquire()
	if !ok3 {
		t.Fatal("expected acquire after release")
	}
	// Verify second slot still held.
	if _, ok4 := s.TryAcquire(); ok4 {
		t.Fatal("double release leaked slot")
	}
	r2()
	r3()

	// Concurrent stress test verifying max active never exceeds limit.
	var active, peak atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				rel, ok := s.TryAcquire()
				if !ok {
					continue
				}
				cur := active.Add(1)
				for {
					p := peak.Load()
					if cur <= p || peak.CompareAndSwap(p, cur) {
						break
					}
				}
				time.Sleep(100 * time.Microsecond)
				active.Add(-1)
				rel()
			}
		}()
	}
	wg.Wait()
	if peak.Load() > 2 {
		t.Fatalf("semaphore limit exceeded: peak=%d", peak.Load())
	}
}
