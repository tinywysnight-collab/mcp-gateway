package resilience

import (
	"math"
	"sync"
	"time"
)

// RetryBudgetConfig configures a per-target sliding-window retry budget.
type RetryBudgetConfig struct {
	Ratio      float64
	MinRetries int
	Window     time.Duration
	Now        func() time.Time
}

type budgetBucket struct {
	sec      int64
	requests int
	retries  int
}

// RetryBudget caps retries within a sliding window to max(minRetries, ratio * requests).
type RetryBudget struct {
	ratio      float64
	minRetries int
	windowSecs int64
	now        func() time.Time
	mu         sync.Mutex
	buckets    []budgetBucket
}

// NewRetryBudget creates a sliding-window retry budget with safe defaults.
func NewRetryBudget(cfg RetryBudgetConfig) *RetryBudget {
	if cfg.Ratio <= 0 || cfg.Ratio > 1 {
		cfg.Ratio = 0.2
	}
	if cfg.MinRetries <= 0 {
		cfg.MinRetries = 10
	}
	if cfg.Window <= 0 {
		cfg.Window = 10 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	secs := int64(math.Ceil(cfg.Window.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return &RetryBudget{
		ratio:      cfg.Ratio,
		minRetries: cfg.MinRetries,
		windowSecs: secs,
		now:        cfg.Now,
		buckets:    make([]budgetBucket, secs),
	}
}

func (b *RetryBudget) currentBucketLocked(sec int64) *budgetBucket {
	idx := int(((sec % b.windowSecs) + b.windowSecs) % b.windowSecs)
	if b.buckets[idx].sec != sec {
		b.buckets[idx] = budgetBucket{sec: sec}
	}
	return &b.buckets[idx]
}

// RecordRequest records one initial outbound request in the current window.
func (b *RetryBudget) RecordRequest() {
	_ = b.RecordRequestWithRollback()
}

// RecordRequestWithRollback records one initial outbound request in the current
// window and returns an idempotent rollback callback pinned to the exact 1-second
// bucket in case the initial request is canceled before any dial or wire send.
func (b *RetryBudget) RecordRequestWithRollback() func() {
	sec := b.now().Unix()
	idx := int(((sec % b.windowSecs) + b.windowSecs) % b.windowSecs)
	b.mu.Lock()
	b.currentBucketLocked(sec).requests++
	b.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			if b.buckets[idx].sec == sec && b.buckets[idx].requests > 0 {
				b.buckets[idx].requests--
			}
			b.mu.Unlock()
		})
	}
}

// AllowRetry admits and records a retry if the current window has not exceeded
// max(minRetries, ratio * requests).
func (b *RetryBudget) AllowRetry() bool {
	_, ok := b.ReserveRetry()
	return ok
}

// ReserveRetry admits and records a retry if the current window has not exceeded
// max(minRetries, ratio * requests), returning an idempotent refund callback
// pinned to the exact 1-second bucket in case the retry is aborted before send.
func (b *RetryBudget) ReserveRetry() (func(), bool) {
	sec := b.now().Unix()
	minSec := sec - b.windowSecs + 1

	b.mu.Lock()
	defer b.mu.Unlock()

	var reqs, retries int
	for _, bk := range b.buckets {
		if bk.sec >= minSec && bk.sec <= sec {
			reqs += bk.requests
			retries += bk.retries
		}
	}
	limit := max(float64(b.minRetries), b.ratio*float64(reqs))
	if float64(retries) >= limit {
		return nil, false
	}
	bk := b.currentBucketLocked(sec)
	bk.retries++
	idx := int(((sec % b.windowSecs) + b.windowSecs) % b.windowSecs)

	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			if b.buckets[idx].sec == sec && b.buckets[idx].retries > 0 {
				b.buckets[idx].retries--
			}
			b.mu.Unlock()
		})
	}, true
}
