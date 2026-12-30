// Package resilience implements in-process circuit breakers, sliding-window
// retry budgets, and non-blocking concurrency limiters for Gateway targets.
package resilience

import (
	"math"
	"sync"
	"time"
)

// State represents the current state of a circuit breaker.
// Values match the gateway_upstream_circuit_state Prometheus gauge.
type State int

const (
	StateClosed   State = 0
	StateHalfOpen State = 1
	StateOpen     State = 2
)

func (s State) String() string {
	switch s {
	case StateClosed:
		return "closed"
	case StateHalfOpen:
		return "half_open"
	case StateOpen:
		return "open"
	default:
		return "unknown"
	}
}

// Outcome classifies the result of one upstream attempt for the circuit breaker.
type Outcome int

const (
	OutcomeSuccess Outcome = iota
	OutcomeFailure
	OutcomeIgnore
)

// BreakerConfig configures a per-target circuit breaker.
type BreakerConfig struct {
	ConsecutiveFailures int
	FailureRatio        float64
	MinRequests         int
	Window              time.Duration
	OpenDuration        time.Duration
	HalfOpenProbes      int
	Now                 func() time.Time
	OnStateChange       func(from, to State)
}

type windowBucket struct {
	sec    int64
	total  int
	failed int
}

// Breaker protects one target against cascading failures.
type Breaker struct {
	cfg               BreakerConfig
	windowSecs        int64
	mu                sync.Mutex
	state             State
	gen               uint64
	consecutiveFailed int
	openUntil         time.Time
	halfOpenInflight  int
	buckets           []windowBucket
	tripCh            chan struct{}
}

// NewBreaker creates a circuit breaker with safe defaults for any unset fields.
func NewBreaker(cfg BreakerConfig) *Breaker {
	if cfg.ConsecutiveFailures <= 0 {
		cfg.ConsecutiveFailures = 5
	}
	if cfg.FailureRatio <= 0 || cfg.FailureRatio > 1 {
		cfg.FailureRatio = 0.5
	}
	if cfg.MinRequests <= 0 {
		cfg.MinRequests = 20
	}
	if cfg.Window <= 0 {
		cfg.Window = 10 * time.Second
	}
	if cfg.OpenDuration <= 0 {
		cfg.OpenDuration = 30 * time.Second
	}
	if cfg.HalfOpenProbes <= 0 {
		cfg.HalfOpenProbes = 1
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	secs := int64(math.Ceil(cfg.Window.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return &Breaker{
		cfg:        cfg,
		windowSecs: secs,
		state:      StateClosed,
		buckets:    make([]windowBucket, secs),
		tripCh:     make(chan struct{}),
	}
}

// State returns the current breaker state (updating open -> half-open only on Allow).
func (b *Breaker) State() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// TripNotify returns a channel closed the next time the breaker transitions into
// StateOpen, along with the current remaining open duration (if already open) and state.
func (b *Breaker) TripNotify() (<-chan struct{}, time.Duration, State) {
	now := b.cfg.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	var rem time.Duration
	if b.state == StateOpen {
		rem = b.openUntil.Sub(now)
		if rem < time.Second {
			rem = time.Second
		}
	}
	return b.tripCh, rem, b.state
}

// Allow checks whether an attempt may proceed. When ok is true, the caller MUST
// invoke done exactly once with the attempt's Outcome. When ok is false,
// retryAfter suggests how long callers should wait before trying again.
func (b *Breaker) Allow() (done func(Outcome), retryAfter time.Duration, ok bool) {
	now := b.cfg.Now()
	var (
		transition bool
		from, to   State
		gen        uint64
	)

	b.mu.Lock()
	switch b.state {
	case StateOpen:
		if now.Before(b.openUntil) {
			rem := b.openUntil.Sub(now)
			b.mu.Unlock()
			if rem < time.Second {
				rem = time.Second
			}
			return nil, rem, false
		}
		from, to, transition = StateOpen, StateHalfOpen, true
		b.state = StateHalfOpen
		b.gen++
		b.halfOpenInflight = 1
		gen = b.gen
	case StateHalfOpen:
		if b.halfOpenInflight >= b.cfg.HalfOpenProbes {
			b.mu.Unlock()
			return nil, time.Second, false
		}
		b.halfOpenInflight++
		gen = b.gen
	default:
		gen = b.gen
	}
	b.mu.Unlock()

	if transition && b.cfg.OnStateChange != nil {
		b.cfg.OnStateChange(from, to)
	}

	var once sync.Once
	return func(out Outcome) {
		once.Do(func() {
			b.complete(gen, out)
		})
	}, 0, true
}

func (b *Breaker) complete(gen uint64, out Outcome) {
	now := b.cfg.Now()
	var (
		transition bool
		from, to   State
	)

	b.mu.Lock()
	if b.gen != gen {
		b.mu.Unlock()
		return
	}
	if out == OutcomeIgnore {
		if b.state == StateHalfOpen && b.halfOpenInflight > 0 {
			b.halfOpenInflight--
		}
		b.mu.Unlock()
		return
	}

	switch b.state {
	case StateHalfOpen:
		if b.halfOpenInflight > 0 {
			b.halfOpenInflight--
		}
		if out == OutcomeFailure {
			from, to, transition = StateHalfOpen, StateOpen, true
			b.tripLocked(now)
		} else {
			from, to, transition = StateHalfOpen, StateClosed, true
			b.closeLocked()
		}
	case StateClosed:
		b.recordLocked(now, out == OutcomeFailure)
		if out == OutcomeFailure {
			b.consecutiveFailed++
			total, failed := b.windowTotalsLocked(now)
			if b.consecutiveFailed >= b.cfg.ConsecutiveFailures ||
				(total >= b.cfg.MinRequests && float64(failed)/float64(total) >= b.cfg.FailureRatio) {
				from, to, transition = StateClosed, StateOpen, true
				b.tripLocked(now)
			}
		} else {
			b.consecutiveFailed = 0
		}
	}
	b.mu.Unlock()

	if transition && b.cfg.OnStateChange != nil {
		b.cfg.OnStateChange(from, to)
	}
}

func (b *Breaker) tripLocked(now time.Time) {
	b.state = StateOpen
	b.gen++
	b.openUntil = now.Add(b.cfg.OpenDuration)
	b.consecutiveFailed = 0
	b.halfOpenInflight = 0
	clear(b.buckets)
	if b.tripCh != nil {
		close(b.tripCh)
		b.tripCh = make(chan struct{})
	}
}

func (b *Breaker) closeLocked() {
	b.state = StateClosed
	b.gen++
	b.consecutiveFailed = 0
	b.halfOpenInflight = 0
	clear(b.buckets)
}

func (b *Breaker) recordLocked(now time.Time, failed bool) {
	sec := now.Unix()
	idx := int(((sec % b.windowSecs) + b.windowSecs) % b.windowSecs)
	if b.buckets[idx].sec != sec {
		b.buckets[idx] = windowBucket{sec: sec}
	}
	b.buckets[idx].total++
	if failed {
		b.buckets[idx].failed++
	}
}

func (b *Breaker) windowTotalsLocked(now time.Time) (total, failed int) {
	sec := now.Unix()
	minSec := sec - b.windowSecs + 1
	for _, bk := range b.buckets {
		if bk.sec >= minSec && bk.sec <= sec {
			total += bk.total
			failed += bk.failed
		}
	}
	return total, failed
}
