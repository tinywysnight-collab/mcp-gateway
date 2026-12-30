package resilience

import "sync"

// Semaphore is a non-blocking concurrency limiter. Callers over capacity are
// rejected immediately rather than queued.
type Semaphore struct {
	ch chan struct{}
}

// NewSemaphore returns a non-blocking semaphore with the given capacity.
func NewSemaphore(limit int) *Semaphore {
	if limit <= 0 {
		limit = 1
	}
	return &Semaphore{ch: make(chan struct{}, limit)}
}

// TryAcquire takes one slot immediately if available. When ok is true, the
// caller MUST invoke release (idempotent) when the work finishes.
func (s *Semaphore) TryAcquire() (release func(), ok bool) {
	if s == nil {
		return func() {}, true
	}
	select {
	case s.ch <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-s.ch })
		}, true
	default:
		return nil, false
	}
}

// Limit returns the maximum concurrency allowed by the semaphore.
func (s *Semaphore) Limit() int {
	if s == nil {
		return 0
	}
	return cap(s.ch)
}
