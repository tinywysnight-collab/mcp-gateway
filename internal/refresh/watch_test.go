package refresh

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"
	"time"
)

// A mount may be in the middle of its first swap as the watcher starts.
// A missed notification must not leave a startup snapshot until the long poll.
func TestStartupRecheck(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dir := t.TempDir()
	start := time.Now()
	first := make(chan time.Duration, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, []string{filepath.Join(dir, "a"), filepath.Join(dir, "b")}, time.Minute, slog.New(slog.DiscardHandler), func() (bool, error) {
			first <- time.Since(start)
			cancel()
			return false, nil
		})
	}()
	select {
	case waited := <-first:
		if waited < settle {
			t.Fatal("initial recheck skipped the mount settling window")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("missing recheck")
	}
	<-done
}
