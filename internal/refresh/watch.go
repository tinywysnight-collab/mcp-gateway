// Package refresh coalesces directory events and performs periodic refreshes.
package refresh

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"
)

const settle = 250 * time.Millisecond

func digestPaths(paths []string) ([32]byte, bool) {
	if len(paths) == 0 {
		return [32]byte{}, false
	}
	h := sha256.New()
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			_, _ = h.Write([]byte{1})
		} else {
			_, _ = h.Write([]byte{0})
			_, _ = h.Write(data)
		}
		_, _ = h.Write([]byte{0xff})
	}
	var out [32]byte
	h.Sum(out[:0])
	return out, true
}

// Run watches mount directories, including Kubernetes ..data swaps.
// No paths means scheduled downloads only.
func Run(ctx context.Context, paths []string, poll time.Duration, log *slog.Logger, reload func() (bool, error)) {
	if poll <= 0 {
		poll = 30 * time.Second
	}
	var events <-chan fsnotify.Event
	var failures <-chan error
	if len(paths) > 0 {
		w, err := fsnotify.NewWatcher()
		if err != nil {
			log.Warn("polling only", "event", "watch_unavailable", "reason", "watcher_init_failed")
		} else {
			defer w.Close()
			events, failures = w.Events, w.Errors
			directories := make(map[string]bool)
			for _, path := range paths {
				dir := filepath.Dir(path)
				if directories[dir] {
					continue
				}
				directories[dir] = true
				if err := w.Add(dir); err != nil {
					log.Warn("polling file", "event", "watch_unavailable", "reason", "watch_path_failed")
				}
			}
		}
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	// The first read already happened during startup. A mount swap can
	// overlap watcher registration, so give this first recheck the same
	// settling window as later events even if no notification arrives.
	timer := time.NewTimer(settle)
	if len(paths) == 0 {
		timer.Stop()
	}
	defer timer.Stop()
	var hasRejected bool
	var lastRejected [32]byte
	for {
		select {
		case <-ctx.Done():
			return
		case _, open := <-events:
			if !open {
				events = nil
				continue
			}
			timer.Reset(settle)
			continue
		case _, open := <-failures:
			if !open {
				failures = nil
				continue
			}
			log.Warn("watch error", "event", "watch_failed", "reason", "watcher_error")
		case <-ticker.C:
		case <-timer.C:
		}
		if changed, err := reload(); err != nil {
			d, ok := digestPaths(paths)
			if !ok || !hasRejected || d != lastRejected {
				log.Error("reload rejected", "event", "reload_rejected", "reason", FailureReason(err), "retained", true)
				if ok {
					hasRejected = true
					lastRejected = d
				}
			}
		} else {
			hasRejected = false
			if changed {
				log.Info("reload complete", "event", "reload_completed")
			}
		}
	}
}
