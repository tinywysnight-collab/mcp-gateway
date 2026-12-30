// Package refresh coalesces directory events and performs periodic refreshes.
package refresh

import (
	"context"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"
)

const settle = 250 * time.Millisecond

// Watch reports one initial activation and later transitions. Rejections use
// the loader's decision about the exact bytes seen during its attempt.
func (t *Tracker) Watch(ctx context.Context, paths []string, poll time.Duration, log *slog.Logger, component string, reload func() (bool, error)) {
	if log == nil {
		log = slog.Default()
	}
	log = log.With("component", component)
	loaded := func(s Status) {
		event := "reload_completed"
		args := []any{"origin", s.Origin, "revision", s.Revision}
		switch component {
		case "policy", "routes", "users":
			event = component + "_loaded"
			args = append(args, component+"_version", s.Revision)
		}
		log.Info("configuration loaded", append(args, "event", event)...)
	}
	loaded(t.Snapshot())
	Schedule(ctx, paths, poll, log, func() {
		before := t.Snapshot()
		changed, err := reload()
		after := t.Snapshot()
		if err != nil && before.Rejections != after.Rejections {
			log.Error("reload rejected", "event", "reload_rejected", "reason", FailureReason(err), "retained", true, "revision", after.Revision)
		} else if changed {
			loaded(after)
		}
	})
}

// Schedule watches mount directories, including Kubernetes ..data swaps.
// No paths means scheduled downloads only.
func Schedule(ctx context.Context, paths []string, poll time.Duration, log *slog.Logger, check func()) {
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
		check()
	}
}
