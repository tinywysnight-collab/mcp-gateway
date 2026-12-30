package refresh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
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

func TestRejectionReasonAndRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private-marker")
	_, missing := os.ReadFile(path)
	for _, tc := range []struct {
		err  error
		want string
	}{
		{missing, "file_not_found"},
		{errors.New("bad value: private-marker"), "validation_failed"},
		{HTTPStatus(503), "http_503"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var out bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&out, nil)).With("component", "test")
			Run(ctx, []string{path}, time.Minute, logger, func() (bool, error) {
				cancel()
				return false, tc.err
			})
			var entry map[string]any
			if err := json.Unmarshal(out.Bytes(), &entry); err != nil {
				t.Fatal(err)
			}
			if entry["event"] != "reload_rejected" || entry["reason"] != tc.want || entry["component"] != "test" ||
				entry["retained"] != true || strings.Contains(out.String(), "private-marker") {
				t.Fatalf("unexpected reload record: %s", out.String())
			}
		})
	}
}
