package host_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/host"
	"example.com/mcp-gateway/internal/testkit"
)

func loopback(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	testkit.Check(t, err)
	t.Cleanup(func() { l.Close() })
	return l
}

func requireClientCertificate(t *testing.T, anonymous *http.Client, url string) {
	t.Helper()
	resp, err := anonymous.Get(url)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("%s returned HTTP %d without a client certificate", url, resp.StatusCode)
	}
	var invalidServer *tls.CertificateVerificationError
	if errors.As(err, &invalidServer) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected connection failure for %s: %v", url, err)
	}
}

func TestServe(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	// The service name must never select the listener's TLS mode.
	for _, tc := range []struct {
		mode, name string
		entry      bool
	}{
		{"default", "gateway", false},
		{"entry", "order", true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			dir := t.TempDir()
			cfg := config.Server{
				TLS:         testkit.NewTLS(t, dir, tc.name, "peer", "monitor"),
				Permissions: filepath.Join(dir, "permissions.yaml"),
			}
			testkit.Write(t, cfg.Permissions, []byte(`version: v1
services:
  `+tc.name+`:
    - {caller: peer.test, action: catalog.read}
    - {caller: monitor.test, action: metrics.read}
`))
			h, err := host.New(t.Context(), tc.name, cfg, "", io.Discard)
			testkit.Check(t, err)
			t.Cleanup(h.Close)
			if tc.entry {
				h.EntryTLS = true
			}
			main, metrics := loopback(t), loopback(t)
			app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !tc.entry && len(r.TLS.VerifiedChains) == 0 {
					t.Error("business handler received an unverified peer")
				}
				w.WriteHeader(http.StatusNoContent)
			})
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- h.Serve(ctx, app, main, metrics) }()
			defer func() {
				cancel()
				select {
				case err := <-done:
					testkit.Check(t, err)
				case <-time.After(6 * time.Second):
					t.Fatal("Serve did not stop after cancellation")
				}
				for _, l := range []net.Listener{main, metrics} {
					if err := l.Close(); !errors.Is(err, net.ErrClosed) {
						t.Errorf("Serve left %s open", l.Addr())
					}
				}
			}()

			business := "https://" + main.Addr().String()
			scrape := "https://" + metrics.Addr().String() + "/metrics"
			anonymous := testkit.Client(t, dir, "", cfg.TLS.DNS)
			peer := testkit.Client(t, dir, "peer", cfg.TLS.DNS)
			monitor := testkit.Client(t, dir, "monitor", cfg.TLS.DNS)
			if tc.entry {
				testkit.Request(t, anonymous, "GET", business, "", nil, http.StatusNoContent)
			} else {
				requireClientCertificate(t, anonymous, business)
				testkit.Request(t, peer, "GET", business, "", nil, http.StatusNoContent)
			}
			requireClientCertificate(t, anonymous, scrape)
			testkit.Request(t, peer, "GET", scrape, "", nil, http.StatusForbidden)
			testkit.Request(t, monitor, "GET", scrape, "", nil, http.StatusOK)
		})
	}
}

func TestServeGracefulDrain(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	dir := t.TempDir()
	cfg := config.Server{
		TLS:         testkit.NewTLS(t, dir, "gateway", "peer", "monitor"),
		Permissions: filepath.Join(dir, "permissions.yaml"),
	}
	testkit.Write(t, cfg.Permissions, []byte(`version: v1
services:
  gateway:
    - {caller: monitor.test, action: metrics.read}
`))
	var logs bytes.Buffer
	h, err := host.New(t.Context(), "gateway", cfg, "", &logs)
	testkit.Check(t, err)
	defer h.Close()
	h.EntryTLS = true
	h.DrainDelay = 250 * time.Millisecond
	h.ShutdownTimeout = 2 * time.Second

	var ready atomic.Bool
	ready.Store(true)
	h.OnDrain = func() { ready.Store(false) }

	main, metrics := loopback(t), loopback(t)
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			if !ready.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx, app, main, metrics) }()

	client := testkit.Client(t, dir, "", cfg.TLS.DNS)
	base := "https://" + main.Addr().String()
	testkit.Request(t, client, "GET", base+"/readyz", "", nil, http.StatusOK)

	// Trigger SIGTERM/context cancellation: /readyz returns 503 at once while
	// business requests during DrainDelay still succeed.
	cancel()
	time.Sleep(40 * time.Millisecond)
	testkit.Request(t, client, "GET", base+"/readyz", "", nil, http.StatusServiceUnavailable)
	testkit.Request(t, client, "GET", base+"/work", "", nil, http.StatusOK)

	select {
	case err := <-done:
		testkit.Check(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not finish draining")
	}
	out := logs.String()
	if !strings.Contains(out, `"event":"draining"`) || !strings.Contains(out, `"event":"stopped"`) ||
		!strings.Contains(out, `"event":"shutdown_started"`) || !strings.Contains(out, `"reason":"shutdown_requested"`) ||
		!strings.Contains(out, `"forced_close":false`) || !strings.Contains(out, `"shutdown_duration_ms":`) {
		t.Fatalf("missing draining/stopped events:\n%s", out)
	}
}

func TestHostServeShutdownTimeoutNotStartupFailure(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	dir := t.TempDir()
	cfg := config.Server{
		TLS:         testkit.NewTLS(t, dir, "gateway", "peer", "monitor"),
		Permissions: filepath.Join(dir, "permissions.yaml"),
	}
	testkit.Write(t, cfg.Permissions, []byte(`version: v1
services:
  gateway:
    - {caller: monitor.test, action: metrics.read}
`))

	t.Run("ctx cancellation shutdown timeout logs shutdown_timeout and returns nil", func(t *testing.T) {
		var logs bytes.Buffer
		h, err := host.New(t.Context(), "gateway", cfg, "", &logs)
		testkit.Check(t, err)
		defer h.Close()
		h.EntryTLS = true
		h.DrainDelay = 0
		h.ShutdownTimeout = 60 * time.Millisecond

		inHandler := make(chan struct{})
		releaseHandler := make(chan struct{})
		defer close(releaseHandler)
		main, metrics := loopback(t), loopback(t)
		app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(inHandler)
			<-releaseHandler
			w.WriteHeader(http.StatusOK)
		})

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- h.Serve(ctx, app, main, metrics) }()

		client := testkit.Client(t, dir, "", cfg.TLS.DNS)
		go func() {
			res, err := client.Get("https://" + main.Addr().String() + "/slow")
			if err == nil && res != nil {
				_ = res.Body.Close()
			}
		}()

		<-inHandler
		cancel()

		select {
		case serveErr := <-done:
			if serveErr != nil {
				t.Fatalf("Serve returned error %v on SIGTERM shutdown timeout, want nil", serveErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Serve did not terminate after ShutdownTimeout")
		}
		out := logs.String()
		if !strings.Contains(out, `"event":"shutdown_timeout"`) || !strings.Contains(out, `"reason":"deadline_exceeded"`) ||
			!strings.Contains(out, `"forced_close":true`) || strings.Contains(out, `"event":"startup_failed"`) {
			t.Fatalf("expected shutdown_timeout event without startup_failed, got:\n%s", out)
		}
	})

	t.Run("unexpected listener crash returns non-nil error", func(t *testing.T) {
		h, err := host.New(t.Context(), "gateway", cfg, "", io.Discard)
		testkit.Check(t, err)
		defer h.Close()
		h.EntryTLS = true
		main, metrics := loopback(t), loopback(t)
		_ = main.Close() // Force immediate listener accept failure while ctx is still active.

		if serveErr := h.Serve(t.Context(), http.NewServeMux(), main, metrics); serveErr == nil {
			t.Fatal("expected non-nil error when listener fails unexpectedly")
		}
	})
}
