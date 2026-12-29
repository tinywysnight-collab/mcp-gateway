package host_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"example.com/mcp-gateway/sdk/config"
	"example.com/mcp-gateway/sdk/host"
	"example.com/mcp-gateway/sdk/testkit"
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
