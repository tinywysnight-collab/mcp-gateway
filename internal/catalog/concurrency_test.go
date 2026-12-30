package catalog

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/routes"
)

func trackPeak(active, peak *atomic.Int32) func() {
	n := active.Add(1)
	for {
		cur := peak.Load()
		if n <= cur || peak.CompareAndSwap(cur, n) {
			break
		}
	}
	return func() { active.Add(-1) }
}

func TestBoundedParallelDiscoveryAndRetry(t *testing.T) {
	var active, peak atomic.Int32
	fourReady, releaseGate := make(chan struct{}), make(chan struct{})
	var readyOnce sync.Once
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer trackPeak(&active, &peak)()
		if active.Load() == discoveryConcurrency {
			readyOnce.Do(func() { close(fourReady) })
		}
		<-releaseGate
		fmt.Fprint(w, orderDoc)
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	services := make(map[string]routes.Service, 7)
	for i := range 7 {
		services[fmt.Sprintf("svc_%d", i)] = routes.Service{Address: addr, OpenAPI: fmt.Sprintf("/openapi/%d", i)}
	}
	discard := slog.New(slog.DiscardHandler)
	var c Catalog
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Refresh(t.Context(), services, func(string, routes.Service) *http.Client { return srv.Client() }, discard)
	}()

	select {
	case <-fourReady:
	case <-time.After(3 * time.Second):
		close(releaseGate)
		t.Fatalf("expected %d overlapping reads, saw peak %d", discoveryConcurrency, peak.Load())
	}
	time.Sleep(25 * time.Millisecond)
	if got := active.Load(); got != discoveryConcurrency {
		close(releaseGate)
		t.Fatalf("active workers = %d while gate held, want %d", got, discoveryConcurrency)
	}
	close(releaseGate)
	<-done
	if peak.Load() != discoveryConcurrency {
		t.Fatalf("peak concurrency = %d, want %d", peak.Load(), discoveryConcurrency)
	}
	for name := range services {
		if len(c.ForService(name)) == 0 {
			t.Fatalf("missing catalog for %s", name)
		}
	}

	var retryActive, retryPeak atomic.Int32
	var attempts sync.Map
	retrySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthy":
			fmt.Fprint(w, orderDoc)
			return
		case "/dead":
			<-r.Context().Done()
			return
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
			return
		}
		cnt, _ := attempts.LoadOrStore(r.URL.Path, new(atomic.Int32))
		if cnt.(*atomic.Int32).Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer trackPeak(&retryActive, &retryPeak)()
		time.Sleep(25 * time.Millisecond)
		fmt.Fprint(w, orderDoc)
	}))
	defer retrySrv.Close()

	retryAddr := strings.TrimPrefix(retrySrv.URL, "https://")
	startupSvcs := map[string]routes.Service{
		"healthy":   {Address: retryAddr, OpenAPI: "/healthy"},
		"dead":      {Address: retryAddr, OpenAPI: "/dead"},
		"forbidden": {Address: retryAddr, OpenAPI: "/forbidden"},
	}
	for i := range 6 {
		startupSvcs[fmt.Sprintf("flaky_%d", i)] = routes.Service{Address: retryAddr, OpenAPI: fmt.Sprintf("/flaky/%d", i)}
	}
	clientFor := func(name string, _ routes.Service) *http.Client {
		if name == "dead" {
			return &http.Client{Transport: retrySrv.Client().Transport, Timeout: 50 * time.Millisecond}
		}
		return retrySrv.Client()
	}
	var startupCat Catalog
	startupCat.discover(t.Context(), startupSvcs, clientFor, discard, true)
	if got := retryPeak.Load(); got < 2 || got > discoveryConcurrency {
		t.Fatalf("startup retry peak = %d, want 2..%d", got, discoveryConcurrency)
	}
	if len(startupCat.ForService("healthy")) == 0 || len(startupCat.ForService("dead")) != 0 || len(startupCat.ForService("forbidden")) != 0 {
		t.Fatal("failed to isolate healthy, timed-out and forbidden targets")
	}
	for i := range 6 {
		if len(startupCat.ForService(fmt.Sprintf("flaky_%d", i))) == 0 {
			t.Fatalf("flaky_%d did not recover during startup grace pass", i)
		}
	}
}

type countingCloseTransport struct {
	http.RoundTripper
	closes atomic.Int32
}

func (t *countingCloseTransport) CloseIdleConnections() { t.closes.Add(1) }

func TestDiscoveryCancellationAndClientPoolOwnership(t *testing.T) {
	var blocked, queued, phase atomic.Int32
	allBlocked := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if phase.Load() == 0 {
			fmt.Fprint(w, orderDoc)
			return
		}
		switch r.URL.Path {
		case "/s0":
			fmt.Fprint(w, orderDoc)
		case "/s1", "/s2", "/s3", "/s4":
			if blocked.Add(1) == discoveryConcurrency {
				close(allBlocked)
			}
			<-r.Context().Done()
		default:
			queued.Add(1)
			fmt.Fprint(w, orderDoc)
		}
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	discard := slog.New(slog.DiscardHandler)
	initial := map[string]routes.Service{
		"alpha": {Address: addr, OpenAPI: "/alpha"},
		"beta":  {Address: addr, OpenAPI: "/beta"},
	}

	tr := &countingCloseTransport{RoundTripper: srv.Client().Transport}
	shared := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	var c Catalog
	c.Refresh(t.Context(), initial, func(string, routes.Service) *http.Client { return shared }, discard)
	if tr.closes.Load() != 0 {
		t.Fatalf("ordinary Refresh closed shared client idle connections %d times", tr.closes.Load())
	}
	c.discoverPass(t.Context(), initial, func(string, routes.Service) *http.Client {
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}, true, discard, false)
	if tr.closes.Load() != int32(len(initial)) {
		t.Fatalf("temporary discovery clients closed %d times, want %d", tr.closes.Load(), len(initial))
	}

	phase.Store(1)
	replacement := make(map[string]routes.Service, 8)
	for i := range 8 {
		replacement[fmt.Sprintf("s%d", i)] = routes.Service{Address: addr, OpenAPI: fmt.Sprintf("/s%d", i)}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Refresh(ctx, replacement, func(string, routes.Service) *http.Client { return shared }, discard)
	}()
	select {
	case <-allBlocked:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for four blocked discovery workers")
	}
	cancel()
	<-done

	if queued.Load() != 0 || len(c.ForService("s0")) != 0 {
		t.Fatalf("cancelled refresh scheduled=%d or published partial s0", queued.Load())
	}
	if _, ok := c.Lookup("alpha", initial["alpha"], "GET /orders"); !ok {
		t.Fatal("cancelled refresh overwrote alpha")
	}
	if _, ok := c.Lookup("beta", initial["beta"], "GET /orders"); !ok {
		t.Fatal("cancelled refresh overwrote beta")
	}
}
