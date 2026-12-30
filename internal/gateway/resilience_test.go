package gateway

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/catalog"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/jwtkeys"
	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/resilience"
	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/telemetry"
	"example.com/mcp-gateway/internal/testkit"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type trackingReader struct {
	r    io.Reader
	read atomic.Bool
}

func (tr *trackingReader) Read(p []byte) (int, error) {
	tr.read.Store(true)
	return tr.r.Read(p)
}

func TestGlobalSemaphoreShedAndHealthExempt(t *testing.T) {
	f := setup(t, "local")
	// Replace global semaphore with capacity 1 and configure a slow upstream blocker.
	f.g.globalSem = resilience.NewSemaphore(1)

	// Before readiness is marked true, /readyz returns 503 while /healthz returns 200.
	testkit.Request(t, f.c, "GET", f.url+"/healthz", "", nil, http.StatusOK)
	testkit.Request(t, f.c, "GET", f.url+"/readyz", "", nil, http.StatusServiceUnavailable)
	testkit.Request(t, f.c, "POST", f.url+"/healthz", "", nil, http.StatusMethodNotAllowed)

	f.g.ready.Store(true)
	testkit.Request(t, f.c, "GET", f.url+"/readyz", "", nil, http.StatusOK)
	tok := f.token(t)

	// Saturate the single global slot.
	rel, ok := f.g.globalSem.TryAcquire()
	if !ok {
		t.Fatal("failed to acquire global slot")
	}
	defer rel()

	// Health probes are exempt even when saturated.
	testkit.Request(t, f.c, "GET", f.url+"/healthz", "", nil, http.StatusOK)
	testkit.Request(t, f.c, "GET", f.url+"/readyz", "", nil, http.StatusOK)

	// REST request gets immediate 503 with Retry-After and OVERLOADED.
	h, body := testkit.Request(t, f.c, "GET", f.url+"/orders/42", tok, nil, http.StatusServiceUnavailable)
	if h.Get("Retry-After") == "" || !strings.Contains(string(body), `"code":"OVERLOADED"`) {
		t.Fatalf("expected OVERLOADED with Retry-After, got header=%v body=%s", h, string(body))
	}

	// MCP request is rejected BEFORE the JSON-RPC body is read (tested via Handler directly).
	tr := &trackingReader{r: strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)}
	req := httptest.NewRequest(http.MethodPost, "/mcp/orders", tr)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.g.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected MCP 503 with Retry-After, got status=%d headers=%v", rec.Code, rec.Header())
	}
	if rec.Body.Len() != 0 {
		t.Fatal("global rejection fabricated an MCP result")
	}
	if tr.read.Load() {
		t.Fatal("global overload rejection read the MCP request body")
	}

	// OnDrain flips /readyz to 503 immediately.
	f.g.Host.OnDrain()
	testkit.Request(t, f.c, "GET", f.url+"/readyz", "", nil, http.StatusServiceUnavailable)

	// Verify health probe access record has operation "GET /readyz" and empty user fields,
	// and shed metric was incremented.
	var sawReadyLog, sawOverloadedLog bool
	for _, line := range strings.Split(strings.TrimSpace(f.out.Text()), "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) != nil || entry["log_type"] != "access" {
			continue
		}
		if entry["operation"] == "GET /readyz" && entry["user_id"] == "" && entry["tenant_id"] == "" {
			sawReadyLog = true
		}
		if entry["reason"] == "overloaded" {
			sawOverloadedLog = true
		}
	}
	if !sawReadyLog || !sawOverloadedLog {
		t.Fatalf("missing health/overloaded access records (ready=%v overloaded=%v):\n%s", sawReadyLog, sawOverloadedLog, f.out.Text())
	}
	metricsSrv := httptest.NewUnstartedServer(f.g.Monitor.Metrics(f.g.Rules))
	metricsSrv.TLS = f.g.TLS.ServerTLS(f.g.Rules.Admit)
	metricsSrv.StartTLS()
	defer metricsSrv.Close()
	monClient := testkit.Client(t, f.dir, "client", demokit.DNS("gateway"))
	_, metricsBody := testkit.Request(t, monClient, "GET", metricsSrv.URL+"/metrics", "", nil, http.StatusOK)
	if !strings.Contains(string(metricsBody), `gateway_requests_shed_total{scope="global",target="none"} 2`) {
		t.Fatalf("expected global shed metric == 2, got:\n%s", string(metricsBody))
	}
}

func connectMCP(t *testing.T, base *http.Client, endpoint, token string) *mcp.ClientSession {
	t.Helper()
	hc := &http.Client{
		Transport: testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
			clone := r.Clone(r.Context())
			if token != "" {
				clone.Header.Set("Authorization", "Bearer "+token)
			}
			return base.Transport.RoundTrip(clone)
		}),
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, &mcp.ClientOptions{Logger: slog.New(slog.DiscardHandler)})
	sess, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             endpoint,
		HTTPClient:           hc,
		DisableStandaloneSSE: true,
	}, nil)
	testkit.Check(t, err)
	return sess
}

func TestRESTCircuitBreakerAndTargetIsolation(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)

	dir := t.TempDir()
	var orderStatus atomic.Int32
	orderStatus.Store(http.StatusServiceUnavailable)
	var orderHits, supportHits atomic.Int32
	blockOrder := make(chan struct{})
	var blockActive atomic.Bool

	mux := http.NewServeMux()
	const doc = `{
  "openapi":"3.1.0","info":{"title":"Dual","version":"1"},
  "paths":{
    "/orders/{orderID}":{"get":{"operationId":"get_order","x-permission":"order.read","x-retry":{"allowed":false,"maxRetries":0},"responses":{"200":{"description":"ok"}}}},
    "/tickets/{ticketID}":{"get":{"operationId":"get_ticket","x-permission":"ticket.read","x-retry":{"allowed":false,"maxRetries":0},"responses":{"200":{"description":"ok"}}}}
  }
}`
	mux.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, doc)
	})
	mux.HandleFunc("GET /orders/{orderID}", func(w http.ResponseWriter, _ *http.Request) {
		orderHits.Add(1)
		if blockActive.Load() {
			<-blockOrder
		}
		st := int(orderStatus.Load())
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(st)
		io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("GET /tickets/{ticketID}", func(w http.ResponseWriter, _ *http.Request) {
		supportHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ticket":"T1"}`)
	})

	upstream := httptest.NewUnstartedServer(mux)
	defer upstream.Close()
	ports := demokit.DefaultPorts()
	ports.RESTProfile = upstream.Listener.Addr().String()
	testkit.Check(t, demokit.GenerateLegacy(dir, "../../review", ports))

	svcCfg, err := config.ServiceArgs("rest-profile", []string{"--config=" + filepath.Join(dir, "rest-profile/rest-profile.yaml")})
	testkit.Check(t, err)
	ident, err := svcCfg.Identity()
	testkit.Check(t, err)
	testkit.Write(t, svcCfg.Permissions, []byte(testOrderPermissions))
	pol, err := policy.New(svcCfg.Permissions, "order")
	testkit.Check(t, err)
	upstream.TLS = ident.ServerTLS(pol.Admit)
	upstream.StartTLS()

	routesYAML := `version: v1
services:
  order:
    address: ` + ports.RESTProfile + `
    openapi: /openapi.json
  support:
    address: ` + ports.RESTProfile + `
    openapi: /openapi.json
routes:
  - method: GET
    path: /orders/{orderID}
    target: order
    permission: order.read
  - method: GET
    path: /tickets/{ticketID}
    target: support
    permission: ticket.read
`
	testkit.Write(t, filepath.Join(dir, "gateway/routes.yaml"), []byte(routesYAML))
	testkit.Write(t, filepath.Join(dir, "gateway/permissions.yaml"), []byte(testOrderPermissions))
	usersPath := filepath.Join(dir, "gateway/users.yaml")
	usersRaw := bytes.ReplaceAll(testkit.Read(t, usersPath), []byte("NotesReader"), []byte("OrderReader"))
	usersRaw = bytes.ReplaceAll(usersRaw, []byte("ProjectsReader"), []byte("SupportReader"))
	testkit.Write(t, usersPath, usersRaw)

	cfg, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + filepath.Join(dir, "gateway/gateway.yaml")})
	testkit.Check(t, err)
	cfg.Targets = map[string]config.Target{
		"order": {
			Audience:   "order-fulfillment-api",
			ServerName: demokit.DNS("rest-profile"),
			Resilience: &config.TargetResilience{
				MaxConcurrentRequests: config.Int(1),
				Circuit: &config.Circuit{
					ConsecutiveFailures: config.Int(2),
					OpenDuration:        config.Duration(120 * time.Millisecond),
					HalfOpenProbes:      config.Int(1),
				},
			},
		},
		"support": {
			Audience:   "support-api",
			ServerName: demokit.DNS("rest-profile"),
		},
	}

	out := new(output)
	g, err := New(t.Context(), cfg, out, nil)
	testkit.Check(t, err)
	defer g.Close()
	g.directory.Refresh(t.Context(), g.routes.Services(), g.client, g.Monitor.Events())

	entry := httptest.NewUnstartedServer(g.Handler())
	entry.TLS = g.TLS.EntryTLS()
	entry.StartTLS()
	defer entry.Close()

	client := testkit.Client(t, dir, "", "")
	alex := testkit.Login(t, client, entry.URL, dir, "alex")
	sam := testkit.Login(t, client, entry.URL, dir, "sam")

	// 1) Two consecutive 503s open the "order" circuit.
	testkit.Request(t, client, "GET", entry.URL+"/orders/1", alex, nil, http.StatusServiceUnavailable)
	testkit.Request(t, client, "GET", entry.URL+"/orders/2", alex, nil, http.StatusServiceUnavailable)
	if orderHits.Load() != 2 {
		t.Fatalf("expected 2 upstream hits, got %d", orderHits.Load())
	}

	// 2) Next authorized call fails fast with UPSTREAM_UNAVAILABLE and Retry-After (0 upstream calls).
	h, b := testkit.Request(t, client, "GET", entry.URL+"/orders/3", alex, nil, http.StatusServiceUnavailable)
	if h.Get("Retry-After") == "" || !strings.Contains(string(b), `"code":"UPSTREAM_UNAVAILABLE"`) || orderHits.Load() != 2 {
		t.Fatalf("circuit did not fail fast: hits=%d h=%v body=%s", orderHits.Load(), h, string(b))
	}

	// 3) Unauthorized user (sam lacks order.read) still gets 403 ACCESS_DENIED while circuit is open.
	_, b403 := testkit.Request(t, client, "GET", entry.URL+"/orders/3", sam, nil, http.StatusForbidden)
	if !strings.Contains(string(b403), `"code":"ACCESS_DENIED"`) {
		t.Fatalf("expected ACCESS_DENIED for unauthorized user, got %s", string(b403))
	}

	// 4) Other target ("support") is unaffected.
	testkit.Request(t, client, "GET", entry.URL+"/tickets/T1", sam, nil, http.StatusOK)
	if supportHits.Load() != 1 {
		t.Fatalf("support should remain available, hits=%d", supportHits.Load())
	}

	// 5) Wait past openDuration; upstream recovers -> probe succeeds -> circuit closes.
	orderStatus.Store(http.StatusOK)
	time.Sleep(150 * time.Millisecond)
	testkit.Request(t, client, "GET", entry.URL+"/orders/4", alex, nil, http.StatusOK)
	if orderHits.Load() != 3 {
		t.Fatalf("expected recovery probe hit, got %d", orderHits.Load())
	}
	if !strings.Contains(out.Text(), `"event":"circuit_opened"`) || !strings.Contains(out.Text(), `"event":"circuit_closed"`) {
		t.Fatalf("missing circuit transition events:\n%s", out.Text())
	}

	// 6) Per-target concurrency isolation: saturate order (limit=1), second order call gets 503 while support succeeds.
	blockActive.Store(true)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		testkit.Request(t, client, "GET", entry.URL+"/orders/5", alex, nil, http.StatusOK)
	}()
	// Wait until the first request enters the handler.
	for deadline := time.Now().Add(2 * time.Second); orderHits.Load() < 4; {
		if time.Now().After(deadline) {
			t.Fatal("first order request did not reach upstream")
		}
		time.Sleep(5 * time.Millisecond)
	}
	hShed, bShed := testkit.Request(t, client, "GET", entry.URL+"/orders/6", alex, nil, http.StatusServiceUnavailable)
	if hShed.Get("Retry-After") == "" || !strings.Contains(string(bShed), `"code":"OVERLOADED"`) {
		t.Fatalf("expected per-target 503 OVERLOADED, got h=%v body=%s", hShed, string(bShed))
	}
	// Support remains unaffected while order is saturated.
	testkit.Request(t, client, "GET", entry.URL+"/tickets/T2", sam, nil, http.StatusOK)
	close(blockOrder)
	wg.Wait()
}

func TestMCPCircuitBreakerToolAndResource(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)

	dir := t.TempDir()
	var failUpstream atomic.Bool
	var returnRPCError atomic.Bool
	var upstreamToolCalls, upstreamResCalls atomic.Int32
	var canceledResource atomic.Bool

	mcpSrv := mcp.NewServer(&mcp.Implementation{Name: "mcp-notes", Version: "1"}, &mcp.ServerOptions{Logger: slog.New(slog.DiscardHandler)})
	mcpSrv.AddTool(&mcp.Tool{
		Name:        "get_note",
		InputSchema: map[string]any{"type": "object"},
		Meta:        mcp.Meta{catalog.MetaKey: "note.read", catalog.RetryKey: retry.Policy{}},
	}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		upstreamToolCalls.Add(1)
		if returnRPCError.Load() {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "bad input"}
		}
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "business error"}}}, nil
	})
	mcpSrv.AddResource(&mcp.Resource{
		URI:      "ui://notes/view.html",
		Name:     "View",
		MIMEType: "text/html",
		Meta:     mcp.Meta{catalog.MetaKey: "note.read"},
	}, func(ctx context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		if upstreamResCalls.Add(1) == 1 {
			select {
			case <-ctx.Done():
				canceledResource.Store(true)
				return nil, ctx.Err()
			case <-time.After(3 * time.Second):
				t.Error("resource read missed cancellation")
			}
		}
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "ui://notes/view.html", MIMEType: "text/html", Text: "<p>ok</p>"}}}, nil
	})
	sdkHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpSrv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, PropagateRequestCancellation: true})

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if failUpstream.Load() && r.Header.Get("Authorization") != "" {
			upstreamToolCalls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		sdkHandler.ServeHTTP(w, r)
	})
	upstream := httptest.NewUnstartedServer(mux)
	defer upstream.Close()

	ports := demokit.DefaultPorts()
	ports.MCPNotes = upstream.Listener.Addr().String()
	testkit.Check(t, demokit.GenerateLegacy(dir, "../../review", ports))

	svcCfg, err := config.ServiceArgs("mcp-notes", []string{"--config=" + filepath.Join(dir, "mcp-notes/mcp-notes.yaml")})
	testkit.Check(t, err)
	ident, err := svcCfg.Identity()
	testkit.Check(t, err)
	pol, err := policy.New(svcCfg.Permissions, "mcp-notes")
	testkit.Check(t, err)
	upstream.TLS = ident.ServerTLS(pol.Admit)
	upstream.StartTLS()

	cfg, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + filepath.Join(dir, "gateway/gateway.yaml")})
	testkit.Check(t, err)
	tCfg := cfg.Targets["mcp-notes"]
	tCfg.Resilience = &config.TargetResilience{
		Circuit: &config.Circuit{
			ConsecutiveFailures: config.Int(2),
			OpenDuration:        config.Duration(5 * time.Second),
		},
	}
	cfg.Targets["mcp-notes"] = tCfg

	out := new(output)
	g, err := New(t.Context(), cfg, out, nil)
	testkit.Check(t, err)
	defer g.Close()
	g.directory.Refresh(t.Context(), g.routes.Services(), g.client, g.Monitor.Events())

	entry := httptest.NewUnstartedServer(g.Handler())
	entry.TLS = g.TLS.EntryTLS()
	entry.StartTLS()
	defer entry.Close()

	client := testkit.Client(t, dir, "", "")
	alex := testkit.Login(t, client, entry.URL, dir, "alex")
	sess := connectMCP(t, client, entry.URL+"/mcp/notes", alex)
	defer sess.Close()

	// 1) Tool isError=true and JSON-RPC errors are business errors and never trip the circuit.
	for range 3 {
		res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_note", Arguments: map[string]any{"noteID": "N1"}})
		if err != nil || !res.IsError {
			t.Fatalf("expected isError tool result, got res=%+v err=%v", res, err)
		}
	}
	returnRPCError.Store(true)
	for range 3 {
		res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_note", Arguments: map[string]any{"noteID": "N1"}})
		if err != nil || !res.IsError {
			t.Fatalf("expected tool failure wrapper for upstream rpc error, got res=%+v err=%v", res, err)
		}
	}
	if g.targetBreaker("mcp-notes").State() != resilience.StateClosed {
		t.Fatal("business errors / JSON-RPC errors tripped MCP circuit breaker")
	}
	returnRPCError.Store(false)

	// 2) Two upstream HTTP 503 failures trip the circuit.
	beforeFail := upstreamToolCalls.Load()
	failUpstream.Store(true)
	for range 2 {
		res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_note", Arguments: map[string]any{"noteID": "N1"}})
		if err != nil || !res.IsError {
			t.Fatalf("expected tool failure on 503, got res=%+v err=%v", res, err)
		}
	}
	if g.targetBreaker("mcp-notes").State() != resilience.StateOpen {
		t.Fatalf("expected circuit open, got %v", g.targetBreaker("mcp-notes").State())
	}
	afterTrip := upstreamToolCalls.Load()
	if afterTrip-beforeFail != 2 {
		t.Fatalf("expected 2 calls to trip circuit, got %d", afterTrip-beforeFail)
	}

	// Capacity is checked before the open circuit. A resource failure
	// stays a JSON-RPC error and a hidden tool cannot claim a target slot.
	g.targetSems["mcp-notes"] = resilience.NewSemaphore(1)
	free, _ := g.targetSemaphore("mcp-notes").TryAcquire()
	overload, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_note", Arguments: map[string]any{"noteID": "N1"}})
	testkit.Check(t, err)
	expectCode(t, overload, "OVERLOADED")
	var rpc *jsonrpc.Error
	if _, err := sess.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://notes/view.html"}); !errors.As(err, &rpc) || rpc.Code != -32603 {
		t.Fatalf("resource refusal: %v", err)
	}
	if _, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "hidden"}); err == nil {
		t.Fatal("hidden tool reached target check")
	}
	free()
	// 3) Next tool call fails fast with isError=true and 0 upstream calls, logging decision=allow outcome=error reason=circuit_open.
	res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_note", Arguments: map[string]any{"noteID": "N1"}})
	if err != nil || !res.IsError || upstreamToolCalls.Load() != afterTrip {
		t.Fatalf("open circuit did not fail fast for tool call: res=%+v err=%v calls=%d", res, err, upstreamToolCalls.Load())
	}

	expectCode(t, res, "CIRCUIT_OPEN")
	scrape := toolMetrics(t, &fixture{dir: dir, g: g})
	metrics := scrape()
	expectToolCount(t, metrics, "mcp-notes", "overloaded", 1)
	expectToolCount(t, metrics, "mcp-notes", "circuit_open", 1)
	if !strings.Contains(metrics, `gateway_requests_shed_total{scope="target",target="mcp-notes"} 2`) || !strings.Contains(metrics, `gateway_upstream_circuit_rejections_total{protocol="MCP",target="mcp-notes"} 1`) {
		t.Fatal("wrong admission attribution")
	}
	// 4) Resource read against open circuit returns JSON-RPC internal error with 0 upstream calls.
	if _, err := sess.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://notes/view.html"}); err == nil || upstreamResCalls.Load() != 0 {
		t.Fatalf("open circuit did not reject resource read: err=%v resCalls=%d", err, upstreamResCalls.Load())
	}

	if !strings.Contains(out.Text(), `"reason":"circuit_open"`) {
		t.Fatalf("missing circuit_open access record:\n%s", out.Text())
	}

	// A canceled resource read releases the same permit without counting a tool.
	failUpstream.Store(false)
	g.breakers["mcp-notes"] = resilience.NewBreaker(resilience.BreakerConfig{ConsecutiveFailures: 1})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	params := &mcp.ReadResourceParams{URI: "ui://notes/view.html"}
	stopped := make(chan error, 1)
	go func() { _, err := sess.ReadResource(ctx, params); stopped <- err }()
	waitForTool(t, func() bool { return upstreamResCalls.Load() == 1 })
	cancel()
	if err := <-stopped; err == nil {
		t.Fatal("client did not cancel")
	}
	waitForTool(t, func() bool {
		if !canceledResource.Load() {
			return false
		}
		for _, a := range parseAccessLogs(t, out.Text()) {
			if a["operation"] == "resources/read" && a["reason"] == "canceled" && a["mcp_error"] == float64(0) {
				return true
			}
		}
		return false
	})
	_, err = sess.ReadResource(t.Context(), params)
	testkit.Check(t, err)
	if upstreamResCalls.Load() != 2 {
		t.Fatal("resource replayed or failed to recover")
	}
	expectToolCount(t, scrape(), "mcp-notes", "canceled", 0)

}

func TestPerTargetTimeoutsAndWriteTimeout(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)

	dir := t.TempDir()
	mux := http.NewServeMux()
	const doc = `{
  "openapi":"3.1.0","info":{"title":"Timeout","version":"1"},
  "paths":{
    "/orders/{orderID}":{"get":{"operationId":"get_order","x-permission":"order.read","x-retry":{"allowed":false,"maxRetries":0},"responses":{"200":{"description":"ok"}}}},
    "/tickets/{ticketID}":{"get":{"operationId":"get_ticket","x-permission":"ticket.read","x-retry":{"allowed":false,"maxRetries":0},"responses":{"200":{"description":"ok"}}}}
  }
}`
	mux.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, doc)
	})
	slowHandler := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(140 * time.Millisecond):
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"ok":true}`)
		case <-r.Context().Done():
		}
	}
	mux.HandleFunc("GET /orders/{orderID}", slowHandler)
	mux.HandleFunc("GET /tickets/{ticketID}", slowHandler)

	upstream := httptest.NewUnstartedServer(mux)
	defer upstream.Close()
	ports := demokit.DefaultPorts()
	ports.RESTProfile = upstream.Listener.Addr().String()
	testkit.Check(t, demokit.GenerateLegacy(dir, "../../review", ports))

	svcCfg, err := config.ServiceArgs("rest-profile", []string{"--config=" + filepath.Join(dir, "rest-profile/rest-profile.yaml")})
	testkit.Check(t, err)
	ident, err := svcCfg.Identity()
	testkit.Check(t, err)
	testkit.Write(t, svcCfg.Permissions, []byte(testOrderPermissions))
	pol, err := policy.New(svcCfg.Permissions, "order")
	testkit.Check(t, err)
	upstream.TLS = ident.ServerTLS(pol.Admit)
	upstream.StartTLS()

	testkit.Write(t, filepath.Join(dir, "gateway/routes.yaml"), []byte(`version: v1
services:
  order:
    address: `+ports.RESTProfile+`
    openapi: /openapi.json
  support:
    address: `+ports.RESTProfile+`
    openapi: /openapi.json
routes:
  - method: GET
    path: /orders/{orderID}
    target: order
    permission: order.read
  - method: GET
    path: /tickets/{ticketID}
    target: support
    permission: ticket.read
`))
	testkit.Write(t, filepath.Join(dir, "gateway/permissions.yaml"), []byte(testOrderPermissions))
	usersPath := filepath.Join(dir, "gateway/users.yaml")
	usersRaw := bytes.ReplaceAll(testkit.Read(t, usersPath), []byte("NotesReader"), []byte("OrderReader"))
	usersRaw = bytes.ReplaceAll(usersRaw, []byte("ProjectsReader"), []byte("SupportReader"))
	testkit.Write(t, usersPath, usersRaw)

	cfg, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + filepath.Join(dir, "gateway/gateway.yaml")})
	testkit.Check(t, err)
	cfg.RESTTimeout = 60 * time.Millisecond
	cfg.Targets = map[string]config.Target{
		"order": {
			Audience:    "order-fulfillment-api",
			ServerName:  demokit.DNS("rest-profile"),
			RESTTimeout: config.Duration(400 * time.Millisecond),
			MCPTimeout:  config.Duration(60 * time.Second),
		},
		"support": {
			Audience:   "support-api",
			ServerName: demokit.DNS("rest-profile"),
		},
	}

	g, err := New(t.Context(), cfg, io.Discard, nil)
	testkit.Check(t, err)
	defer g.Close()
	if g.Host.WriteTimeout != 70*time.Second {
		t.Fatalf("expected WriteTimeout=70s derived from 60s MCPTimeout + 10s, got %v", g.Host.WriteTimeout)
	}
	g.directory.Refresh(t.Context(), g.routes.Services(), g.client, g.Monitor.Events())

	entry := httptest.NewUnstartedServer(g.Handler())
	entry.TLS = g.TLS.EntryTLS()
	entry.StartTLS()
	defer entry.Close()

	client := testkit.Client(t, dir, "", "")
	alex := testkit.Login(t, client, entry.URL, dir, "alex")
	sam := testkit.Login(t, client, entry.URL, dir, "sam")

	// Overridden target (400ms) completes the 140ms call; unoverridden target (60ms) times out with 504.
	testkit.Request(t, client, "GET", entry.URL+"/orders/1", alex, nil, http.StatusOK)
	testkit.Request(t, client, "GET", entry.URL+"/tickets/T1", sam, nil, http.StatusGatewayTimeout)
}

func TestForwardHeadersAndGzipPassthrough(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)

	dir := t.TempDir()
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, err := io.WriteString(gzw, `{"payload":"compressed-body"}`)
	testkit.Check(t, err)
	testkit.Check(t, gzw.Close())
	gzBytes := gzBuf.Bytes()

	var seenHeaders http.Header
	var mu sync.Mutex
	mux := http.NewServeMux()
	const doc = `{
  "openapi":"3.1.0","info":{"title":"Headers","version":"1"},
  "paths":{
    "/orders/{orderID}":{
      "get":{"operationId":"get_order","x-permission":"order.read","x-retry":{"allowed":false,"maxRetries":0},"responses":{"200":{"description":"ok"}}},
      "put":{"operationId":"update_order","x-permission":"order.read","x-retry":{"allowed":false,"maxRetries":0},"responses":{"200":{"description":"ok"}}}
    }
  }
}`
	mux.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, doc)
	})
	mux.HandleFunc("/orders/{orderID}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenHeaders = r.Header.Clone()
		mu.Unlock()
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzBytes)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"payload":"plain-body"}`)
	})

	upstream := httptest.NewUnstartedServer(mux)
	defer upstream.Close()
	ports := demokit.DefaultPorts()
	ports.RESTProfile = upstream.Listener.Addr().String()
	testkit.Check(t, demokit.GenerateLegacy(dir, "../../review", ports))

	svcCfg, err := config.ServiceArgs("rest-profile", []string{"--config=" + filepath.Join(dir, "rest-profile/rest-profile.yaml")})
	testkit.Check(t, err)
	ident, err := svcCfg.Identity()
	testkit.Check(t, err)
	testkit.Write(t, svcCfg.Permissions, []byte(testOrderPermissions))
	pol, err := policy.New(svcCfg.Permissions, "order")
	testkit.Check(t, err)
	upstream.TLS = ident.ServerTLS(pol.Admit)
	upstream.StartTLS()

	testkit.Write(t, filepath.Join(dir, "gateway/routes.yaml"), []byte(`version: v1
services:
  order:
    address: `+ports.RESTProfile+`
    openapi: /openapi.json
routes:
  - method: GET
    path: /orders/{orderID}
    target: order
    permission: order.read
  - method: PUT
    path: /orders/{orderID}
    target: order
    permission: order.read
`))
	testkit.Write(t, filepath.Join(dir, "gateway/permissions.yaml"), []byte(testOrderPermissions))
	usersPath := filepath.Join(dir, "gateway/users.yaml")
	testkit.Write(t, usersPath, bytes.ReplaceAll(testkit.Read(t, usersPath), []byte("NotesReader"), []byte("OrderReader")))

	cfg, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + filepath.Join(dir, "gateway/gateway.yaml")})
	testkit.Check(t, err)
	cfg.Targets = map[string]config.Target{
		"order": {Audience: "order-fulfillment-api", ServerName: demokit.DNS("rest-profile")},
	}
	g, err := New(t.Context(), cfg, io.Discard, nil)
	testkit.Check(t, err)
	defer g.Close()
	g.directory.Refresh(t.Context(), g.routes.Services(), g.client, g.Monitor.Events())

	entry := httptest.NewUnstartedServer(g.Handler())
	entry.TLS = g.TLS.EntryTLS()
	entry.StartTLS()
	defer entry.Close()

	baseClient := testkit.Client(t, dir, "", "")
	alex := testkit.Login(t, baseClient, entry.URL, dir, "alex")
	// Disable client auto-decompression so we verify exact gzip passthrough bytes.
	tr := baseClient.Transport.(*http.Transport).Clone()
	tr.DisableCompression = true
	rawClient := &http.Client{Transport: tr}

	// 1) Gzip request: exact compressed bytes streamed through untouched.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, entry.URL+"/orders/42", nil)
	testkit.Check(t, err)
	req.Header.Set("Authorization", "Bearer "+alex)
	req.Header.Set("Accept-Encoding", "gzip")
	res, err := rawClient.Do(req)
	testkit.Check(t, err)
	gotBody, err := io.ReadAll(res.Body)
	res.Body.Close()
	testkit.Check(t, err)
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Encoding") != "gzip" || !bytes.Equal(gotBody, gzBytes) {
		t.Fatalf("gzip passthrough failed: status=%d ce=%q len=%d wantLen=%d", res.StatusCode, res.Header.Get("Content-Encoding"), len(gotBody), len(gzBytes))
	}

	// 2) Plain request with no Accept-Encoding: upstream gets no Accept-Encoding, client gets plain JSON.
	req2, err := http.NewRequestWithContext(t.Context(), http.MethodPut, entry.URL+"/orders/42", strings.NewReader(`{"x":1}`))
	testkit.Check(t, err)
	req2.Header.Set("Authorization", "Bearer "+alex)
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("If-Match", `"v3"`)
	req2.Header.Set("Idempotency-Key", "k1")
	req2.Header.Set("Cookie", "sid=secret")
	req2.Header.Set("X-Forwarded-For", "198.51.100.7")
	res2, err := rawClient.Do(req2)
	testkit.Check(t, err)
	body2, _ := io.ReadAll(res2.Body)
	res2.Body.Close()
	if res2.StatusCode != http.StatusOK || res2.Header.Get("Content-Encoding") != "" || string(body2) != `{"payload":"plain-body"}` {
		t.Fatalf("plain passthrough failed: status=%d ce=%q body=%s", res2.StatusCode, res2.Header.Get("Content-Encoding"), string(body2))
	}
	mu.Lock()
	defer mu.Unlock()
	if seenHeaders.Get("Accept-Encoding") != "" {
		t.Fatalf("Gateway injected Accept-Encoding when client sent none: %q", seenHeaders.Get("Accept-Encoding"))
	}
	if seenHeaders.Get("If-Match") != `"v3"` || seenHeaders.Get("Idempotency-Key") != "k1" {
		t.Fatalf("allowed headers dropped: %v", seenHeaders)
	}
	if seenHeaders.Get("Cookie") != "" || seenHeaders.Get("X-Forwarded-For") != "" {
		t.Fatalf("forbidden headers leaked upstream: %v", seenHeaders)
	}
}

func TestUnchangedCatalogRefreshReusesMCPHandlerCache(t *testing.T) {
	f := setup(t, "local")
	view := f.g.routes.For(f.g.Rules.Grants([]string{"OrderReader"}, nil))
	h1 := f.g.mcpHandler("orders", view)
	gen1 := f.g.directory.Generation()

	// Refresh with unchanged upstream catalog.
	f.refresh(t)
	if f.g.directory.Generation() != gen1 {
		t.Fatalf("unchanged refresh bumped generation from %d to %d", gen1, f.g.directory.Generation())
	}
	h2 := f.g.mcpHandler("orders", view)
	if reflect.ValueOf(h1).Pointer() != reflect.ValueOf(h2).Pointer() {
		t.Fatal("cached MCP handler was invalidated despite unchanged catalog refresh")
	}
}

// Keep unused imports check clean if needed.
var (
	_ = auth.User{}
	_ = jwtkeys.Verifier{}
	_ = telemetry.Access{}
)

func TestTwoSlowTargetsAndHealthyTool(t *testing.T) {
	for _, limit := range []int{5, 4} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			f, alex := setupLocalWithAnonymousGroup(t)
			g := f.g
			sam := testkit.Login(t, f.c, f.url, f.dir, "sam")
			svc := g.routes.Services()
			f.upstream.document.Store(strings.Replace(openapi, `"paths":{`, `"paths":{"/tickets/{ticketID}":{"get":{"operationId":"get_ticket","x-permission":"ticket.read","x-retry":{"allowed":false,"maxRetries":0}}},`, 1))
			g.directory.Refresh(t.Context(), svc, g.client, g.Monitor.Events())
			g.globalSem = resilience.NewSemaphore(limit)
			unblock := make(chan struct{})
			free := sync.OnceFunc(func() { close(unblock) })
			defer free()
			var pending, healthy atomic.Int32
			respond := func(r *http.Request, body string) *http.Response {
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
			}
			for _, name := range []string{"order", "support"} {
				g.targetSems[name] = resilience.NewSemaphore(2)
				g.forwardClient(name, svc[name]).Transport = testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
					pending.Add(1)
					select {
					case <-unblock:
					case <-r.Context().Done():
						return nil, r.Context().Err()
					}
					return respond(r, `{"data":{},"meta":{"traceId":"ok"}}`), nil
				})
			}
			hc := g.client("a2ui", svc["a2ui"])
			base := hc.Transport
			hc.Transport = testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					raw, _ := io.ReadAll(r.Body)
					r.Body.Close()
					r.Body = io.NopCloser(bytes.NewReader(raw))
					var in struct {
						Method string
						ID     json.RawMessage
					}
					_ = json.Unmarshal(raw, &in)
					if in.Method == "tools/call" {
						healthy.Add(1)
						return respond(r, `{"jsonrpc":"2.0","id":`+string(in.ID)+`,"result":{"content":[]}}`), nil
					}
				}
				return base.RoundTrip(r)
			})
			var wg sync.WaitGroup
			for path, tok := range map[string]string{"/orders/42": alex, "/tickets/T1": sam} {
				for range 2 {
					wg.Go(func() {
						req, _ := http.NewRequestWithContext(t.Context(), "GET", f.url+path, nil)
						req.Header.Set("Authorization", "Bearer "+tok)
						res, err := f.c.Do(req)
						if err != nil {
							t.Error(err)
							return
						}
						res.Body.Close()
						if res.StatusCode != 200 {
							t.Errorf("%s: %d", path, res.StatusCode)
						}
					})
				}
			}
			waitForTool(t, func() bool { return pending.Load() == 4 })
			control := func(want int) {
				res, body := doRawMCP(t, f.c, "POST", f.url+"/mcp/a2ui", "", "2025-11-25", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"not_configured","arguments":{}}}`))
				if res.StatusCode != want || want == 503 && (len(body) > 0 || res.Header.Get("Retry-After") == "") || want == 200 && (!bytes.Contains(body, []byte(`"result"`)) || bytes.Contains(body, []byte(`"isError":true`))) {
					t.Fatalf("control: %d %s", res.StatusCode, body)
				}
			}
			if limit == 5 {
				control(200)
				h, b := testkit.Request(t, f.c, "GET", f.url+"/orders/42", alex, nil, 503)
				if h.Get("Retry-After") == "" || !bytes.Contains(b, []byte("OVERLOADED")) {
					t.Fatal("missing target refusal")
				}
				testkit.Request(t, f.c, "GET", f.url+"/orders/42", sam, nil, 403)
			} else {
				control(503)
			}
			free()
			wg.Wait()
			control(200)
			data := toolMetrics(t, f)()
			if limit == 4 && (!strings.Contains(data, `gateway_requests_shed_total{scope="global",target="none"} 1`) || strings.Contains(data, `gateway_requests_shed_total{scope="target"`)) {
				t.Fatal("unexpected target shed")
			}
			if healthy.Load() != int32(limit-3) || pending.Load() != 4 {
				t.Fatal("extra sends")
			}
			expectToolCount(t, data, "a2ui", "success", limit-3)
			expectToolCount(t, data, "a2ui", "overloaded", 0)
		})
	}
}
