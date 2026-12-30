package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/resilience"
	"example.com/mcp-gateway/internal/telemetry"
	"example.com/mcp-gateway/internal/testkit"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func toolPost(ctx context.Context, url, tok, ver, id string) *http.Request {
	params := map[string]any{"name": "get_order", "arguments": map[string]string{"orderID": id}}
	if ver == "2026-07-28" {
		params["_meta"] = map[string]any{mcp.MetaKeyProtocolVersion: ver, mcp.MetaKeyClientInfo: map[string]string{"name": "test", "version": "1"}, mcp.MetaKeyClientCapabilities: map[string]any{}}
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "tools/call", "id": 7, "params": params})
	req, _ := http.NewRequestWithContext(ctx, "POST", url+"/mcp/orders", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Mcp-Protocol-Version", ver)
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "get_order")
	return req
}

func toolMetrics(t *testing.T, f *fixture) func() string {
	t.Helper()
	srv := httptest.NewUnstartedServer(f.g.Monitor.Metrics(f.g.Rules))
	srv.TLS = f.g.TLS.ServerTLS(f.g.Rules.Admit)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c := testkit.Client(t, f.dir, "client", demokit.DNS("gateway"))
	return func() string {
		_, raw := testkit.Request(t, c, "GET", srv.URL+"/metrics", "", nil, 200)
		return string(raw)
	}
}

func expectToolCount(t *testing.T, metrics, target, result string, count int) {
	t.Helper()
	want := fmt.Sprintf("gateway_mcp_tool_calls_total{result=%q,target=%q} %d\n", result, target, count)
	if !strings.Contains(metrics, want) {
		t.Fatalf("missing %s", want)
	}
}

func expectCode(t *testing.T, res *mcp.CallToolResult, code string) {
	t.Helper()
	if res == nil || !res.IsError || res.Meta[toolErrorKey] != code || len(res.Content) != 1 {
		t.Fatalf("expected %s, got %+v", code, res)
	}
	msg := res.Content[0].(*mcp.TextContent).Text
	unsent := code == "CIRCUIT_OPEN" || code == "OVERLOADED"
	if !strings.Contains(msg, "Do not retry automatically.") || strings.Contains(msg, "was not sent") != unsent || !unsent && !strings.Contains(msg, "outcome is unknown. Check the operation status first.") {
		t.Fatal(msg)
	}
}

func TestToolWireAndCounters(t *testing.T) {
	f := setup(t, "local")
	scrape := toolMetrics(t, f)
	first := scrape()
	results := strings.Fields("success tool_error invalid_params canceled gateway_error overloaded circuit_open upstream_timeout upstream_failure")
	for target := range f.g.cfg.Targets {
		for _, result := range results {
			expectToolCount(t, first, target, result, 0)
		}
	}
	tok := f.token(t)
	g := f.g
	g.targetSems["order"] = resilience.NewSemaphore(1)
	client := g.client("order", g.routes.Services()["order"])
	base := client.Transport
	var sends atomic.Int32
	var mode atomic.Value
	client.Transport = testkit.RoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") == "" {
			return base.RoundTrip(req)
		}
		sends.Add(1)
		setting := mode.Load().(string)
		switch setting {
		case "upstream_failure":
			return nil, errors.New("private-transport")
		case "upstream_timeout":
			return nil, context.DeadlineExceeded
		case "invalid_params", "rpc":
			var msg struct{ ID json.RawMessage }
			_ = json.NewDecoder(req.Body).Decode(&msg)
			req.Body.Close()
			code := -32602
			if setting == "rpc" {
				code = -32603
			}
			raw := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":%d,"message":"private-upstream"}}`, msg.ID, code)
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
		}
		return base.RoundTrip(req)
	})
	before := f.gatewayMetrics()
	for _, ver := range gatewayMCPProtocolVersions {
		for _, tc := range []struct {
			cause, id, code string
			sent            bool
		}{
			{"overloaded", "42", "OVERLOADED", false},
			{"success", "42", "", true},
			{"tool_error", "77", "", true},
			{"invalid_params", "42", "", true},
			{"local", "bad/id", "", false},
			{"gateway_error", "42", "", false},
			{"upstream_failure", "42", "UPSTREAM_FAILURE", true},
			{"upstream_timeout", "42", "UPSTREAM_TIMEOUT", true},
			{"rpc", "42", "UPSTREAM_FAILURE", true},
		} {
			mode.Store(tc.cause)
			orig := g.cfg.Targets["order"]
			if tc.cause == "gateway_error" {
				cfg := orig
				cfg.Audience = ""
				g.cfg.Targets["order"] = cfg
			}
			release := func() {}
			if tc.cause == "overloaded" {
				release, _ = g.targetSemaphore("order").TryAcquire()
			}
			prior := sends.Load()
			res, err := f.c.Do(toolPost(t.Context(), f.url, tok, ver, tc.id))
			testkit.Check(t, err)
			raw, err := io.ReadAll(res.Body)
			res.Body.Close()
			testkit.Check(t, err)
			release()
			if tc.cause == "gateway_error" {
				g.cfg.Targets["order"] = orig
			}
			var wire struct {
				ID     int
				Result *mcp.CallToolResult
				Error  *jsonrpc.Error
			}
			if err = json.Unmarshal(raw, &wire); err != nil || wire.ID != 7 || bytes.Contains(raw, []byte("private-")) {
				t.Fatalf("%s %s: %s %v", ver, tc.cause, raw, err)
			}
			expected := int32(0)
			if tc.sent {
				expected = 1
			}
			if sends.Load()-prior != expected {
				t.Fatalf("%s %s: sends=%d", ver, tc.cause, sends.Load()-prior)
			}
			logs := parseAccessLogs(t, f.out.Text())
			audit := logs[len(logs)-1]
			reason := tc.cause
			switch reason {
			case "local":
				reason = "invalid_params"
			case "rpc":
				reason = "upstream_failure"
			case "success":
				reason = ""
			}
			if audit["trace_id"] != res.Header.Get("X-Trace-Id") || audit["reason"] != reason || audit["retry_count"] != float64(0) || audit["decision"] != "allow" {
				t.Fatalf("%s %s: %s audit=%v", ver, tc.cause, raw, audit)
			}
			if tc.cause == "local" {
				status := 200
				if ver == "2026-07-28" {
					status = 400
				}
				if res.StatusCode != status || wire.Error == nil || wire.Error.Code != -32602 || audit["mcp_error"] != float64(-32602) {
					t.Fatalf("local validation: %d %s %v", res.StatusCode, raw, audit)
				}
				continue
			}
			if res.StatusCode != 200 || wire.Error != nil || wire.Result == nil || wire.Result.IsError != (tc.cause != "success") || audit["mcp_error"] != float64(0) || audit["http_status"] != float64(200) {
				t.Fatalf("%s %s: %s %v", ver, tc.cause, raw, audit)
			}
			if ver == "2026-07-28" && !bytes.Contains(raw, []byte(`"resultType":"complete"`)) {
				t.Fatalf("missing result type: %s", raw)
			}
			if tc.cause == "invalid_params" && !bytes.Contains(raw, []byte("Check the tool arguments")) {
				t.Fatal("missing safe parameter guidance")
			}
			if tc.code != "" {
				expectCode(t, wire.Result, tc.code)
			} else if wire.Result.Meta[toolErrorKey] != nil {
				t.Fatal("unexpected Gateway code")
			}
			var legacy struct {
				Result struct {
					IsError bool
					Content []struct{ Text string }
				}
			}
			testkit.Check(t, json.Unmarshal(raw, &legacy))
			if legacy.Result.IsError != wire.Result.IsError || len(legacy.Result.Content) != 1 {
				t.Fatal("legacy reader mismatch")
			}
		}
	}
	_, err := g.routes.Reload()
	testkit.Check(t, err)
	_, err = g.Rules.Reload()
	testkit.Check(t, err)
	data := scrape()
	for k, n := range map[string]int{"success": 3, "tool_error": 3, "invalid_params": 6, "overloaded": 3, "gateway_error": 3, "upstream_failure": 6, "upstream_timeout": 3, "canceled": 0, "circuit_open": 0} {
		expectToolCount(t, data, "order", k, n)
	}
	after := f.gatewayMetrics()
	after.Delta(t, before, testkit.Series{Protocol: "MCP", Operation: "get_order", Target: "order", Decision: "allow", Outcome: "error"}, 24)
	after.Delta(t, before, testkit.Series{Protocol: "MCP", Operation: "get_order", Target: "order"}, 0)
}

func TestToolResultReservation(t *testing.T) {
	nested := map[string]any{toolErrorKey: "nested"}
	for _, failed := range []bool{true, false} {
		in := &mcp.CallToolResult{Meta: mcp.Meta{toolErrorKey: "OVERLOADED", "keep": nested}, IsError: failed, Content: []mcp.Content{&mcp.TextContent{Text: "business"}}, StructuredContent: nested}
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				got, err := finishToolCall(&telemetry.Access{}, in, nil)
				if err != nil || got == in || got.IsError != failed || got.Meta[toolErrorKey] != nil || got.Meta["keep"].(map[string]any)[toolErrorKey] != "nested" || got.Content[0] != in.Content[0] || got.StructuredContent.(map[string]any)[toolErrorKey] != "nested" {
					t.Error("bad metadata filtering")
				}
				got.Meta["extra"] = true
			})
		}
		wg.Wait()
		if len(in.Meta) != 2 || in.Meta[toolErrorKey] != "OVERLOADED" {
			t.Fatal("mutated original")
		}
	}
}

func waitForTool(t *testing.T, ok func() bool) {
	t.Helper()
	end := time.Now().Add(time.Second)
	for !ok() {
		if time.Now().After(end) {
			t.Fatal("no progress within 1s")
		}
		time.Sleep(time.Millisecond)
	}
}

// The client, Gateway and upstream each observe cancellation independently.
func TestToolDisconnect(t *testing.T) {
	f := setup(t, "local")
	tok := f.token(t)
	g := f.g
	g.targetSems["order"] = resilience.NewSemaphore(1)
	g.globalSem = resilience.NewSemaphore(2)
	g.breakers["order"] = resilience.NewBreaker(resilience.BreakerConfig{ConsecutiveFailures: 2})
	c := g.client("order", g.routes.Services()["order"])
	base := c.Transport
	var started, aborted atomic.Int32
	release := make(chan struct{}, 2)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct{ ID json.RawMessage }
		_ = json.NewDecoder(r.Body).Decode(&msg)
		started.Add(1)
		select {
		case <-release:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[]}}`, msg.ID)
		case <-r.Context().Done():
			aborted.Add(1)
		case <-time.After(3 * time.Second):
			t.Error("upstream still running")
		}
	}))
	defer backend.Close()
	c.Transport = testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") == "" {
			return base.RoundTrip(r)
		}
		req := r.Clone(r.Context())
		req.URL.Scheme = "http"
		req.URL.Host = backend.Listener.Addr().String()
		return backend.Client().Transport.RoundTrip(req)
	})
	var count int32
	for _, v := range []string{"2025-06-18", "2025-11-25", "2026-07-28", "2026-07-28", "2026-07-28", "2026-07-28", "2026-07-28"} {
		count++
		ctx, cancel := context.WithCancel(t.Context())
		req := toolPost(ctx, f.url, tok, v, "42")
		done := make(chan error, 1)
		go func() {
			res, err := f.c.Do(req)
			if res != nil {
				res.Body.Close()
			}
			done <- err
		}()
		waitForTool(t, func() bool { return started.Load() == count })
		cancel()
		if !errors.Is(<-done, context.Canceled) {
			t.Fatal("expected client disconnect")
		}
		if v != "2026-07-28" {
			// An independent legacy POST with the same ID has no authority over this call.
			doRawMCP(t, f.c, "POST", f.url+"/mcp/orders", tok, v, strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`))
			if _, ok := g.targetSems["order"].TryAcquire(); ok || aborted.Load() != 0 {
				t.Fatal("legacy operation was canceled")
			}
			release <- struct{}{}
		} else {
			waitForTool(t, func() bool { return aborted.Load() == count-2 })
		}
		waitForTool(t, func() bool {
			n := 0
			for _, a := range parseAccessLogs(t, f.out.Text()) {
				if a["operation"] != "get_order" {
					continue
				}
				n++
				if n > 2 {
					if a["reason"] != "canceled" || a["http_status"] != float64(0) || a["mcp_error"] != float64(0) || a["retry_count"] != float64(0) || a["decision"] != "allow" || a["outcome"] != "error" {
						t.Fatalf("bad cancellation audit: %v", a)
					}
				} else if a["outcome"] != "success" {
					t.Fatalf("legacy: %v", a)
				}
			}
			return n == int(count)
		})
		for _, sem := range []*resilience.Semaphore{g.targetSems["order"], g.globalSem} {
			var free []func()
			for range sem.Limit() {
				rel, ok := sem.TryAcquire()
				if !ok {
					t.Fatal("slot leaked")
				}
				free = append(free, rel)
			}
			for _, rel := range free {
				rel()
			}
		}
		if g.targetBreaker("order").State() != resilience.StateClosed {
			t.Fatal("cancellation tripped circuit")
		}
	}
	metrics := toolMetrics(t, f)()
	for key, want := range map[string]int{"canceled": 5, "success": 2, "upstream_timeout": 0, "upstream_failure": 0, "overloaded": 0} {
		expectToolCount(t, metrics, "order", key, want)
	}
}

func TestToolSSEBreaker(t *testing.T) {
	f := setup(t, "local")
	tok := f.token(t)
	g := f.g
	cfg := g.cfg.Targets["order"]
	cfg.MCPTimeout = config.Duration(350 * time.Millisecond)
	g.cfg.Targets["order"] = cfg
	now := time.Now()
	var tick atomic.Int64
	b := resilience.NewBreaker(resilience.BreakerConfig{ConsecutiveFailures: 2, Now: func() time.Time { return now.Add(time.Duration(tick.Load())) }})
	g.breakers["order"] = b
	var sends atomic.Int32
	var mode atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct{ ID json.RawMessage }
		_ = json.NewDecoder(r.Body).Decode(&msg)
		sends.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		switch mode.Load().(string) {
		case "timeout":
			select {
			case <-r.Context().Done():
			case <-time.After(time.Second):
			}
		case "truncated":
			io.WriteString(w, "data: {")
		default:
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":%t,\"content\":[]}}\n\n", msg.ID, mode.Load() == "business")
		}
	}))
	defer srv.Close()
	c := g.client("order", g.routes.Services()["order"])
	base := c.Transport
	c.Transport = testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") == "" {
			return base.RoundTrip(r)
		}
		req := r.Clone(r.Context())
		req.URL.Scheme = "http"
		req.URL.Host = srv.Listener.Addr().String()
		return srv.Client().Transport.RoundTrip(req)
	})
	sess := connectMCP(t, f.c, f.url+"/mcp/orders", tok)
	defer sess.Close()
	call := func(m, code string) {
		t.Helper()
		mode.Store(m)
		res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{"orderID": "42"}})
		testkit.Check(t, err)
		if code != "" {
			expectCode(t, res, code)
		} else if res.IsError != (m == "business") || res.Meta[toolErrorKey] != nil {
			t.Fatalf("unexpected %s result %+v", m, res)
		}
	}
	call("timeout", "UPSTREAM_TIMEOUT")
	call("timeout", "UPSTREAM_TIMEOUT")
	call("skipped", "CIRCUIT_OPEN")
	if sends.Load() != 2 || b.State() != resilience.StateOpen {
		t.Fatal("expected two actual attempts")
	}
	tick.Store(int64(time.Minute))
	svc := g.routes.Services()["order"]
	ctx, cancel := context.WithCancel(t.Context())
	_, err := forwardMCP(g, ctx, ctx, nil, "order", svc, "", func(ctx context.Context, _ *mcp.ClientSession) (int, error) {
		auth := ctx.Value(mcpCallAuthKey{}).(*mcpCallAuth)
		auth.httpStatus.Store(200)
		call("skipped", "CIRCUIT_OPEN")
		if sends.Load() != 2 {
			t.Fatal("extra half-open send")
		}
		cancel()
		return 0, ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || b.State() != resilience.StateHalfOpen {
		t.Fatalf("probe: %v %v", err, b.State())
	}
	call("business", "")
	if b.State() != resilience.StateClosed {
		t.Fatal("probe did not recover")
	}
	call("truncated", "UPSTREAM_FAILURE")
	call("ok", "")
	call("truncated", "UPSTREAM_FAILURE")
	if b.State() != resilience.StateClosed || sends.Load() != 6 {
		t.Fatalf("bad terminal count %d", sends.Load())
	}
	late, stop := context.WithCancel(t.Context())
	n, err := forwardMCP(g, late, late, nil, "order", svc, "", func(context.Context, *mcp.ClientSession) (int, error) { stop(); return 7, nil })
	if err != nil || n != 7 {
		t.Fatal("cancellation revised a completed result")
	}
}

// Signalling Done lets the test release the handshake only once the follower
// is actually waiting on it.
type dialWaitContext struct {
	context.Context
	ready chan struct{}
	once  sync.Once
}

func (c *dialWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.ready) })
	return c.Context.Done()
}

func TestToolSharedHandshake(t *testing.T) {
	for _, mode := range []string{"owner", "follower", "both", "timeout", "shutdown", "stateful"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t, "local")
			g := f.g
			svc := g.routes.Services()["order"]
			client := g.client("order", svc)
			base := client.Transport
			release := make(chan struct{})
			var starts, deletes atomic.Int32
			if mode == "timeout" {
				cfg := g.cfg.Targets["order"]
				cfg.MCPTimeout = config.Duration(500 * time.Millisecond)
				g.cfg.Targets["order"] = cfg
			}
			if mode == "stateful" {
				s := mcp.NewServer(&mcp.Implementation{Name: "stateful", Version: "1"}, nil)
				h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{JSONResponse: true})
				backend := httptest.NewServer(h)
				defer backend.Close()
				base = testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
					req := r.Clone(r.Context())
					req.URL.Scheme = "http"
					req.URL.Host = backend.Listener.Addr().String()
					if req.Method == "DELETE" {
						deletes.Add(1)
					}
					return backend.Client().Transport.RoundTrip(req)
				})
			}
			client.Transport = testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("Authorization") != "" {
					t.Error("credential on handshake")
				}
				if mode == "timeout" {
					b, _ := io.ReadAll(r.Body)
					r.Body = io.NopCloser(bytes.NewReader(b))
					if bytes.Contains(b, []byte("notifications/cancelled")) {
						return base.RoundTrip(r)
					}
				}
				if starts.Add(1) == 1 {
					select {
					case <-r.Context().Done():
						return nil, r.Context().Err()
					case <-release:
					}
					if mode == "timeout" {
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
				}
				return base.RoundTrip(r)
			})
			start := func() (context.CancelFunc, <-chan error) {
				ctx, cancel := context.WithCancel(t.Context())
				signal := &dialWaitContext{Context: ctx, ready: make(chan struct{})}
				done := make(chan error, 1)
				go func() {
					s, shared, err := g.acquireMCPSession(signal, "order", svc)
					if err == nil && (!shared || s == nil) {
						err = errors.New("no shared session")
					}
					done <- err
				}()
				<-signal.ready
				return cancel, done
			}
			leave1, one := start()
			defer leave1()
			waitForTool(t, func() bool { return starts.Load() == 1 })
			leave2, two := start()
			defer leave2()
			check := func(ch <-chan error, want error) {
				t.Helper()
				select {
				case err := <-ch:
					if !errors.Is(err, want) {
						t.Fatalf("got %v, want %v", err, want)
					}
				case <-time.After(time.Second):
					t.Fatal("blocked waiter")
				}
			}
			switch mode {
			case "owner":
				leave1()
				check(one, context.Canceled)
				close(release)
				check(two, nil)
			case "follower":
				leave2()
				check(two, context.Canceled)
				close(release)
				check(one, nil)
			case "both", "stateful":
				leave1()
				leave2()
				check(one, context.Canceled)
				check(two, context.Canceled)
				close(release)
				waitForTool(t, func() bool { g.mcpMu.Lock(); defer g.mcpMu.Unlock(); return len(g.mcpInflight) == 0 })
				if mode == "stateful" {
					waitForTool(t, func() bool { return deletes.Load() == 1 })
				}
			case "timeout":
				close(release)
				for _, ch := range []<-chan error{one, two} {
					select {
					case err := <-ch:
						res, _ := finishToolCall(&telemetry.Access{}, nil, err)
						expectCode(t, res, "UPSTREAM_TIMEOUT")
					case <-time.After(time.Second):
						t.Fatal("blocked on deadline")
					}
				}
				if starts.Load() != 1 {
					t.Fatal("repeated handshake")
				}
			case "shutdown":
				g.closeMCPSessions()
				check(one, context.Canceled)
				check(two, context.Canceled)
			}
			if f.upstream.calls.Load() != 0 {
				t.Fatal("sent an operation")
			}
		})
	}
	rpc := &jsonrpc.Error{Code: -32602}
	r, _ := finishToolCall(&telemetry.Access{}, nil, mcpForwardError(t.Context(), rpc, false))
	expectCode(t, r, "UPSTREAM_FAILURE")
}
