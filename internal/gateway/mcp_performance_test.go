package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type perfHarness struct {
	g         *Gateway
	dir, url  string
	token     string
	client    *http.Client
	toolCalls *atomic.Int32
}

func mustTB(tb testing.TB, err error) {
	tb.Helper()
	if err != nil {
		tb.Fatal(err)
	}
}

func setupPerfGateway(tb testing.TB, toolCount, pageSize int, perToolPerm bool) *perfHarness {
	tb.Helper()
	tb.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	tb.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	dir := tb.TempDir()

	var toolCalls atomic.Int32
	var verifier *jwtkeys.Verifier
	permFor := func(i int) string {
		if perToolPerm {
			return fmt.Sprintf("note.p%d", i)
		}
		return "note.read"
	}

	srv := mcp.NewServer(&mcp.Implementation{Name: "perf-order", Version: "1.0"}, &mcp.ServerOptions{
		PageSize: 128, Logger: discardLogger, Instructions: "Upstream catalog instructions.",
	})
	for i := range toolCount {
		name, perm := fmt.Sprintf("tool_%04d", i), permFor(i)
		props := map[string]any{"query": map[string]any{"type": "string", "x-format": "search"}}
		if i == 0 {
			props = map[string]any{}
		}
		srv.AddTool(&mcp.Tool{
			Name:        name,
			Description: "Operation " + name + ".",
			Annotations: &mcp.ToolAnnotations{Title: "Tool " + name, ReadOnlyHint: true, IdempotentHint: true},
			InputSchema: map[string]any{
				"type": "object", "properties": props, "additionalProperties": false,
				"x-schema-ext": map[string]any{"vendor": "acme", "index": float64(i)},
			},
			Meta: mcp.Meta{catalog.MetaKey: perm, catalog.RetryKey: retry.Policy{}, "ui": map[string]any{"resourceUri": "ui://orders/card.html"}},
		}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			toolCalls.Add(1)
			if req.Extra == nil || verifier == nil {
				tb.Error("missing upstream verification context")
				return toolFailure(), nil
			}
			if _, err := auth.VerifyInternal(verifier, auth.Bearer(req.Extra.Header), perm); err != nil {
				tb.Errorf("invalid internal token for %s: %v", name, err)
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: `{"ok":true}`}}}, nil
		})
	}

	upstreamMux := http.NewServeMux()
	upstreamMux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: discardLogger}))
	upstream := httptest.NewUnstartedServer(upstreamMux)
	tb.Cleanup(upstream.Close)

	ports := demokit.DefaultPorts()
	ports.MCPNotes = upstream.Listener.Addr().String()
	mustTB(tb, demokit.GenerateLegacy(dir, "../../review", ports))

	notesCfg, err := config.ServiceArgs("mcp-notes", []string{"--config=" + filepath.Join(dir, "mcp-notes/mcp-notes.yaml")})
	mustTB(tb, err)
	notesID, err := notesCfg.Identity()
	mustTB(tb, err)
	notesRules, err := policy.New(notesCfg.Permissions, "mcp-notes")
	mustTB(tb, err)
	upstream.TLS = notesID.ServerTLS(notesRules.Admit)
	upstream.StartTLS()
	verifier, err = jwtkeys.New(tb.Context(), notesCfg.Verify.Keys(notesCfg.Issuer, notesCfg.Audience))
	mustTB(tb, err)

	var rb strings.Builder
	rb.WriteString("version: v1\nservices:\n  mcp-notes:\n    address: " + ports.MCPNotes + "\n    mcp: /mcp\nroutes:\n")
	var names, grants []string
	for i := range toolCount {
		name, perm := fmt.Sprintf("tool_%04d", i), permFor(i)
		fmt.Fprintf(&rb, "  - tool: %s\n    target: mcp-notes\n    permission: %s\n", name, perm)
		if i == 0 {
			rb.WriteString("    descriptionSuffix: \"Route 0 suffix.\"\n")
		}
		names = append(names, name)
		if perToolPerm {
			grants = append(grants, perm)
		}
	}
	rb.WriteString("toolGroups:\n  bench: [" + strings.Join(names, ", ") + "]\ntoolGroupSettings:\n  bench:\n    instructions: \"Group instructions.\"\n    descriptionSuffix: \"Group suffix.\"\n")
	mustTB(tb, os.WriteFile(filepath.Join(dir, "gateway/routes.yaml"), []byte(rb.String()), 0600))
	if perToolPerm {
		permYAML := fmt.Sprintf("version: v1\nroles:\n  NotesReader: [%s]\nservices:\n  gateway:\n    - {caller: %s, action: metrics.read}\n", strings.Join(grants, ", "), demokit.MonitoringDNS)
		mustTB(tb, os.WriteFile(filepath.Join(dir, "gateway/permissions.yaml"), []byte(permYAML), 0600))
	}

	tb.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)
	cfg, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + filepath.Join(dir, "gateway/gateway.yaml")})
	mustTB(tb, err)
	if cfg.MCPPageSize != 1 {
		tb.Fatalf("demokit must set explicit mcpPageSize=1, got %d", cfg.MCPPageSize)
	}
	cfg.MCPPageSize = pageSize

	g, err := New(tb.Context(), cfg, io.Discard, nil)
	mustTB(tb, err)
	tb.Cleanup(g.Close)
	g.directory.Refresh(tb.Context(), g.routes.Services(), g.client, discardLogger)

	entry := httptest.NewUnstartedServer(g.Handler())
	entry.TLS = g.TLS.EntryTLS()
	entry.StartTLS()
	tb.Cleanup(entry.Close)

	caBytes, err := os.ReadFile(filepath.Join(dir, "client/ca.crt"))
	mustTB(tb, err)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caBytes)
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}, Timeout: 10 * time.Second}
	tb.Cleanup(httpClient.CloseIdleConnections)

	creds, err := os.ReadFile(filepath.Join(dir, "client/alex.json"))
	mustTB(tb, err)
	loginRes, err := httpClient.Post(entry.URL+"/auth/login", "application/json", bytes.NewReader(creds))
	mustTB(tb, err)
	defer loginRes.Body.Close()
	var loginBody struct{ Data struct{ AccessToken string } }
	if err := json.NewDecoder(loginRes.Body).Decode(&loginBody); err != nil || loginBody.Data.AccessToken == "" {
		tb.Fatalf("login failed: %v", err)
	}
	return &perfHarness{g: g, dir: dir, url: entry.URL, token: loginBody.Data.AccessToken, client: httpClient, toolCalls: &toolCalls}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (h *perfHarness) connectSession(tb testing.TB, countList *atomic.Int32) *mcp.ClientSession {
	tb.Helper()
	base := h.client.Transport
	c := *h.client
	c.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		req := r.Clone(r.Context())
		req.Header.Set("Authorization", "Bearer "+h.token)
		if countList != nil && req.Method == http.MethodPost && req.Body != nil {
			b, err := io.ReadAll(req.Body)
			_ = req.Body.Close()
			if err != nil {
				return nil, err
			}
			req.Body = io.NopCloser(bytes.NewReader(b))
			if bytes.Contains(b, []byte(`"tools/list"`)) {
				countList.Add(1)
			}
		}
		return base.RoundTrip(req)
	})
	sess, err := mcp.NewClient(&mcp.Implementation{Name: "perf", Version: "1"}, &mcp.ClientOptions{Logger: discardLogger}).Connect(
		tb.Context(), &mcp.StreamableClientTransport{Endpoint: h.url + "/mcp/bench", HTTPClient: &c, DisableStandaloneSSE: true}, nil,
	)
	mustTB(tb, err)
	tb.Cleanup(func() { _ = sess.Close() })
	return sess
}

func TestMCPDefaultPaginationExtensionsAndRevocation(t *testing.T) {
	h := setupPerfGateway(t, 256, 0, false)
	var listRequests atomic.Int32
	sess := h.connectSession(t, &listRequests)
	if got := sess.InitializeResult().Instructions; !strings.Contains(got, "Upstream catalog instructions.") || !strings.Contains(got, "Group instructions.") {
		t.Fatalf("missing merged instructions: %q", got)
	}

	var got []*mcp.Tool
	params := &mcp.ListToolsParams{}
	for pages := 0; ; pages++ {
		page, err := sess.ListTools(t.Context(), params)
		mustTB(t, err)
		if pages < 3 && len(page.Tools) != config.DefaultMCPPageSize {
			t.Fatalf("page %d len = %d, want %d", pages+1, len(page.Tools), config.DefaultMCPPageSize)
		}
		got = append(got, page.Tools...)
		if page.NextCursor == "" {
			break
		}
		params.Cursor = page.NextCursor
	}
	if listRequests.Load() != 4 || len(got) != 256 {
		t.Fatalf("requests=%d tools=%d, want 4 and 256", listRequests.Load(), len(got))
	}
	for i, tool := range got {
		want := fmt.Sprintf("tool_%04d", i)
		schema, _ := tool.InputSchema.(map[string]any)
		ext, _ := schema["x-schema-ext"].(map[string]any)
		props, ok := schema["properties"].(map[string]any)
		ui, _ := tool.Meta["ui"].(map[string]any)
		if tool.Name != want || ext["vendor"] != "acme" || !ok || (i == 0 && len(props) != 0) || ui["resourceUri"] != "ui://orders/card.html" {
			t.Fatalf("corrupted metadata or schema extension on %s: %+v", want, tool)
		}
		if i == 0 && (!strings.HasSuffix(tool.Description, "Route 0 suffix.") || strings.Contains(tool.Description, "Group suffix.")) {
			t.Fatalf("route descriptionSuffix precedence lost: %q", tool.Description)
		}
	}
	res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "tool_0128", Arguments: map[string]any{"query": "laptop"}})
	if err != nil || res.IsError || h.toolCalls.Load() != 1 {
		t.Fatalf("unbound MCP tool call failed: err=%v calls=%d", err, h.toolCalls.Load())
	}

	one := setupPerfGateway(t, 3, 1, true)
	oneSess := one.connectSession(t, nil)
	p1, err := oneSess.ListTools(t.Context(), nil)
	mustTB(t, err)
	if len(p1.Tools) != 1 || p1.Tools[0].Name != "tool_0000" || p1.NextCursor == "" {
		t.Fatalf("unexpected page 1: %+v", p1)
	}
	revoked := fmt.Sprintf("version: v2\nroles:\n  NotesReader: [note.p0, note.p2]\nservices:\n  gateway:\n    - {caller: %s, action: metrics.read}\n", demokit.MonitoringDNS)
	mustTB(t, os.WriteFile(filepath.Join(one.dir, "gateway/permissions.yaml"), []byte(revoked), 0600))
	_, err = one.g.Rules.Reload()
	mustTB(t, err)
	p2, err := oneSess.ListTools(t.Context(), &mcp.ListToolsParams{Cursor: p1.NextCursor})
	mustTB(t, err)
	if len(p2.Tools) != 1 || p2.Tools[0].Name != "tool_0002" || p2.NextCursor != "" {
		t.Fatalf("revoked tool_0001 not skipped on page 2: %+v", p2)
	}
	if _, err := oneSess.CallTool(t.Context(), &mcp.CallToolParams{Name: "tool_0001", Arguments: map[string]any{}}); err == nil || one.toolCalls.Load() != 0 {
		t.Fatal("revoked tool executed")
	}
}

type faultBody struct {
	payload []byte
	reads   int
	closed  bool
	fail    error
}

func (b *faultBody) Read(p []byte) (int, error) {
	b.reads++
	if b.reads == 1 && len(b.payload) > 0 {
		return copy(p, b.payload), b.fail
	}
	return 0, io.EOF
}

func (b *faultBody) Close() error { b.closed = true; return nil }

func TestMCPBodyReadErrorOriginBoundaryAndHeaderSpoofing(t *testing.T) {
	f := setup(t, "local")
	tok, handler := f.token(t), f.g.Handler()
	pingJSON := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)

	interrupted := &faultBody{payload: pingJSON, fail: io.ErrUnexpectedEOF}
	req := httptest.NewRequest(http.MethodPost, "https://gateway/mcp/orders", interrupted)
	req.ContentLength = int64(len(pingJSON) + 8)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	mustTB(t, req.Body.Close())
	if rec.Code != http.StatusBadRequest || !interrupted.closed {
		t.Fatalf("interrupted POST status=%d closed=%v, want 400 and closed=true", rec.Code, interrupted.closed)
	}

	untrusted := &faultBody{payload: pingJSON}
	crossReq := httptest.NewRequest(http.MethodPost, "https://gateway/mcp/orders", untrusted)
	crossReq.ContentLength = int64(len(pingJSON))
	crossReq.Header.Set("Authorization", "Bearer "+tok)
	crossReq.Header.Set("Content-Type", "application/json")
	crossReq.Header.Set("Accept", "application/json, text/event-stream")
	crossReq.Header.Set("Sec-Fetch-Site", "cross-site")
	crossReq.Header.Set("Origin", "https://untrusted.invalid")
	crossRec := httptest.NewRecorder()
	handler.ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden || untrusted.reads != 0 {
		t.Fatalf("cross-site POST status=%d reads=%d, want 403 and 0 reads", crossRec.Code, untrusted.reads)
	}

	listReq := httptest.NewRequest(http.MethodPost, "https://gateway/mcp/orders", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`))
	listReq.Header.Set("Authorization", "Bearer "+tok)
	listReq.Header.Set("Content-Type", "application/json")
	listReq.Header.Set("Accept", "application/json, text/event-stream")
	listReq.Header.Set("Mcp-Method", "ping")
	listReq.Header.Set("Mcp-Name", "not_configured")
	listRec := httptest.NewRecorder()
	handler.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), `"get_order"`) {
		t.Fatalf("spoofed Mcp-Method suppressed tools/list: code=%d body=%s", listRec.Code, listRec.Body.String())
	}
}

func BenchmarkMCPListTools256(b *testing.B) {
	h := setupPerfGateway(b, 256, 0, false)
	sess := h.connectSession(b, nil)
	ctx := b.Context()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		params := &mcp.ListToolsParams{}
		n := 0
		for {
			page, err := sess.ListTools(ctx, params)
			mustTB(b, err)
			n += len(page.Tools)
			if page.NextCursor == "" {
				break
			}
			params.Cursor = page.NextCursor
		}
		if n != 256 {
			b.Fatalf("listed %d tools", n)
		}
	}
}

func BenchmarkMCPPing1024(b *testing.B) {
	h := setupPerfGateway(b, 1024, 0, false)
	payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	endpoint := h.url + "/mcp/bench"
	ctx := b.Context()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		mustTB(b, err)
		req.Header.Set("Authorization", "Bearer "+h.token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		res, err := h.client.Do(req)
		mustTB(b, err)
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			b.Fatalf("ping status %d", res.StatusCode)
		}
	}
}

func BenchmarkMCPCallTool1024(b *testing.B) {
	h := setupPerfGateway(b, 1024, 0, false)
	sess := h.connectSession(b, nil)
	ctx := b.Context()
	params := &mcp.CallToolParams{Name: "tool_0512", Arguments: map[string]any{"query": "laptop"}}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		res, err := sess.CallTool(ctx, params)
		if err != nil || res.IsError {
			b.Fatalf("CallTool failed: err=%v", err)
		}
	}
}

func TestMCPStatelessSessionReuseConcurrentIsolationAndRecovery(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	dir := t.TempDir()

	var (
		verifier      *jwtkeys.Verifier
		handshakes    atomic.Int32
		toolPosts     atomic.Int32
		resourcePosts atomic.Int32
		deleteReqs    atomic.Int32
		forceStatus   atomic.Int32
		statefulMode  atomic.Bool
		delayMs       atomic.Int64
	)

	srv := mcp.NewServer(&mcp.Implementation{Name: "reuse-order", Version: "1.0"}, &mcp.ServerOptions{
		PageSize: 16, Logger: discardLogger,
	})
	srv.AddTool(&mcp.Tool{
		Name:        "get_order",
		Description: "Read one order.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"orderID": map[string]any{"type": "string"}}},
		Meta:        mcp.Meta{catalog.MetaKey: "note.read", catalog.RetryKey: retry.Policy{}},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args struct{ OrderID string }
		if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
			return toolFailure(), nil
		}
		if req.Extra == nil || req.Extra.Header.Get("Traceparent") == "" {
			t.Error("missing Traceparent on upstream tools/call")
			return toolFailure(), nil
		}
		u, err := auth.VerifyInternal(verifier, auth.Bearer(req.Extra.Header), "note.read")
		if err != nil {
			t.Errorf("invalid internal token on tools/call: %v", err)
			return toolFailure(), nil
		}
		if d := time.Duration(delayMs.Load()) * time.Millisecond; d > 0 {
			select {
			case <-time.After(d):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		out, _ := json.Marshal(map[string]string{"user": u.ID, "orderID": args.OrderID, "trace": req.Extra.Header.Get("Traceparent")})
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(out)}}}, nil
	})
	srv.AddResource(&mcp.Resource{
		URI:      "ui://orders/summary.html",
		Name:     "Order Summary",
		MIMEType: "text/html",
		Meta:     mcp.Meta{catalog.MetaKey: "note.read"},
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		if req.Extra == nil || req.Extra.Header.Get("Traceparent") == "" {
			t.Error("missing Traceparent on upstream resources/read")
		}
		u, err := auth.VerifyInternal(verifier, auth.Bearer(req.Extra.Header), "note.read")
		if err != nil {
			t.Errorf("invalid internal token on resources/read: %v", err)
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{URI: req.Params.URI, MIMEType: "text/html", Text: "user=" + u.ID}},
		}, nil
	})

	statelessHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{
		Stateless: true, JSONResponse: true, PropagateRequestCancellation: true, Logger: discardLogger,
	})
	statefulHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{
		Stateless: false, JSONResponse: true, PropagateRequestCancellation: true, Logger: discardLogger,
	})

	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodDelete {
			deleteReqs.Add(1)
		}
		if r.Method == http.MethodPost && r.Body != nil {
			b, err := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(b))
			var env struct{ Method string }
			_ = json.Unmarshal(b, &env)
			switch env.Method {
			case "server/discover", "initialize":
				handshakes.Add(1)
				if r.Header.Get("Authorization") != "" {
					t.Errorf("handshake %s unexpectedly carried Authorization header", env.Method)
				}
			case "notifications/initialized":
				if r.Header.Get("Authorization") != "" {
					t.Error("notifications/initialized unexpectedly carried Authorization header")
				}
			case "tools/call":
				toolPosts.Add(1)
				if code := forceStatus.Load(); code != 0 {
					w.WriteHeader(int(code))
					return
				}
			case "resources/read":
				resourcePosts.Add(1)
			}
		}
		if statefulMode.Load() {
			statefulHandler.ServeHTTP(w, r)
			return
		}
		statelessHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(upstream.Close)

	ports := demokit.DefaultPorts()
	ports.MCPNotes = upstream.Listener.Addr().String()
	mustTB(t, demokit.GenerateLegacy(dir, "../../review", ports))

	notesCfg, err := config.ServiceArgs("mcp-notes", []string{"--config=" + filepath.Join(dir, "mcp-notes/mcp-notes.yaml")})
	mustTB(t, err)
	notesID, err := notesCfg.Identity()
	mustTB(t, err)
	notesRules, err := policy.New(notesCfg.Permissions, "mcp-notes")
	mustTB(t, err)
	upstream.TLS = notesID.ServerTLS(notesRules.Admit)
	upstream.StartTLS()
	verifier, err = jwtkeys.New(t.Context(), notesCfg.Verify.Keys(notesCfg.Issuer, notesCfg.Audience))
	mustTB(t, err)

	provider := testkit.NewProvider(t)
	permFile := filepath.Join(dir, "gateway/permissions.yaml")
	testkit.Write(t, permFile, append(testkit.Read(t, permFile), (`
entraGroupRoles:
  "`+testkit.Tenant+`":
    'CORP\Order Readers': [NotesReader]
entraClientRoles:
  "`+testkit.Tenant+`":
    "`+testkit.ClientID+`": [NotesReader]
`)...))
	routesYAML := "version: v1\nservices:\n  mcp-notes:\n    address: " + ports.MCPNotes + "\n    mcp: /mcp\nroutes:\n  - tool: get_order\n    resourceParam: orderID\n    target: mcp-notes\n    permission: note.read\ntoolGroups:\n  orders: [get_order]\n"
	testkit.Write(t, filepath.Join(dir, "gateway/routes.yaml"), []byte(routesYAML))

	cfgFile := filepath.Join(dir, "gateway/gateway.yaml")
	cfgBytes := bytes.Replace(testkit.Read(t, cfgFile), []byte("entra: null"), []byte("entra: {tenant: "+testkit.Tenant+", application: "+testkit.Application+", scope: gateway.access}"), 1)
	testkit.Write(t, cfgFile, cfgBytes)
	for _, name := range []string{"users.yaml", "local.key", "local.pem"} {
		mustTB(t, os.Remove(filepath.Join(dir, "gateway", name)))
	}

	gwCfg, err := config.GatewayArgs([]string{"--auth-mode=entra", "--config=" + cfgFile})
	mustTB(t, err)
	g, err := New(t.Context(), gwCfg, io.Discard, provider.Transport)
	mustTB(t, err)
	t.Cleanup(g.Close)
	g.directory.Refresh(t.Context(), g.routes.Services(), g.client, discardLogger)

	entry := httptest.NewUnstartedServer(g.Handler())
	entry.TLS = g.TLS.EntryTLS()
	entry.StartTLS()
	t.Cleanup(entry.Close)
	client := testkit.Client(t, dir, "", "")

	// Reset handshake counter after catalog discovery so we measure forwarding only.
	handshakes.Store(0)

	// 1. Concurrent cold-start calls coalesce to one stateless upstream handshake
	// while isolating per-caller user IDs, resource IDs and trace headers.
	const workers = 12
	sessions := make([]*mcp.ClientSession, workers)
	wantUsers := make([]string, workers)
	wantOrders := make([]string, workers)
	for i := range workers {
		uid := fmt.Sprintf("entra-caller-%02d", i)
		oid := fmt.Sprintf("%d", 100+i)
		tok := provider.Token(t, map[string]any{"oid": uid, "preferred_username": ""})
		sessions[i] = testkit.Session(t, client, entry.URL+"/mcp/orders", tok, "")
		wantUsers[i] = uid
		wantOrders[i] = oid
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers*2)
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			res, err := sessions[i].CallTool(t.Context(), &mcp.CallToolParams{
				Name:      "get_order",
				Arguments: map[string]any{"orderID": wantOrders[i]},
			})
			if err != nil || res.IsError || len(res.Content) == 0 {
				errs <- fmt.Errorf("worker %d CallTool failed: err=%v res=%+v", i, err, res)
				return
			}
			txt := res.Content[0].(*mcp.TextContent).Text
			var got struct{ User, OrderID, Trace string }
			if err := json.Unmarshal([]byte(txt), &got); err != nil || got.User != wantUsers[i] || got.OrderID != wantOrders[i] || got.Trace == "" {
				errs <- fmt.Errorf("worker %d mismatched identity/scope: got=%+v want=(%s,%s)", i, got, wantUsers[i], wantOrders[i])
				return
			}
			readRes, err := sessions[i].ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://orders/summary.html"})
			if err != nil || len(readRes.Contents) != 1 || readRes.Contents[0].Text != "user="+wantUsers[i] {
				errs <- fmt.Errorf("worker %d ReadResource mismatch: err=%v res=%+v", i, err, readRes)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if hs, tp, rp := handshakes.Load(), toolPosts.Load(), resourcePosts.Load(); hs != 1 || tp != workers || rp != workers {
		t.Fatalf("stateless reuse counts: handshakes=%d tools=%d resources=%d, want 1, %d, %d", hs, tp, rp, workers, workers)
	}

	// 2. Unsent failure on a closed cached session reconnects once and sends one POST;
	// a sent failure (HTTP 503) never retries the MCP tool call.
	ep := mcpEndpoint{service: "mcp-notes", address: ports.MCPNotes, path: "/mcp"}
	g.mcpMu.Lock()
	cached := g.mcpSessions[ep]
	g.mcpMu.Unlock()
	if cached == nil {
		t.Fatal("expected cached stateless upstream session")
	}
	_ = cached.Close()

	beforeTools := toolPosts.Load()
	res, err := sessions[0].CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{"orderID": "42"}})
	if err != nil || res.IsError || handshakes.Load() != 2 || toolPosts.Load() != beforeTools+1 {
		t.Fatalf("unsent reconnect failed: err=%v isErr=%v handshakes=%d tools=%d", err, res != nil && res.IsError, handshakes.Load(), toolPosts.Load())
	}

	forceStatus.Store(http.StatusServiceUnavailable)
	beforeTools = toolPosts.Load()
	beforeHS := handshakes.Load()
	failRes, err := sessions[0].CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{"orderID": "42"}})
	if err != nil || !failRes.IsError || toolPosts.Load() != beforeTools+1 || handshakes.Load() != beforeHS {
		t.Fatalf("sent failure must not retry: err=%v isErr=%v toolsDelta=%d hsDelta=%d", err, failRes != nil && failRes.IsError, toolPosts.Load()-beforeTools, handshakes.Load()-beforeHS)
	}
	forceStatus.Store(0)

	// 3. Stateful upstream assigning Mcp-Session-Id is never cached or shared across calls.
	g.evictMCPSession(ep, g.mcpSessions[ep])
	statefulMode.Store(true)
	handshakes.Store(0)
	deleteReqs.Store(0)
	for i := range 2 {
		oid := fmt.Sprintf("%d", 300+i)
		r, err := sessions[i].CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{"orderID": oid}})
		if err != nil || r.IsError {
			t.Fatalf("stateful call %d failed: err=%v res=%+v", i, err, r)
		}
	}
	g.mcpMu.Lock()
	cachedAfterStateful := g.mcpSessions[ep]
	g.mcpMu.Unlock()
	if cachedAfterStateful != nil || handshakes.Load() < 2 || deleteReqs.Load() != 2 {
		t.Fatalf("stateful session must not be cached: cached=%v handshakes=%d deletes=%d", cachedAfterStateful, handshakes.Load(), deleteReqs.Load())
	}

	// 4. Slow upstream call (>5s, <15s) succeeds without a 5-second HTTP client cutoff,
	// while caller context cancellation still terminates promptly without retries.
	statefulMode.Store(false)
	delayMs.Store(5300)
	slowRes, err := sessions[0].CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{"orderID": "42"}})
	if err != nil || slowRes.IsError {
		t.Fatalf("5.3s MCP tool call cut off early: err=%v res=%+v", err, slowRes)
	}

	shortCtx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	beforeCancelTools := toolPosts.Load()
	startCancel := time.Now()
	_, cancelErr := sessions[0].CallTool(shortCtx, &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{"orderID": "42"}})
	if cancelErr == nil || time.Since(startCancel) > 2*time.Second || toolPosts.Load() != beforeCancelTools+1 {
		t.Fatalf("caller cancellation failed or retried: err=%v elapsed=%v toolsDelta=%d", cancelErr, time.Since(startCancel), toolPosts.Load()-beforeCancelTools)
	}
}
