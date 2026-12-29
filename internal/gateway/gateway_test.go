package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/catalog"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/sdk/jwtkeys"
	"example.com/mcp-gateway/sdk/mtls"
	"example.com/mcp-gateway/sdk/policy"
	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/sdk/telemetry"
	"example.com/mcp-gateway/sdk/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"
)

type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(b []byte) (int, error) { o.mu.Lock(); defer o.mu.Unlock(); return o.b.Write(b) }
func (o *output) Text() string                { o.mu.Lock(); defer o.mu.Unlock(); return o.b.String() }

type fixture struct {
	g                            *Gateway
	dir, url                     string
	c                            *http.Client
	out                          *output
	provider                     *testkit.Provider
	upstream                     *fakeOrder
	gatewayMetrics, orderMetrics func() testkit.Samples
}

type fakeOrder struct {
	keys        *jwtkeys.Verifier
	rest, calls atomic.Int32
	status      atomic.Int32
	document    atomic.Value
	token       atomic.Value
}

const openapi = `{"openapi":"3.1.0","paths":{
 "/orders/{orderID}":{"get":{"operationId":"get_order","x-permission":"order.read","x-retry":{"allowed":true,"maxRetries":3}}},
 "/orders":{"get":{"operationId":"list_orders","x-permission":"order.read","x-retry":{"allowed":true,"maxRetries":3}}}
}}`

func (f *fakeOrder) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	f.document.Store(openapi)
	mux.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("credentials on discovery")
		}
		doc := f.document.Load().(string)
		if doc == "" {
			w.WriteHeader(503)
			return
		}
		io.WriteString(w, doc)
	})
	verify := func(headers http.Header, id, value string) {
		raw := auth.Bearer(headers)
		if prev := f.token.Load(); prev != nil && raw == prev.(string) {
			t.Error("client token leaked")
		}
		u, err := auth.VerifyInternal(f.keys, raw, auth.Scope{Action: "order.read", Operation: id, ResourceID: value})
		if err != nil || u.ID == "" || headers.Get("Traceparent") == "" || headers.Get("X-User") != "" || headers.Get("X-Roles") != "" || headers.Get("X-Permission") != "" {
			t.Error("missing internal scope, trace or unsafe forwarded headers")
		}
		if u.ID == "u-17" && u.Tenant != "local" || u.ID == "entra-alex" && u.Tenant != testkit.Tenant {
			t.Error("wrong upstream user")
		}
	}
	mux.HandleFunc("GET /orders/{orderID}", func(w http.ResponseWriter, r *http.Request) {
		f.rest.Add(1)
		verify(r.Header, "get_order", r.PathValue("orderID"))
		if n := f.status.Load(); n != 0 {
			w.WriteHeader(int(n))
			io.WriteString(w, "internal failure detail")
			return
		}
		id := strings.Split(r.Header.Get("Traceparent"), "-")[1]
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"id": "42"}, "meta": map[string]string{"traceId": id}})
	})
	s := mcp.NewServer(&mcp.Implementation{Name: "fake-order", Version: "1"}, &mcp.ServerOptions{PageSize: 1, Logger: slog.New(slog.DiscardHandler)})
	for _, name := range []string{"get_order", "list_orders", "not_configured"} {
		s.AddTool(&mcp.Tool{Name: name, Description: "Read an order", InputSchema: map[string]any{"type": "object"}, Meta: mcp.Meta{catalog.MetaKey: "order.read", catalog.RetryKey: retry.Policy{}}}, func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			f.calls.Add(1)
			var args struct{ OrderID string }
			_ = json.Unmarshal(r.Params.Arguments, &args)
			verify(r.Extra.Header, name, args.OrderID)
			body := `[{"orderID":"42"}]`
			if name == "get_order" {
				data, _ := json.Marshal(map[string]string{"orderID": args.OrderID})
				body = string(data)
			}
			return &mcp.CallToolResult{IsError: args.OrderID == "77", Content: []mcp.Content{&mcp.TextContent{Text: body}}}, nil
		})
	}
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	return mux
}

const mapping = `
entraGroupRoles:
  "11111111-1111-4111-8111-111111111111":
    'CORP\Order Readers': [OrderReader]
    'tickets': [SupportReader]
`

func setup(t *testing.T, mode string) *fixture {
	t.Helper()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	dir := t.TempDir()
	f := &fixture{dir: dir, out: new(output), upstream: new(fakeOrder)}
	mon, err := telemetry.New(t.Context(), "order", io.Discard)
	testkit.Check(t, err)
	t.Cleanup(func() { mon.Shutdown(context.Background()) })
	base := f.upstream.handler(t)
	upstream := httptest.NewUnstartedServer(mon.HTTP(true, func(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
		a.Decision = "allow"
		if strings.HasPrefix(r.URL.Path, "/orders/") {
			a.Operation = "GET /orders/{orderID}"
		}
		base.ServeHTTP(w, r)
	}))
	t.Cleanup(upstream.Close)
	ports := demokit.DefaultPorts()
	ports.Order = upstream.Listener.Addr().String()
	// Do not contact an external process during the isolated test.
	ports.Support = ports.Order
	testkit.Check(t, demokit.Generate(dir, "../../review", ports))
	order, err := config.ServiceArgs("order", []string{"--config=" + filepath.Join(dir, "order/order.yaml")})
	testkit.Check(t, err)
	ident, err := order.Identity()
	testkit.Check(t, err)
	p, err := policy.New(order.Permissions, "order")
	testkit.Check(t, err)
	upstream.TLS = ident.ServerTLS(p.Admit)
	upstream.StartTLS()
	f.upstream.keys, err = jwtkeys.New(t.Context(), order.Verify.Keys(order.Issuer, order.Audience))
	testkit.Check(t, err)
	cfgFile := filepath.Join(dir, "gateway/gateway.yaml")
	var transport http.RoundTripper
	if mode == "entra" {
		f.provider = testkit.NewProvider(t)
		transport = f.provider.Transport
		file := filepath.Join(dir, "gateway/permissions.yaml")
		testkit.Write(t, file, append(testkit.Read(t, file), mapping...))
		c := bytes.Replace(testkit.Read(t, cfgFile), []byte("entra: null"), []byte("entra: {tenant: "+testkit.Tenant+", application: "+testkit.Application+", scope: gateway.access}"), 1)
		testkit.Write(t, cfgFile, c)
		for _, name := range []string{"users.yaml", "local.key", "local.pem"} {
			testkit.Check(t, os.Remove(filepath.Join(dir, "gateway", name)))
		}
	}
	cfg, err := config.GatewayArgs([]string{"--auth-mode=" + mode, "--config=" + cfgFile})
	testkit.Check(t, err)
	f.g, err = New(t.Context(), cfg, f.out, transport)
	testkit.Check(t, err)
	t.Cleanup(f.g.Close)
	f.refresh(t)
	entry := httptest.NewUnstartedServer(f.g.Handler())
	entry.TLS = f.g.TLS.EntryTLS()
	entry.StartTLS()
	t.Cleanup(entry.Close)
	f.url = entry.URL
	f.c = testkit.Client(t, dir, "", "")
	metrics := func(id *mtls.Manager, rules *policy.Store, m *telemetry.Monitor, name string) func() testkit.Samples {
		srv := httptest.NewUnstartedServer(m.Metrics(rules))
		srv.TLS = id.ServerTLS(rules.Admit)
		srv.StartTLS()
		t.Cleanup(srv.Close)
		client := testkit.Client(t, dir, "client", demokit.DNS(name))
		return func() testkit.Samples { return testkit.Scrape(t, client, srv.URL, "private-", "spoof", "/orders/42") }
	}
	f.gatewayMetrics = metrics(f.g.TLS, f.g.Rules, f.g.Monitor, "gateway")
	f.orderMetrics = metrics(ident, p, mon, "order")
	return f
}

func (f *fixture) refresh(t *testing.T) {
	services := f.g.routes.Services()
	delete(services, "support")
	f.g.directory.Refresh(t.Context(), services, f.g.client, f.g.Monitor.Events())
}
func (f *fixture) token(t *testing.T) string {
	var raw string
	if f.provider != nil {
		raw = f.provider.Token(t, nil)
	} else {
		raw = testkit.Login(t, f.c, f.url, f.dir, "alex")
	}
	f.upstream.token.Store(raw)
	return raw
}

func TestPermissionMetadataLogin(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]struct {
			ID         string `yaml:"operationId"`
			Security   []any
			Permission string `yaml:"x-permission"`
			Retry      struct {
				Allowed *bool
				Max     *int `yaml:"maxRetries"`
			} `yaml:"x-retry"`
		}
	}
	testkit.Check(t, yaml.Unmarshal(testkit.Read(t, "../../review/login.openapi.yaml"), &doc))
	methods := doc.Paths[login.Path]
	op := methods[strings.ToLower(login.Method)]
	if len(doc.Paths) != 1 || len(methods) != 1 || op.ID != login.ID || op.Permission != login.Permission || op.Security == nil || len(op.Security) != 0 || op.Retry.Allowed == nil || op.Retry.Max == nil || *op.Retry.Allowed != login.Retry.Allowed || *op.Retry.Max != login.Retry.MaxRetries {
		t.Fatal("login binding differs from OpenAPI")
	}
}

func TestLocalLoginAndReload(t *testing.T) {
	f := setup(t, "local")
	request := func(body []byte, status int) {
		h, b := testkit.Request(t, f.c, "POST", f.url+"/auth/login", "", body, status)
		var p struct {
			TraceID, Code, Detail string
			Status                int
		}
		testkit.Check(t, json.Unmarshal(b, &p))
		if h.Get("Content-Type") != "application/problem+json" || p.Status != status || p.TraceID == "" || p.TraceID != h.Get("X-Trace-Id") {
			t.Fatal("problem contract")
		}
		if status == 401 && (p.Code != "INVALID_CREDENTIALS" || p.Detail != "Sign-in failed." || h.Get("WWW-Authenticate") != "Bearer") {
			t.Fatal("inconsistent challenge")
		}
	}
	for _, b := range []string{`{}`, `{"username":"a","password":"p","roles":[]}`, `{"username":"a","password":""}`, `xxx`} {
		request([]byte(b), 400)
	}
	request([]byte(`{"username":"none","password":"secret-test"}`), 401)
	request([]byte(`{"username":"alex","password":"secret-test"}`), 401)
	token := f.token(t)
	f.get(t, token, 200)
	file := f.g.cfg.Local.Users
	initial := testkit.Read(t, file)
	for _, update := range []struct {
		from, to string
		status   int
	}{
		{"- OrderReader", "- SupportReader", 403}, {"enabled: true", "enabled: false", 401}, {"u-17", "u-99", 401},
	} {
		b := bytes.Replace(initial, []byte(update.from), []byte(update.to), 1)
		if bytes.Equal(initial, b) {
			t.Fatal("fixture key missing", update.from)
		}
		testkit.Write(t, file, b)
		_, err := f.g.local.Accounts.Reload()
		testkit.Check(t, err)
		f.get(t, token, update.status)
		if update.to == "enabled: false" {
			request(testkit.Read(t, filepath.Join(f.dir, "client/alex.json")), 401)
		}
	}
	logs := f.out.Text()
	for _, s := range []string{"secret-test", token, "spoof", "passwordHash"} {
		if strings.Contains(logs, s) {
			t.Fatal("credential in logs")
		}
	}
	if f.upstream.rest.Load() != 1 {
		t.Fatal("unauthorized sends")
	}
}
func (f *fixture) get(t *testing.T, raw string, status int) {
	t.Helper()
	h, b := testkit.Request(t, f.c, "GET", f.url+"/orders/42", raw, nil, status)
	if !bytes.Contains(b, []byte(h.Get("X-Trace-Id"))) || h.Get("X-Trace-Id") == "" || bytes.Contains(b, []byte("internal failure detail")) {
		t.Fatal("trace or error leak")
	}
}
func TestForwarding(t *testing.T) {
	for _, mode := range []string{"local", "entra"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t, mode)
			raw := f.token(t)
			f.get(t, raw, 200)
			f.get(t, "", 401)
			testkit.Request(t, f.c, "GET", f.url+"/metrics", raw, nil, 404)
			for _, group := range []string{"/mcp", "/mcp/unknown"} {
				testkit.Request(t, f.c, "POST", f.url+group, raw, nil, 404)
			}
			for _, version := range []string{"2026-07-28", "2025-11-25"} {
				s := testkit.Session(t, f.c, f.url+"/mcp/orders", raw, version)
				if got := testkit.Tools(t, s); !slices.Equal(got, []string{"get_order", "list_orders"}) {
					t.Fatal("wrong tools", got)
				}
				if _, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: "not_configured"}); err == nil {
					t.Fatal("unknown tool accepted")
				}
				n := f.upstream.calls.Load()
				for _, id := range []any{nil, "", 42} {
					if _, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{"orderID": id}}); err == nil {
						t.Fatal("bad resource")
					}
				}
				if n != f.upstream.calls.Load() {
					t.Fatal("invalid resource reached service")
				}
				for _, id := range []string{"42", "77"} {
					res, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{"orderID": id}})
					testkit.Check(t, err)
					if res.IsError != (id == "77") {
						t.Fatalf("wrong tool result for %s", id)
					}
				}
				if f.upstream.calls.Load()-n != 2 {
					t.Fatal("unexpected tool retries")
				}
			}
			s := testkit.Session(t, f.c, f.url+"/mcp/orders", raw, "")
			beforeGW, beforeOrder := f.gatewayMetrics(), f.orderMetrics()
			f.upstream.status.Store(503)
			n := f.upstream.rest.Load()
			f.get(t, raw, 503)
			if f.upstream.rest.Load() != n+4 {
				t.Fatal("wrong GET send count")
			}
			gw, orders := f.gatewayMetrics(), f.orderMetrics()
			get := testkit.Series{Protocol: "REST", Operation: "GET /orders/{orderID}", Decision: "allow", Outcome: "error", Target: "order"}
			gw.Delta(t, beforeGW, get, 1)
			get.Target = "none"
			orders.Delta(t, beforeOrder, get, 4)
			gw.Delta(t, beforeGW, testkit.Series{Protocol: "REST", Operation: get.Operation, Target: "order"}, 3)
			callCount := f.upstream.calls.Load()
			oneTool := func() {
				_, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]string{"orderID": "42"}})
				testkit.Check(t, err)
				callCount++
				if f.upstream.calls.Load() != callCount {
					t.Fatal("tool send count")
				}
			}
			oneTool()
			f.gatewayMetrics().Delta(t, gw, testkit.Series{Protocol: "MCP", Operation: "get_order", Target: "order"}, 0)
			f.upstream.document.Store(strings.Replace(openapi, `,"x-retry":{"allowed":true,"maxRetries":3}`, "", 1))
			f.refresh(t)
			f.get(t, raw, 503)
			oneTool() // a REST retry defect must not hide the tool
			if f.upstream.rest.Load() != n+5 || !strings.Contains(f.out.Text(), "invalid_retry") {
				t.Fatal("bad degradation for retry defect")
			}
			for _, bad := range []string{"", strings.Replace(openapi, "get_order", "other", 1), strings.Replace(openapi, "order.read", "order.write", 1)} {
				f.upstream.document.Store(bad)
				f.refresh(t)
				f.get(t, raw, 503)
			}
			if f.upstream.rest.Load() != n+5 {
				t.Fatal("forwarded catalog conflict")
			}
			f.upstream.document.Store(openapi)
			f.refresh(t)
			file := f.g.cfg.Routes
			initial := testkit.Read(t, file)
			testkit.Write(t, file, bytes.Replace(initial, []byte("permission: order.read"), []byte("permission: ticket.read"), 1))
			_, err := f.g.routes.Reload()
			testkit.Check(t, err)
			if slices.Contains(testkit.Tools(t, s), "get_order") {
				t.Fatal("conflicting tool visible")
			}
			if _, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]string{"orderID": "42"}}); err == nil || f.upstream.calls.Load() != callCount {
				t.Fatal("conflicting tool reached upstream")
			}
			testkit.Write(t, file, initial)
			_, err = f.g.routes.Reload()
			testkit.Check(t, err)
			f.upstream.status.Store(0)
			f.refresh(t)
			f.get(t, raw, 200)
			for _, word := range []string{raw, "X-Roles", "spoof"} {
				if strings.Contains(f.out.Text(), word) {
					t.Fatal("leaked raw request")
				}
			}
			var conflict, success, denial, failed bool
			for _, line := range strings.Split(strings.TrimSpace(f.out.Text()), "\n") {
				var v struct {
					Reason, Decision, Outcome, Operation string
					HTTP                                 int `json:"http_status"`
				}
				testkit.Check(t, json.Unmarshal([]byte(line), &v))
				if v.Reason == "catalog_conflict" {
					conflict = true
					if v.Decision != "deny" {
						t.Fatal("allowed a catalog conflict")
					}
				}
				if v.Operation == "get_order" && v.Decision == "allow" {
					success = success || v.Outcome == "success"
					failed = failed || v.Outcome == "error" && v.HTTP == 200
				}
				if v.Reason == "unknown_tool" && v.Decision == "deny" {
					denial = true
				}
			}
			if !conflict || !success || !denial || !failed {
				t.Fatalf("missing MCP audit cases conflict=%v success=%v denial=%v failed=%v", conflict, success, denial, failed)
			}
			if !strings.Contains(f.out.Text(), "catalog_conflict") || !strings.Contains(f.out.Text(), `"retry_count":3`) {
				t.Fatal("missing audit fields")
			}
			if f.provider != nil {
				testkit.Request(t, f.c, "POST", f.url+"/auth/login", "", nil, 404)
				for _, fields := range []map[string]any{{"groups": []string{}}, {"groups": nil}, {"hasgroups": true}, {"groups": []string{"unmatched"}, "roles": []string{"OrderReader"}}} {
					tok := f.provider.Token(t, fields)
					f.get(t, tok, 403)
					if len(testkit.Tools(t, testkit.Session(t, f.c, f.url+"/mcp/orders", tok, ""))) != 0 {
						t.Fatal("empty mapping")
					}
				}
				if f.provider.Requests.Load() != 2 {
					t.Fatal("unexpected directory call")
				}
			}
		})
	}
}

func TestAnonymousMCPAppsResourcesAndInstructions(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	dir := t.TempDir()

	var a2uiToolCalls, a2uiResReads atomic.Int32
	a2uiSrv := mcp.NewServer(&mcp.Implementation{Name: "company-a2ui", Version: "1.0"}, &mcp.ServerOptions{
		PageSize:     1,
		Instructions: "A2UI server instructions: use render_table_view for tables.",
	})
	a2uiSrv.AddTool(&mcp.Tool{
		Name:        "render_table_view",
		Description: "Render a table card.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"title": map[string]any{"type": "string"}}},
		Meta: mcp.Meta{
			catalog.MetaKey:  "a2ui.render",
			catalog.RetryKey: retry.Policy{},
			"ui":             map[string]any{"resourceUri": "ui://company-a2ui/shell.html"},
		},
	}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		a2uiToolCalls.Add(1)
		if req.Extra != nil && req.Extra.Header.Get("Authorization") != "" {
			t.Error("anonymous upstream must not receive a user Authorization header")
		}
		if req.Extra == nil || req.Extra.Header.Get("Traceparent") == "" {
			t.Error("expected propagated Traceparent on anonymous MCP tool call")
		}
		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: "Rendered table"}},
			StructuredContent: map[string]any{"a2ui": map[string]any{"protocol": "a2ui/1.0", "title": "Orders"}},
		}, nil
	})
	a2uiSrv.AddResource(&mcp.Resource{
		URI:      "ui://company-a2ui/shell.html",
		Name:     "A2UI Shell",
		MIMEType: "text/html;profile=mcp-app",
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		a2uiResReads.Add(1)
		if req.Extra != nil && req.Extra.Header.Get("Authorization") != "" {
			t.Error("anonymous upstream resource read must not receive Authorization")
		}
		if req.Extra == nil || req.Extra.Header.Get("Traceparent") == "" {
			t.Error("expected propagated Traceparent on resource read")
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      "ui://company-a2ui/shell.html",
				MIMEType: "text/html;profile=mcp-app",
				Text:     "<!doctype html><html><body>secret-a2ui-shell-html</body></html>",
				Meta:     mcp.Meta{"ui": map[string]any{"csp": map[string]any{"connectDomains": []any{}}}},
			}},
		}, nil
	})
	a2uiMux := http.NewServeMux()
	a2uiMux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return a2uiSrv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	a2uiUpstream := httptest.NewUnstartedServer(a2uiMux)
	t.Cleanup(a2uiUpstream.Close)

	orderSrv := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1.0"}, &mcp.ServerOptions{
		PageSize:     1,
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
		Instructions: "Order service instructions: show order lists as tables.",
	})
	for _, name := range []string{"get_order", "list_orders"} {
		orderSrv.AddTool(&mcp.Tool{
			Name:        name,
			Description: "Order operation " + name + ".",
			InputSchema: map[string]any{"type": "object"},
			Meta:        mcp.Meta{catalog.MetaKey: "order.read", catalog.RetryKey: retry.Policy{}},
		}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: `[{"orderID":"42"}]`}}}, nil
		})
	}
	orderMux := http.NewServeMux()
	orderMux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return orderSrv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	orderUpstream := httptest.NewUnstartedServer(orderMux)
	t.Cleanup(orderUpstream.Close)

	ports := demokit.DefaultPorts()
	ports.Order = orderUpstream.Listener.Addr().String()
	ports.Support = a2uiUpstream.Listener.Addr().String()
	testkit.Check(t, demokit.Generate(dir, "../../review", ports))

	// Reuse generated mTLS certificates for the two upstreams (order & support cert SANs).
	orderCfg, err := config.ServiceArgs("order", []string{"--config=" + filepath.Join(dir, "order/order.yaml")})
	testkit.Check(t, err)
	orderID, err := orderCfg.Identity()
	testkit.Check(t, err)
	orderPolicy, err := policy.New(orderCfg.Permissions, "order")
	testkit.Check(t, err)
	orderUpstream.TLS = orderID.ServerTLS(orderPolicy.Admit)
	orderUpstream.StartTLS()

	a2uiCfg, err := config.ServiceArgs("support", []string{"--config=" + filepath.Join(dir, "support/support.yaml")})
	testkit.Check(t, err)
	a2uiID, err := a2uiCfg.Identity()
	testkit.Check(t, err)
	a2uiPolicy, err := policy.New(a2uiCfg.Permissions, "support")
	testkit.Check(t, err)
	a2uiUpstream.TLS = a2uiID.ServerTLS(a2uiPolicy.Admit)
	a2uiUpstream.StartTLS()

	// Configure Gateway in Entra+OAuth mode with anonymous a2ui group and instructions/descriptionSuffix on orders.
	permPath := filepath.Join(dir, "gateway", "permissions.yaml")
	testkit.Write(t, permPath, append(testkit.Read(t, permPath), mapping...))
	routesYAML := `version: v2
services:
  order:
    address: ` + ports.Order + `
    mcp: /mcp
  a2ui:
    address: ` + ports.Support + `
    mcp: /mcp
    anonymous: true
routes:
  - method: GET
    path: /orders/{orderID}
    tool: get_order
    target: order
    permission: order.read
  - method: GET
    path: /orders
    tool: list_orders
    target: order
    permission: order.read
    descriptionSuffix: "If render_table_view is available, render results as a table."
  - tool: render_table_view
    target: a2ui
    permission: a2ui.render
toolGroups:
  orders: [get_order, list_orders]
  orders_plain: [get_order]
  a2ui: [render_table_view]
toolGroupSettings:
  a2ui:
    auth: none
  orders:
    instructions: "Gateway group hint: use A2UI when available, otherwise Markdown."
    descriptionSuffix: "Use A2UI if available."
`
	testkit.Write(t, filepath.Join(dir, "gateway", "routes.yaml"), []byte(routesYAML))

	secFile := filepath.Join(dir, "gateway", "entra-client-secret")
	keyFile := filepath.Join(dir, "gateway", "entra-state-key")
	testkit.Check(t, os.WriteFile(secFile, []byte("client-secret\n"), 0600))
	testkit.Check(t, os.WriteFile(keyFile, []byte("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n"), 0600))

	provider := testkit.NewProvider(t)
	gwCfg, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + filepath.Join(dir, "gateway", "gateway.yaml")})
	testkit.Check(t, err)
	gwCfg.Mode = "entra"
	gwCfg.Local = nil
	gwCfg.Targets = map[string]config.Target{
		"order": {Audience: "order-fulfillment-api", ServerName: demokit.DNS("order")},
		"a2ui":  {Anonymous: true, ServerName: demokit.DNS("support")},
	}
	gwCfg.Entra = &config.Entra{
		Tenant:      testkit.Tenant,
		Application: testkit.Application,
		Scope:       "gateway.access",
		OAuth: &config.EntraOAuth{
			PublicURL:        "https://gateway.internal.company.com",
			IssuerURL:        "https://auth.internal.company.com",
			ClientSecretFile: secFile,
			StateKeyFile:     keyFile,
			PreauthorizedClients: map[string][]string{
				"vscode-copilot": {"http://127.0.0.1/"},
			},
		},
	}

	out := new(output)
	g, err := New(t.Context(), gwCfg, out, provider.Transport)
	testkit.Check(t, err)
	t.Cleanup(g.Close)
	g.directory.Refresh(t.Context(), g.routes.Services(), g.client, slog.New(slog.DiscardHandler))

	entry := httptest.NewUnstartedServer(g.Handler())
	entry.TLS = g.TLS.EntryTLS()
	entry.StartTLS()
	t.Cleanup(entry.Close)
	client := testkit.Client(t, dir, "", "")

	// 1. OAuth discovery exempts anonymous group a2ui (404) while keeping orders protected (200 / 401).
	testkit.Request(t, client, "GET", entry.URL+"/.well-known/oauth-protected-resource/mcp/a2ui", "", nil, 404)
	testkit.Request(t, client, "GET", entry.URL+"/.well-known/oauth-protected-resource/mcp/orders", "", nil, 200)
	testkit.Request(t, client, "POST", entry.URL+"/mcp/orders", "", nil, 401)
	testkit.Request(t, client, "GET", entry.URL+"/orders/42", "", nil, 401)

	// 2. Unauthenticated MCP session against /mcp/a2ui succeeds end-to-end.
	a2uiSession := testkit.Session(t, client, entry.URL+"/mcp/a2ui", "", "")
	if got := a2uiSession.InitializeResult().Instructions; !strings.Contains(got, "A2UI server instructions") {
		t.Fatalf("missing upstream a2ui instructions: %q", got)
	}
	var listedTools []*mcp.Tool
	for tool, err := range a2uiSession.Tools(t.Context(), nil) {
		testkit.Check(t, err)
		listedTools = append(listedTools, tool)
	}
	if len(listedTools) != 1 || listedTools[0].Name != "render_table_view" {
		t.Fatalf("unexpected a2ui tools: %+v", listedTools)
	}
	if uiMeta, ok := listedTools[0].Meta["ui"].(map[string]any); !ok || uiMeta["resourceUri"] != "ui://company-a2ui/shell.html" {
		t.Fatalf("missing _meta.ui.resourceUri on proxied tool: %#v", listedTools[0].Meta)
	}
	callRes, err := a2uiSession.CallTool(t.Context(), &mcp.CallToolParams{Name: "render_table_view", Arguments: map[string]any{"title": "Orders"}})
	testkit.Check(t, err)
	if callRes.IsError || callRes.StructuredContent == nil {
		t.Fatalf("expected structuredContent on a2ui tool call: %+v", callRes)
	}
	var listedResources []*mcp.Resource
	for res, err := range a2uiSession.Resources(t.Context(), nil) {
		testkit.Check(t, err)
		listedResources = append(listedResources, res)
	}
	if len(listedResources) != 1 || listedResources[0].URI != "ui://company-a2ui/shell.html" {
		t.Fatalf("unexpected resources on /mcp/a2ui: %+v", listedResources)
	}
	readRes, err := a2uiSession.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://company-a2ui/shell.html"})
	testkit.Check(t, err)
	if len(readRes.Contents) != 1 || !strings.Contains(readRes.Contents[0].Text, "secret-a2ui-shell-html") || readRes.Contents[0].MIMEType != "text/html;profile=mcp-app" {
		t.Fatalf("unexpected resource content: %+v", readRes.Contents)
	}
	if _, ok := readRes.Contents[0].Meta["ui"].(map[string]any); !ok {
		t.Fatalf("missing _meta.ui on proxied resource content: %#v", readRes.Contents[0].Meta)
	}
	if _, err := a2uiSession.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://company-a2ui/private-uri-marker"}); err == nil {
		t.Fatal("expected unknown resource URI error")
	}
	if a2uiToolCalls.Load() != 1 || a2uiResReads.Load() != 1 {
		t.Fatalf("unexpected upstream call counts tools=%d resources=%d", a2uiToolCalls.Load(), a2uiResReads.Load())
	}

	// 3. Authenticated /mcp/orders gets synthesized instructions + descriptionSuffix precedence and no a2ui resources.
	tok := provider.Token(t, nil)
	ordersSession := testkit.Session(t, client, entry.URL+"/mcp/orders", tok, "")
	initRes := ordersSession.InitializeResult()
	if !strings.Contains(initRes.Instructions, "Order service instructions") || !strings.Contains(initRes.Instructions, "Gateway group hint") {
		t.Fatalf("expected merged upstream and group instructions, got %q", initRes.Instructions)
	}
	if initRes.Capabilities != nil && initRes.Capabilities.Resources != nil {
		t.Fatalf("non-resource group should not advertise resources capability: %+v", initRes.Capabilities.Resources)
	}
	descs := map[string]string{}
	for tool, err := range ordersSession.Tools(t.Context(), nil) {
		testkit.Check(t, err)
		descs[tool.Name] = tool.Description
	}
	if !strings.Contains(descs["list_orders"], "If render_table_view is available") || strings.Contains(descs["list_orders"], "Use A2UI if available.") {
		t.Fatalf("route descriptionSuffix should take precedence: %q", descs["list_orders"])
	}
	if !strings.Contains(descs["get_order"], "Use A2UI if available.") {
		t.Fatalf("expected group descriptionSuffix on get_order: %q", descs["get_order"])
	}
	if _, err := ordersSession.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://company-a2ui/shell.html"}); err == nil || a2uiResReads.Load() != 1 {
		t.Fatal("orders group must not read a2ui resources")
	}
	// Verify cached catalog tool description was NOT mutated for another group without descriptionSuffix.
	plainSession := testkit.Session(t, client, entry.URL+"/mcp/orders_plain", tok, "")
	for tool, err := range plainSession.Tools(t.Context(), nil) {
		testkit.Check(t, err)
		if tool.Name == "get_order" && tool.Description != "Order operation get_order." {
			t.Fatalf("cached tool description was mutated: %q", tool.Description)
		}
	}

	// 4. Verify structured audit logs record anonymous traffic and redact unknown URIs and HTML payloads.
	logs := out.Text()
	if strings.Contains(logs, "private-uri-marker") || strings.Contains(logs, "secret-a2ui-shell-html") {
		t.Fatalf("sensitive URI or resource HTML leaked into Gateway logs")
	}
	if !strings.Contains(logs, `"caller":"anonymous"`) || !strings.Contains(logs, `"operation":"resources/read"`) || !strings.Contains(logs, `"reason":"unknown_resource"`) {
		t.Fatalf("missing expected anonymous/resource audit entries in logs:\n%s", logs)
	}
}
