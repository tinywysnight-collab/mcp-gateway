package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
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
	"time"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/catalog"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/jwtkeys"
	"example.com/mcp-gateway/internal/mtls"
	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/internal/telemetry"
	"example.com/mcp-gateway/internal/testkit"
	"example.com/mcp-gateway/internal/tokens"
	jose "github.com/go-jose/go-jose/v4"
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
	server      *mcp.Server
	keys        *jwtkeys.Verifier
	rest, calls atomic.Int32
	status      atomic.Int32
	document    atomic.Value
	token       atomic.Value
	lastUser    atomic.Pointer[tokens.User]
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
	verify := func(headers http.Header, _ string, _ string) {
		raw := auth.Bearer(headers)
		if prev := f.token.Load(); prev != nil && raw == prev.(string) {
			t.Error("client token leaked")
		}
		u, err := tokens.VerifyInternal(f.keys, raw, "order.read")
		if err != nil || u.ID == "" || headers.Get("Traceparent") == "" || headers.Get("X-User") != "" || headers.Get("X-Roles") != "" || headers.Get("X-Permission") != "" {
			t.Error("missing internal permission, trace or unsafe forwarded headers")
		}
		if u.ID == "u-17" && u.Tenant != "local" || u.ID == "entra-alex" && u.Tenant != testkit.Tenant {
			t.Error("wrong upstream user")
		}
		f.lastUser.Store(&u)
	}
	mux.HandleFunc("GET /orders/{orderID}", func(w http.ResponseWriter, r *http.Request) {
		f.rest.Add(1)
		verify(r.Header, "get_order", r.PathValue("orderID"))
		if n := f.status.Load(); n != 0 {
			id := strings.Split(r.Header.Get("Traceparent"), "-")[1]
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(int(n))
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:mcp-gateway:problem:service-unavailable", "title": http.StatusText(int(n)), "status": int(n), "code": "SERVICE_UNAVAILABLE", "detail": "Temporary upstream failure.", "traceId": id})
			return
		}
		id := strings.Split(r.Header.Get("Traceparent"), "-")[1]
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"id": "42"}, "meta": map[string]string{"traceId": id}})
	})
	s := mcp.NewServer(&mcp.Implementation{Name: "fake-order", Version: "1"}, &mcp.ServerOptions{PageSize: 1, Logger: slog.New(slog.DiscardHandler)})
	f.server = s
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
    'notes': [NotesReader]
entraClientRoles:
  "` + testkit.Tenant + `":
    "` + testkit.ClientID + `": [OrderReader, SupportReader, NotesReader]
`

const testOrderPermissions = `version: v1
roles:
  OrderReader: [order.read]
  SupportReader: [ticket.read]
  NotesReader: [note.read]
services:
  gateway:
    - caller: prometheus.observability.svc.cluster.local
      action: metrics.read
  order:
    - caller: gateway.business.svc.cluster.local
      action: catalog.read
    - caller: gateway.business.svc.cluster.local
      action: order.read
    - caller: prometheus.observability.svc.cluster.local
      action: metrics.read
`

func testOrderRoutes(addr string) string {
	return `version: v1
services:
  order:
    address: ` + addr + `
    openapi: /openapi.json
    mcp: /mcp
  support:
    address: ` + addr + `
    openapi: /openapi.json
    mcp: /mcp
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
  - method: GET
    path: /tickets/{ticketID}
    tool: get_ticket
    target: support
    permission: ticket.read
  - method: GET
    path: /tickets
    tool: list_tickets
    target: support
    permission: ticket.read
toolGroups:
  all: [get_order, list_orders, get_ticket, list_tickets]
  orders: [get_order, list_orders]
  support: [get_order, get_ticket, list_tickets]
`
}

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
	ports.MCPNotes = upstream.Listener.Addr().String()
	testkit.Check(t, demokit.GenerateLegacy(dir, "../../review", ports))
	order, err := config.ServiceArgs("mcp-notes", []string{"--config=" + filepath.Join(dir, "mcp-notes/mcp-notes.yaml")})
	testkit.Check(t, err)
	order.Audience = "order-fulfillment-api"
	ident, err := order.Identity()
	testkit.Check(t, err)
	testkit.Write(t, order.Permissions, []byte(testOrderPermissions))
	p, err := policy.New(order.Permissions, "order")
	testkit.Check(t, err)
	upstream.TLS = ident.ServerTLS(p.Admit)
	upstream.StartTLS()
	f.upstream.keys, err = jwtkeys.New(t.Context(), order.Verify.Keys(order.Issuer, order.Audience))
	testkit.Check(t, err)

	testkit.Write(t, filepath.Join(dir, "gateway/routes.yaml"), []byte(testOrderRoutes(ports.MCPNotes)))
	testkit.Write(t, filepath.Join(dir, "gateway/permissions.yaml"), []byte(testOrderPermissions))
	usersPath := filepath.Join(dir, "gateway/users.yaml")
	usersRaw := bytes.ReplaceAll(testkit.Read(t, usersPath), []byte("NotesReader"), []byte("OrderReader"))
	usersRaw = bytes.ReplaceAll(usersRaw, []byte("ProjectsReader"), []byte("SupportReader"))
	testkit.Write(t, usersPath, usersRaw)

	cfgFile := filepath.Join(dir, "gateway/gateway.yaml")
	cfgRaw := testkit.Read(t, cfgFile)
	cfgRaw = bytes.Replace(cfgRaw, []byte("    mcp-notes:\n        audience: mcp-notes-api\n        serverName: mcp-notes.business.svc.cluster.local"),
		[]byte("    order:\n        audience: order-fulfillment-api\n        serverName: "+demokit.DNS("mcp-notes")+"\n    support:\n        audience: support-api\n        serverName: "+demokit.DNS("mcp-notes")), 1)
	testkit.Write(t, cfgFile, cfgRaw)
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
	if mode == "local" {
		t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)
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
	f.orderMetrics = metrics(ident, p, mon, "mcp-notes")
	return f
}

func (f *fixture) refresh(t *testing.T) {
	services := f.g.routes.Services()
	f.g.directory.Refresh(t.Context(), map[string]routes.Service{"order": services["order"]}, f.g.client, f.g.Monitor.Events())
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
			Responses map[string]struct {
				Headers map[string]struct {
					Schema struct{ Const string }
				}
				Content map[string]any
			}
		}
		Components struct {
			Schemas map[string]struct {
				Properties struct {
					Status struct{ Enum []int }
					Code   struct{ Enum []string }
				}
			}
		}
	}
	testkit.Check(t, yaml.Unmarshal(testkit.Read(t, "../../review/login.openapi.yaml"), &doc))
	methods := doc.Paths[login.Path]
	op := methods[strings.ToLower(login.Method)]
	if len(doc.Paths) != 1 || len(methods) != 1 || op.ID != login.ID || op.Permission != login.Permission || op.Security == nil || len(op.Security) != 0 || op.Retry.Allowed == nil || op.Retry.Max == nil || *op.Retry.Allowed != login.Retry.Allowed || *op.Retry.Max != login.Retry.MaxRetries {
		t.Fatal("login binding differs from OpenAPI")
	}
	problem := doc.Components.Schemas["Problem"].Properties
	if len(op.Responses) != 4 || op.Responses["400"].Content["application/problem+json"] == nil ||
		op.Responses["401"].Content["application/problem+json"] == nil ||
		op.Responses["200"].Headers["Cache-Control"].Schema.Const != "no-store" ||
		op.Responses["503"].Headers["Cache-Control"].Schema.Const != "no-store" ||
		op.Responses["503"].Content["application/problem+json"] == nil ||
		!slices.Equal(problem.Status.Enum, []int{400, 401, 503}) ||
		!slices.Equal(problem.Code.Enum, []string{"INVALID_REQUEST", "INVALID_CREDENTIALS", "SERVICE_UNAVAILABLE"}) {
		t.Fatal("incomplete login OpenAPI response or Problem enum contract")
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
			// A transient 503 on discovery retains the previous valid catalog within CatalogMaxStale.
			f.upstream.document.Store("")
			f.refresh(t)
			f.get(t, raw, 503) // upstream business endpoint still returns 503 (forwarded)
			if f.upstream.rest.Load() != n+6 {
				t.Fatal("transient discovery 503 dropped retained catalog")
			}
			// Non-transient contract conflicts immediately evict/block forwarding.
			for _, bad := range []string{"{invalid", strings.Replace(openapi, "get_order", "other", 1), strings.Replace(openapi, "order.read", "order.write", 1)} {
				f.upstream.document.Store(bad)
				f.refresh(t)
				f.get(t, raw, 503)
			}
			if f.upstream.rest.Load() != n+6 {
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
	ports.MCPNotes = orderUpstream.Listener.Addr().String()
	ports.MCPProjects = a2uiUpstream.Listener.Addr().String()
	testkit.Check(t, demokit.GenerateLegacy(dir, "../../review", ports))

	// Reuse generated mTLS certificates for the two upstreams (mcp-notes & mcp-projects cert SANs).
	orderCfg, err := config.ServiceArgs("mcp-notes", []string{"--config=" + filepath.Join(dir, "mcp-notes/mcp-notes.yaml")})
	testkit.Check(t, err)
	orderID, err := orderCfg.Identity()
	testkit.Check(t, err)
	orderPolicy, err := policy.New(orderCfg.Permissions, "mcp-notes")
	testkit.Check(t, err)
	orderUpstream.TLS = orderID.ServerTLS(orderPolicy.Admit)
	orderUpstream.StartTLS()

	a2uiCfg, err := config.ServiceArgs("mcp-projects", []string{"--config=" + filepath.Join(dir, "mcp-projects/mcp-projects.yaml")})
	testkit.Check(t, err)
	a2uiID, err := a2uiCfg.Identity()
	testkit.Check(t, err)
	a2uiPolicy, err := policy.New(a2uiCfg.Permissions, "mcp-projects")
	testkit.Check(t, err)
	a2uiUpstream.TLS = a2uiID.ServerTLS(a2uiPolicy.Admit)
	a2uiUpstream.StartTLS()

	// Configure Gateway in Entra+OAuth mode with anonymous a2ui group and instructions/descriptionSuffix on orders.
	permPath := filepath.Join(dir, "gateway", "permissions.yaml")
	testkit.Write(t, permPath, []byte(testOrderPermissions+mapping))
	routesYAML := `version: v2
services:
  order:
    address: ` + ports.MCPNotes + `
    mcp: /mcp
  a2ui:
    address: ` + ports.MCPProjects + `
    mcp: /mcp
    anonymous: true
routes:
  - tool: get_order
    target: order
    permission: order.read
  - tool: list_orders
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
	t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)
	gwCfg, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + filepath.Join(dir, "gateway", "gateway.yaml")})
	testkit.Check(t, err)
	gwCfg.Mode = "entra"
	gwCfg.Local = nil
	gwCfg.Targets = map[string]config.Target{
		"order": {Audience: "order-fulfillment-api", ServerName: demokit.DNS("mcp-notes")},
		"a2ui":  {Anonymous: true, ServerName: demokit.DNS("mcp-projects")},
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
		t.Fatal("missing expected anonymous or resource audit entries")
	}
	var sawAnonToolTarget, sawAnonResTarget bool
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var e map[string]any
		testkit.Check(t, json.Unmarshal([]byte(line), &e))
		if e["log_type"] != "access" || e["caller"] != "anonymous" || e["decision"] != "allow" {
			continue
		}
		match := e["service"] == "gateway" && e["target_service"] == "a2ui" && e["target"] == ports.MCPProjects && e["tool_group"] == "a2ui"
		sawAnonToolTarget = sawAnonToolTarget || (e["operation"] == "render_table_view" && match)
		sawAnonResTarget = sawAnonResTarget || (e["operation"] == "resources/read" && match)
	}
	if !sawAnonToolTarget || !sawAnonResTarget {
		t.Fatalf("missing anonymous target audit attributes (tool=%v resource=%v)", sawAnonToolTarget, sawAnonResTarget)
	}
}

func TestLocalLoginKeyWithdrawalExpiryAndOverlap(t *testing.T) {
	f := setup(t, "local")
	credsRaw := testkit.Read(t, filepath.Join(f.dir, "client/alex.json"))
	var creds struct{ Username, Password string }
	testkit.Check(t, json.Unmarshal(credsRaw, &creds))
	localCfg := f.g.cfg.Local
	block, _ := pem.Decode(testkit.Read(t, localCfg.SigningKey))
	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	testkit.Check(t, err)
	currentJWK := jose.JSONWebKey{Key: priv.(*rsa.PrivateKey).Public(), KeyID: localCfg.Kid, Algorithm: "RS256", Use: "sig"}
	nextKey, err := rsa.GenerateKey(rand.Reader, 2048)
	testkit.Check(t, err)
	nextJWK := jose.JSONWebKey{Key: nextKey.Public(), KeyID: "local-next", Algorithm: "RS256", Use: "sig"}
	writeKeys := func(keys ...jose.JSONWebKey) {
		raw, err := json.Marshal(jose.JSONWebKeySet{Keys: keys})
		testkit.Check(t, err)
		testkit.Write(t, localCfg.Verify.PublicKey, raw)
		_, err = f.g.local.Keys.Reload(t.Context())
		testkit.Check(t, err)
	}
	writeKeys(currentJWK, nextJWK)
	overlapTok := f.token(t)
	f.get(t, overlapTok, 200)

	badBody, _ := json.Marshal(map[string]string{"username": creds.Username, "password": "wrong-password-marker"})
	checkUnavailable := func() {
		t.Helper()
		var p struct {
			Code, TraceID string
			Status        int
		}
		h401, b401 := testkit.Request(t, f.c, "POST", f.url+"/auth/login", "", badBody, 401)
		testkit.Check(t, json.Unmarshal(b401, &p))
		if p.Status != 401 || p.Code != "INVALID_CREDENTIALS" || h401.Get("WWW-Authenticate") != "Bearer" {
			t.Fatal("unexpected 401 response during signing outage")
		}
		h503, b503 := testkit.Request(t, f.c, "POST", f.url+"/auth/login", "", credsRaw, 503)
		testkit.Check(t, json.Unmarshal(b503, &p))
		traceID := h503.Get("X-Trace-Id")
		if h503.Get("Content-Type") != "application/problem+json" || h503.Get("Cache-Control") != "no-store" ||
			h503.Get("WWW-Authenticate") != "" || p.Status != 503 || p.Code != "SERVICE_UNAVAILABLE" ||
			traceID == "" || p.TraceID != traceID || bytes.Contains(b503, []byte("accessToken")) {
			t.Fatal("unexpected 503 login problem contract")
		}
		found := false
		for _, line := range strings.Split(strings.TrimSpace(f.out.Text()), "\n") {
			if strings.Contains(line, traceID) {
				var a map[string]any
				testkit.Check(t, json.Unmarshal([]byte(line), &a))
				found = a["operation"] == "POST /auth/login" && a["decision"] == "deny" && a["outcome"] != "success" &&
					a["http_status"] == float64(503) && a["user_id"] == "" && a["tenant_id"] == ""
			}
		}
		if !found {
			t.Fatal("missing or invalid 503 login access log entry")
		}
	}

	writeKeys(nextJWK)
	checkUnavailable()
	f.get(t, overlapTok, 401)
	writeKeys(currentJWK, nextJWK)
	f.get(t, f.token(t), 200)

	staleCfg := localCfg.Verify.Keys(localCfg.Issuer, localCfg.Audience)
	staleCfg.Interval, staleCfg.MaxStale = time.Nanosecond, 2*time.Nanosecond
	f.g.local.Keys, err = jwtkeys.New(t.Context(), staleCfg)
	testkit.Check(t, err)
	checkUnavailable()
	if strings.Contains(f.out.Text(), "wrong-password-marker") {
		t.Fatal("password leaked into logs")
	}
}

func TestMCPOnlyResourceParam(t *testing.T) {
	f := setup(t, "local")
	tok := f.token(t)
	var doc map[string]any
	testkit.Check(t, yaml.Unmarshal(testkit.Read(t, f.g.cfg.Routes), &doc))
	for _, item := range doc["routes"].([]any) {
		if row := item.(map[string]any); row["target"] == "order" {
			delete(row, "method")
			delete(row, "path")
			if row["tool"] == "get_order" {
				row["resourceParam"] = "orderID"
			}
		}
	}
	updated, err := yaml.Marshal(doc)
	testkit.Check(t, err)
	testkit.Write(t, f.g.cfg.Routes, updated)
	_, err = f.g.routes.Reload()
	testkit.Check(t, err)
	f.refresh(t)
	testkit.Request(t, f.c, "GET", f.url+"/orders/42", tok, nil, 404)

	sess := testkit.Session(t, f.c, f.url+"/mcp/orders", tok, "")
	for _, inID := range []string{"42", "ord-uuid-9f1a"} {
		res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{"orderID": inID}})
		testkit.Check(t, err)
		want, _ := json.Marshal(map[string]string{"orderID": inID})
		if res.IsError || len(res.Content) != 1 || res.Content[0].(*mcp.TextContent).Text != string(want) {
			t.Fatalf("unexpected MCP-only get_order(%q) result: %+v", inID, res.Content)
		}
	}
	listRes, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_orders", Arguments: map[string]any{}})
	testkit.Check(t, err)
	if listRes.IsError || len(listRes.Content) != 1 || listRes.Content[0].(*mcp.TextContent).Text != `[{"orderID":"42"}]` {
		t.Fatalf("unexpected MCP-only list_orders result: %+v", listRes.Content)
	}
	before := f.upstream.calls.Load()
	for _, bad := range []any{"", "   ", "../secret-mcp-id", "bad\\id", "bad\nid", nil, 42} {
		if _, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{"orderID": bad}}); err == nil {
			t.Fatalf("unsafe MCP-only orderID %#v accepted", bad)
		}
	}
	if _, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{}}); err == nil {
		t.Fatal("missing required resourceParam orderID accepted")
	}
	if before != 3 || f.upstream.calls.Load() != before {
		t.Fatalf("unexpected MCP-only upstream call count: before=%d after=%d", before, f.upstream.calls.Load())
	}

	var getOK, listOK int
	orderAddr := f.g.routes.Services()["order"].Address
	for _, line := range strings.Split(strings.TrimSpace(f.out.Text()), "\n") {
		var a map[string]any
		testkit.Check(t, json.Unmarshal([]byte(line), &a))
		if a["log_type"] != "access" || a["decision"] != "allow" || a["outcome"] != "success" {
			continue
		}
		if a["operation"] == "get_order" && a["resource_type"] == "order" && (a["resource_id"] == "42" || a["resource_id"] == "ord-uuid-9f1a") && a["target_service"] == "order" && a["target"] == orderAddr {
			getOK++
		} else if a["operation"] == "list_orders" && a["resource_type"] == "" && a["resource_id"] == "" && a["target_service"] == "order" && a["target"] == orderAddr {
			listOK++
		} else if a["operation"] == "get_order" || a["operation"] == "list_orders" {
			t.Fatal("wrong audit scope on MCP-only tool")
		}
	}
	if getOK != 2 || listOK != 1 || strings.Contains(f.out.Text(), "secret-mcp-id") {
		t.Fatalf("unexpected MCP-only audit counts (get=%d list=%d) or leaked ID", getOK, listOK)
	}
}

func TestLocalLoginConcurrencyLimit(t *testing.T) {
	f := setup(t, "local")
	f.g.loginSem = make(chan struct{}, 1)
	// Hold the single slot to deterministically exercise fast-fail 503.
	f.g.loginSem <- struct{}{}
	creds := testkit.Read(t, filepath.Join(f.dir, "client/alex.json"))
	h, body := testkit.Request(t, f.c, "POST", f.url+"/auth/login", "", creds, http.StatusServiceUnavailable)
	if h.Get("Cache-Control") != "no-store" || h.Get("Content-Type") != "application/problem+json" || h.Get("X-Trace-Id") == "" {
		t.Fatalf("unexpected 503 login headers: %v", h)
	}
	var p struct {
		Code, TraceID string
		Status        int
	}
	testkit.Check(t, json.Unmarshal(body, &p))
	if p.Code != "SERVICE_UNAVAILABLE" || p.Status != 503 || p.TraceID != h.Get("X-Trace-Id") || bytes.Contains(body, []byte("accessToken")) {
		t.Fatalf("unexpected 503 problem: %+v", p)
	}
	// Release slot and verify normal sign-in recovers immediately.
	<-f.g.loginSem
	if tok := f.token(t); tok == "" {
		t.Fatal("login did not recover after slot release")
	}
}

func TestRESTMultiParamAndDecoupledTimeout(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	dir := t.TempDir()

	var delay atomic.Int64
	var calls atomic.Int32
	var verifier *jwtkeys.Verifier
	mux := http.NewServeMux()
	const doc = `{"openapi":"3.1.0","paths":{"/workspaces/{workspaceID}/reports/{reportID}":{"get":{"operationId":"get_report","x-permission":"report.read","x-retry":{"allowed":true,"maxRetries":3}}}}}`
	mux.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, doc)
	})
	mux.HandleFunc("GET /workspaces/{workspaceID}/reports/{reportID}", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		ws, rid := r.PathValue("workspaceID"), r.PathValue("reportID")
		u, err := auth.VerifyInternal(verifier, auth.Bearer(r.Header), "report.read")
		if err != nil || u.Name != "alex" {
			t.Errorf("unexpected internal token: user=%+v err=%v", u, err)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if d := time.Duration(delay.Load()); d > 0 {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(d):
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"workspace": ws, "report": rid, "username": u.Name})
	})

	upstream := httptest.NewUnstartedServer(mux)
	t.Cleanup(upstream.Close)
	ports := demokit.DefaultPorts()
	ports.RESTReports = upstream.Listener.Addr().String()
	testkit.Check(t, demokit.GenerateLegacy(dir, "../../review", ports))

	repCfg, err := config.ServiceArgs("rest-reports", []string{"--config=" + filepath.Join(dir, "rest-reports/rest-reports.yaml")})
	testkit.Check(t, err)
	repID, err := repCfg.Identity()
	testkit.Check(t, err)
	repRules, err := policy.New(repCfg.Permissions, "rest-reports")
	testkit.Check(t, err)
	upstream.TLS = repID.ServerTLS(repRules.Admit)
	upstream.StartTLS()
	verifier, err = jwtkeys.New(t.Context(), repCfg.Verify.Keys(repCfg.Issuer, repCfg.Audience))
	testkit.Check(t, err)

	routesYAML := "version: v1\nservices:\n  rest-reports:\n    address: " + ports.RESTReports + "\n    openapi: /openapi.json\nroutes:\n  - method: GET\n    path: /workspaces/{workspaceID}/reports/{reportID}\n    resourceParam: reportID\n    target: rest-reports\n    permission: report.read\n"
	testkit.Write(t, filepath.Join(dir, "gateway/routes.yaml"), []byte(routesYAML))

	t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)
	cfg, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + filepath.Join(dir, "gateway/gateway.yaml")})
	testkit.Check(t, err)
	cfg.RESTTimeout = 600 * time.Millisecond
	g, err := New(t.Context(), cfg, io.Discard, nil)
	testkit.Check(t, err)
	t.Cleanup(g.Close)
	g.directory.Refresh(t.Context(), g.routes.Services(), g.client, discardLogger)

	// Tighten the discovery client timeout below the upstream delay to prove REST
	// forwarding does not inherit the discovery client's timeout.
	svc := g.routes.Services()["rest-reports"]
	g.client("rest-reports", svc).Timeout = 40 * time.Millisecond
	if fc := g.forwardClient("rest-reports", svc); fc.Timeout != 0 {
		t.Fatalf("forwardClient timeout = %v, want 0", fc.Timeout)
	}

	entry := httptest.NewUnstartedServer(g.Handler())
	entry.TLS = g.TLS.EntryTLS()
	entry.StartTLS()
	t.Cleanup(entry.Close)
	client := testkit.Client(t, dir, "", "")
	tok := testkit.Login(t, client, entry.URL, dir, "alex")

	delay.Store(int64(150 * time.Millisecond))
	_, body := testkit.Request(t, client, "GET", entry.URL+"/workspaces/ws-7/reports/rpt-uuid-42", tok, nil, http.StatusOK)
	if !strings.Contains(string(body), `"report":"rpt-uuid-42"`) || !strings.Contains(string(body), `"username":"alex"`) || calls.Load() != 1 {
		t.Fatalf("unexpected REST multi-param response: body=%s calls=%d", body, calls.Load())
	}

	// Exceeding RESTTimeout returns 504 UPSTREAM_TIMEOUT.
	delay.Store(int64(2 * time.Second))
	_, body504 := testkit.Request(t, client, "GET", entry.URL+"/workspaces/ws-7/reports/rpt-uuid-42", tok, nil, http.StatusGatewayTimeout)
	if !strings.Contains(string(body504), `"code":"UPSTREAM_TIMEOUT"`) {
		t.Fatalf("expected UPSTREAM_TIMEOUT, got %s", body504)
	}
}

func TestMCPInputRequiredRoundTrips(t *testing.T) {
	f := setup(t, "local")
	const uri = "ui://orders/summary"
	const reply = "private-confirmation-detail"
	var tools, reads, confirmations atomic.Int32
	confirm := mcp.InputRequestMap{"confirm": &mcp.ElicitParams{
		Mode: "form", Message: "Show order details?",
		RequestedSchema: map[string]any{"type": "object", "properties": map[string]any{
			"reason": map[string]any{"type": "string"},
		}},
	}}
	confirmed := func(session *mcp.ServerSession, header http.Header, state string, responses mcp.InputResponseMap) bool {
		if _, err := auth.VerifyInternal(f.upstream.keys, auth.Bearer(header), "order.read"); err != nil || header.Get("Traceparent") == "" {
			t.Error("each round needs its own authenticated request and trace")
		}
		if caps := session.InitializeParams().Capabilities; caps == nil || caps.Elicitation == nil {
			t.Error("upstream cannot tell the caller supports confirmation")
		}
		resp, _ := responses["confirm"].(*mcp.ElicitResult)
		return state == "order-step-two" && resp != nil && resp.Action == "accept" && resp.Content["reason"] == reply
	}
	f.upstream.server.AddTool(&mcp.Tool{
		Name: "list_orders", InputSchema: map[string]any{"type": "object"},
		Meta: mcp.Meta{catalog.MetaKey: "order.read", catalog.RetryKey: retry.Policy{}},
	}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		tools.Add(1)
		if !confirmed(req.Session, req.Extra.Header, req.Params.RequestState, req.Params.InputResponses) {
			return &mcp.CallToolResult{RequestState: "order-step-two", InputRequests: confirm}, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "confirmed"}}}, nil
	})
	f.upstream.server.AddResource(&mcp.Resource{URI: uri, Name: "Summary", Meta: mcp.Meta{catalog.MetaKey: "order.read"}},
		func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			reads.Add(1)
			if !confirmed(req.Session, req.Extra.Header, req.Params.RequestState, req.Params.InputResponses) {
				return &mcp.ReadResourceResult{RequestState: "order-step-two", InputRequests: confirm}, nil
			}
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: uri, Text: "confirmed"}}}, nil
		})
	f.refresh(t)
	token := f.token(t)
	hc := *f.c
	hc.Transport = testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
		req := r.Clone(r.Context())
		req.Header.Set("Authorization", "Bearer "+token)
		return f.c.Transport.RoundTrip(req)
	})
	client := mcp.NewClient(&mcp.Implementation{Name: "orders-client", Version: "1"}, &mcp.ClientOptions{
		Logger: discardLogger,
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			confirmations.Add(1)
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"reason": reply}}, nil
		},
	})
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint: f.url + "/mcp/orders", HTTPClient: &hc, DisableStandaloneSSE: true,
	}, nil)
	testkit.Check(t, err)
	defer session.Close()
	tool, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_orders"})
	if err != nil || tool.IsError || len(tool.Content) != 1 || tool.Content[0].(*mcp.TextContent).Text != "confirmed" {
		t.Errorf("tool continuation failed: %v", err)
	}
	resource, err := session.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: uri})
	if err != nil || len(resource.Contents) != 1 || resource.Contents[0].Text != "confirmed" {
		t.Errorf("resource continuation failed: %v", err)
	}
	if tools.Load() != 2 || reads.Load() != 2 || confirmations.Load() != 2 {
		t.Fatalf("want two client confirmations and two calls per method, got confirmations=%d tools=%d reads=%d", confirmations.Load(), tools.Load(), reads.Load())
	}
	logs := f.out.Text()
	if !strings.Contains(logs, "request_completed") || strings.Contains(logs, reply) ||
		strings.Contains(logs, "order-step-two") || strings.Contains(logs, "Show order details?") {
		t.Error("missing access logs or sensitive continuation data in logs")
	}
}

func TestMCPLegacyClientDoesNotReplayStateOnlyResult(t *testing.T) {
	f := setup(t, "local")
	var calls, reads atomic.Int32
	const uri = "ui://orders/status"
	f.upstream.server.AddTool(&mcp.Tool{
		Name: "list_orders", InputSchema: map[string]any{"type": "object"},
		Meta: mcp.Meta{catalog.MetaKey: "order.read", catalog.RetryKey: retry.Policy{}},
	}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		calls.Add(1)
		return &mcp.CallToolResult{RequestState: "pending"}, nil
	})
	f.upstream.server.AddResource(&mcp.Resource{URI: uri, Name: "Status", Meta: mcp.Meta{catalog.MetaKey: "order.read"}},
		func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			reads.Add(1)
			return &mcp.ReadResourceResult{RequestState: "pending"}, nil
		})
	f.refresh(t)
	token := f.token(t)
	for _, version := range []string{"2025-11-25", "2025-06-18"} {
		t.Run(version, func(t *testing.T) {
			calls.Store(0)
			reads.Store(0)
			session := testkit.Session(t, f.c, f.url+"/mcp/orders", token, version)
			result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_orders"})
			testkit.Check(t, err)
			if !result.IsError || len(result.Content) != 1 || !strings.Contains(result.Content[0].(*mcp.TextContent).Text, "2026-07-28") {
				t.Error("missing tool continuation version error")
			}
			if _, err := session.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: uri}); err == nil || !strings.Contains(err.Error(), "2026-07-28") {
				t.Errorf("missing resource continuation version error: %v", err)
			}
			if calls.Load() != 1 || reads.Load() != 1 {
				t.Fatalf("legacy request replayed: tools=%d reads=%d", calls.Load(), reads.Load())
			}
		})
	}
}

func TestRouteAdditionKeepsExistingAPIsAvailable(t *testing.T) {
	f := setup(t, "local")
	f.g.cfg.DiscoveryInterval = time.Minute
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	f.g.Watch(ctx)
	token := f.token(t)
	session := testkit.Session(t, f.c, f.url+"/mcp/orders", token, "")
	const newTool = "list_orders_v2"
	f.upstream.server.AddTool(&mcp.Tool{
		Name: newTool, Description: "Order list v2", InputSchema: map[string]any{"type": "object"},
		Meta: mcp.Meta{catalog.MetaKey: "order.read", catalog.RetryKey: retry.Policy{}},
	}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if _, err := auth.VerifyInternal(f.upstream.keys, auth.Bearer(req.Extra.Header), "order.read"); err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "v2"}}}, nil
	})
	if slices.Contains(testkit.Tools(t, session), newTool) {
		t.Fatal("unconfigured tool was visible")
	}

	// Add a route without changing a Service name, port, or existing route.
	file := filepath.Join(f.dir, "gateway/routes.yaml")
	doc := string(testkit.Read(t, file))
	doc = strings.Replace(doc, "toolGroups:", "  - {tool: list_orders_v2, target: order, permission: order.read}\ntoolGroups:", 1)
	doc = strings.Replace(doc, "orders: [get_order, list_orders]", "orders: [get_order, list_orders, list_orders_v2]", 1)
	testkit.Write(t, file, []byte(doc))
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(25 * time.Millisecond) {
		testkit.Request(t, f.c, http.MethodGet, f.url+"/orders/42", token, nil, http.StatusOK)
		names := testkit.Tools(t, session)
		if !slices.Contains(names, "get_order") || !slices.Contains(names, "list_orders") {
			t.Fatal("an existing tool disappeared during rollout")
		}
		if slices.Contains(names, newTool) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("new tool did not become available before the scheduled poll")
		}
	}
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: newTool})
	testkit.Check(t, err)
	if res.IsError || len(res.Content) != 1 || res.Content[0].(*mcp.TextContent).Text != "v2" {
		t.Fatal("new tool did not reach the service")
	}
}

func TestRouteAddressReloadRefreshesCatalogBeforeNextPoll(t *testing.T) {
	f := setup(t, "local")
	f.g.cfg.DiscoveryInterval = time.Minute
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	f.g.Watch(ctx)
	token := f.token(t)

	next := &fakeOrder{keys: f.upstream.keys}
	server := httptest.NewUnstartedServer(next.handler(t))
	cfg, err := config.ServiceArgs("mcp-notes", []string{"--config=" + filepath.Join(f.dir, "mcp-notes/mcp-notes.yaml")})
	testkit.Check(t, err)
	id, err := cfg.Identity()
	testkit.Check(t, err)
	server.TLS = id.ServerTLS(func(*x509.Certificate) bool { return true })
	server.StartTLS()
	defer server.Close()

	addr := server.Listener.Addr().String()
	testkit.Write(t, filepath.Join(f.dir, "gateway/routes.yaml"), []byte(testOrderRoutes(addr)))
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		svc := f.g.routes.Services()["order"]
		if svc.Address == addr {
			if _, ok := f.g.directory.Lookup("order", svc, "MCP list_orders"); ok {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("catalog did not follow address reload before the next poll (routes updated=%v)", svc.Address == addr)
		}
	}
	headers, _ := testkit.Request(t, f.c, "GET", f.url+"/orders/42", token, nil, http.StatusOK)
	if id := headers.Get("X-Trace-Id"); id == "" || !strings.Contains(f.out.Text(), `"trace_id":"`+id+`"`) {
		t.Fatal("replacement endpoint response did not match a Gateway access log")
	}
	session := testkit.Session(t, f.c, f.url+"/mcp/orders", token, "")
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_orders"})
	testkit.Check(t, err)
	if result.IsError || next.rest.Load() != 1 || next.calls.Load() != 1 {
		t.Fatalf("new endpoint got REST=%d MCP=%d calls", next.rest.Load(), next.calls.Load())
	}
}

func TestMCPResourcePerResourcePermissionAndCacheIsolation(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	dir := t.TempDir()

	var verifier *jwtkeys.Verifier
	var resReads atomic.Int32
	srv := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1.0"}, nil)
	for _, tc := range []struct{ name, perm string }{{"get_order", "order.read"}, {"refund_order", "order.admin"}} {
		name, perm := tc.name, tc.perm
		srv.AddTool(&mcp.Tool{
			Name:        name,
			Description: "Test " + name,
			InputSchema: map[string]any{"type": "object"},
			Meta:        mcp.Meta{catalog.MetaKey: perm, catalog.RetryKey: retry.Policy{}},
		}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			u, err := auth.VerifyInternal(verifier, auth.Bearer(req.Extra.Header), perm)
			if err != nil {
				return nil, err
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: u.ID + ":" + u.Name}}}, nil
		})
	}
	srv.AddResource(&mcp.Resource{
		URI:      "ui://orders/audit.html",
		Name:     "Audit Panel",
		MIMEType: "text/html",
		Meta:     mcp.Meta{catalog.MetaKey: "order.admin"},
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		resReads.Add(1)
		u, err := auth.VerifyInternal(verifier, auth.Bearer(req.Extra.Header), "order.admin")
		if err != nil {
			return nil, err
		}
		return &mcp.ReadResourceResult{
			Cacheable: mcp.Cacheable{CacheScope: "private", TTLMs: 60_000},
			Contents:  []*mcp.ResourceContents{{URI: req.Params.URI, MIMEType: "text/html", Text: "audit:" + u.ID + ":" + u.Name}},
		}, nil
	})
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	upstream := httptest.NewUnstartedServer(mux)
	t.Cleanup(upstream.Close)

	ports := demokit.DefaultPorts()
	ports.MCPNotes = upstream.Listener.Addr().String()
	testkit.Check(t, demokit.GenerateLegacy(dir, "../../review", ports))

	notesCfg, err := config.ServiceArgs("mcp-notes", []string{"--config=" + filepath.Join(dir, "mcp-notes/mcp-notes.yaml")})
	testkit.Check(t, err)
	notesID, err := notesCfg.Identity()
	testkit.Check(t, err)
	notesRules, err := policy.New(notesCfg.Permissions, "mcp-notes")
	testkit.Check(t, err)
	upstream.TLS = notesID.ServerTLS(notesRules.Admit)
	upstream.StartTLS()
	verifier, err = jwtkeys.New(t.Context(), notesCfg.Verify.Keys(notesCfg.Issuer, notesCfg.Audience))
	testkit.Check(t, err)

	permYAML := `version: v1
roles:
  OrderReader: [order.read]
  OrderAdmin: [order.read, order.admin]
entraGroupRoles:
  "11111111-1111-4111-8111-111111111111":
    readers: [OrderReader]
    admins: [OrderAdmin]
entraClientRoles:
  "` + testkit.Tenant + `":
    "` + testkit.ClientID + `": [OrderAdmin]
    "` + otherClient + `": [OrderReader]
services:
  gateway:
    - {caller: ` + demokit.MonitoringDNS + `, action: metrics.read}
`
	testkit.Write(t, filepath.Join(dir, "gateway/permissions.yaml"), []byte(permYAML))
	routesYAML := "version: v1\nservices:\n  mcp-notes:\n    address: " + ports.MCPNotes + "\n    mcp: /mcp\nroutes:\n  - {tool: get_order, target: mcp-notes, permission: order.read}\n  - {tool: refund_order, target: mcp-notes, permission: order.admin}\ntoolGroups:\n  orders: [get_order, refund_order]\n"
	testkit.Write(t, filepath.Join(dir, "gateway/routes.yaml"), []byte(routesYAML))

	provider := testkit.NewProvider(t)
	cfgFile := filepath.Join(dir, "gateway/gateway.yaml")
	cfgBytes := bytes.Replace(testkit.Read(t, cfgFile), []byte("entra: null"), []byte("entra: {tenant: "+testkit.Tenant+", application: "+testkit.Application+", scope: gateway.access}"), 1)
	testkit.Write(t, cfgFile, cfgBytes)
	for _, name := range []string{"users.yaml", "local.key", "local.pem"} {
		testkit.Check(t, os.Remove(filepath.Join(dir, "gateway", name)))
	}
	gwCfg, err := config.GatewayArgs([]string{"--auth-mode=entra", "--config=" + cfgFile})
	testkit.Check(t, err)
	g, err := New(t.Context(), gwCfg, io.Discard, provider.Transport)
	testkit.Check(t, err)
	t.Cleanup(g.Close)
	g.directory.Refresh(t.Context(), g.routes.Services(), g.client, discardLogger)

	entry := httptest.NewUnstartedServer(g.Handler())
	entry.TLS = g.TLS.EntryTLS()
	entry.StartTLS()
	t.Cleanup(entry.Close)
	client := testkit.Client(t, dir, "", "")

	// Reader with only order.read must NOT see or read the order.admin resource.
	readerTok := provider.Token(t, map[string]any{"oid": "u-reader", "preferred_username": "reader@test", "groups": []string{"readers"}})
	readerSess := testkit.Session(t, client, entry.URL+"/mcp/orders", readerTok, "")
	if readerSess.InitializeResult().Capabilities.Resources != nil {
		t.Fatal("reader without resource permission should not see resources capability")
	}
	if _, err := readerSess.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://orders/audit.html"}); err == nil || resReads.Load() != 0 {
		t.Fatalf("reader accessed order.admin resource: err=%v reads=%d", err, resReads.Load())
	}

	// Admin with order.admin sees and reads the resource with action=order.admin.
	adminTok := provider.Token(t, map[string]any{"oid": "u-admin", "preferred_username": "admin@test", "groups": []string{"admins"}})
	adminSess := testkit.Session(t, client, entry.URL+"/mcp/orders", adminTok, "")
	var uris []string
	for res, err := range adminSess.Resources(t.Context(), nil) {
		testkit.Check(t, err)
		uris = append(uris, res.URI)
	}
	if !slices.Equal(uris, []string{"ui://orders/audit.html"}) {
		t.Fatalf("unexpected admin resources: %v", uris)
	}
	readRes, err := adminSess.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://orders/audit.html"})
	testkit.Check(t, err)
	if len(readRes.Contents) != 1 || readRes.Contents[0].Text != "audit:u-admin:admin@test" {
		t.Fatalf("unexpected admin resource content: %+v", readRes.Contents)
	}

	// The same admin through a read-only application must not reuse the
	// privileged handler or its resource permission, even with a known URI.
	limitedToken := provider.Token(t, map[string]any{
		"oid": "u-admin", "preferred_username": "admin@test", "groups": []string{"admins"}, "azp": otherClient,
	})
	limited := testkit.Session(t, client, entry.URL+"/mcp/orders", limitedToken, "")
	if limited.InitializeResult().Capabilities.Resources != nil ||
		!slices.Equal(testkit.Tools(t, limited), []string{"get_order"}) {
		t.Fatal("read-only client inherited admin visibility")
	}
	if _, err := limited.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://orders/audit.html"}); err == nil || resReads.Load() != 1 {
		t.Fatal("read-only client reached restricted resource")
	}
	if _, err := limited.CallTool(t.Context(), &mcp.CallToolParams{Name: "refund_order", Arguments: map[string]any{}}); err == nil {
		t.Fatal("read-only client reached restricted tool")
	}

	// A private cache hint belongs to the requesting client, even when two
	// users have identical permissions and share the same upstream session.
	admin2Tok := provider.Token(t, map[string]any{"oid": "u-admin-2", "preferred_username": "admin2@test", "groups": []string{"admins"}})
	admin2Sess := testkit.Session(t, client, entry.URL+"/mcp/orders", admin2Tok, "")
	second, err := admin2Sess.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://orders/audit.html"})
	testkit.Check(t, err)
	if resReads.Load() != 2 || len(second.Contents) != 1 || second.Contents[0].Text != "audit:u-admin-2:admin2@test" {
		t.Fatalf("private resource was not read for the second user: upstream reads=%d", resReads.Load())
	}
	wantCache := mcp.Cacheable{CacheScope: "private", TTLMs: 60_000}
	if readRes.Cacheable != wantCache || second.Cacheable != wantCache {
		t.Fatalf("client cache hints changed: first=%+v second=%+v", readRes.Cacheable, second.Cacheable)
	}

	// Two distinct readers sharing the cached MCP handler receive isolated identities.
	reader2Tok := provider.Token(t, map[string]any{"oid": "u-reader-2", "preferred_username": "reader2@test", "groups": []string{"readers"}})
	reader2Sess := testkit.Session(t, client, entry.URL+"/mcp/orders", reader2Tok, "")
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			r, e := readerSess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{}})
			if e != nil || r.IsError || r.Content[0].(*mcp.TextContent).Text != "u-reader:reader@test" {
				errs <- errors.New("reader1 identity mismatch")
			}
		}()
		go func(iter int) {
			defer wg.Done()
			r, e := reader2Sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{}})
			if e != nil || r.IsError || r.Content[0].(*mcp.TextContent).Text != "u-reader-2:reader2@test" {
				errs <- errors.New("reader2 identity mismatch")
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}

func TestAccessTargetAndEarlyGroupDenials(t *testing.T) {
	f := setup(t, "entra")
	validTok := f.token(t)
	badScopeTok := f.provider.Token(t, map[string]any{"scp": "unrelated.scope"})
	noRoleTok := f.provider.Token(t, map[string]any{"groups": []string{"unmatched"}})
	orderAddr := f.g.routes.Services()["order"].Address
	findByTrace := func(traceID string) map[string]any {
		t.Helper()
		for _, line := range strings.Split(strings.TrimSpace(f.out.Text()), "\n") {
			if strings.Contains(line, traceID) {
				var e map[string]any
				testkit.Check(t, json.Unmarshal([]byte(line), &e))
				if e["log_type"] == "access" {
					return e
				}
			}
		}
		t.Fatalf("missing access log for trace %s", traceID)
		return nil
	}

	for _, tc := range []struct {
		method, path, tok, group, svc, addr, op, dec, out string
		status                                            int
	}{
		{"GET", "/orders/42", validTok, "", "order", orderAddr, "GET /orders/{orderID}", "allow", "success", 200},
		{"GET", "/orders/42", noRoleTok, "", "order", orderAddr, "GET /orders/{orderID}", "deny", "denied", 403},
		{"POST", "/mcp/orders?q=query-secret-marker", "", "orders", "", "", "unmatched", "deny", "denied", 401},
		{"POST", "/mcp/support", badScopeTok, "support", "", "", "unmatched", "deny", "denied", 403},
		{"POST", "/mcp/unknown-group-marker", "", "", "", "", "unmatched", "deny", "denied", 401},
		{"POST", "/mcp/unknown-group-marker", badScopeTok, "", "", "", "unmatched", "deny", "denied", 403},
		{"POST", "/mcp/unknown-group-marker", validTok, "", "", "", "unmatched", "deny", "denied", 404},
		{"GET", "/unknown-rest-marker", "", "", "", "", "unmatched", "deny", "denied", 401},
	} {
		var body []byte
		if tc.method == "POST" {
			body = []byte(`{"secret":"body-secret-marker"}`)
		}
		h, _ := testkit.Request(t, f.c, tc.method, f.url+tc.path, tc.tok, body, tc.status)
		e := findByTrace(h.Get("X-Trace-Id"))
		if e["service"] != "gateway" || e["tool_group"] != tc.group || e["target_service"] != tc.svc || e["target"] != tc.addr ||
			e["operation"] != tc.op || e["decision"] != tc.dec || e["outcome"] != tc.out || (tc.status == 401 && e["user_id"] != "") ||
			(tc.tok == badScopeTok && e["user_id"] != "") {
			t.Fatalf("unexpected access telemetry (%s %d)", tc.method, tc.status)
		}
	}
	_ = f.gatewayMetrics()
	for _, marker := range []string{"unknown-group-marker", "unknown-rest-marker", "query-secret-marker", "body-secret-marker", validTok, badScopeTok} {
		if strings.Contains(f.out.Text(), marker) {
			t.Fatal("request data leaked into logs")
		}
	}
}
