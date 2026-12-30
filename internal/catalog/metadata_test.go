package catalog

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"example.com/mcp-gateway/internal/retry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// This fixture serves real HTTPS and MCP requests locally. In each service,
// pass its production router and tool registration function to the same test.
const orderDoc = `{
  "openapi":"3.1.0","info":{"title":"Orders","version":"1"},
  "paths":{
    "/orders/{orderID}":{
      "parameters":[{"name":"orderID","in":"path","required":true,"schema":{"type":"string"}}],
      "get":{"operationId":"get_order","x-permission":"order.read","x-retry":{"allowed":true,"maxRetries":3},"x-gateway-expose":true,"x-resource-param":"orderID","x-auth-modes":["user"],"responses":{"200":{"description":"Order"}}}
    },
    "/orders":{"get":{"operationId":"list_orders","x-permission":"order.read","x-retry":{"allowed":true,"maxRetries":3},"responses":{"200":{"description":"Visible orders"}}}},
    "/openapi.json":{"get":{"operationId":"read_openapi","x-permission":"catalog.read","x-retry":{"allowed":false,"maxRetries":0},"responses":{"200":{"description":"API document"}}}}
  }
}`

func fixture(t *testing.T, doc string, brokenTool bool) (*Bindings, Operations, error) {
	t.Helper()
	mux := http.NewServeMux()
	bind := NewBindings(func(_ context.Context, a Call) bool { return a.Permission == "catalog.read" })
	bind.REST(mux, "GET /openapi.json", "read_openapi", "catalog.read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, doc)
	}))
	bind.RESTWithPublication(mux, "GET /orders/{orderID}", "get_order", "order.read", retry.IdempotentGET(3),
		Publication{Expose: true, ResourceParam: "orderID"}, http.NotFoundHandler())
	bind.RESTWithRetry(mux, "GET /orders", "list_orders", "order.read", retry.IdempotentGET(3), http.NotFoundHandler())
	srv := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1.0"}, nil)
	tool := &mcp.Tool{Name: "get_order", InputSchema: map[string]any{"type": "object"},
		Meta: mcp.Meta{GroupsKey: []string{"workspace", "orders"}, ResourceParamKey: "orderID", AuthModesKey: []string{"user"}}}
	handler := func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		t.Error("discovery must not invoke tools")
		return nil, nil
	}
	if brokenTool {
		tool.Meta = mcp.Meta{RetryKey: map[string]any{"allowed": false, "maxRetries": 0}}
		srv.AddTool(tool, handler)
	} else {
		bind.Tool(srv, tool, "order.read", handler)
	}
	bind.Tool(srv, &mcp.Tool{Name: "list_orders", InputSchema: map[string]any{"type": "object"}}, "order.read", handler)
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	res, err := server.Client().Get(server.URL + "/orders/42")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal("catalog access granted order access")
	}
	ops, err := Read(t.Context(), server.Client(), Endpoint{Address: strings.TrimPrefix(server.URL, "https://"), OpenAPI: "/openapi.json", MCP: "/mcp"})
	return bind, ops, err
}

func TestPermissionMetadata(t *testing.T) {
	bind, ops, err := fixture(t, orderDoc, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := bind.Check(ops); err != nil {
		t.Fatal(err)
	}
	if ops["MCP get_order"].Permission != "order.read" || ops["GET /orders/{orderID}"].Permission != "order.read" {
		t.Fatal("incorrect permission")
	}
}

func TestRejectMissingPermissionMetadata(t *testing.T) {
	for _, tc := range []struct {
		name, doc  string
		brokenTool bool
		want       string
	}{
		{"missing REST field", strings.Replace(orderDoc, `"x-permission":"order.read",`, "", 1), false, "GET /orders/"},
		{"empty REST field", strings.Replace(orderDoc, "order.read", " ", 1), false, "GET /orders/"},
		{"missing MCP field", orderDoc, true, "MCP get_order"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := fixture(t, tc.doc, tc.brokenTool)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected a metadata error for %s, got %v", tc.want, err)
			}
		})
	}
}

func TestRejectMismatchedPermission(t *testing.T) {
	bind, ops, err := fixture(t, strings.Replace(orderDoc, "order.read", "order.write", 1), false)
	if err != nil {
		t.Fatal(err)
	}
	if bind.Check(ops) == nil {
		t.Fatal("REST mismatch missed")
	}
	ops["GET /orders/{orderID}"] = bind.registered["GET /orders/{orderID}"]
	ops["MCP get_order"] = Operation{Permission: "order.write"}
	if bind.Check(ops) == nil {
		t.Fatal("MCP mismatch missed")
	}
}

func TestRejectUndocumentedHandler(t *testing.T) {
	bind, ops, err := fixture(t, orderDoc, false)
	if err != nil {
		t.Fatal(err)
	}
	delete(ops, "GET /orders/{orderID}")
	if bind.Check(ops) == nil {
		t.Fatal("route missing from OpenAPI")
	}
	ops["GET /orders/{orderID}"] = bind.registered["GET /orders/{orderID}"]
	delete(ops, "MCP get_order")
	if bind.Check(ops) == nil {
		t.Fatal("tool missing from tools/list")
	}
}

func TestRejectMissingPermissionOnSecondMethod(t *testing.T) {
	doc := strings.Replace(orderDoc, `"get":{"operationId":"get_order"`, `"post":{"operationId":"update_order","x-retry":{"allowed":false,"maxRetries":0}},"get":{"operationId":"get_order"`, 1)
	_, _, err := fixture(t, doc, false)
	if err == nil || !strings.Contains(err.Error(), "POST /orders/{orderID}") {
		t.Fatalf("missing POST metadata was not detected: %v", err)
	}
}

func TestCatalogReadCannotRunTool(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1"}, nil)
	registry := NewBindings(func(_ context.Context, p Call) bool { return p.Permission == "catalog.read" })
	registry.Tool(server, &mcp.Tool{Name: "get_order", InputSchema: map[string]any{"type": "object"}}, "order.read",
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			t.Error("unauthorized tool ran")
			return nil, nil
		})
	ctx := t.Context()
	a, b := mcp.NewInMemoryTransports()
	s, err := server.Connect(ctx, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "gateway", Version: "1"}, nil)
	session, err := client.Connect(ctx, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	page, err := session.ListTools(ctx, nil)
	if err != nil || len(page.Tools) != 1 || page.Tools[0].Meta[MetaKey] != "order.read" {
		t.Fatalf("cannot list tool: %v", err)
	}
	_, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{}})
	if err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected authorization denial, got %v", err)
	}
}

func TestRejectMalformedOperations(t *testing.T) {
	for _, tc := range []struct{ old, new string }{
		{`"operationId":"get_order",`, ""},
		{`"operationId":"get_order"`, `"operationId":"list_orders"`},
		{`"x-permission":"order.read"`, `"x-permission":"auth.login"`},
		{`"x-permission":"order.read"`, `"x-permission":"metrics.read"`},
		{`"x-permission":"order.read"`, `"security":[],"x-permission":"order.read"`},
		{`"x-permission":"order.read"`, `"x-permission":"order.read","x-permission":"order.read"`},
	} {
		if err := ReadOpenAPI(strings.NewReader(strings.Replace(orderDoc, tc.old, tc.new, 1)), Operations{}); err == nil {
			t.Fatal("accepted invalid declaration", tc)
		}
	}
	b, ops, err := fixture(t, strings.Replace(orderDoc, "get_order", "different", 1), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Check(ops); err == nil || !strings.Contains(err.Error(), "GET /orders/{orderID}") {
		t.Fatal("ID mismatch", err)
	}
	b, ops, err = fixture(t, orderDoc, false)
	if err != nil {
		t.Fatal(err)
	}
	ops["POST /orders"] = Operation{ID: "create_order", Permission: "order.create"}
	if err = b.Check(ops); err == nil || !strings.Contains(err.Error(), "POST /orders") {
		t.Fatal("extra declaration accepted")
	}
}

func TestRuntimeRetryDefectIsLocal(t *testing.T) {
	for _, replacement := range []string{"", `"x-retry":null,`, `"x-retry":{"allowed":false,"maxRetries":1},`} {
		doc := strings.Replace(orderDoc, `"x-retry":{"allowed":true,"maxRetries":3},`, replacement, 1)
		var issues []string
		ops := Operations{}
		if err := ReadDocument(strings.NewReader(doc), ops, func(name string) { issues = append(issues, name) }); err != nil {
			t.Fatal(err)
		}
		if len(issues) != 1 || issues[0] != "GET /orders/{orderID}" || ops[issues[0]].Retry.Allowed || !ops["GET /orders"].Retry.Allowed || ops[issues[0]].ID != "get_order" {
			t.Fatal("unsafely degraded catalog")
		}
		if ReadOpenAPI(strings.NewReader(doc), Operations{}) == nil {
			t.Fatal("independent test would miss retry defect")
		}
	}
}

func TestRetryMetadata(t *testing.T) {
	bind, ops, err := fixture(t, orderDoc, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := bind.Check(ops); err != nil {
		t.Fatal(err)
	}
	if ops["MCP get_order"].Retry != (RetryPolicy{}) || ops["GET /openapi.json"].Retry != DefaultRetry("GET") || ops["GET /orders/{orderID}"].Retry != retry.IdempotentGET(3) {
		t.Fatal("wrong defaults")
	}
	for _, replacement := range []string{`{}`, `{"allowed":true}`, `{"allowed":false,"maxRetries":2}`, `{"allowed":true,"maxRetries":4}`} {
		doc := strings.Replace(orderDoc, `{"allowed":true,"maxRetries":3}`, replacement, 1)
		if err := ReadOpenAPI(strings.NewReader(doc), Operations{}); err == nil {
			t.Fatal("invalid retry policy accepted", replacement)
		}
	}
	doc := strings.Replace(orderDoc, `"x-retry":{"allowed":true,"maxRetries":3},`, "", 1)
	if err := ReadOpenAPI(strings.NewReader(doc), Operations{}); err == nil {
		t.Fatal("missing metadata accepted")
	}
	doc = strings.Replace(orderDoc, `"allowed":true,"maxRetries":3`, `"allowed":false,"maxRetries":0`, 1)
	_, overridden, err := fixture(t, doc, false)
	if err != nil {
		t.Fatal(err)
	}
	if bind.Check(overridden) == nil {
		t.Fatal("document and handler differ")
	}
	b := NewBindings(func(_ context.Context, _ Call) bool { return true })
	mux := http.NewServeMux()
	b.RESTWithPublication(mux, "GET /orders/{orderID}", "get_order", "order.read", RetryPolicy{},
		Publication{Expose: true, ResourceParam: "orderID"}, http.NotFoundHandler())
	b.RESTWithRetry(mux, "GET /orders", "list_orders", "order.read", retry.IdempotentGET(3), http.NotFoundHandler())
	b.REST(mux, "GET /openapi.json", "read_openapi", "catalog.read", http.NotFoundHandler())
	for name := range overridden {
		if strings.HasPrefix(name, "MCP ") {
			delete(overridden, name)
		}
	}
	if err := b.Check(overridden); err != nil {
		t.Fatal(err)
	}
}

func TestReadServiceMCPAppsResourcesAndInstructions(t *testing.T) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "a2ui", Version: "1.0"}, &mcp.ServerOptions{
		PageSize:     1,
		Instructions: "  Render lists with render_table_view.  ",
	})
	bind := NewBindings(func(_ context.Context, a Call) bool { return a.Permission == "catalog.read" })
	tool := &mcp.Tool{
		Name:        "render_table_view",
		Description: "Render table",
		InputSchema: map[string]any{"type": "object"},
		Meta: mcp.Meta{
			"ui": map[string]any{"resourceUri": "ui://company-a2ui/shell.html"},
		},
	}
	bind.Tool(srv, tool, "a2ui.render", func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		t.Error("discovery must not call tools")
		return nil, nil
	})
	srv.AddResource(&mcp.Resource{
		URI:      "ui://company-a2ui/shell.html",
		Name:     "A2UI Shell",
		MIMEType: "text/html;profile=mcp-app",
	}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		t.Error("discovery must not read resource content")
		return nil, nil
	})
	srv.AddResource(&mcp.Resource{
		URI:      "ui://company-a2ui/a-theme.css",
		Name:     "Theme",
		MIMEType: "text/css",
	}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		t.Error("discovery must not read resource content")
		return nil, nil
	})
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	sc, err := ReadService(t.Context(), ts.Client(), Endpoint{
		Address: strings.TrimPrefix(ts.URL, "https://"),
		MCP:     "/mcp",
	})
	if err != nil {
		t.Fatalf("ReadService failed: %v", err)
	}
	if sc.Instructions != "Render lists with render_table_view." {
		t.Fatalf("unexpected instructions: %q", sc.Instructions)
	}
	op, ok := sc.Operations["MCP render_table_view"]
	if !ok || op.Permission != "a2ui.render" || op.Tool == nil {
		t.Fatalf("missing discovered tool: %+v", sc.Operations)
	}
	uiMeta, ok := op.Tool.Meta["ui"].(map[string]any)
	if !ok || uiMeta["resourceUri"] != "ui://company-a2ui/shell.html" {
		t.Fatalf("extra _meta.ui was not preserved: %#v", op.Tool.Meta)
	}
	if len(sc.Resources) != 2 || sc.Resources[0].URI != "ui://company-a2ui/a-theme.css" || sc.Resources[1].URI != "ui://company-a2ui/shell.html" {
		t.Fatalf("expected two sorted resources, got %+v", sc.Resources)
	}
}

func TestReserveCatalogReadPermission(t *testing.T) {
	mustPanic := func(want string, fn func()) {
		t.Helper()
		defer func() {
			r := recover()
			if r == nil || !strings.Contains(fmt.Sprint(r), want) {
				t.Fatalf("expected registration error containing %q, got %v", want, r)
			}
		}()
		fn()
	}

	bind := NewBindings(func(_ context.Context, a Call) bool { return a.Permission == "catalog.read" })
	mux := http.NewServeMux()
	srv := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1.0"}, nil)
	noop := func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil }

	mustPanic("GET /orders", func() {
		bind.REST(mux, "GET /orders", "list_orders", "catalog.read", http.NotFoundHandler())
	})
	mustPanic("GET /orders/{orderID}", func() {
		bind.REST(mux, "GET /orders/{orderID}", "get_order", "catalog.read", http.NotFoundHandler())
	})
	mustPanic("POST /openapi.json", func() {
		bind.REST(mux, "POST /openapi.json", "read_openapi", "catalog.read", http.NotFoundHandler())
	})
	mustPanic("MCP get_order", func() {
		bind.Tool(srv, &mcp.Tool{Name: "get_order", InputSchema: map[string]any{"type": "object"}}, "catalog.read", noop)
	})
	mustPanic("MCP read_openapi", func() {
		bind.Tool(srv, &mcp.Tool{Name: "read_openapi", InputSchema: map[string]any{"type": "object"}}, "catalog.read", noop)
	})

	for _, tc := range []struct{ name, doc, want string }{
		{"business REST", strings.Replace(orderDoc, `"x-permission":"order.read"`, `"x-permission":"catalog.read"`, 1), "GET /orders/{orderID}"},
		{"non-GET document", strings.Replace(orderDoc, `"/openapi.json":{"get":{"operationId":"read_openapi"`, `"/openapi.json":{"post":{"operationId":"read_openapi","x-permission":"catalog.read","x-retry":{"allowed":false,"maxRetries":0},"responses":{"200":{"description":"API document"}}},"get":{"operationId":"read_openapi"`, 1), "POST /openapi.json"},
		{"wrong document ID", strings.Replace(orderDoc, `"operationId":"read_openapi"`, `"operationId":"fetch_openapi"`, 1), "GET /openapi.json"},
	} {
		if err := ReadOpenAPI(strings.NewReader(tc.doc), Operations{}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: expected strict OpenAPI error for %s, got %v", tc.name, tc.want, err)
		}
		if err := ReadDocument(strings.NewReader(tc.doc), Operations{}, func(string) {}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: expected runtime OpenAPI error for %s, got %v", tc.name, tc.want, err)
		}
	}

	for _, toolName := range []string{"get_order", "read_openapi"} {
		badSrv := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1.0"}, nil)
		badSrv.AddTool(&mcp.Tool{
			Name:        toolName,
			InputSchema: map[string]any{"type": "object"},
			Meta:        mcp.Meta{MetaKey: "catalog.read", RetryKey: RetryPolicy{}},
		}, noop)
		badMux := http.NewServeMux()
		badMux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return badSrv }, nil))
		ts := httptest.NewTLSServer(badMux)
		ep := Endpoint{Address: strings.TrimPrefix(ts.URL, "https://"), MCP: "/mcp"}
		want := "MCP " + toolName
		_, err1 := ReadService(t.Context(), ts.Client(), ep)
		_, err2 := ReadServiceWithWarn(t.Context(), ts.Client(), ep, func(string) {})
		ts.Close()
		if err1 == nil || !strings.Contains(err1.Error(), want) || err2 == nil || !strings.Contains(err2.Error(), want) {
			t.Fatalf("expected MCP discovery errors for %s, got strict=%v runtime=%v", want, err1, err2)
		}
	}
}

func TestExactRetryFieldNamesAndTypes(t *testing.T) {
	for _, bad := range []any{
		nil,
		map[string]any{"Allowed": true, "maxRetries": 3},
		map[string]any{"allowed": true, "MaxRetries": 3},
		map[string]any{"Allowed": true, "MaxRetries": 3},
		map[string]any{"allowed": true, "max_retries": 3},
		map[string]any{"allowed": "true", "maxRetries": 3},
		map[string]any{"allowed": 1, "maxRetries": 3},
		map[string]any{"allowed": nil, "maxRetries": 0},
		map[string]any{"allowed": true, "maxRetries": "3"},
		map[string]any{"allowed": true, "maxRetries": 1.5},
		map[string]any{"allowed": false, "maxRetries": nil},
	} {
		if _, err := parseRetry(bad); err == nil {
			t.Fatalf("accepted invalid retry metadata: %#v", bad)
		}
	}
	for _, tc := range []struct {
		in   any
		want RetryPolicy
	}{
		{map[string]any{"allowed": false, "maxRetries": float64(0)}, RetryPolicy{}},
		{map[string]any{"allowed": true, "maxRetries": 3, "note": "extra"}, RetryPolicy{Allowed: true, MaxRetries: 3}},
		{map[string]any{"allowed": false, "Allowed": true, "maxRetries": 0, "MaxRetries": 3}, RetryPolicy{}},
	} {
		if got, err := parseRetry(tc.in); err != nil || got != tc.want {
			t.Fatalf("parseRetry(%#v) = %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
	}

	for _, repl := range []string{
		`{"Allowed":true,"maxRetries":3}`,
		`{"allowed":true,"MaxRetries":3}`,
		`{"allowed":"true","maxRetries":3}`,
		`{"allowed":true,"maxRetries":"3"}`,
		`{"allowed":true,"maxRetries":3.0}`,
	} {
		doc := strings.Replace(orderDoc, `{"allowed":true,"maxRetries":3}`, repl, 1)
		if err := ReadOpenAPI(strings.NewReader(doc), Operations{}); err == nil || !strings.Contains(err.Error(), "GET /orders/{orderID}") {
			t.Fatalf("%s: expected strict REST retry error, got %v", repl, err)
		}
		var issues []string
		ops := Operations{}
		if err := ReadDocument(strings.NewReader(doc), ops, func(name string) { issues = append(issues, name) }); err != nil {
			t.Fatalf("%s: runtime REST discovery failed: %v", repl, err)
		}
		if len(issues) != 1 || issues[0] != "GET /orders/{orderID}" || ops["GET /orders/{orderID}"].Retry != (RetryPolicy{}) || ops["GET /orders"].Retry != retry.IdempotentGET(3) {
			t.Fatalf("%s: expected local retry disablement on GET /orders/{orderID}, issues=%v ops=%+v", repl, issues, ops)
		}
	}
	extraDoc := strings.Replace(orderDoc, `{"allowed":true,"maxRetries":3}`, `{"allowed":false,"Allowed":true,"maxRetries":0,"MaxRetries":3,"note":"extra"}`, 1)
	extraOps := Operations{}
	if err := ReadOpenAPI(strings.NewReader(extraDoc), extraOps); err != nil || extraOps["GET /orders/{orderID}"].Retry != (RetryPolicy{}) {
		t.Fatalf("expected exact REST keys to govern with unrelated/differently-cased keys present: err=%v op=%+v", err, extraOps["GET /orders/{orderID}"])
	}

	noop := func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil }
	for _, retryMeta := range []any{
		map[string]any{"Allowed": false, "maxRetries": 0},
		map[string]any{"allowed": false, "MaxRetries": 0},
	} {
		srv := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1.0"}, nil)
		srv.AddTool(&mcp.Tool{
			Name:        "get_order",
			InputSchema: map[string]any{"type": "object"},
			Meta:        mcp.Meta{MetaKey: "order.read", RetryKey: retryMeta},
		}, noop)
		mux := http.NewServeMux()
		mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
		ts := httptest.NewTLSServer(mux)
		ep := Endpoint{Address: strings.TrimPrefix(ts.URL, "https://"), MCP: "/mcp"}
		_, err1 := ReadService(t.Context(), ts.Client(), ep)
		_, err2 := ReadServiceWithWarn(t.Context(), ts.Client(), ep, func(string) {})
		ts.Close()
		if err1 == nil || !strings.Contains(err1.Error(), "MCP get_order") || err2 == nil || !strings.Contains(err2.Error(), "MCP get_order") {
			t.Fatalf("%#v: expected MCP retry rejection, got strict=%v runtime=%v", retryMeta, err1, err2)
		}
	}

	validSrv := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1.0"}, nil)
	validSrv.AddTool(&mcp.Tool{
		Name:        "get_order",
		InputSchema: map[string]any{"type": "object"},
		Meta: mcp.Meta{
			MetaKey:  "order.read",
			RetryKey: map[string]any{"allowed": false, "Allowed": true, "maxRetries": 0, "MaxRetries": 3, "note": "extra"},
			"ui":     map[string]any{"resourceUri": "ui://company-a2ui/shell.html"},
		},
	}, noop)
	validMux := http.NewServeMux()
	validMux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return validSrv }, nil))
	validTS := httptest.NewTLSServer(validMux)
	defer validTS.Close()
	sc, err := ReadServiceWithWarn(t.Context(), validTS.Client(), Endpoint{Address: strings.TrimPrefix(validTS.URL, "https://"), MCP: "/mcp"}, func(name string) {
		t.Errorf("unexpected retry warning for %s", name)
	})
	if err != nil || sc.Operations["MCP get_order"].Retry != (RetryPolicy{}) {
		t.Fatalf("valid MCP retry metadata rejected or misread: err=%v op=%+v", err, sc.Operations["MCP get_order"])
	}
	if ui, ok := sc.Operations["MCP get_order"].Tool.Meta["ui"].(map[string]any); !ok || ui["resourceUri"] != "ui://company-a2ui/shell.html" {
		t.Fatalf("extra _meta fields were not preserved: %#v", sc.Operations["MCP get_order"].Tool.Meta)
	}
}

func TestResourcePermissionMetadata(t *testing.T) {
	noopTool := func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil }
	noopRes := func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{}, nil
	}

	srv := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1.0"}, nil)
	bind := NewBindings(func(_ context.Context, c Call) bool { return c.Permission == "catalog.read" })
	bind.Tool(srv, &mcp.Tool{Name: "get_order", InputSchema: map[string]any{"type": "object"}}, "order.read", noopTool)
	bind.Resource(srv, &mcp.Resource{URI: "ui://orders/audit.html", Name: "Audit Panel", MIMEType: "text/html"}, "order.admin", noopRes)
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	sc, err := ReadService(t.Context(), ts.Client(), Endpoint{Address: strings.TrimPrefix(ts.URL, "https://"), MCP: "/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	if err := bind.CheckService(sc); err != nil {
		t.Fatalf("CheckService failed on valid resource binding: %v", err)
	}
	if sc.Operations[ResourcePrefix+"ui://orders/audit.html"].Permission != "order.admin" {
		t.Fatalf("unexpected resource permission: %+v", sc.Operations[ResourcePrefix+"ui://orders/audit.html"])
	}

	// Unregistered resource published without permission fails CheckService.
	extra := sc
	extra.Resources = append(append([]*mcp.Resource(nil), sc.Resources...), &mcp.Resource{URI: "ui://orders/unregistered.html", Name: "Extra"})
	if err := bind.CheckService(extra); err == nil || !strings.Contains(err.Error(), "ui://orders/unregistered.html") {
		t.Fatalf("expected CheckService error for unregistered resource, got %v", err)
	}

	// Reserved permission on a resource is rejected at registration and strict
	// metadata checks (runtime discovery quarantines only the invalid resource).
	badBind := NewBindings(func(context.Context, Call) bool { return true })
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected panic registering resource with catalog.read")
			}
		}()
		badBind.Resource(mcp.NewServer(&mcp.Implementation{Name: "bad", Version: "1"}, nil), &mcp.Resource{URI: "ui://bad/a.html", Name: "Bad"}, "catalog.read", noopRes)
	}()

	badSrv := mcp.NewServer(&mcp.Implementation{Name: "bad", Version: "1.0"}, nil)
	badSrv.AddResource(&mcp.Resource{
		URI:  "ui://orders/bad.html",
		Name: "Bad",
		Meta: mcp.Meta{MetaKey: "catalog.read"},
	}, noopRes)
	badMux := http.NewServeMux()
	badMux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return badSrv }, nil))
	badTS := httptest.NewTLSServer(badMux)
	defer badTS.Close()
	if _, err := ReadService(t.Context(), badTS.Client(), Endpoint{Address: strings.TrimPrefix(badTS.URL, "https://"), MCP: "/mcp"}); err == nil || !strings.Contains(err.Error(), "ui://orders/bad.html") {
		t.Fatalf("expected discovery rejection for catalog.read resource, got %v", err)
	}
}

func TestRejectPublicationMismatch(t *testing.T) {
	bind, ops, err := fixture(t, orderDoc, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Publication)
	}{
		{"GET /orders/{orderID}", func(p *Publication) { p.Expose = !p.Expose }},
		{"GET /orders/{orderID}", func(p *Publication) { p.ResourceParam = "different" }},
		{"GET /orders/{orderID}", func(p *Publication) { p.Modes = []string{"user", "workload"} }},
		{"MCP get_order", func(p *Publication) { p.Groups = []string{"different"} }},
		{"MCP get_order", func(p *Publication) { p.ResourceParam = "different" }},
		{"MCP get_order", func(p *Publication) { p.Modes = []string{"workload", "user"} }},
	} {
		got := ops[tc.name]
		changed := got
		tc.change(&changed.Publication)
		ops[tc.name] = changed
		if err := bind.Check(ops); err == nil || !strings.Contains(err.Error(), tc.name) {
			t.Errorf("missed publication mismatch for %s: %v", tc.name, err)
		}
		ops[tc.name] = got
	}
}
