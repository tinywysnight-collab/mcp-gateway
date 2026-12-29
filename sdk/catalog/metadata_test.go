package catalog

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// This fixture serves real HTTPS and MCP requests locally. In each service,
// pass its production router and tool registration function to the same test.
const orderDoc = `{
  "openapi":"3.1.0","info":{"title":"Orders","version":"1"},
  "paths":{
    "/orders/{orderID}":{
      "parameters":[{"name":"orderID","in":"path","required":true,"schema":{"type":"string"}}],
      "get":{"operationId":"get_order","x-permission":"order.read","x-retry":{"allowed":true,"maxRetries":3},"responses":{"200":{"description":"Order"}}}
    },
    "/orders":{"get":{"operationId":"list_orders","x-permission":"order.read","x-retry":{"allowed":true,"maxRetries":3},"responses":{"200":{"description":"Visible orders"}}}},
    "/openapi.json":{"get":{"operationId":"read_openapi","x-permission":"catalog.read","x-retry":{"allowed":true,"maxRetries":3},"responses":{"200":{"description":"API document"}}}}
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
	bind.REST(mux, "GET /orders/{orderID}", "get_order", "order.read", http.NotFoundHandler())
	bind.REST(mux, "GET /orders", "list_orders", "order.read", http.NotFoundHandler())
	srv := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1.0"}, nil)
	tool := &mcp.Tool{Name: "get_order", InputSchema: map[string]any{"type": "object"}}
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
	if ops["MCP get_order"].Retry != (RetryPolicy{}) || ops["GET /orders/{orderID}"].Retry != DefaultRetry("GET") {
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
	b.RESTWithRetry(mux, "GET /orders/{orderID}", "get_order", "order.read", RetryPolicy{}, http.NotFoundHandler())
	b.REST(mux, "GET /orders", "list_orders", "order.read", http.NotFoundHandler())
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
