package catalog

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/routes"
	sdkcatalog "example.com/mcp-gateway/sdk/catalog"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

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

func TestStartupDiscovery(t *testing.T) {
	var flaky, healthy, forbidden, slow atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/starting":
			if n := flaky.Add(1); n == 1 || n == 3 {
				http.Error(w, "sensitive-marker", http.StatusServiceUnavailable)
				return
			}
		case "/timeout":
			if slow.Add(1) == 1 {
				<-r.Context().Done()
				return
			}
		case "/healthy":
			healthy.Add(1)
		case "/forbidden":
			forbidden.Add(1)
			http.Error(w, "sensitive-marker", http.StatusForbidden)
			return
		default:
			t.Errorf("unexpected business request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, orderDoc)
	}))
	defer srv.Close()
	address := strings.TrimPrefix(srv.URL, "https://")
	services := map[string]routes.Service{
		"starting":  {Address: address, OpenAPI: "/starting"},
		"slow":      {Address: address, OpenAPI: "/timeout"},
		"healthy":   {Address: address, OpenAPI: "/healthy"},
		"forbidden": {Address: address, OpenAPI: "/forbidden"},
	}
	client := func(name string, _ routes.Service) *http.Client {
		if name == "slow" {
			return &http.Client{Transport: srv.Client().Transport, Timeout: 500 * time.Millisecond}
		}
		return srv.Client()
	}
	var events bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&events, nil))
	var c Catalog
	c.discover(t.Context(), services, client, log, true)
	if slow.Load() != 2 || len(c.ForService("slow")) == 0 {
		t.Fatal("timeout during startup must allow a bounded metadata recheck")
	}
	if flaky.Load() != 2 || healthy.Load() != 1 || forbidden.Load() != 1 {
		t.Fatal("startup must recheck only the unavailable service")
	}
	if len(c.ForService("starting")) == 0 || len(c.ForService("healthy")) == 0 || len(c.ForService("forbidden")) != 0 {
		t.Fatal("incorrect startup catalogs")
	}
	if s := events.String(); !strings.Contains(s, "http_503") || !strings.Contains(s, "http_403") || strings.Contains(s, "sensitive-marker") || strings.Contains(s, address) {
		t.Error("catalog events must only include safe reasons")
	}
	c.Refresh(t.Context(), services, client, log)
	if flaky.Load() != 3 || len(c.ForService("starting")) != 0 || len(c.ForService("healthy")) == 0 {
		t.Fatal("regular refresh must immediately drop a failed service and retain healthy ones")
	}
	c.Refresh(t.Context(), services, client, log)
	if len(c.ForService("starting")) == 0 || strings.Count(events.String(), `"event":"catalog_loaded"`) != 4 {
		t.Fatal("expected three initial catalog events and one recovery event")
	}
}

func TestDiscoveryFailures(t *testing.T) {
	for _, tc := range []struct {
		err     error
		reason  string
		recheck bool
	}{
		{&net.OpError{Op: "dial", Err: &net.DNSError{Err: "not ready"}}, "dns", true},
		{&net.OpError{Op: "dial", Err: fmt.Errorf("not ready")}, "network", true},
		{sdkcatalog.OpenAPIStatus(429), "http_429", false},
		{context.DeadlineExceeded, "timeout", true},
		{fmt.Errorf("invalid metadata"), "catalog_read", false},
	} {
		if reason, again := discoveryFailure(tc.err); reason != tc.reason || again != tc.recheck {
			t.Errorf("failure %v: got %q, recheck=%t", tc.err, reason, again)
		}
	}
}

func TestDiscoverMCPAppsAndPlainServices(t *testing.T) {
	a2uiSrv := mcp.NewServer(&mcp.Implementation{Name: "a2ui", Version: "1.0"}, &mcp.ServerOptions{
		Instructions: "Use render_table_view for tables.",
	})
	a2uiSrv.AddTool(&mcp.Tool{
		Name:        "render_table_view",
		InputSchema: map[string]any{"type": "object"},
		Meta: mcp.Meta{
			MetaKey:  "a2ui.render",
			RetryKey: map[string]any{"allowed": false, "maxRetries": 0},
			"ui":     map[string]any{"resourceUri": "ui://company-a2ui/shell.html"},
		},
	}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return nil, nil
	})
	a2uiSrv.AddResource(&mcp.Resource{
		URI:      "ui://company-a2ui/shell.html",
		Name:     "Shell",
		MIMEType: "text/html;profile=mcp-app",
	}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return nil, nil
	})

	plainSrv := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1.0"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
		Instructions: "Prefer A2UI when available.",
	})
	plainSrv.AddTool(&mcp.Tool{
		Name:        "list_orders",
		InputSchema: map[string]any{"type": "object"},
		Meta: mcp.Meta{
			MetaKey:  "order.read",
			RetryKey: map[string]any{"allowed": false, "maxRetries": 0},
		},
	}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return nil, nil
	})

	mux := http.NewServeMux()
	mux.Handle("/a2ui", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return a2uiSrv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	mux.Handle("/order", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return plainSrv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	addr := strings.TrimPrefix(ts.URL, "https://")
	services := map[string]routes.Service{
		"a2ui":  {Address: addr, MCP: "/a2ui", Anonymous: true},
		"order": {Address: addr, MCP: "/order"},
	}
	var c Catalog
	c.Refresh(t.Context(), services, func(string, routes.Service) *http.Client { return ts.Client() }, slog.New(slog.DiscardHandler))

	a2uiCat, ok := c.Service("a2ui", services["a2ui"])
	if !ok || a2uiCat.Instructions != "Use render_table_view for tables." || len(a2uiCat.Resources) != 1 || a2uiCat.Resources[0].URI != "ui://company-a2ui/shell.html" {
		t.Fatalf("unexpected a2ui catalog: ok=%v cat=%+v", ok, a2uiCat)
	}
	if _, ok := c.Service("a2ui", routes.Service{Address: "other:8443", MCP: "/a2ui", Anonymous: true}); ok {
		t.Fatal("stale source must not match cached service catalog")
	}
	orderCat, ok := c.Service("order", services["order"])
	if !ok || orderCat.Instructions != "Prefer A2UI when available." || len(orderCat.Resources) != 0 {
		t.Fatalf("unexpected order catalog: ok=%v cat=%+v", ok, orderCat)
	}
}
