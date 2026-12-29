package service_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/sdk/catalog"
	"example.com/mcp-gateway/sdk/config"
	"example.com/mcp-gateway/sdk/restresponse"
	"example.com/mcp-gateway/sdk/service"
	"example.com/mcp-gateway/sdk/testkit"
	"example.com/mcp-gateway/sdk/tokens"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fixture struct {
	url             string
	reader, gateway *http.Client
	bindings        *catalog.Bindings
	calls           atomic.Int32
	token           func(tokens.Scope) string
}

func start(t *testing.T) *fixture {
	t.Helper()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	dir := t.TempDir()
	signer, publicKey := testkit.NewJWTSigner(t)
	cfg := config.Service{
		Server: config.Server{TLS: testkit.NewTLS(t, dir, "order", "reader", "gateway"), Permissions: filepath.Join(dir, "permissions.yaml")},
		Issuer: "gateway", Audience: "order", Verify: config.Verification{PublicKey: publicKey},
	}
	testkit.Write(t, cfg.Permissions, []byte(`version: v1
services:
  order:
    - {caller: reader.test, action: catalog.read}
    - {caller: gateway.test, action: catalog.read}
    - {caller: gateway.test, action: order.read}
`))
	s, err := service.New(t.Context(), "order", cfg, io.Discard)
	testkit.Check(t, err)
	t.Cleanup(s.Close)
	f := &fixture{
		reader:  testkit.Client(t, dir, "reader", cfg.TLS.DNS),
		gateway: testkit.Client(t, dir, "gateway", cfg.TLS.DNS),
	}
	f.token = func(scope tokens.Scope) string {
		now := time.Now()
		raw, err := jwt.Signed(signer).Claims(tokens.Claims{
			Claims: jwt.Claims{
				Issuer: cfg.Issuer, Audience: jwt.Audience{cfg.Audience}, Subject: "owner",
				IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute)),
			},
			Tenant: "tenant", Scope: scope,
		}).Serialize()
		testkit.Check(t, err)
		return raw
	}

	srv := httptest.NewUnstartedServer(f.register(t, s))
	srv.TLS = s.TLS.ServerTLS(s.Rules.Admit)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

func orderResource(call catalog.Call) (string, string, bool) {
	if call.REST != nil {
		id := call.REST.PathValue("orderID")
		return "orderID", id, id != ""
	}
	var args struct{ OrderID string }
	err := json.Unmarshal(call.Tool.Params.Arguments, &args)
	return "orderID", args.OrderID, err == nil && args.OrderID != ""
}

func (f *fixture) register(t *testing.T, s *service.Service) http.Handler {
	t.Helper()
	rest := http.NewServeMux()
	tools := s.ToolServerWithInstructions("order", "Render order lists with A2UI when available.")
	f.bindings = s.Bindings(orderResource)
	order := func(ctx context.Context) string {
		f.calls.Add(1)
		req := service.Current(ctx)
		if req == nil || req.User.Tenant != "tenant" || req.User.ID != "owner" || req.ResourceID != "42" {
			t.Error("handler received the wrong identity or resource")
			return ""
		}
		return req.ResourceID
	}
	var doc []byte
	f.bindings.REST(rest, "GET /openapi.json", "read_openapi", "catalog.read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	}))
	f.bindings.REST(rest, "GET /orders/{orderID}", "get_order", "order.read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = restresponse.OK(r.Context(), w, order(r.Context()))
	}))
	f.bindings.Tool(tools, &mcp.Tool{
		Name: "get_order", Description: "Read one order.",
		InputSchema: map[string]any{
			"type": "object", "required": []string{"orderID"},
			"properties": map[string]any{"orderID": map[string]string{"type": "string"}},
		},
	}, "order.read", func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: order(ctx)}}}, nil
	})
	doc, err := f.bindings.OpenAPI("order")
	testkit.Check(t, err)
	return s.Handler(rest, tools)
}

func TestPermissionMetadata(t *testing.T) {
	f := start(t)
	sc, err := catalog.ReadService(t.Context(), f.reader, catalog.Endpoint{
		Address: strings.TrimPrefix(f.url, "https://"), OpenAPI: "/openapi.json", MCP: "/mcp",
	})
	testkit.Check(t, err)
	testkit.Check(t, f.bindings.Check(sc.Operations))
	if sc.Instructions != "Render order lists with A2UI when available." {
		t.Fatalf("unexpected service instructions: %q", sc.Instructions)
	}
	if f.calls.Load() != 0 {
		t.Fatal("catalog discovery ran a business handler")
	}
	testkit.Request(t, f.reader, "GET", f.url+"/metrics", "", nil, http.StatusNotFound)
}

func TestServiceAuthorization(t *testing.T) {
	f := start(t)
	valid := f.token(tokens.Scope{Action: "order.read", Operation: "get_order", ResourceID: "42"})
	for _, tc := range []struct {
		name   string
		peer   *http.Client
		token  string
		status int
	}{
		{"catalog only", f.reader, valid, 403},
		{"valid scope", f.gateway, valid, 200},
		{"missing token", f.gateway, "", 403},
		{"wrong resource", f.gateway, f.token(tokens.Scope{Action: "order.read", Operation: "get_order", ResourceID: "43"}), 403},
		{"wrong action", f.gateway, f.token(tokens.Scope{Action: "order.write", Operation: "get_order", ResourceID: "42"}), 403},
		{"wrong operation", f.gateway, f.token(tokens.Scope{Action: "order.read", Operation: "list_orders", ResourceID: "42"}), 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := f.calls.Load()
			h, body := testkit.Request(t, tc.peer, "GET", f.url+"/orders/42", tc.token, nil, tc.status)
			trace := h.Get("X-Trace-Id")
			if trace == "" {
				t.Fatal("missing REST trace ID")
			}
			session := testkit.Session(t, tc.peer, f.url+"/mcp", tc.token, "")
			result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]string{"orderID": "42"}})
			if tc.status == http.StatusForbidden {
				var problem restresponse.Problem
				testkit.Check(t, json.Unmarshal(body, &problem))
				if h.Get("Content-Type") != "application/problem+json" || problem.Code != "ACCESS_DENIED" || problem.TraceID != trace {
					t.Error("incorrect REST denial")
				}
				if err == nil || !strings.Contains(err.Error(), "forbidden") {
					t.Errorf("expected a forbidden tool call, got %v", err)
				}
				if f.calls.Load() != before {
					t.Error("denied request ran a business handler")
				}
				return
			}
			var response restresponse.Success
			testkit.Check(t, json.Unmarshal(body, &response))
			if response.Data != "42" || response.Meta.TraceID != trace {
				t.Error("incorrect REST result")
			}
			testkit.Check(t, err)
			if result.IsError || len(result.Content) != 1 {
				t.Fatal("expected one successful tool result")
			}
			if text, ok := result.Content[0].(*mcp.TextContent); !ok || text.Text != "42" {
				t.Error("incorrect MCP result")
			}
			if f.calls.Load() != before+2 {
				t.Error("each business handler must run once")
			}
		})
	}
}
