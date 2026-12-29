package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/sdk/telemetry"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type visibleTool struct {
	name  string
	route routes.Route
	svc   routes.Service
	tool  *mcp.Tool
}

type visibleResource struct {
	svcName    string
	svc        routes.Service
	permission string
	resource   *mcp.Resource
}

// Build the filtered server for this one request. The SDK paginates the
// resulting set and implements unknown-tool errors for invisible names.
func (g *Gateway) mcp(w http.ResponseWriter, r *http.Request, a *telemetry.Access, user auth.User, view routes.View) {
	group := a.ToolGroup
	var tools []visibleTool
	visibleServices := map[string]routes.Service{}
	servicePerm := map[string]string{}
	for _, name := range view.ListTools(group) {
		route, ok := view.Tool(group, name, &telemetry.Access{})
		if !ok {
			continue
		}
		svc := view.Service(route.Service)
		op, ok := g.directory.Lookup(route.Service, svc, "MCP "+name)
		if !ok || op.Tool == nil || op.Permission != route.Permission || op.Tool.Name != name {
			continue
		}
		toolCopy := *op.Tool
		if suffix := view.EffectiveDescriptionSuffix(group, route); suffix != "" {
			if desc := strings.TrimSpace(toolCopy.Description); desc == "" {
				toolCopy.Description = suffix
			} else {
				toolCopy.Description = desc + " " + suffix
			}
		}
		tools = append(tools, visibleTool{name: name, route: route, svc: svc, tool: &toolCopy})
		visibleServices[route.Service] = svc
		if _, exists := servicePerm[route.Service]; !exists {
			servicePerm[route.Service] = route.Permission
		}
	}

	var instructionParts []string
	var resources []visibleResource
	seenURIs := map[string]struct{}{}
	for _, svcName := range slices.Sorted(maps.Keys(visibleServices)) {
		svc := visibleServices[svcName]
		sc, ok := g.directory.Service(svcName, svc)
		if !ok {
			continue
		}
		if sc.Instructions != "" {
			instructionParts = append(instructionParts, sc.Instructions)
		}
		for _, res := range sc.Resources {
			if res == nil || res.URI == "" {
				continue
			}
			if _, dup := seenURIs[res.URI]; dup {
				continue
			}
			seenURIs[res.URI] = struct{}{}
			resCopy := *res
			resources = append(resources, visibleResource{
				svcName:    svcName,
				svc:        svc,
				permission: servicePerm[svcName],
				resource:   &resCopy,
			})
		}
	}
	if groupInstructions := view.GroupInstructions(group); groupInstructions != "" {
		instructionParts = append(instructionParts, groupInstructions)
	}

	caps := &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}}
	if len(resources) > 0 {
		caps.Resources = &mcp.ResourceCapabilities{}
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "gateway", Version: "1"}, &mcp.ServerOptions{
		PageSize:     1,
		Logger:       slog.New(slog.DiscardHandler),
		Capabilities: caps,
		Instructions: strings.Join(instructionParts, "\n\n"),
	})
	a.Decision = "allow"

	for _, vt := range tools {
		name, route, svc := vt.name, vt.route, vt.svc
		server.AddTool(vt.tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			selected, ok := view.Tool(group, req.Params.Name, a)
			if !ok || selected != route {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown tool"}
			}
			args := req.Params.Arguments
			if len(args) == 0 {
				args = json.RawMessage("{}")
			}
			var raw string
			if !svc.Anonymous {
				if route.LoginPrefixedID != "" {
					var ok bool
					args, ok = canonicalToolArgs(args, route.LoginPrefixedID, user.Name)
					if !ok {
						return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid resource identifier"}
					}
				}
				var err error
				raw, err = g.issue(user, route, name, a, nil, args)
				if errors.Is(err, errResource) {
					return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid resource identifier"}
				}
				if err != nil {
					return toolFailure(), nil
				}
			}
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			client := *g.client(route.Service, svc)
			client.Transport = &callTransport{next: client.Transport, token: raw, trace: r.Context()}
			c := mcp.NewClient(&mcp.Implementation{Name: "gateway", Version: "1"}, &mcp.ClientOptions{Logger: slog.New(slog.DiscardHandler)})
			session, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: "https://" + svc.Address + svc.MCP, HTTPClient: &client, DisableStandaloneSSE: true}, nil)
			if err != nil {
				return toolFailure(), nil
			}
			defer session.Close()
			result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
			if err != nil {
				return toolFailure(), nil
			}
			// Keep display data on the client side of the Gateway. Never put the
			// login in the operation token or take it from tool arguments.
			if svc.Anonymous || result.IsError || user.Name == "" {
				return result, nil
			}
			if route.LoginPrefixedID != "" && !prefixResultIDs(result, route.LoginPrefixedID, user.Name) {
				return toolFailure(), nil
			}
			if route.IncludeLogin {
				login, err := json.Marshal(map[string]string{"loggedInAs": user.Name})
				if err != nil {
					return toolFailure(), nil
				}
				result.Content = append(result.Content, &mcp.TextContent{Text: string(login)})
			}
			return result, nil
		})
	}

	for _, vr := range resources {
		svcName, svc, perm := vr.svcName, vr.svc, vr.permission
		server.AddResource(vr.resource, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			a.Protocol = "MCP"
			a.Operation = "resources/read"
			a.ToolGroup = group
			a.TargetService = svcName
			a.Target = svc.Address
			a.Permission = perm
			a.Decision = "allow"
			var raw string
			if !svc.Anonymous {
				var err error
				raw, err = g.issue(user, routes.Route{Service: svcName, Target: svc.Address, Permission: perm}, "resources/read", a, nil, nil)
				if err != nil {
					return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "Resource read failed."}
				}
			}
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			client := *g.client(svcName, svc)
			client.Transport = &callTransport{next: client.Transport, token: raw, trace: r.Context()}
			c := mcp.NewClient(&mcp.Implementation{Name: "gateway", Version: "1"}, &mcp.ClientOptions{Logger: slog.New(slog.DiscardHandler)})
			session, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: "https://" + svc.Address + svc.MCP, HTTPClient: &client, DisableStandaloneSSE: true}, nil)
			if err != nil {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "Resource read failed."}
			}
			defer session.Close()
			res, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: req.Params.URI})
			if err != nil {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "Resource read failed."}
			}
			return res, nil
		})
	}

	// The SDK skips the callback for hidden names. Keep its unknown-tool
	// response intact, but use the configured route for the internal audit.
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			result, err := next(ctx, method, req)
			if call, ok := req.(*mcp.CallToolRequest); ok && call.Params != nil && err != nil && a.Operation == "unmatched" {
				if _, allowed := view.Tool(group, call.Params.Name, a); allowed {
					// The role and group permit this name but discovery excluded it.
					a.Decision, a.Outcome, a.Reason = "deny", "denied", "catalog_conflict"
				}
			}
			return result, err
		}
	})
	var origins []string
	if g.oauth != nil {
		origins = g.cfg.Entra.OAuth.AllowedBrowserOrigins
	}
	telemetry.MCPHandlerWithOrigins(server, origins).ServeHTTP(w, r)
}

func toolFailure() *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "Tool execution failed."}}}
}

// A session may negotiate the protocol or refresh metadata. Only one tool call
// or resource read can leave this transport, and only that call gets the
// internal token (when required) and trace context.
type callTransport struct {
	next  http.RoundTripper
	token string
	trace context.Context
	sent  atomic.Bool
}

func (c *callTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	if req.Method == http.MethodPost && req.Body != nil {
		data, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(data))
		var rpc struct{ Method string }
		if json.Unmarshal(data, &rpc) != nil {
			return nil, errors.New("invalid outbound message")
		}
		if rpc.Method == "tools/call" || rpc.Method == "resources/read" {
			if !c.sent.CompareAndSwap(false, true) {
				return nil, errors.New("operation already sent")
			}
			if c.token != "" {
				req.Header.Set("Authorization", "Bearer "+c.token)
			}
			telemetry.Inject(c.trace, req.Header)
		}
	}
	return c.next.RoundTrip(req)
}
