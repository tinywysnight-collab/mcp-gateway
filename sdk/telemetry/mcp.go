package telemetry

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// MCPHandler wraps a stateless server once, before it accepts requests. Keep
// unknown method names and tool names out of telemetry.
func MCPHandler(s *mcp.Server) http.Handler {
	return MCPHandlerWithOrigins(s, nil)
}

// MCPHandlerWithOrigins permits explicitly trusted browser clients. Internal
// services use MCPHandler and retain the default same-origin protection.
func MCPHandlerWithOrigins(s *mcp.Server, origins []string) http.Handler {
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			a := Current(ctx)
			if a == nil {
				return nil, errors.New("missing request telemetry")
			}
			switch method {
			case "server/discover", "initialize", "notifications/initialized", "ping", "tools/list", "resources/list":
				a.Operation = method
			case "tools/call", "resources/read":
				// A registered callback sets the operation after checking the call.
				a.Operation = "unmatched"
			default:
				a.Operation = "unmatched"
			}
			result, err := next(ctx, method, req)
			if err != nil {
				var rpc *jsonrpc.Error
				if errors.As(err, &rpc) {
					a.MCPError = int(rpc.Code)
				} else {
					a.MCPError = jsonrpc.CodeInternalError
				}
				if method == "tools/call" && a.Operation == "unmatched" {
					a.Decision = "deny"
					a.Outcome = "denied"
					a.Reason = "unknown_tool"
				} else if method == "resources/read" && a.Operation == "unmatched" {
					a.Decision = "deny"
					a.Outcome = "denied"
					a.Reason = "unknown_resource"
				} else if a.Outcome == "" {
					a.Outcome = "error"
				}
			}
			if tool, ok := result.(*mcp.CallToolResult); ok && tool != nil && tool.IsError && a.Outcome == "" {
				a.Outcome = "error"
			}
			return result, err
		}
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{
		Stateless: true, JSONResponse: true, PropagateRequestCancellation: true, Logger: slog.New(slog.DiscardHandler),
	})
	protection := http.NewCrossOriginProtection()
	for _, origin := range origins {
		if err := protection.AddTrustedOrigin(origin); err != nil {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
		}
	}
	return protection.Handler(handler)
}
