// Package service verifies the direct peer and per-operation user token at
// each receiving service. Business handlers still enforce ownership.
package service

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"example.com/mcp-gateway/sdk/catalog"
	"example.com/mcp-gateway/sdk/config"
	"example.com/mcp-gateway/sdk/host"
	"example.com/mcp-gateway/sdk/jwtkeys"
	"example.com/mcp-gateway/sdk/restresponse"
	"example.com/mcp-gateway/sdk/telemetry"
	"example.com/mcp-gateway/sdk/tokens"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Service struct {
	*host.Host
	Keys *jwtkeys.Verifier
}

func New(ctx context.Context, name string, c config.Service, out io.Writer) (*Service, error) {
	v, err := jwtkeys.New(ctx, c.Verify.Keys(c.Issuer, c.Audience))
	if err != nil {
		return nil, host.Fail("internal_verifier", err)
	}
	h, err := host.New(ctx, name, c.Server, "", out)
	if err != nil {
		return nil, err
	}
	return &Service{Host: h, Keys: v}, nil
}

type requestKey struct{}
type Request struct {
	peer       *tls.ConnectionState
	User       tokens.User
	ResourceID string
}

func Current(ctx context.Context) *Request {
	v, _ := ctx.Value(requestKey{}).(*Request)
	return v
}

func (s *Service) grant(ctx context.Context, action string) bool {
	v := Current(ctx)
	a := telemetry.Current(ctx)
	if a == nil || v == nil {
		return false
	}
	a.Permission = action
	var allowed bool
	a.PolicyVersion, allowed = s.Rules.Check(v.peer, action)
	if !allowed {
		a.Decision = "deny"
		a.Outcome = "denied"
		a.Reason = "caller_denied"
		return false
	}
	a.Decision = "allow"
	return true
}

// Resource extracts the approved record ID from the current path or arguments.
// For list calls it must return two empty strings.
type Resource func(catalog.Call) (field, id string, ok bool)

func (s *Service) Bindings(resource Resource) *catalog.Bindings {
	return catalog.NewBindings(func(ctx context.Context, call catalog.Call) bool {
		a := telemetry.Current(ctx)
		if a == nil {
			return false
		}
		var headers http.Header
		switch {
		case call.REST != nil:
			a.Operation = call.REST.Pattern
			headers = call.REST.Header
		case call.Tool != nil && call.Tool.Extra != nil:
			a.Operation = call.ID
			headers = call.Tool.Extra.Header
		default:
			return false
		}
		if !s.grant(ctx, call.Permission) {
			return false
		}
		if call.Permission == "catalog.read" && call.REST != nil && call.ID == "read_openapi" {
			return true
		}
		field, id, ok := resource(call)
		if !ok || (field == "") != (id == "") {
			a.Decision = "deny"
			a.Outcome = "denied"
			a.Reason = "invalid_resource"
			return false
		}
		user, err := tokens.VerifyInternal(s.Keys, tokens.Bearer(headers), tokens.Scope{Action: call.Permission, Operation: call.ID, ResourceID: id})
		if err != nil {
			a.Decision = "deny"
			a.Outcome = "denied"
			a.Reason = "invalid_scope"
			return false
		}
		v := Current(ctx)
		v.User, v.ResourceID = user, id
		a.TenantID, a.UserID = user.Tenant, user.ID
		telemetry.SetResource(a, field, id)
		return true
	})
}

func (s *Service) ToolServer(name string) *mcp.Server {
	return s.ToolServerWithInstructions(name, "")
}

func (s *Service) ToolServerWithInstructions(name, instructions string) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: name, Version: "1"}, &mcp.ServerOptions{
		PageSize:     1,
		Logger:       slog.New(slog.DiscardHandler),
		Instructions: strings.TrimSpace(instructions),
	})
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			switch method {
			case "server/discover", "initialize", "notifications/initialized", "ping", "tools/list":
				if !s.grant(ctx, "catalog.read") {
					return nil, errors.New("catalog access denied")
				}
			case "tools/call": // The registered binding verifies the exact action and user.
			default:
				return nil, errors.New("unsupported method")
			}
			return next(ctx, method, req)
		}
	})
	return server
}

func (s *Service) Handler(rest *http.ServeMux, tools *mcp.Server) http.Handler {
	stream := telemetry.MCPHandler(tools)
	return s.Monitor.HTTP(true, func(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
		a.TargetService = "none"
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			if a.Protocol == "REST" {
				_ = restresponse.Fail(r.Context(), w, 403, "ACCESS_DENIED", "A verified peer is required.")
			} else {
				w.WriteHeader(403)
			}
			return
		}
		if names := r.TLS.VerifiedChains[0][0].DNSNames; len(names) > 0 {
			a.Caller = names[0]
		}
		ctx := context.WithValue(r.Context(), requestKey{}, &Request{peer: r.TLS})
		r = r.WithContext(ctx)
		if r.URL.Path == "/mcp" {
			stream.ServeHTTP(w, r)
			return
		}
		if _, pattern := rest.Handler(r); pattern == "" || r.URL.Path == "/metrics" {
			_ = restresponse.Fail(ctx, w, 404, "NOT_FOUND", "No such endpoint.")
			return
		}
		rest.ServeHTTP(w, r)
	})
}
