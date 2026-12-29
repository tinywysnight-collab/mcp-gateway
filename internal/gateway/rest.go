package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/sdk/restresponse"
	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/sdk/telemetry"
	"go.opentelemetry.io/otel/trace"
)

// Match a single record variable from the registered route. Its name is the
// argument key for the paired MCP tool. Collection operations have no key.
func resource(route routes.Route, request *http.Request, args json.RawMessage) (string, string, bool) {
	var field, value string
	pattern := strings.Split(route.Path, "/")
	var parts []string
	if request != nil {
		parts = strings.Split(request.URL.Path, "/")
		if len(parts) != len(pattern) || path.Clean(request.URL.Path) != request.URL.Path {
			return "", "", false
		}
	}
	for i, part := range pattern {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			if field != "" {
				return "", "", false
			}
			field = part[1 : len(part)-1]
			if request != nil {
				value = parts[i]
			} else {
				var params map[string]json.RawMessage
				if json.Unmarshal(args, &params) != nil || json.Unmarshal(params[field], &value) != nil {
					return "", "", false
				}
			}
			if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "/\\") {
				return "", "", false
			}
		} else if request != nil && part != parts[i] {
			return "", "", false
		}
	}
	return field, value, true
}

func (g *Gateway) issue(u auth.User, route routes.Route, id string, a *telemetry.Access, r *http.Request, args json.RawMessage) (string, error) {
	field, value, ok := resource(route, r, args)
	if !ok {
		return "", errResource
	}
	telemetry.SetResource(a, field, value)
	return g.internal.Internal(u, g.cfg.Targets[route.Service].Audience, auth.Scope{Action: route.Permission, Operation: id, ResourceID: value})
}

var errResource = errors.New("invalid resource")

func (g *Gateway) rest(w http.ResponseWriter, r *http.Request, a *telemetry.Access, user auth.User, view routes.View) {
	route, ok := view.HTTP(r, a)
	if !ok {
		if a.Reason == "route_not_found" {
			reject(w, r, a, 404, "NOT_FOUND", "No such endpoint.")
		} else {
			reject(w, r, a, 403, "ACCESS_DENIED", "Access denied.")
		}
		return
	}
	svc := view.Service(route.Service)
	op, ok := g.directory.Lookup(route.Service, svc, route.Method+" "+route.Path)
	if !ok || op.Permission != route.Permission || op.ID == "" || route.Tool != "" && op.ID != route.Tool {
		reject(w, r, a, 503, "SERVICE_UNAVAILABLE", "Operation unavailable.")
		a.Reason = "catalog_conflict"
		return
	}
	raw, err := g.issue(user, route, op.ID, a, r, nil)
	if err != nil {
		if errors.Is(err, errResource) {
			reject(w, r, a, 400, "INVALID_REQUEST", "Invalid resource.")
		} else {
			reject(w, r, a, 401, "UNAUTHENTICATED", "User token unavailable.")
		}
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	// Build a fresh request. Never copy caller identity, cookies or forwarding headers.
	target := url.URL{Scheme: "https", Host: svc.Address, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	next, err := http.NewRequestWithContext(ctx, route.Method, target.String(), r.Body)
	if err != nil {
		reject(w, r, a, 400, "INVALID_REQUEST", "Invalid request.")
		return
	}
	next.ContentLength = r.ContentLength
	if typ := r.Header.Get("Content-Type"); typ != "" {
		next.Header.Set("Content-Type", typ)
	}
	next.Header.Set("Authorization", "Bearer "+raw)
	telemetry.Inject(ctx, next.Header)
	res, n, err := retry.Do(g.client(route.Service, svc), next, op.Retry)
	a.RetryCount = n
	if err != nil {
		status := http.StatusBadGateway
		var timeout interface{ Timeout() bool }
		if errors.As(err, &timeout) && timeout.Timeout() {
			status = http.StatusGatewayTimeout
		}
		failure(ctx, w, status, "")
		return
	}
	defer res.Body.Close()
	forward(ctx, w, res)
}

func failure(ctx context.Context, w http.ResponseWriter, status int, code string) {
	switch status {
	case 400:
		code = "INVALID_REQUEST"
	case 401:
		code = "UNAUTHENTICATED"
	case 403:
		code = "ACCESS_DENIED"
	case 404:
		if code != "ORDER_NOT_FOUND" && code != "TICKET_NOT_FOUND" {
			code = "NOT_FOUND"
		}
	case 409:
		code = "ORDER_CONFLICT"
	case 422:
		code = "VALIDATION_FAILED"
	case 429:
		code = "RATE_LIMITED"
	case 500:
		code = "INTERNAL_ERROR"
	case 503:
		code = "SERVICE_UNAVAILABLE"
	case 504:
		code = "UPSTREAM_TIMEOUT"
	default:
		if status >= 400 && status < 500 && http.StatusText(status) != "" {
			code = "INVALID_REQUEST"
		} else {
			status = 502
			code = "BAD_GATEWAY"
		}
	}
	_ = restresponse.Fail(ctx, w, status, code, http.StatusText(status)+".")
}

// Preserve the service envelope and client trace. Never expose an arbitrary
// error body, redirect, internal location or response header.
func forward(ctx context.Context, w http.ResponseWriter, res *http.Response) {
	status := res.StatusCode
	if status == http.StatusNoContent {
		_ = restresponse.NoContent(ctx, w)
		return
	}
	const limit = 8 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(b) > limit {
		failure(ctx, w, 502, "")
		return
	}
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if status >= 400 {
		var p restresponse.Problem
		if kind == "application/problem+json" {
			_ = json.Unmarshal(b, &p)
		}
		failure(ctx, w, status, p.Code)
		return
	}
	var body struct {
		Data json.RawMessage
		Meta restresponse.Meta
	}
	id := trace.SpanContextFromContext(ctx).TraceID().String()
	if status < 200 || status >= 300 || kind != "application/json" || json.Unmarshal(b, &body) != nil || body.Data == nil || body.Meta.TraceID != id {
		failure(ctx, w, 502, "")
		return
	}
	if status == http.StatusCreated {
		loc := res.Header.Get("Location")
		if !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") || strings.Contains(loc, "\\") {
			failure(ctx, w, 502, "")
			return
		}
		w.Header().Set("Location", loc)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Trace-Id", id)
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
