package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/resilience"
	"example.com/mcp-gateway/internal/restresponse"
	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/internal/telemetry"
	"go.opentelemetry.io/otel/trace"
)

func validResourceID(value string) bool {
	return strings.TrimSpace(value) != "" &&
		!strings.ContainsAny(value, "/\\") &&
		strings.IndexFunc(value, unicode.IsControl) < 0
}

// Match a single configured resource variable from the route's path placeholder
// or explicit resourceParam. Collection operations return empty strings.
func resource(route routes.Route, request *http.Request, args json.RawMessage) (string, string, bool) {
	if request == nil && route.Path == "" {
		if route.ResourceParam == "" {
			return "", "", true
		}
		var params map[string]json.RawMessage
		if json.Unmarshal(args, &params) != nil || params == nil {
			return "", "", false
		}
		raw, present := params[route.ResourceParam]
		if !present {
			return "", "", false
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || !validResourceID(value) {
			return "", "", false
		}
		return route.ResourceParam, value, true
	}

	pattern := strings.Split(route.Path, "/")
	var parts []string
	if request != nil {
		parts = strings.Split(request.URL.Path, "/")
		if len(parts) != len(pattern) || path.Clean(request.URL.Path) != request.URL.Path {
			return "", "", false
		}
	}

	var field, value string
	placeholderCount := 0
	for i, part := range pattern {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			name := part[1 : len(part)-1]
			if name == "" {
				return "", "", false
			}
			placeholderCount++
			if request != nil && !validResourceID(parts[i]) {
				return "", "", false
			}
			if route.ResourceParam != "" {
				if name != route.ResourceParam {
					continue
				}
				field = name
			} else {
				if placeholderCount > 1 {
					return "", "", false
				}
				field = name
			}
			if request != nil {
				value = parts[i]
			} else {
				var params map[string]json.RawMessage
				if json.Unmarshal(args, &params) != nil || json.Unmarshal(params[field], &value) != nil {
					return "", "", false
				}
			}
			if !validResourceID(value) {
				return "", "", false
			}
		} else if request != nil && part != parts[i] {
			return "", "", false
		}
	}
	if route.ResourceParam != "" && field != route.ResourceParam {
		return "", "", false
	}
	return field, value, true
}

func (g *Gateway) issue(u auth.User, view routes.View, route routes.Route, a *telemetry.Access, r *http.Request, args json.RawMessage) (string, error) {
	field, value, ok := resource(route, r, args)
	if !ok {
		return "", errResource
	}
	telemetry.SetResource(a, field, value)
	return g.internal.Internal(u, g.cfg.Targets[route.Service].Audience, view.Permissions())
}

var errResource = errors.New("invalid resource")

func (g *Gateway) restTimeout(target string) time.Duration {
	return g.cfg.EffectiveRESTTimeout(target)
}

var allowedOutboundHeaders = []string{
	"Content-Type",
	"Accept",
	"If-None-Match",
	"If-Modified-Since",
	"Accept-Encoding",
	"Content-Encoding",
	"Accept-Language",
	"If-Match",
	"If-Unmodified-Since",
	"Range",
	"If-Range",
	"Idempotency-Key",
}

func (g *Gateway) rest(w http.ResponseWriter, r *http.Request, a *telemetry.Access, user auth.User, view routes.View) {
	route, ok := view.HTTP(r, a)
	if !ok {
		if a.Reason == "route_not_found" {
			reject(w, r, a, 404, "NOT_FOUND", "No such endpoint.")
			a.Reason = "route_not_found"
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
	raw, err := g.issue(user, view, route, a, r, nil)
	if err != nil {
		switch {
		case errors.Is(err, errResource):
			reject(w, r, a, 400, "INVALID_REQUEST", "Invalid resource.")
		case errors.Is(err, auth.ErrTokenExpired):
			reject(w, r, a, 401, "UNAUTHENTICATED", "User token unavailable.")
			a.Reason = "token_expired"
		default:
			a.Outcome = "error"
			a.Reason = "token_issue_failed"
			_ = restresponse.Fail(r.Context(), w, http.StatusInternalServerError, "INTERNAL", "Internal token unavailable.")
		}
		return
	}
	releaseTarget, ok := g.targetSemaphore(route.Service).TryAcquire()
	if !ok {
		g.Monitor.IncRequestShed("target", route.Service)
		w.Header().Set("Retry-After", "1")
		a.Outcome = "error"
		a.Reason = "overloaded"
		_ = restresponse.Fail(r.Context(), w, http.StatusServiceUnavailable, "OVERLOADED", "Target concurrency limit reached.")
		return
	}
	defer releaseTarget()

	ctx, cancel := context.WithTimeout(r.Context(), g.restTimeout(route.Service))
	defer cancel()
	// Build a fresh request. Never copy caller identity, cookies or forwarding headers.
	target := url.URL{Scheme: "https", Host: svc.Address, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	var connection upstreamConnection
	next, err := http.NewRequestWithContext(connection.trace(ctx), route.Method, target.String(), r.Body)
	if err != nil {
		reject(w, r, a, 400, "INVALID_REQUEST", "Invalid request.")
		return
	}
	next.ContentLength = r.ContentLength
	for _, h := range allowedOutboundHeaders {
		if v := r.Header.Get(h); v != "" {
			next.Header.Set(h, v)
		}
	}
	next.Header.Set("Authorization", "Bearer "+raw)
	telemetry.Inject(ctx, next.Header)

	fwdClient, cleanupClient := g.acquireForwardClient(route.Service, svc)
	defer cleanupClient()
	res, n, err := retry.DoWithOptions(fwdClient, next, op.Retry, retry.Options{
		Breaker:             g.targetBreaker(route.Service),
		Budget:              g.targetBudget(route.Service),
		DeferBodySettlement: true,
		OnRetry: func(status int, err error) {
			reason := telemetry.TransportError(err)
			if err == nil {
				reason = "http_" + strconv.Itoa(status)
			}
			a.RetryReasons = append(a.RetryReasons, reason)
		},
		OnRetryStop:       func(reason string) { a.RetrySuppressed = reason },
		OnBudgetExhausted: func() { g.Monitor.IncRetrySuppressed(route.Service) },
		OnCircuitRejected: func() { g.Monitor.IncCircuitRejection(route.Service, "REST") },
	})
	a.RetryCount = n
	a.UpstreamConnection = connection.observed()
	if err != nil {
		var openErr *retry.CircuitOpenError
		if errors.As(err, &openErr) {
			secs := max(1, int(math.Ceil(openErr.RetryAfter.Seconds())))
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			a.Outcome = "error"
			a.Reason = "circuit_open"
			_ = restresponse.Fail(r.Context(), w, http.StatusServiceUnavailable, "UPSTREAM_UNAVAILABLE", "Target service is temporarily unavailable.")
			return
		}
		status, code := http.StatusBadGateway, "BAD_GATEWAY"
		a.SetUpstreamError(telemetry.TransportError(err))
		var timeout interface{ Timeout() bool }
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
			status, code = http.StatusGatewayTimeout, "UPSTREAM_TIMEOUT"
		}
		if errors.Is(r.Context().Err(), context.Canceled) {
			a.Reason, a.UpstreamError = "canceled", ""
		}
		gatewayError(ctx, w, status, code)
		return
	}
	defer res.Body.Close()
	forwardStream(ctx, r.Context(), w, res, a)
}

func gatewayError(ctx context.Context, w http.ResponseWriter, status int, code string) {
	if code == "" {
		switch status {
		case http.StatusGatewayTimeout:
			code = "UPSTREAM_TIMEOUT"
		default:
			status = http.StatusBadGateway
			code = "BAD_GATEWAY"
		}
	}
	_ = restresponse.Fail(ctx, w, status, code, http.StatusText(status)+".")
}

// Hop-by-hop (RFC 9110) and Gateway-owned/security-sensitive response headers
// that must never be copied from upstream REST services.
var strippedResponseHeaders = map[string]struct{}{
	"Connection":                {},
	"Keep-Alive":                {},
	"Proxy-Authenticate":        {},
	"Proxy-Authorization":       {},
	"Te":                        {},
	"Trailer":                   {},
	"Transfer-Encoding":         {},
	"Upgrade":                   {},
	"Set-Cookie":                {},
	"Www-Authenticate":          {},
	"Server":                    {},
	"X-Powered-By":              {},
	"Strict-Transport-Security": {},
	"X-Trace-Id":                {},
}

func connectionNominated(h http.Header) map[string]struct{} {
	vals := h.Values("Connection")
	if len(vals) == 0 {
		return nil
	}
	out := make(map[string]struct{})
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				out[textproto.CanonicalMIMEHeaderKey(name)] = struct{}{}
			}
		}
	}
	return out
}

func safeRelativeLocation(loc string) bool {
	return strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") && !strings.Contains(loc, "\\") && strings.IndexFunc(loc, unicode.IsControl) < 0
}

// forward streams upstream REST responses as a pure passthrough while stripping
// hop-by-hop/security-sensitive headers, blocking internal redirects and unsafe
// Location values, preserving the Gateway's X-Trace-Id, and settling circuit
// and audit outcomes only after the response body finishes transferring.
func forward(ctx context.Context, w http.ResponseWriter, res *http.Response) {
	forwardStream(ctx, ctx, w, res, &telemetry.Access{})
}

func forwardStream(ctx, callerCtx context.Context, w http.ResponseWriter, res *http.Response, a *telemetry.Access) {
	status := res.StatusCode
	if status >= 400 && status < 600 {
		a.Reason, a.UpstreamStatus = "upstream_http_error", status
	}
	if status >= 300 && status < 400 && status != http.StatusNotModified {
		a.Reason = "upstream_redirect"
		retry.SettleResponse(res, resilience.OutcomeSuccess)
		gatewayError(ctx, w, http.StatusBadGateway, "BAD_GATEWAY")
		return
	}
	if status < 200 || status >= 600 {
		a.Reason = "invalid_upstream_status"
		retry.SettleResponse(res, resilience.OutcomeFailure)
		gatewayError(ctx, w, http.StatusBadGateway, "BAD_GATEWAY")
		return
	}
	if locs := res.Header.Values("Location"); len(locs) > 0 {
		if len(locs) != 1 || !safeRelativeLocation(locs[0]) {
			a.Reason = "unsafe_upstream_location"
			retry.SettleResponse(res, resilience.OutcomeSuccess)
			gatewayError(ctx, w, http.StatusBadGateway, "BAD_GATEWAY")
			return
		}
	}

	nominated := connectionNominated(res.Header)
	dst := w.Header()
	bodyless := status == http.StatusNoContent || status == http.StatusNotModified
	for k, vals := range res.Header {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		if _, drop := strippedResponseHeaders[ck]; drop {
			continue
		}
		if _, drop := nominated[ck]; drop {
			continue
		}
		if strings.HasPrefix(ck, "Access-Control-") {
			continue
		}
		if bodyless && (ck == "Content-Length" || ck == "Content-Type") {
			continue
		}
		for _, v := range vals {
			dst.Add(ck, v)
		}
	}
	id := trace.SpanContextFromContext(ctx).TraceID().String()
	dst.Set("X-Trace-Id", id)
	w.WriteHeader(status)
	if bodyless {
		retry.SettleResponse(res, retry.ClassifyStatusOutcome(status))
		return
	}

	var buf [32 << 10]byte
	for {
		nr, rerr := res.Body.Read(buf[:])
		if nr > 0 {
			nw, werr := w.Write(buf[:nr])
			if werr != nil || nw != nr {
				retry.SettleResponse(res, resilience.OutcomeIgnore)
				a.Outcome = "error"
				if callerCtx != nil && callerCtx.Err() != nil {
					a.Reason = "canceled"
				} else {
					a.Reason = "client_write_error"
				}
				_ = res.Body.Close()
				panic(http.ErrAbortHandler)
			}
		}
		if errors.Is(rerr, io.EOF) {
			retry.SettleResponse(res, retry.ClassifyStatusOutcome(status))
			return
		}
		if rerr != nil {
			if callerCtx != nil && callerCtx.Err() != nil {
				retry.SettleResponse(res, resilience.OutcomeIgnore)
				_ = res.Body.Close()
				a.Outcome = "error"
				a.Reason = "canceled"
				panic(http.ErrAbortHandler)
			}
			retry.SettleResponse(res, resilience.OutcomeFailure)
			_ = res.Body.Close()
			a.Outcome = "error"
			a.Reason, a.UpstreamError = "upstream_stream_error", telemetry.TransportError(rerr)
			if errors.Is(ctx.Err(), context.DeadlineExceeded) || a.UpstreamError == "timeout" {
				a.Reason, a.UpstreamError = "upstream_timeout", "timeout"
			}
			panic(http.ErrAbortHandler)
		}
	}
}
