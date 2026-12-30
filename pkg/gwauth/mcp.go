// MCP decorator and middleware helpers for services using the official
// github.com/modelcontextprotocol/go-sdk/mcp server.
// Copy gwauth.go + mcp.go together into any Go MCP service repo (zero Gateway
// internal imports).
package gwauth

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type (
	mcpPeerCtxKey      struct{}
	mcpActiveRegCtxKey struct{}
	mcpTrackerCtxKey   struct{}
)

var mcpServerOwners sync.Map // *mcp.Server -> *MCPRegistry

type pendingMCPAccess struct {
	ctx                 context.Context
	msg                 string
	rec                 accessRecord
	hasRPCError         bool
	expectsWireResponse bool
}

type mcpHTTPTracker struct {
	mu                 sync.Mutex
	closed             bool
	records            []pendingMCPAccess
	singleNotification atomic.Bool
	notificationMethod atomic.Value // string
}

// rpcStreamScanner extracts top-level JSON-RPC error.code values across single
// objects and batch arrays of arbitrary length using O(1) auxiliary state and
// zero payload retention.
type rpcStreamScanner struct {
	started         bool
	done            bool
	invalid         bool
	isBatch         bool
	inString        bool
	escaped         bool
	capturingKey    bool
	keyOverflow     bool
	keyLen          int
	keyBuf          [8]byte
	depth           int
	objDepth        int
	objMask         uint64
	awaitingKey     [4]bool
	pendingErrorVal bool
	inErrorObj      bool
	parsingCode     bool
	codeStarted     bool
	codeNeg         bool
	codeHasDigits   bool
	codeBad         bool
	codeVal         int64
	elemHasCode     bool
	elemCode        int
	codes           []int
}

func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func (s *rpcStreamScanner) setObj(d int, isObj bool) {
	if d >= 0 && d < 64 {
		if isObj {
			s.objMask |= 1 << uint(d)
		} else {
			s.objMask &^= 1 << uint(d)
		}
	}
}

func (s *rpcStreamScanner) isObj(d int) bool {
	return d >= 0 && d < 64 && (s.objMask&(1<<uint(d))) != 0
}

func (s *rpcStreamScanner) feed(p []byte) {
	for _, c := range p {
		if s.invalid {
			return
		}
		if s.done {
			if !isJSONSpace(c) {
				s.invalid = true
				return
			}
			continue
		}
		if s.inString {
			if s.escaped {
				s.escaped = false
				continue
			}
			if c == '\\' {
				s.escaped = true
				if s.capturingKey {
					s.keyOverflow = true
				}
				continue
			}
			if c == '"' {
				s.inString = false
				s.capturingKey = false
				continue
			}
			if s.capturingKey {
				if s.keyLen < len(s.keyBuf) {
					s.keyBuf[s.keyLen] = c
					s.keyLen++
				} else {
					s.keyOverflow = true
				}
			}
			continue
		}

		if s.parsingCode {
			if !s.codeStarted && isJSONSpace(c) {
				continue
			}
			if !s.codeStarted && c == '-' {
				s.codeNeg = true
				s.codeStarted = true
				continue
			}
			if c >= '0' && c <= '9' {
				s.codeStarted = true
				s.codeHasDigits = true
				if !s.codeBad {
					s.codeVal = s.codeVal*10 + int64(c-'0')
					if s.codeVal > 1<<30 {
						s.codeBad = true
					}
				}
				continue
			}
			if c == '.' || c == 'e' || c == 'E' || !s.codeHasDigits {
				s.codeBad = true
			}
			if s.codeHasDigits && !s.codeBad {
				val := int(s.codeVal)
				if s.codeNeg {
					val = -val
				}
				s.elemCode = val
				s.elemHasCode = true
			}
			s.parsingCode = false
		}

		if isJSONSpace(c) {
			continue
		}

		if !s.started {
			s.started = true
			switch c {
			case '{':
				s.isBatch = false
				s.depth = 1
				s.objDepth = 1
				s.setObj(1, true)
				s.awaitingKey[1] = true
				s.elemCode = 0
				s.elemHasCode = false
			case '[':
				s.isBatch = true
				s.depth = 1
				s.objDepth = 2
				s.setObj(1, false)
			default:
				s.invalid = true
			}
			continue
		}

		if s.pendingErrorVal && c != '{' {
			s.pendingErrorVal = false
		}

		switch c {
		case '"':
			if s.depth <= 3 && s.isObj(s.depth) && s.awaitingKey[s.depth] {
				s.awaitingKey[s.depth] = false
				s.capturingKey = true
				s.keyLen = 0
				s.keyOverflow = false
			}
			s.inString = true
		case ':':
			if !s.keyOverflow {
				if s.depth == s.objDepth && s.keyLen == 5 && string(s.keyBuf[:5]) == "error" {
					s.pendingErrorVal = true
				} else if s.inErrorObj && s.depth == s.objDepth+1 && s.keyLen == 4 && string(s.keyBuf[:4]) == "code" {
					s.parsingCode = true
					s.codeStarted = false
					s.codeNeg = false
					s.codeHasDigits = false
					s.codeBad = false
					s.codeVal = 0
				}
			}
			s.keyLen = 0
			s.keyOverflow = true
		case '{':
			if s.isBatch && s.depth == 1 {
				s.elemCode = 0
				s.elemHasCode = false
				s.inErrorObj = false
				s.pendingErrorVal = false
			}
			wasPendingErr := s.pendingErrorVal && s.depth == s.objDepth
			s.pendingErrorVal = false
			s.depth++
			s.setObj(s.depth, true)
			if s.depth <= 3 {
				s.awaitingKey[s.depth] = true
			}
			if wasPendingErr {
				s.inErrorObj = true
			}
		case '[':
			s.depth++
			s.setObj(s.depth, false)
		case '}':
			if s.inErrorObj && s.depth == s.objDepth+1 {
				s.inErrorObj = false
			}
			if s.depth == s.objDepth {
				code := 0
				if s.elemHasCode {
					code = s.elemCode
				}
				if len(s.codes) < 512 {
					s.codes = append(s.codes, code)
				}
			}
			s.depth--
			if s.depth < 0 {
				s.invalid = true
				return
			}
			if s.depth == 0 {
				s.done = true
			}
		case ']':
			s.depth--
			if s.depth < 0 {
				s.invalid = true
				return
			}
			if s.depth == 0 {
				s.done = true
			}
		case ',':
			if s.depth <= 3 && s.isObj(s.depth) {
				s.awaitingKey[s.depth] = true
			}
		}
	}
}

type mcpStatusCapture struct {
	http.ResponseWriter
	status      int
	wrote       bool
	scanner     rpcStreamScanner
	writeFailed bool
}

func (w *mcpStatusCapture) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *mcpStatusCapture) WriteHeader(code int) {
	if !w.wrote {
		w.status = code
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *mcpStatusCapture) Write(p []byte) (int, error) {
	if !w.wrote {
		w.status = http.StatusOK
		w.wrote = true
	}
	w.scanner.feed(p)
	n, err := w.ResponseWriter.Write(p)
	if err != nil || n != len(p) {
		w.writeFailed = true
	}
	return n, err
}

// Classify handler failures without logging RPC messages, arguments or results.
func mcpHandlerOutcome(err error) (string, string) {
	switch {
	case err == nil:
		return "success", ""
	case errors.Is(err, context.Canceled):
		return "error", "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "error", "handler_timeout"
	case mcpErrorCode(err) == int(jsonrpc.CodeInvalidParams):
		return "error", "invalid_params"
	default:
		return "error", "handler_error"
	}
}

func mcpErrorCode(err error) int {
	if err == nil {
		return 0
	}
	var rpc *jsonrpc.Error
	if errors.As(err, &rpc) {
		return int(rpc.Code)
	}
	return int(jsonrpc.CodeInternalError)
}

func hasAuthorizationHeader(h http.Header) bool {
	return h != nil && strings.TrimSpace(h.Get("Authorization")) != ""
}

func reasonForPreMiddlewareError(status, rpcCode int) string {
	switch {
	case rpcCode == int(jsonrpc.CodeInvalidParams):
		return "invalid_params"
	case rpcCode == int(jsonrpc.CodeMethodNotFound):
		return "unsupported_method"
	case status == http.StatusMethodNotAllowed:
		return "method_not_allowed"
	case status == http.StatusRequestEntityTooLarge:
		return "body_too_large"
	default:
		return "invalid_request"
	}
}

// RegisteredTool records a tool registered through MCPRegistry for metadata tests.
type RegisteredTool struct {
	ToolGroups, AuthModes []string
	Name                  string
	Permission            string
	ResourceParam         string
	Retry                 RetryPolicy
}

// RegisteredResource records an MCP resource registered through MCPRegistry.
type RegisteredResource struct {
	URI        string
	Permission string
}

type registeredToolEntry struct {
	spec    RegisteredTool
	toolPtr *mcp.Tool
	handler func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error)
}

type registeredResourceEntry struct {
	spec    RegisteredResource
	resPtr  *mcp.Resource
	handler func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error)
}

// MCPRegistry wraps an official *mcp.Server with Guard authentication,
// authorization, OpenTelemetry child spans, structured access logs, and
// single-source-of-truth permission metadata registration.
//
// Ordering rules for *mcp.Server middleware and cache hooks:
//   - MCPRegistry verifies the live *mcp.Tool / *mcp.Resource pointer on srv
//     and invokes the registered AddTool / AddResource callback directly
//     rather than delegating tools/call or resources/read back into the
//     mutable SDK table.
//   - Business checks that depend on verified identity (UserFromContext,
//     ResourceIDFromContext) MUST run inside or wrap the AddTool / AddResource
//     callback.
//   - Any raw mcp.Middleware that must observe or reject incoming tools/call
//     or resources/read requests MUST be attached via srv.AddReceivingMiddleware
//     AFTER calling HTTPHandler(srv, path) and BEFORE serving HTTP traffic.
//     Middlewares attached to srv before HTTPHandler sit inside next and only
//     receive discovery/list requests.
//   - Services that configure mcp.ServerOptions.SetCacheable for resources/read
//     should pass the same callback to MCPRegistry.SetCacheable (or set
//     ReadResourceResult.Cacheable inside the AddResource handler).
type MCPRegistry struct {
	guard        *Guard
	mu           sync.RWMutex
	tools        []RegisteredTool
	toolMap      map[string]registeredToolEntry
	resources    []RegisteredResource
	resourceMap  map[string]registeredResourceEntry
	installed    map[*mcp.Server]*sync.Once
	setCacheable func(ctx context.Context, req mcp.Request, c *mcp.Cacheable)
}

// NewMCPRegistry creates a registry attached to g. Register tools/resources
// through AddTool / AddResource, optionally configure SetCacheable for
// resources/read, build the HTTP endpoint via HTTPHandler (which idempotently
// installs Middleware()), and attach any outer protocol-level
// srv.AddReceivingMiddleware after HTTPHandler and before serving HTTP traffic.
func (g *Guard) NewMCPRegistry() *MCPRegistry {
	return &MCPRegistry{
		guard:       g,
		toolMap:     make(map[string]registeredToolEntry),
		resourceMap: make(map[string]registeredResourceEntry),
		installed:   make(map[*mcp.Server]*sync.Once),
	}
}

// SetCacheable registers an optional cache-policy hook invoked on successful
// resources/read results before default cacheScope ("public") normalization,
// matching mcp.ServerOptions.SetCacheable. Pass the same function given to
// mcp.ServerOptions.SetCacheable (or populate ReadResourceResult.Cacheable in
// the AddResource callback) so controlled resources/read responses preserve
// server cache decisions.
func (r *MCPRegistry) SetCacheable(fn func(ctx context.Context, req mcp.Request, c *mcp.Cacheable)) {
	r.mu.Lock()
	r.setCacheable = fn
	r.mu.Unlock()
}

func (r *MCPRegistry) cacheableHook() func(ctx context.Context, req mcp.Request, c *mcp.Cacheable) {
	r.mu.RLock()
	fn := r.setCacheable
	r.mu.RUnlock()
	return fn
}

func (r *MCPRegistry) bindServer(srv *mcp.Server) {
	if srv == nil {
		panic("gwauth: nil *mcp.Server")
	}
	if actual, loaded := mcpServerOwners.LoadOrStore(srv, r); loaded && actual != r {
		panic("gwauth: *mcp.Server is already bound to a different MCPRegistry")
	}
}

func (r *MCPRegistry) ensureMiddlewareInstalled(srv *mcp.Server) {
	r.bindServer(srv)
	r.mu.Lock()
	once := r.installed[srv]
	if once == nil {
		once = new(sync.Once)
		r.installed[srv] = once
	}
	r.mu.Unlock()
	once.Do(func() {
		srv.AddReceivingMiddleware(r.Middleware())
	})
}

func (r *MCPRegistry) isLiveTool(ctx context.Context, next mcp.MethodHandler, req *mcp.CallToolRequest, want *mcp.Tool) bool {
	if next == nil || req == nil || want == nil {
		return false
	}
	var cursor string
	for {
		raw, err := next(ctx, "tools/list", &mcp.ListToolsRequest{
			Session: req.Session,
			Extra:   req.Extra,
			Params:  &mcp.ListToolsParams{Cursor: cursor},
		})
		if err != nil {
			return false
		}
		page, ok := raw.(*mcp.ListToolsResult)
		if !ok || page == nil {
			return false
		}
		for _, t := range page.Tools {
			if t == nil {
				continue
			}
			if t.Name == want.Name {
				return t == want
			}
			if t.Name > want.Name {
				return false
			}
		}
		if page.NextCursor == "" {
			return false
		}
		cursor = page.NextCursor
	}
}

func (r *MCPRegistry) isLiveResource(ctx context.Context, next mcp.MethodHandler, req *mcp.ReadResourceRequest, want *mcp.Resource) bool {
	if next == nil || req == nil || want == nil {
		return false
	}
	var cursor string
	for {
		raw, err := next(ctx, "resources/list", &mcp.ListResourcesRequest{
			Session: req.Session,
			Extra:   req.Extra,
			Params:  &mcp.ListResourcesParams{Cursor: cursor},
		})
		if err != nil {
			return false
		}
		page, ok := raw.(*mcp.ListResourcesResult)
		if !ok || page == nil {
			return false
		}
		for _, rc := range page.Resources {
			if rc == nil {
				continue
			}
			if rc.URI == want.URI {
				return rc == want
			}
			if rc.URI > want.URI {
				return false
			}
		}
		if page.NextCursor == "" {
			return false
		}
		cursor = page.NextCursor
	}
}

func (r *MCPRegistry) lookupTool(name string) (registeredToolEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.toolMap[name]
	return e, ok
}

func (r *MCPRegistry) lookupResource(uri string) (registeredResourceEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.resourceMap[uri]
	return e, ok
}

// Tools returns a snapshot of all MCP tools registered through AddTool.
func (r *MCPRegistry) Tools() []RegisteredTool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := slices.Clone(r.tools)
	for i := range out {
		out[i].ToolGroups = slices.Clone(out[i].ToolGroups)
		out[i].AuthModes = slices.Clone(out[i].AuthModes)
	}
	return out
}

// Resources returns a snapshot of all MCP resources registered through AddResource.
func (r *MCPRegistry) Resources() []RegisteredResource {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.resources)
}

func (r *MCPRegistry) emitAccess(ctx context.Context, msg string, rec accessRecord, hasRPCError, expectsWireResponse bool) {
	if tracker, ok := ctx.Value(mcpTrackerCtxKey{}).(*mcpHTTPTracker); ok && tracker != nil {
		tracker.mu.Lock()
		if !tracker.closed {
			tracker.records = append(tracker.records, pendingMCPAccess{
				ctx:                 ctx,
				msg:                 msg,
				rec:                 rec,
				hasRPCError:         hasRPCError,
				expectsWireResponse: expectsWireResponse,
			})
		}
		tracker.mu.Unlock()
		return
	}
	r.guard.logAccess(ctx, msg, rec)
}

func mcpVerifiedHeaders(peer *tls.ConnectionState, req mcp.Request) http.Header {
	if req == nil || req.GetExtra() == nil {
		return nil
	}
	return verifiedHeaders(peer, req.GetExtra().Header)
}

func mcpRawHeaders(req mcp.Request) http.Header {
	if req == nil || req.GetExtra() == nil {
		return nil
	}
	return req.GetExtra().Header
}

// Middleware returns an official mcp.Middleware enforcing mTLS catalog.read on
// discovery methods, auditing both allowed and denied catalog interactions plus
// unknown tools/resources, and enforcing pre-dispatch registration, mTLS caller,
// internal JWT, and resourceParam checks on tools/call and resources/read before
// any business callback executes.
func (r *MCPRegistry) Middleware() mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if active, _ := ctx.Value(mcpActiveRegCtxKey{}).(*MCPRegistry); active == r {
				return next(ctx, method, req)
			}
			ctx = context.WithValue(ctx, mcpActiveRegCtxKey{}, r)
			peer, _ := ctx.Value(mcpPeerCtxKey{}).(*tls.ConnectionState)
			if tracker, ok := ctx.Value(mcpTrackerCtxKey{}).(*mcpHTTPTracker); ok && tracker != nil && tracker.singleNotification.Load() {
				if method != "notifications/initialized" {
					return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "unsupported method"}
				}
				if _, _, _, ok := r.guard.catalogCaller(peer, mcpRawHeaders(req)); !ok {
					return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "catalog access denied"}
				}
				return next(ctx, method, req)
			}

			switch method {
			case "server/discover", "initialize", "notifications/initialized", "ping", "tools/list", "resources/list":
				isNotif := strings.HasPrefix(method, "notifications/")
				start := time.Now()
				spanCtx, span, traceID, spanID := r.guard.StartServerSpan(ctx, mcpVerifiedHeaders(peer, req), method)
				defer span.End()

				caller, polVer, mode, ok := r.guard.catalogCaller(peer, mcpRawHeaders(req))
				if !ok {
					rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "catalog access denied"}
					errCode := int(rpcErr.Code)
					if isNotif {
						errCode = 0
					}
					dur := finishSpan(span, start, "MCP", method, "deny", "denied")
					r.emitAccess(spanCtx, "request denied", accessRecord{
						traceID: traceID, spanID: spanID, caller: peerCallerSAN(peer),
						protocol: "MCP", operation: method, permission: CatalogReadAction, policyVersion: polVer, mode: mode,
						decision: "deny", outcome: "denied", reason: "caller_denied",
						httpStatus: http.StatusOK, mcpError: errCode, durationMS: dur,
					}, !isNotif, !isNotif)
					return nil, rpcErr
				}
				res, err := next(spanCtx, method, req)
				outcome, reason := mcpHandlerOutcome(err)
				code := 0
				if !isNotif {
					code = mcpErrorCode(err)
				}
				dur := finishSpan(span, start, "MCP", method, "allow", outcome)
				r.emitAccess(spanCtx, "request completed", accessRecord{
					traceID: traceID, spanID: spanID, caller: caller,
					protocol: "MCP", operation: method, permission: CatalogReadAction, policyVersion: polVer, mode: mode,
					decision: "allow", outcome: outcome, reason: reason,
					httpStatus: http.StatusOK, mcpError: code, durationMS: dur,
				}, err != nil && !isNotif, !isNotif)
				return res, err

			case "tools/call":
				start := time.Now()
				callReq, ok := req.(*mcp.CallToolRequest)
				if !ok || callReq == nil || callReq.Params == nil || strings.TrimSpace(callReq.Params.Name) == "" {
					rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid tool call parameters"}
					spanCtx, span, traceID, spanID := r.guard.StartServerSpan(ctx, mcpVerifiedHeaders(peer, req), "unmatched")
					dur := finishSpan(span, start, "MCP", "unmatched", "deny", "denied")
					span.End()
					r.emitAccess(spanCtx, "request denied", accessRecord{
						traceID: traceID, spanID: spanID, caller: peerCallerSAN(peer),
						protocol: "MCP", operation: "unmatched", policyVersion: r.guard.policyVersion(),
						decision: "deny", outcome: "denied", reason: "invalid_params",
						httpStatus: http.StatusOK, mcpError: int(rpcErr.Code), durationMS: dur,
					}, true, true)
					return nil, rpcErr
				}
				entry, registered := r.lookupTool(callReq.Params.Name)
				if !registered {
					rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: fmt.Sprintf("unknown tool %q", callReq.Params.Name)}
					spanCtx, span, traceID, spanID := r.guard.StartServerSpan(ctx, mcpVerifiedHeaders(peer, req), "unmatched")
					dur := finishSpan(span, start, "MCP", "unmatched", "deny", "denied")
					span.End()
					r.emitAccess(spanCtx, "request denied", accessRecord{
						traceID: traceID, spanID: spanID, caller: peerCallerSAN(peer),
						protocol: "MCP", operation: "unmatched", policyVersion: r.guard.policyVersion(),
						decision: "deny", outcome: "denied", reason: "unknown_tool",
						httpStatus: http.StatusOK, mcpError: int(rpcErr.Code), durationMS: dur,
					}, true, true)
					return nil, rpcErr
				}
				return r.dispatchTool(ctx, start, peer, mcpRawHeaders(req), entry, callReq, func(c context.Context) bool {
					return r.isLiveTool(c, next, callReq, entry.toolPtr)
				})

			case "resources/read":
				start := time.Now()
				readReq, ok := req.(*mcp.ReadResourceRequest)
				if !ok || readReq == nil || readReq.Params == nil || strings.TrimSpace(readReq.Params.URI) == "" {
					rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid resource read parameters"}
					spanCtx, span, traceID, spanID := r.guard.StartServerSpan(ctx, mcpVerifiedHeaders(peer, req), "unmatched")
					dur := finishSpan(span, start, "MCP", "unmatched", "deny", "denied")
					span.End()
					r.emitAccess(spanCtx, "request denied", accessRecord{
						traceID: traceID, spanID: spanID, caller: peerCallerSAN(peer),
						protocol: "MCP", operation: "unmatched", policyVersion: r.guard.policyVersion(),
						decision: "deny", outcome: "denied", reason: "invalid_params",
						httpStatus: http.StatusOK, mcpError: int(rpcErr.Code), durationMS: dur,
					}, true, true)
					return nil, rpcErr
				}
				entry, registered := r.lookupResource(readReq.Params.URI)
				if !registered {
					rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown resource"}
					spanCtx, span, traceID, spanID := r.guard.StartServerSpan(ctx, mcpVerifiedHeaders(peer, req), "unmatched")
					dur := finishSpan(span, start, "MCP", "unmatched", "deny", "denied")
					span.End()
					r.emitAccess(spanCtx, "request denied", accessRecord{
						traceID: traceID, spanID: spanID, caller: peerCallerSAN(peer),
						protocol: "MCP", operation: "unmatched", policyVersion: r.guard.policyVersion(),
						decision: "deny", outcome: "denied", reason: "unknown_resource",
						httpStatus: http.StatusOK, mcpError: int(rpcErr.Code), durationMS: dur,
					}, true, true)
					return nil, rpcErr
				}
				return r.dispatchResource(ctx, start, peer, mcpRawHeaders(req), entry, readReq, func(c context.Context) bool {
					return r.isLiveResource(c, next, readReq, entry.resPtr)
				})

			default:
				isNotif := strings.HasPrefix(method, "notifications/")
				start := time.Now()
				rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "unsupported method"}
				errCode := int(rpcErr.Code)
				if isNotif {
					errCode = 0
				}
				spanCtx, span, traceID, spanID := r.guard.StartServerSpan(ctx, mcpVerifiedHeaders(peer, req), "unmatched")
				dur := finishSpan(span, start, "MCP", "unmatched", "deny", "denied")
				span.End()
				r.emitAccess(spanCtx, "request denied", accessRecord{
					traceID: traceID, spanID: spanID, caller: peerCallerSAN(peer),
					protocol: "MCP", operation: "unmatched", policyVersion: r.guard.policyVersion(),
					decision: "deny", outcome: "denied", reason: "unsupported_method",
					httpStatus: http.StatusOK, mcpError: errCode, durationMS: dur,
				}, !isNotif, !isNotif)
				return nil, rpcErr
			}
		}
	}
}

func (r *MCPRegistry) dispatchTool(
	ctx context.Context,
	start time.Time,
	peer *tls.ConnectionState,
	hdr http.Header,
	entry registeredToolEntry,
	req *mcp.CallToolRequest,
	verifyLive func(context.Context) bool,
) (mcp.Result, error) {
	spec := entry.spec
	spanCtx, span, traceID, spanID := r.guard.StartServerSpan(ctx, verifiedHeaders(peer, hdr), spec.Name)
	defer span.End()

	caller, polVer, mode, ok := r.guard.resolveCaller(peer, spec.Permission)
	if !ok {
		rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "forbidden"}
		dur := finishSpan(span, start, "MCP", spec.Name, "deny", "denied")
		r.emitAccess(spanCtx, "request denied", accessRecord{
			traceID: traceID, spanID: spanID, caller: peerCallerSAN(peer),
			protocol: "MCP", operation: spec.Name, permission: spec.Permission, policyVersion: polVer, mode: mode,
			decision: "deny", outcome: "denied", reason: "caller_denied",
			httpStatus: http.StatusOK, mcpError: int(rpcErr.Code), durationMS: dur,
		}, true, true)
		return nil, rpcErr
	}
	if mode == ModeUser && !hasAuthorizationHeader(hdr) {
		rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "forbidden"}
		dur := finishSpan(span, start, "MCP", spec.Name, "deny", "denied")
		r.emitAccess(spanCtx, "request denied", accessRecord{
			traceID: traceID, spanID: spanID, caller: caller,
			protocol: "MCP", operation: spec.Name, permission: spec.Permission, policyVersion: polVer, mode: mode,
			decision: "deny", outcome: "denied", reason: "missing_token",
			httpStatus: http.StatusOK, mcpError: int(rpcErr.Code), durationMS: dur,
		}, true, true)
		return nil, rpcErr
	}

	user, err := r.guard.verifyPrincipal(hdr, spec.Permission, mode, spec.AuthModes)
	if err != nil {
		rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "forbidden"}
		dur := finishSpan(span, start, "MCP", spec.Name, "deny", "denied")
		r.emitAccess(spanCtx, "request denied", accessRecord{
			traceID: traceID, spanID: spanID, caller: caller,
			protocol: "MCP", operation: spec.Name, permission: spec.Permission, policyVersion: polVer, mode: mode,
			decision: "deny", outcome: "denied", reason: "invalid_scope",
			httpStatus: http.StatusOK, mcpError: int(rpcErr.Code), durationMS: dur,
		}, true, true)
		return nil, rpcErr
	}

	var rawArgs json.RawMessage
	if req != nil && req.Params != nil {
		rawArgs = req.Params.Arguments
	}
	resourceID, ok := extractToolResource(spec.ResourceParam, rawArgs)
	if !ok {
		rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid resource identifier"}
		dur := finishSpan(span, start, "MCP", spec.Name, "deny", "denied")
		r.emitAccess(spanCtx, "request denied", accessRecord{
			traceID: traceID, spanID: spanID, caller: caller,
			protocol: "MCP", operation: spec.Name, permission: spec.Permission, policyVersion: polVer, mode: mode,
			tenantID: user.Tenant, userID: user.ID, username: user.Username,
			decision: "deny", outcome: "denied", reason: "invalid_resource",
			httpStatus: http.StatusOK, mcpError: int(rpcErr.Code), durationMS: dur,
		}, true, true)
		return nil, rpcErr
	}
	if entry.handler == nil || (verifyLive != nil && !verifyLive(spanCtx)) {
		rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "unregistered tool callback"}
		dur := finishSpan(span, start, "MCP", spec.Name, "deny", "denied")
		r.emitAccess(spanCtx, "request denied", accessRecord{
			traceID: traceID, spanID: spanID, caller: caller,
			protocol: "MCP", operation: spec.Name, permission: spec.Permission, policyVersion: polVer, mode: mode,
			tenantID: user.Tenant, userID: user.ID, username: user.Username,
			decision: "deny", outcome: "denied", reason: "unregistered_handler",
			httpStatus: http.StatusOK, mcpError: int(rpcErr.Code), durationMS: dur,
		}, true, true)
		return nil, rpcErr
	}
	logResType, logResID := sanitizeLogResource(spec.ResourceParam, resourceID)

	callCtx := withPrincipal(spanCtx, caller, mode, user, hdr)
	callCtx = context.WithValue(callCtx, traceIDCtxKey{}, traceID)
	callCtx = context.WithValue(callCtx, spanIDCtxKey{}, spanID)
	if resourceID != "" {
		callCtx = context.WithValue(callCtx, resourceIDCtxKey{}, resourceID)
	}

	toolRes, err := entry.handler(callCtx, req)
	if err == nil {
		if toolRes == nil {
			toolRes = new(mcp.CallToolResult)
		}
		asksInput := toolRes.InputRequests != nil || toolRes.RequestState != ""
		hasContent := len(toolRes.Content) > 0 || toolRes.StructuredContent != nil
		if asksInput && hasContent {
			toolRes = nil
			err = &jsonrpc.Error{
				Code:    jsonrpc.CodeInternalError,
				Message: "server bug: result has both content and inputRequests or requestState",
			}
		} else if toolRes.Content == nil && !asksInput {
			cp := *toolRes
			cp.Content = []mcp.Content{}
			toolRes = &cp
		}
	} else {
		toolRes = nil
	}

	outcome, reason := mcpHandlerOutcome(err)
	if err == nil && toolRes != nil && toolRes.IsError {
		outcome, reason = "error", "tool_error"
	}
	dur := finishSpan(span, start, "MCP", spec.Name, "allow", outcome)
	r.emitAccess(callCtx, "request completed", accessRecord{
		traceID: traceID, spanID: spanID, caller: caller,
		protocol: "MCP", operation: spec.Name, permission: spec.Permission, policyVersion: polVer, mode: mode,
		resourceType: logResType, resourceID: logResID,
		tenantID: user.Tenant, userID: user.ID, username: user.Username,
		decision: "allow", outcome: outcome, reason: reason,
		httpStatus: http.StatusOK, mcpError: mcpErrorCode(err), durationMS: dur,
	}, err != nil, true)
	return toolRes, err
}

func (r *MCPRegistry) dispatchResource(
	ctx context.Context,
	start time.Time,
	peer *tls.ConnectionState,
	hdr http.Header,
	entry registeredResourceEntry,
	req *mcp.ReadResourceRequest,
	verifyLive func(context.Context) bool,
) (mcp.Result, error) {
	spec := entry.spec
	op := "resources/read " + spec.URI
	spanCtx, span, traceID, spanID := r.guard.StartServerSpan(ctx, verifiedHeaders(peer, hdr), op)
	defer span.End()

	caller, polVer, ok := r.guard.CheckCaller(peer, spec.Permission)
	if !ok || !hasAuthorizationHeader(hdr) {
		reason := "caller_denied"
		callerName := peerCallerSAN(peer)
		if ok {
			reason = "missing_token"
			callerName = caller
		}
		rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "forbidden"}
		dur := finishSpan(span, start, "MCP", "resources/read", "deny", "denied")
		r.emitAccess(spanCtx, "request denied", accessRecord{
			traceID: traceID, spanID: spanID, caller: callerName,
			protocol: "MCP", operation: "resources/read", permission: spec.Permission, policyVersion: polVer,
			decision: "deny", outcome: "denied", reason: reason,
			httpStatus: http.StatusOK, mcpError: int(rpcErr.Code), durationMS: dur,
		}, true, true)
		return nil, rpcErr
	}
	user, err := r.guard.VerifyToken(hdr, spec.Permission)
	if err != nil {
		rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "forbidden"}
		dur := finishSpan(span, start, "MCP", "resources/read", "deny", "denied")
		r.emitAccess(spanCtx, "request denied", accessRecord{
			traceID: traceID, spanID: spanID, caller: caller,
			protocol: "MCP", operation: "resources/read", permission: spec.Permission, policyVersion: polVer,
			decision: "deny", outcome: "denied", reason: "invalid_scope",
			httpStatus: http.StatusOK, mcpError: int(rpcErr.Code), durationMS: dur,
		}, true, true)
		return nil, rpcErr
	}
	if entry.handler == nil || (verifyLive != nil && !verifyLive(spanCtx)) {
		rpcErr := &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "unregistered resource callback"}
		dur := finishSpan(span, start, "MCP", "resources/read", "deny", "denied")
		r.emitAccess(spanCtx, "request denied", accessRecord{
			traceID: traceID, spanID: spanID, caller: caller,
			protocol: "MCP", operation: "resources/read", permission: spec.Permission, policyVersion: polVer,
			tenantID: user.Tenant, userID: user.ID, username: user.Username,
			decision: "deny", outcome: "denied", reason: "unregistered_handler",
			httpStatus: http.StatusOK, mcpError: int(rpcErr.Code), durationMS: dur,
		}, true, true)
		return nil, rpcErr
	}

	callCtx := context.WithValue(spanCtx, userCtxKey{}, user)
	callCtx = context.WithValue(callCtx, traceIDCtxKey{}, traceID)
	callCtx = context.WithValue(callCtx, spanIDCtxKey{}, spanID)
	if rawTok := bearerToken(hdr); rawTok != "" {
		callCtx = context.WithValue(callCtx, tokenCtxKey{}, rawTok)
	}

	out, err := entry.handler(callCtx, req)
	if err == nil {
		if out == nil {
			err = fmt.Errorf("reading resource %s: read handler returned nil information", spec.URI)
		} else {
			asksInput := out.InputRequests != nil || out.RequestState != ""
			hasContent := len(out.Contents) > 0
			if asksInput && hasContent {
				out = nil
				err = &jsonrpc.Error{
					Code:    jsonrpc.CodeInternalError,
					Message: "server bug: result has both content and inputRequests or requestState",
				}
			} else {
				cp := *out
				if hook := r.cacheableHook(); hook != nil {
					hook(callCtx, req, &cp.Cacheable)
				}
				if cp.CacheScope == "" {
					cp.CacheScope = "public"
				}
				if asksInput {
					out = &cp
				} else if cp.Contents == nil {
					out = nil
					err = fmt.Errorf("reading resource %s: read handler returned nil information", spec.URI)
				} else {
					var defaultMIME string
					if entry.resPtr != nil {
						defaultMIME = entry.resPtr.MIMEType
					}
					contents := make([]*mcp.ResourceContents, len(cp.Contents))
					for i, c := range cp.Contents {
						if c == nil {
							continue
						}
						cc := *c
						if cc.URI == "" {
							cc.URI = spec.URI
						}
						if cc.MIMEType == "" {
							cc.MIMEType = defaultMIME
						}
						contents[i] = &cc
					}
					cp.Contents = contents
					out = &cp
				}
			}
		}
	} else {
		out = nil
	}

	outcome, reason := mcpHandlerOutcome(err)
	dur := finishSpan(span, start, "MCP", "resources/read", "allow", outcome)
	r.emitAccess(callCtx, "request completed", accessRecord{
		traceID: traceID, spanID: spanID, caller: caller,
		protocol: "MCP", operation: "resources/read", permission: spec.Permission, policyVersion: polVer,
		tenantID: user.Tenant, userID: user.ID, username: user.Username,
		decision: "allow", outcome: outcome, reason: reason,
		httpStatus: http.StatusOK, mcpError: mcpErrorCode(err), durationMS: dur,
	}, err != nil, true)
	return out, err
}

func validMCPResourceParam(resourceParam string, schema any) bool {
	if resourceParam == "" {
		return true
	}
	if strings.TrimSpace(resourceParam) != resourceParam || strings.ContainsAny(resourceParam, " /{}\t\n\r*") {
		return false
	}
	if m, ok := schema.(map[string]any); ok {
		if closed, isBool := m["additionalProperties"].(bool); isBool && !closed {
			if props, hasProps := m["properties"].(map[string]any); hasProps {
				_, exists := props[resourceParam]
				return exists
			}
			return false
		}
	}
	return true
}

// AddTool registers tool on srv, populates _meta["<prefix>/permission"] and
// _meta["<prefix>/retry"], and wraps handler with mTLS caller checks, optional
// resourceParam extraction, internal JWT permissions verification, OTel child
// spans, and structured access logs.
//
// Inside handler, read the verified caller via UserFromContext(ctx) and the
// optional resource parameter via ResourceIDFromContext(ctx).
func (r *MCPRegistry) AddTool(
	srv *mcp.Server,
	tool *mcp.Tool,
	permission string,
	resourceParam string,
	handler func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error),
) {
	r.AddToolWithOptions(srv, tool, permission, resourceParam, ToolOptions{}, handler)
}

// ToolOptions binds publication and supported caller modes at registration.
// No groups means private. The default mode is user.
type ToolOptions struct {
	Groups    []string
	AuthModes []string
}

// AddToolWithOptions registers and authorizes a tool using the same metadata
// published by tools/list. Use IdentityFromContext in dual-mode handlers.
func (r *MCPRegistry) AddToolWithOptions(
	srv *mcp.Server, tool *mcp.Tool, permission, resourceParam string, opts ToolOptions,
	handler func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error),
) {
	r.bindServer(srv)
	if tool == nil || handler == nil {
		panic("gwauth: AddTool requires non-nil tool and handler")
	}
	if !validPolicyName(tool.Name) {
		panic(fmt.Sprintf("gwauth: invalid MCP tool name %q", tool.Name))
	}
	if !validBusinessPermission(permission) {
		panic(fmt.Sprintf("gwauth: invalid or reserved permission %q for MCP tool %s", permission, tool.Name))
	}
	if !validMCPResourceParam(resourceParam, tool.InputSchema) {
		panic(fmt.Sprintf("gwauth: invalid resourceParam %q for MCP tool %s", resourceParam, tool.Name))
	}

	t := *tool
	meta := mcp.Meta{}
	for k, v := range tool.Meta {
		meta[k] = v
	}
	meta[r.guard.PermissionMetaKey()] = permission
	meta[r.guard.RetryMetaKey()] = map[string]any{"allowed": false, "maxRetries": 0}
	modes := checkedModes(opts.AuthModes)
	groups := append([]string{}, opts.Groups...)
	slices.Sort(groups)
	for i, group := range groups {
		if !validPolicyName(group) || strings.ContainsAny(group, "/?#%\\") || group == "." || group == ".." || (i > 0 && groups[i-1] == group) {
			panic("gwauth: invalid or duplicate MCP group")
		}
	}
	if len(groups) != 0 && !slices.Contains(modes, ModeUser) {
		panic("gwauth: workload-only tools must be private")
	}
	prefix := r.guard.metaPrefix + "/"
	meta[prefix+"toolGroups"] = slices.Clone(groups)
	meta[prefix+"authModes"] = slices.Clone(modes)
	delete(meta, prefix+"resourceParam")
	if resourceParam != "" {
		meta[prefix+"resourceParam"] = resourceParam
	}
	t.Meta = meta

	spec := RegisteredTool{
		ToolGroups: groups, AuthModes: modes,
		Name:          t.Name,
		Permission:    permission,
		ResourceParam: resourceParam,
		Retry:         NoRetry(),
	}

	r.mu.Lock()
	if _, exists := r.toolMap[t.Name]; exists {
		r.mu.Unlock()
		panic(fmt.Sprintf("gwauth: duplicate MCP tool %q", t.Name))
	}
	entry := registeredToolEntry{spec: spec, toolPtr: &t, handler: handler}
	r.toolMap[t.Name] = entry
	r.tools = append(r.tools, spec)
	r.mu.Unlock()

	srv.AddTool(&t, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		peer, _ := ctx.Value(mcpPeerCtxKey{}).(*tls.ConnectionState)
		var hdr http.Header
		if req != nil && req.Extra != nil {
			hdr = req.Extra.Header
		}
		rawRes, err := r.dispatchTool(ctx, time.Now(), peer, hdr, entry, req, nil)
		if err != nil {
			return nil, err
		}
		out, _ := rawRes.(*mcp.CallToolResult)
		return out, nil
	})
}

// AddResource registers an authenticated MCP resource on srv, attaches
// _meta["<prefix>/permission"], and enforces mTLS + internal JWT permissions
// verification with OTel child spans and access logs on resources/read.
//
// Controlled resources/read responses preserve explicit ReadResourceResult.Cacheable
// fields, apply MCPRegistry.SetCacheable when configured, fill the default
// "public" cacheScope when unset, and support multi-round-trip input_required
// continuations (InputRequests / RequestState).
func (r *MCPRegistry) AddResource(
	srv *mcp.Server,
	res *mcp.Resource,
	permission string,
	handler func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error),
) {
	r.bindServer(srv)
	if res == nil || handler == nil {
		panic("gwauth: AddResource requires non-nil resource and handler")
	}
	u, uErr := url.Parse(res.URI)
	if strings.TrimSpace(res.URI) == "" || strings.TrimSpace(res.URI) != res.URI || strings.ContainsAny(res.URI, " \t\r\n*") || uErr != nil || u.Scheme == "" {
		panic(fmt.Sprintf("gwauth: invalid MCP resource URI %q", res.URI))
	}
	if !validBusinessPermission(permission) {
		panic(fmt.Sprintf("gwauth: invalid or reserved permission %q for MCP resource %s", permission, res.URI))
	}

	rc := *res
	meta := mcp.Meta{}
	for k, v := range res.Meta {
		meta[k] = v
	}
	meta[r.guard.PermissionMetaKey()] = permission
	rc.Meta = meta

	spec := RegisteredResource{URI: rc.URI, Permission: permission}

	r.mu.Lock()
	if _, exists := r.resourceMap[rc.URI]; exists {
		r.mu.Unlock()
		panic(fmt.Sprintf("gwauth: duplicate MCP resource %q", rc.URI))
	}
	entry := registeredResourceEntry{spec: spec, resPtr: &rc, handler: handler}
	r.resourceMap[rc.URI] = entry
	r.resources = append(r.resources, spec)
	r.mu.Unlock()

	srv.AddResource(&rc, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		peer, _ := ctx.Value(mcpPeerCtxKey{}).(*tls.ConnectionState)
		var hdr http.Header
		if req != nil && req.Extra != nil {
			hdr = req.Extra.Header
		}
		rawRes, err := r.dispatchResource(ctx, time.Now(), peer, hdr, entry, req, nil)
		if err != nil {
			return nil, err
		}
		out, _ := rawRes.(*mcp.ReadResourceResult)
		return out, nil
	})
}

// HTTPHandler serves srv over Streamable HTTP at path (defaults to "/mcp"),
// idempotently installing Middleware() on srv, requiring a verified mTLS client
// certificate, returning 404 on other paths, synchronizing logged HTTP status
// and JSON-RPC error codes with the wire response (including >4 KiB error
// payloads, single-message notifications, and legacy receiver batches), and
// auditing SDK-level rejections before Middleware.
//
// Any additional raw srv.AddReceivingMiddleware that needs to observe or reject
// incoming tools/call or resources/read calls MUST be attached AFTER calling
// HTTPHandler(srv, path) and BEFORE serving HTTP traffic; identity-dependent
// business checks belong inside the AddTool / AddResource callbacks.
func (r *MCPRegistry) HTTPHandler(srv *mcp.Server, path string) http.Handler {
	r.ensureMiddlewareInstalled(srv)
	if path == "" {
		path = "/mcp"
	}
	stream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		JSONResponse:                 true,
		PropagateRequestCancellation: true,
		Logger:                       slog.New(slog.DiscardHandler),
		OnRequestSummary: func(ctx context.Context, summary mcp.StreamableHTTPRequestSummary) {
			if !summary.IsNotification {
				return
			}
			if tracker, ok := ctx.Value(mcpTrackerCtxKey{}).(*mcpHTTPTracker); ok && tracker != nil {
				tracker.notificationMethod.Store(summary.Method)
				tracker.singleNotification.Store(true)
			}
		},
	})
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		start := time.Now()
		if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 {
			spanCtx, span, traceID, spanID := r.guard.StartServerSpan(req.Context(), nil, "unverified")
			w.Header().Set("X-Trace-Id", traceID)
			w.WriteHeader(http.StatusForbidden)
			dur := finishSpan(span, start, "MCP", "unverified", "deny", "denied")
			span.End()
			r.guard.logAccess(spanCtx, "request denied", accessRecord{
				traceID: traceID, spanID: spanID,
				protocol: "MCP", operation: "unverified", policyVersion: r.guard.policyVersion(),
				decision: "deny", outcome: "denied", reason: "unverified_peer",
				httpStatus: http.StatusForbidden, durationMS: dur,
			})
			return
		}
		if req.URL.Path != path {
			spanCtx, span, traceID, spanID := r.guard.StartServerSpan(req.Context(), verifiedHeaders(req.TLS, req.Header), "unmatched")
			w.Header().Set("X-Trace-Id", traceID)
			http.NotFound(w, req)
			dur := finishSpan(span, start, "MCP", "unmatched", "deny", "denied")
			span.End()
			r.guard.logAccess(spanCtx, "request denied", accessRecord{
				traceID: traceID, spanID: spanID, caller: peerCallerSAN(req.TLS),
				protocol: "MCP", operation: "unmatched", policyVersion: r.guard.policyVersion(),
				decision: "deny", outcome: "denied", reason: "route_not_found",
				httpStatus: http.StatusNotFound, durationMS: dur,
			})
			return
		}

		tracker := &mcpHTTPTracker{}
		cap := &mcpStatusCapture{ResponseWriter: w, status: http.StatusOK}
		ctx := context.WithValue(req.Context(), mcpPeerCtxKey{}, req.TLS)
		ctx = context.WithValue(ctx, mcpTrackerCtxKey{}, tracker)
		stream.ServeHTTP(cap, req.WithContext(ctx))

		vHeaders := verifiedHeaders(req.TLS, req.Header)
		if tracker.singleNotification.Load() && cap.status == http.StatusAccepted {
			rawMethod, _ := tracker.notificationMethod.Load().(string)
			if rawMethod == "notifications/initialized" {
				spanCtx, span, traceID, spanID := r.guard.StartServerSpan(req.Context(), vHeaders, rawMethod)
				caller, polVer, mode, ok := r.guard.catalogCaller(req.TLS, req.Header)
				if !ok {
					dur := finishSpan(span, start, "MCP", rawMethod, "deny", "denied")
					span.End()
					r.guard.logAccess(spanCtx, "request denied", accessRecord{
						traceID: traceID, spanID: spanID, caller: peerCallerSAN(req.TLS),
						protocol: "MCP", operation: rawMethod, permission: CatalogReadAction, policyVersion: polVer, mode: mode,
						decision: "deny", outcome: "denied", reason: "caller_denied",
						httpStatus: http.StatusAccepted, mcpError: 0, durationMS: dur,
					})
					return
				}
				dur := finishSpan(span, start, "MCP", rawMethod, "allow", "success")
				span.End()
				r.guard.logAccess(spanCtx, "request completed", accessRecord{
					traceID: traceID, spanID: spanID, caller: caller,
					protocol: "MCP", operation: rawMethod, permission: CatalogReadAction, policyVersion: polVer, mode: mode,
					decision: "allow", outcome: "success",
					httpStatus: http.StatusAccepted, mcpError: 0, durationMS: dur,
				})
				return
			}
			spanCtx, span, traceID, spanID := r.guard.StartServerSpan(req.Context(), vHeaders, "unmatched")
			dur := finishSpan(span, start, "MCP", "unmatched", "deny", "denied")
			span.End()
			r.guard.logAccess(spanCtx, "request denied", accessRecord{
				traceID: traceID, spanID: spanID, caller: peerCallerSAN(req.TLS),
				protocol: "MCP", operation: "unmatched", policyVersion: r.guard.policyVersion(),
				decision: "deny", outcome: "denied", reason: "unsupported_method",
				httpStatus: http.StatusAccepted, mcpError: 0, durationMS: dur,
			})
			return
		}

		tracker.mu.Lock()
		tracker.closed = true
		records := slices.Clone(tracker.records)
		tracker.mu.Unlock()

		codes := slices.Clone(cap.scanner.codes)
		usedCode := make([]bool, len(codes))
		matchedRec := make([]bool, len(records))

		// Pass 1: match non-error call records to code == 0 and error call records to exact non-zero code.
		for ri, item := range records {
			if !item.expectsWireResponse {
				matchedRec[ri] = true
				continue
			}
			if !item.hasRPCError {
				for ci, c := range codes {
					if !usedCode[ci] && c == 0 {
						usedCode[ci] = true
						matchedRec[ri] = true
						records[ri].rec.mcpError = 0
						break
					}
				}
				continue
			}
			for ci, c := range codes {
				if !usedCode[ci] && c != 0 && c == item.rec.mcpError {
					usedCode[ci] = true
					matchedRec[ri] = true
					break
				}
			}
		}
		// Pass 2: match any remaining error call record whose wire code differed (e.g. SDK wrapped tool error into -32603).
		for ri, item := range records {
			if matchedRec[ri] || !item.expectsWireResponse || !item.hasRPCError {
				continue
			}
			for ci, c := range codes {
				if !usedCode[ci] && c != 0 {
					usedCode[ci] = true
					matchedRec[ri] = true
					records[ri].rec.mcpError = c
					break
				}
			}
		}

		for _, item := range records {
			item.rec.httpStatus = cap.status
			if cap.writeFailed && item.expectsWireResponse && item.rec.outcome == "success" {
				item.rec.outcome, item.rec.reason = "error", "client_write_error"
				if req.Context().Err() != nil {
					item.rec.reason = "canceled"
				}
			}
			r.guard.logAccess(item.ctx, item.msg, item.rec)
		}

		unmatchedErrors := 0
		for ci, c := range codes {
			if usedCode[ci] || c == 0 {
				continue
			}
			unmatchedErrors++
			reason := reasonForPreMiddlewareError(cap.status, c)
			spanCtx, span, traceID, spanID := r.guard.StartServerSpan(req.Context(), vHeaders, "unmatched")
			dur := finishSpan(span, start, "MCP", "unmatched", "deny", "denied")
			span.End()
			r.guard.logAccess(spanCtx, "request denied", accessRecord{
				traceID: traceID, spanID: spanID, caller: peerCallerSAN(req.TLS),
				protocol: "MCP", operation: "unmatched", policyVersion: r.guard.policyVersion(),
				decision: "deny", outcome: "denied", reason: reason,
				httpStatus: cap.status, mcpError: c, durationMS: dur,
			})
		}

		if len(records) == 0 && unmatchedErrors == 0 {
			reason := reasonForPreMiddlewareError(cap.status, 0)
			spanCtx, span, traceID, spanID := r.guard.StartServerSpan(req.Context(), vHeaders, "unmatched")
			dur := finishSpan(span, start, "MCP", "unmatched", "deny", "denied")
			span.End()
			r.guard.logAccess(spanCtx, "request denied", accessRecord{
				traceID: traceID, spanID: spanID, caller: peerCallerSAN(req.TLS),
				protocol: "MCP", operation: "unmatched", policyVersion: r.guard.policyVersion(),
				decision: "deny", outcome: "denied", reason: reason,
				httpStatus: cap.status, mcpError: 0, durationMS: dur,
			})
		}
	})
}

func extractToolResource(resourceParam string, raw json.RawMessage) (string, bool) {
	var args map[string]json.RawMessage
	if len(raw) > 0 && json.Unmarshal(raw, &args) != nil {
		return "", false
	}
	if resourceParam == "" {
		return "", true
	}
	rawVal, ok := args[resourceParam]
	if !ok {
		return "", false
	}
	var id string
	return id, json.Unmarshal(rawVal, &id) == nil && validResourceID(id)
}
