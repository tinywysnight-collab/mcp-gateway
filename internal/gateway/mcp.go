package gateway

import (
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/catalog"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/resilience"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/internal/telemetry"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var discardLogger = slog.New(slog.DiscardHandler)

var gatewayMCPProtocolVersions = []string{
	"2026-07-28",
	"2025-11-25",
	"2025-06-18",
}

type prefixReadCloser struct {
	io.Reader
	io.Closer
}

func isJSONWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func guardMCPPost(inner http.Handler, origins []string) http.Handler {
	protection := http.NewCrossOriginProtection()
	protection.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if callCtx := currentMCPCall(r.Context()); callCtx != nil && callCtx.access != nil {
			callCtx.access.Operation = "unmatched"
			callCtx.access.Decision = "deny"
			callCtx.access.Outcome = "denied"
			callCtx.access.Reason = "cross_origin"
		} else if a := telemetry.Current(r.Context()); a != nil {
			a.Operation = "unmatched"
			a.Decision = "deny"
			a.Outcome = "denied"
			a.Reason = "cross_origin"
		}
		http.Error(w, "cross-origin request denied", http.StatusForbidden)
	}))
	for _, origin := range origins {
		if err := protection.AddTrustedOrigin(origin); err != nil {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
		}
	}
	return protection.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Body == nil {
			inner.ServeHTTP(w, r)
			return
		}
		maxBody := http.MaxBytesReader(w, r.Body, mcp.DefaultMaxRequestBodyBytes)
		var chunk [256]byte
		for {
			n, err := maxBody.Read(chunk[:])
			if err != nil && !errors.Is(err, io.EOF) {
				_ = maxBody.Close()
				callCtx := currentMCPCall(r.Context())
				var mbe *http.MaxBytesError
				if errors.As(err, &mbe) {
					if callCtx != nil && callCtx.access != nil {
						callCtx.access.Operation = "unmatched"
						callCtx.access.Decision = "deny"
						callCtx.access.Outcome = "denied"
						callCtx.access.Reason = "body_too_large"
					}
					http.Error(w, "request body exceeds limit", http.StatusRequestEntityTooLarge)
					return
				}
				if callCtx != nil && callCtx.access != nil {
					callCtx.access.Operation = "unmatched"
					callCtx.access.Decision = "deny"
					callCtx.access.Outcome = "denied"
					callCtx.access.Reason = "invalid_body"
				}
				http.Error(w, "failed to read request body", http.StatusBadRequest)
				return
			}
			for idx := range n {
				if isJSONWhitespace(chunk[idx]) {
					continue
				}
				if chunk[idx] == '[' {
					_ = maxBody.Close()
					if callCtx := currentMCPCall(r.Context()); callCtx != nil && callCtx.access != nil {
						callCtx.access.Operation = "unmatched"
						callCtx.access.Decision = "deny"
						callCtx.access.Outcome = "denied"
						callCtx.access.Reason = "batch_not_supported"
					}
					http.Error(w, "JSON-RPC batching is not supported", http.StatusBadRequest)
					return
				}
				rem := slices.Clone(chunk[idx:n])
				if errors.Is(err, io.EOF) {
					r.Body = &prefixReadCloser{Reader: bytes.NewReader(rem), Closer: maxBody}
				} else {
					r.Body = &prefixReadCloser{Reader: io.MultiReader(bytes.NewReader(rem), maxBody), Closer: maxBody}
				}
				inner.ServeHTTP(w, r)
				return
			}
			if errors.Is(err, io.EOF) {
				r.Body = &prefixReadCloser{Reader: bytes.NewReader(nil), Closer: maxBody}
				inner.ServeHTTP(w, r)
				return
			}
		}
	}))
}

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

type mcpCallContextKey struct{}

type mcpCallContext struct {
	user   auth.User
	view   routes.View
	access *telemetry.Access
	reqCtx context.Context
}

func currentMCPCall(ctx context.Context) *mcpCallContext {
	v, _ := ctx.Value(mcpCallContextKey{}).(*mcpCallContext)
	return v
}

type mcpCacheKey struct {
	group          string
	anonymous      bool
	routesGen      uint64
	catalogGen     uint64
	pageSize       int
	visibilityHash [32]byte
}

type mcpCacheEntry struct {
	key     mcpCacheKey
	handler http.Handler
}

type mcpHandlerBuild struct {
	done    chan struct{}
	handler http.Handler
}

type mcpHandlerCache struct {
	mu       sync.Mutex
	max      int
	items    map[mcpCacheKey]*list.Element
	order    *list.List
	inflight map[mcpCacheKey]*mcpHandlerBuild
	onBuild  atomic.Pointer[func()]
}

func newMCPHandlerCache(maxEntries int) *mcpHandlerCache {
	if maxEntries <= 0 {
		maxEntries = 256
	}
	return &mcpHandlerCache{
		max:      maxEntries,
		items:    make(map[mcpCacheKey]*list.Element, maxEntries),
		order:    list.New(),
		inflight: make(map[mcpCacheKey]*mcpHandlerBuild),
	}
}

func (c *mcpHandlerCache) getOrBuild(key mcpCacheKey, build func() http.Handler) http.Handler {
	c.mu.Lock()
	if el, ok := c.items[key]; ok {
		c.order.MoveToFront(el)
		h := el.Value.(*mcpCacheEntry).handler
		c.mu.Unlock()
		return h
	}
	if b, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		<-b.done
		if b.handler == nil {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "MCP handler unavailable", http.StatusInternalServerError)
			})
		}
		return b.handler
	}
	b := &mcpHandlerBuild{done: make(chan struct{})}
	c.inflight[key] = b
	c.mu.Unlock()

	var finished bool
	defer func() {
		if !finished {
			c.mu.Lock()
			delete(c.inflight, key)
			close(b.done)
			c.mu.Unlock()
		}
	}()

	if hook := c.onBuild.Load(); hook != nil && *hook != nil {
		(*hook)()
	}
	h := build()

	c.mu.Lock()
	delete(c.inflight, key)
	if el, ok := c.items[key]; ok {
		c.order.MoveToFront(el)
		h = el.Value.(*mcpCacheEntry).handler
	} else {
		el := c.order.PushFront(&mcpCacheEntry{key: key, handler: h})
		c.items[key] = el
		if c.order.Len() > c.max {
			oldest := c.order.Back()
			c.order.Remove(oldest)
			delete(c.items, oldest.Value.(*mcpCacheEntry).key)
		}
	}
	b.handler = h
	finished = true
	close(b.done)
	c.mu.Unlock()
	return h
}

func (g *Gateway) mcpPageSize() int {
	if g.cfg.MCPPageSize <= 0 {
		return config.DefaultMCPPageSize
	}
	if g.cfg.MCPPageSize > config.MaxMCPPageSize {
		return config.MaxMCPPageSize
	}
	return g.cfg.MCPPageSize
}

func (g *Gateway) resolveTool(view routes.View, group, name string, probe *telemetry.Access) (visibleTool, bool) {
	route, ok := view.Tool(group, name, probe)
	if !ok {
		return visibleTool{}, false
	}
	svc := view.Service(route.Service)
	op, ok := g.directory.Lookup(route.Service, svc, "MCP "+name)
	if !ok || op.Tool == nil || op.Permission != route.Permission || op.Tool.Name != name {
		return visibleTool{}, false
	}
	toolCopy := *op.Tool
	if suffix := view.EffectiveDescriptionSuffix(group, route); suffix != "" {
		if desc := strings.TrimSpace(toolCopy.Description); desc == "" {
			toolCopy.Description = suffix
		} else {
			toolCopy.Description = desc + " " + suffix
		}
	}
	return visibleTool{name: name, route: route, svc: svc, tool: &toolCopy}, true
}

func (g *Gateway) mcpHandler(group string, view routes.View) http.Handler {
	anonymous := view.IsAnonymousGroup(group)
	pageSize := g.mcpPageSize()
	key := mcpCacheKey{
		group:          group,
		anonymous:      anonymous,
		routesGen:      view.Generation(),
		catalogGen:     g.directory.Generation(),
		pageSize:       pageSize,
		visibilityHash: view.GrantsFingerprint(),
	}
	if g.mcpCache != nil {
		return g.mcpCache.getOrBuild(key, func() http.Handler {
			return g.buildMCPHandler(group, view, pageSize)
		})
	}
	return g.buildMCPHandler(group, view, pageSize)
}

func (g *Gateway) buildMCPHandler(group string, view routes.View, pageSize int) http.Handler {
	names := view.ListTools(group)
	var probe telemetry.Access
	visibleServices := map[string]routes.Service{}
	tools := make([]visibleTool, 0, len(names))
	for _, name := range names {
		if vt, ok := g.resolveTool(view, group, name, &probe); ok {
			tools = append(tools, vt)
			visibleServices[vt.route.Service] = vt.svc
		}
	}
	sortedSvcs := slices.Sorted(maps.Keys(visibleServices))

	var instructionParts []string
	var resources []visibleResource
	seenURIs := map[string]struct{}{}
	for _, svcName := range sortedSvcs {
		svc := visibleServices[svcName]
		instructions, svcResources, ok := g.directory.ServiceMeta(svcName, svc)
		if !ok {
			continue
		}
		if instructions != "" {
			instructionParts = append(instructionParts, instructions)
		}
		for _, res := range svcResources {
			if res == nil || res.URI == "" {
				continue
			}
			var perm string
			if !svc.Anonymous {
				if res.Meta == nil {
					continue
				}
				perm, _ = res.Meta[catalog.MetaKey].(string)
				if perm == "" || !view.Allows(perm) {
					continue
				}
			}
			if _, dup := seenURIs[res.URI]; dup {
				continue
			}
			seenURIs[res.URI] = struct{}{}
			resCopy := *res
			resources = append(resources, visibleResource{
				svcName:    svcName,
				svc:        svc,
				permission: perm,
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
		PageSize:                  pageSize,
		Logger:                    discardLogger,
		Capabilities:              caps,
		Instructions:              strings.Join(instructionParts, "\n\n"),
		SupportedProtocolVersions: gatewayMCPProtocolVersions,
	})

	for _, vt := range tools {
		name, route, svc := vt.name, vt.route, vt.svc
		server.AddTool(vt.tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			callCtx := currentMCPCall(ctx)
			if callCtx == nil {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "missing request context"}
			}
			selected, ok := callCtx.view.Tool(group, req.Params.Name, callCtx.access)
			if !ok || selected != route {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown tool"}
			}
			args := req.Params.Arguments
			if len(args) == 0 {
				args = json.RawMessage("{}")
			}
			var raw string
			if !svc.Anonymous {
				var err error
				raw, err = g.issue(callCtx.user, callCtx.view, route, callCtx.access, nil, args)
				if errors.Is(err, errResource) {
					callCtx.access.SetToolResult(telemetry.ToolInvalidParams)
					return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid resource identifier"}
				}
				if err != nil {
					callCtx.access.SetToolResult(telemetry.ToolGatewayError)
					return toolFailure(), nil
				}
			}
			result, err := forwardMCP(g, ctx, callCtx.reqCtx, callCtx.access, route.Service, svc, raw, func(callCtx context.Context, session *mcp.ClientSession) (*mcp.CallToolResult, error) {
				return session.CallTool(callCtx, &mcp.CallToolParams{
					Meta:           mcpInputMeta(req.Session),
					Name:           name,
					Arguments:      args,
					RequestState:   req.Params.RequestState,
					InputResponses: req.Params.InputResponses,
				})
			})
			if result != nil && result.NeedsInput() && !supportsMCPInput(req.Session) {
				result = &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: inputVersionMessage}}}
			}
			return finishToolCall(callCtx.access, result, err)
		})
	}

	for _, vr := range resources {
		svcName, svc, perm := vr.svcName, vr.svc, vr.permission
		server.AddResource(vr.resource, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			callCtx := currentMCPCall(ctx)
			if callCtx == nil {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "missing request context"}
			}
			a := callCtx.access
			a.Protocol = "MCP"
			a.Operation = "resources/read"
			a.ToolGroup = group
			a.TargetService = svcName
			a.Target = svc.Address
			a.Permission = perm
			if !svc.Anonymous && !callCtx.view.Allows(perm) {
				a.Decision = "deny"
				a.Outcome = "denied"
				a.Reason = "permission_missing"
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown resource"}
			}
			a.Decision = "allow"
			var raw string
			if !svc.Anonymous {
				var err error
				raw, err = g.issue(callCtx.user, callCtx.view, routes.Route{Service: svcName, Target: svc.Address, Permission: perm}, a, nil, nil)
				if err != nil {
					a.Reason = "token_issue_failed"
					return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "Resource read failed."}
				}
			}
			res, err := forwardMCP(g, ctx, callCtx.reqCtx, a, svcName, svc, raw, func(callCtx context.Context, session *mcp.ClientSession) (*mcp.ReadResourceResult, error) {
				var ttl int
				callCtx = context.WithValue(callCtx, resourceTTLKey{}, &ttl)
				result, err := session.ReadResource(callCtx, &mcp.ReadResourceParams{
					Meta:           mcpInputMeta(req.Session),
					URI:            req.Params.URI,
					RequestState:   req.Params.RequestState,
					InputResponses: req.Params.InputResponses,
				})
				if result != nil && ttl > 0 {
					result.TTLMs = ttl
				}
				return result, err
			})
			if errors.Is(err, context.Canceled) {
				a.Outcome, a.Reason = "error", "canceled"
				return nil, err
			}
			if err != nil {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "Resource read failed."}
			}
			if res.NeedsInput() && !supportsMCPInput(req.Session) {
				a.Reason = "unsupported_input_version"
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: inputVersionMessage}
			}
			return res, nil
		})
	}

	// The SDK skips the callback for hidden names. Keep its unknown-tool
	// response intact, but use the configured route for the internal audit.
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			result, err := next(ctx, method, req)
			if callCtx := currentMCPCall(ctx); callCtx != nil {
				if call, ok := req.(*mcp.CallToolRequest); ok && call.Params != nil && err != nil && callCtx.access.Operation == "unmatched" {
					if _, allowed := callCtx.view.Tool(group, call.Params.Name, callCtx.access); allowed {
						// The role and group permit this name but discovery excluded it.
						callCtx.access.Decision, callCtx.access.Outcome, callCtx.access.Reason = "deny", "denied", "catalog_conflict"
					}
				}
			}
			return result, err
		}
	})
	var origins []string
	if g.oauth != nil {
		origins = g.cfg.Entra.OAuth.AllowedBrowserOrigins
	}
	return guardMCPPost(telemetry.MCPHandlerWithOrigins(server, origins), origins)
}

// Serve the filtered MCP handler for this request, reusing cached handlers
// across requests that share the same routes, catalog, group, and visibility.
func (g *Gateway) mcp(w http.ResponseWriter, r *http.Request, a *telemetry.Access, user auth.User, view routes.View) {
	a.Decision = "allow"
	h := g.mcpHandler(a.ToolGroup, view)
	ctx := context.WithValue(r.Context(), mcpCallContextKey{}, &mcpCallContext{
		user:   user,
		view:   view,
		access: a,
		reqCtx: r.Context(),
	})
	h.ServeHTTP(w, r.WithContext(ctx))
}

const inputVersionMessage = "This operation needs a client that supports MCP 2026-07-28 input requests."

// The SDK emulates input requests for older clients by invoking the handler
// again. A gateway must never replay a sent operation on the caller's behalf.
func supportsMCPInput(session *mcp.ServerSession) bool {
	params := session.InitializeParams()
	return params != nil && params.ProtocolVersion >= "2026-07-28"
}

// Advertise only the input capabilities of this caller. The shared upstream
// client owns its own identity, protocol version and other request metadata.
func mcpInputMeta(session *mcp.ServerSession) mcp.Meta {
	if !supportsMCPInput(session) {
		return nil
	}
	input := make(map[string]any)
	if caps := session.InitializeParams().Capabilities; caps != nil {
		if caps.Elicitation != nil {
			input["elicitation"] = caps.Elicitation
		}
		if caps.Sampling != nil {
			input["sampling"] = caps.Sampling
		}
		if caps.RootsV2 != nil {
			input["roots"] = caps.RootsV2
		}
	}
	return mcp.Meta{mcp.MetaKeyClientCapabilities: input}
}

func toolFailure() *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "Tool execution failed."}}}
}

var (
	errCircuitOpen      = errors.New("upstream circuit open")
	errTargetOverloaded = errors.New("target concurrency limit reached")
	errToolParams       = errors.New("upstream rejected tool parameters")
)

const toolErrorKey = "com.example.gateway/errorCode"

func finishToolCall(a *telemetry.Access, result *mcp.CallToolResult, err error) (*mcp.CallToolResult, error) {
	if err == nil && result != nil {
		// Never trust a service to assert the Gateway refused to send a call.
		if _, conflict := result.Meta[toolErrorKey]; conflict {
			copyResult := *result
			copyResult.Meta = maps.Clone(result.Meta)
			delete(copyResult.Meta, toolErrorKey)
			result = &copyResult
		}
		if result.IsError {
			a.SetToolResult(telemetry.ToolError)
		} else {
			a.SetToolResult(telemetry.ToolSuccess)
		}
		return result, nil
	}
	const unknown = "The outcome is unknown. Check the operation status first. Do not retry automatically."
	var code, message string
	switch {
	case errors.Is(err, context.Canceled):
		a.SetToolResult(telemetry.ToolCanceled)
		return nil, context.Canceled
	case errors.Is(err, errToolParams):
		a.SetToolResult(telemetry.ToolInvalidParams)
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "Check the tool arguments against its input schema."}}}, nil
	case errors.Is(err, errTargetOverloaded):
		a.SetToolResult(telemetry.ToolOverloaded)
		code, message = "OVERLOADED", "The service is busy. The tool call was not sent. Do not retry automatically."
	case errors.Is(err, errCircuitOpen):
		a.SetToolResult(telemetry.ToolCircuitOpen)
		code, message = "CIRCUIT_OPEN", "The service is temporarily unavailable. The tool call was not sent. Do not retry automatically."
	case errors.Is(err, context.DeadlineExceeded):
		a.SetToolResult(telemetry.ToolTimeout)
		code, message = "UPSTREAM_TIMEOUT", unknown
	default:
		a.SetToolResult(telemetry.ToolUpstreamFailure)
		code, message = "UPSTREAM_FAILURE", unknown
	}
	return &mcp.CallToolResult{IsError: true, Meta: mcp.Meta{toolErrorKey: code}, Content: []mcp.Content{&mcp.TextContent{Text: message}}}, nil
}

type mcpEndpoint struct {
	service string
	address string
	path    string
}

type mcpDial struct {
	abandoned bool // protected by mcpMu
	done      chan struct{}
	session   *mcp.ClientSession
	stateless bool
	err       error
}

type mcpCallAuthKey struct{}

// mcpCallAuth scopes one internal operation token, trace context, observed
// upstream HTTP status, and single-send guard to a single outbound tools/call
// or resources/read request.
type mcpCallAuth struct {
	token          string
	trace          context.Context
	sent           atomic.Bool
	httpStatus     atomic.Int32
	connection     upstreamConnection
	transportError atomic.Value // safe code, never the SDK error text
}

type mcpHandshakeStatusError struct {
	status int
	err    error
}

func (e *mcpHandshakeStatusError) Error() string { return e.err.Error() }
func (e *mcpHandshakeStatusError) Unwrap() error { return e.err }

func (g *Gateway) isActiveMCPEndpoint(ep mcpEndpoint) bool {
	if g.routes == nil {
		return true
	}
	return g.routes.HasMCPEndpoint(ep.service, ep.address, ep.path)
}

func (g *Gateway) pruneMCPSessions(active map[string]routes.Service) {
	var stale []*mcp.ClientSession
	g.mcpMu.Lock()
	for ep, s := range g.mcpSessions {
		svc, ok := active[ep.service]
		if !ok || svc.Address != ep.address || svc.MCP == "" || svc.MCP != ep.path {
			stale = append(stale, s)
			delete(g.mcpSessions, ep)
		}
	}
	g.mcpMu.Unlock()
	for _, s := range stale {
		_ = s.Close()
	}
}

func (g *Gateway) closeMCPSessions() {
	if g.mcpCancel != nil {
		g.mcpCancel()
	}
	g.mcpMu.Lock()
	g.mcpClosed = true
	sessions := make([]*mcp.ClientSession, 0, len(g.mcpSessions))
	for ep, s := range g.mcpSessions {
		sessions = append(sessions, s)
		delete(g.mcpSessions, ep)
	}
	g.mcpMu.Unlock()
	for _, s := range sessions {
		_ = s.Close()
	}
}

func (g *Gateway) evictMCPSession(ep mcpEndpoint, target *mcp.ClientSession) {
	var evicted *mcp.ClientSession
	g.mcpMu.Lock()
	if g.mcpSessions != nil && g.mcpSessions[ep] == target {
		evicted = target
		delete(g.mcpSessions, ep)
	}
	g.mcpMu.Unlock()
	if evicted != nil {
		_ = evicted.Close()
	}
}

func (g *Gateway) storeOrCloseStateless(ep mcpEndpoint, s *mcp.ClientSession) (*mcp.ClientSession, bool, error) {
	if !g.isActiveMCPEndpoint(ep) {
		return s, false, nil
	}
	g.mcpMu.Lock()
	if g.mcpClosed {
		g.mcpMu.Unlock()
		_ = s.Close()
		return nil, false, errors.New("gateway closed")
	}
	if !g.isActiveMCPEndpoint(ep) {
		g.mcpMu.Unlock()
		return s, false, nil
	}
	if existing := g.mcpSessions[ep]; existing != nil {
		g.mcpMu.Unlock()
		_ = s.Close()
		return existing, true, nil
	}
	g.mcpSessions[ep] = s
	g.mcpMu.Unlock()
	return s, true, nil
}

type resourceTTLKey struct{}

// The SDK caches resources by URI before the transport can attach the caller's
// credentials. Keep the TTL for the requesting client only. The shared session
// must see zero when ReadResource decides whether to store the result.
func bypassResourceCache(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		result, err := next(ctx, method, req)
		if read, ok := result.(*mcp.ReadResourceResult); ok && read != nil && read.TTLMs > 0 {
			if ttl, _ := ctx.Value(resourceTTLKey{}).(*int); ttl != nil {
				*ttl = read.TTLMs
			}
			read.TTLMs = 0
		}
		return result, err
	}
}

func (g *Gateway) dialMCPSession(ctx context.Context, ep mcpEndpoint, svc routes.Service) (*mcp.ClientSession, error) {
	base := g.client(ep.service, svc)
	// Keep Timeout at 0 on the HTTP client so the 15-second per-call context
	// deadline controls MCP forwarding instead of the 5-second discovery cutoff.
	ct := &callTransport{next: base.Transport}
	httpClient := &http.Client{
		Transport:     ct,
		CheckRedirect: base.CheckRedirect,
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "gateway", Version: "1"}, &mcp.ClientOptions{
		Logger:       discardLogger,
		Capabilities: &mcp.ClientCapabilities{},
		// Only the caller can answer input requests. Each continuation must
		// return through the gateway's normal authorization and send guard.
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	c.AddSendingMiddleware(bypassResourceCache)
	s, err := c.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             "https://" + ep.address + ep.path,
		HTTPClient:           httpClient,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		if code := int(ct.lastStatus.Load()); code != 0 {
			return nil, &mcpHandshakeStatusError{status: code, err: err}
		}
		return nil, err
	}
	return s, nil
}

func (g *Gateway) acquireMCPSession(ctx context.Context, service string, svc routes.Service) (*mcp.ClientSession, bool, error) {
	ep := mcpEndpoint{service: service, address: svc.Address, path: svc.MCP}
	g.mcpMu.Lock()
	if g.mcpClosed {
		g.mcpMu.Unlock()
		return nil, false, errors.New("gateway closed")
	}
	if s := g.mcpSessions[ep]; s != nil {
		g.mcpMu.Unlock()
		return s, true, nil
	}
	dial := g.mcpInflight[ep]
	owner := dial == nil
	if owner {
		dial = &mcpDial{done: make(chan struct{})}
		g.mcpInflight[ep] = dial
		go g.runMCPDial(ep, svc, dial)
	}
	g.mcpMu.Unlock()

	select {
	case <-ctx.Done():
		if owner {
			// Hand off cleanup of a private session to the dialer, or take
			// ownership if it already completed. Other waiters own no session.
			g.mcpMu.Lock()
			dial.abandoned = true
			orphan := dial.session
			shared := dial.stateless
			g.mcpMu.Unlock()
			if orphan != nil && !shared {
				_ = orphan.Close()
			}
		}
		return nil, false, ctx.Err()
	case <-dial.done:
		if owner || dial.err != nil || dial.stateless {
			return dial.session, dial.stateless, dial.err
		}
	}
	// A stateful session belongs exclusively to the initiating call.
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	s, err := g.dialMCPSession(ctx, ep, svc)
	if err != nil {
		return nil, false, err
	}
	if s.ID() == "" {
		return g.storeOrCloseStateless(ep, s)
	}
	return s, false, nil
}

// A single bounded Gateway-owned handshake has no caller values. Each
// participant, including its initiator, can stop waiting independently.
func (g *Gateway) runMCPDial(ep mcpEndpoint, svc routes.Service, dial *mcpDial) {
	base := g.mcpCtx
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithTimeout(base, g.cfg.EffectiveMCPTimeout(ep.service))
	s, err := g.dialMCPSession(ctx, ep, svc)
	if err != nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	cancel()

	g.mcpMu.Lock()
	delete(g.mcpInflight, ep)
	if err == nil && g.mcpClosed {
		err = errors.New("gateway closed")
	}
	dial.err = err
	if err == nil {
		if s.ID() == "" && g.isActiveMCPEndpoint(ep) {
			dial.stateless = true
			if existing := g.mcpSessions[ep]; existing != nil {
				dial.session = existing
			} else {
				g.mcpSessions[ep], dial.session = s, s
				s = nil
			}
		} else if !dial.abandoned {
			dial.session = s
			s = nil
		}
	}
	close(dial.done)
	g.mcpMu.Unlock()
	if s != nil {
		_ = s.Close()
	}
}

func classifyMCPOutcome(status int, err error) resilience.Outcome {
	if errors.Is(err, context.Canceled) {
		return resilience.OutcomeIgnore
	}
	switch status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return resilience.OutcomeFailure
	}
	var rpc *jsonrpc.Error
	if err == nil || errors.As(err, &rpc) || errors.Is(err, errToolParams) || status >= 300 && !errors.Is(err, context.DeadlineExceeded) {
		return resilience.OutcomeSuccess
	}
	// Successful headers can still precede a broken or stalled event stream.
	return resilience.OutcomeFailure
}

// Preserve a completed reply even if the caller leaves during cleanup.
// Transport errors caused by aborting pending work can hide the context error.
func mcpForwardError(ctx context.Context, err error, operation bool) error {
	if err == nil {
		return nil
	}
	var rpc *jsonrpc.Error
	if errors.As(err, &rpc) {
		if operation && rpc.Code == jsonrpc.CodeInvalidParams {
			return errToolParams
		}
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("upstream aborted")
	}
	return err
}

func forwardMCP[T any](g *Gateway, ctx, traceCtx context.Context, access *telemetry.Access, service string, svc routes.Service, token string, fn func(context.Context, *mcp.ClientSession) (T, error)) (res T, err error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	releaseTarget, ok := g.targetSemaphore(service).TryAcquire()
	if !ok {
		g.Monitor.IncRequestShed("target", service)
		if access != nil {
			access.Outcome, access.Reason = "error", "overloaded"
		}
		return zero, errTargetOverloaded
	}
	defer releaseTarget()
	done, _, ok := g.targetBreaker(service).Allow()
	if !ok {
		g.Monitor.IncCircuitRejection(service, "MCP")
		if access != nil {
			access.Outcome, access.Reason = "error", "circuit_open"
		}
		return zero, errCircuitOpen
	}
	opAuth := &mcpCallAuth{token: token, trace: traceCtx}
	callCtx, cancel := context.WithTimeout(context.WithValue(ctx, mcpCallAuthKey{}, opAuth), g.cfg.EffectiveMCPTimeout(service))
	defer cancel()
	defer func() {
		status := int(opAuth.httpStatus.Load())
		done(classifyMCPOutcome(status, err))
		if err == nil || access == nil || errors.Is(err, context.Canceled) {
			return
		}
		access.UpstreamStatus = status
		access.UpstreamConnection = opAuth.connection.observed()
		cause, _ := opAuth.transportError.Load().(string)
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			access.SetUpstreamError("timeout")
		case cause != "":
			access.SetUpstreamError(cause)
		case status >= 400:
			access.Reason = "upstream_http_error"
		case !opAuth.sent.Load():
			access.Reason, access.UpstreamError = "upstream_handshake_failed", telemetry.TransportError(err)
		default:
			access.Reason = "upstream_failure"
		}
	}()

	for attempt := 0; ; attempt++ {
		session, shared, dialErr := g.acquireMCPSession(callCtx, service, svc)
		if dialErr != nil {
			var hsErr *mcpHandshakeStatusError
			if errors.As(dialErr, &hsErr) && opAuth.httpStatus.Load() == 0 {
				opAuth.httpStatus.Store(int32(hsErr.status))
			}
			return zero, mcpForwardError(callCtx, dialErr, false)
		}
		if !shared {
			defer session.Close()
		}
		if err := callCtx.Err(); err != nil {
			return zero, err
		}
		res, err = fn(callCtx, session)
		err = mcpForwardError(callCtx, err, opAuth.sent.Load())
		if err == nil || !shared || attempt != 0 || opAuth.sent.Load() || callCtx.Err() != nil {
			return res, err
		}
		// Only reconnect a failed stateless session before sending any operation.
		g.evictMCPSession(mcpEndpoint{service: service, address: svc.Address, path: svc.MCP}, session)
	}
}

// callTransport enforces per-call credentials on a shared stateless MCP client
// transport. Handshake and notification messages carry no user bearer token; at
// most one tools/call or resources/read can leave for a given mcpCallAuth.
type callTransport struct {
	next       http.RoundTripper
	lastStatus atomic.Int32
}

func (c *callTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	req.Header.Del("Authorization")
	var activeCall *mcpCallAuth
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
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		if rpc.Method == "tools/call" || rpc.Method == "resources/read" {
			call, _ := req.Context().Value(mcpCallAuthKey{}).(*mcpCallAuth)
			if call == nil || !call.sent.CompareAndSwap(false, true) {
				return nil, errors.New("operation already sent")
			}
			activeCall = call
			req = req.WithContext(call.connection.trace(req.Context()))
			if call.token != "" {
				req.Header.Set("Authorization", "Bearer "+call.token)
			}
			if call.trace != nil {
				telemetry.Inject(call.trace, req.Header)
			}
		}
	}
	res, err := c.next.RoundTrip(req)
	if activeCall != nil && err != nil {
		activeCall.transportError.Store(telemetry.TransportError(err))
	}
	if res != nil {
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			c.lastStatus.Store(0)
		} else {
			c.lastStatus.Store(int32(res.StatusCode))
		}
		if activeCall != nil {
			activeCall.httpStatus.Store(int32(res.StatusCode))
			if res.Body != nil && res.StatusCode >= 200 && res.StatusCode < 300 {
				res.Body = &mcpResponseBody{ReadCloser: res.Body, call: activeCall}
			}
		}
	}
	return res, err
}

// The SDK converts body read errors to text. Keep the original classification
// on this operation only, even when many callers share the session.
type mcpResponseBody struct {
	io.ReadCloser
	call *mcpCallAuth
}

func (b *mcpResponseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		b.call.transportError.Store(telemetry.TransportError(err))
	}
	return n, err
}
