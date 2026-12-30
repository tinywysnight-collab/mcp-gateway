// Package gateway serves the external REST and MCP interfaces.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/catalog"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/host"
	"example.com/mcp-gateway/internal/mtls"
	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/resilience"
	"example.com/mcp-gateway/internal/restresponse"
	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/internal/telemetry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Gateway struct {
	*host.Host
	cfg            config.Gateway
	directory      catalog.Catalog
	routes         *routes.Gateway
	local          *auth.Local
	entra          *auth.Entra
	oauth          *auth.OAuthBroker
	internal       *auth.Signer
	loginSem       chan struct{}
	globalSem      *resilience.Semaphore
	readyMu        sync.Mutex
	draining       bool
	ready          atomic.Bool
	mu             sync.Mutex
	clients        map[string]*http.Client
	forwardClients map[string]*http.Client
	targetSems     map[string]*resilience.Semaphore
	breakers       map[string]*resilience.Breaker
	budgets        map[string]*resilience.RetryBudget
	mcpMu          sync.Mutex
	mcpCtx         context.Context
	mcpCancel      context.CancelFunc
	mcpClosed      bool
	mcpSessions    map[mcpEndpoint]*mcp.ClientSession
	mcpInflight    map[mcpEndpoint]*mcpDial
	mcpCache       *mcpHandlerCache
}

func Run(ctx context.Context, args []string) error {
	cfg, err := config.GatewayArgs(args)
	if err != nil {
		return host.Fail(config.Component(err), err)
	}
	ctx, stop := context.WithCancel(ctx)
	g, err := New(ctx, cfg, nil, nil)
	if err != nil {
		stop()
		return err
	}
	defer g.Close()
	defer stop()

	mainLn, err := net.Listen("tcp", g.Settings.Listen)
	if err != nil {
		return err
	}
	defer mainLn.Close()
	metricsLn, err := net.Listen("tcp", g.Settings.Metrics)
	if err != nil {
		return err
	}
	defer metricsLn.Close()

	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		g.Watch(ctx)
	}()
	err = g.Host.Serve(ctx, g.Handler(), mainLn, metricsLn)
	stop()
	watchWG.Wait()
	return err
}

// identityTransport is nil in production. Local tests use it to route only
// discovery and public key requests to the test issuer.
func New(ctx context.Context, c config.Gateway, out io.Writer, identityTransport http.RoundTripper) (*Gateway, error) {
	tenant := ""
	switch c.Mode {
	case "entra":
		if c.Entra == nil || c.Entra.Tenant == "" {
			return nil, host.Fail("entra", errors.New("missing tenant"))
		}
		tenant = c.Entra.Tenant
	case "local":
		if c.Local == nil {
			return nil, host.Fail("local", errors.New("missing local settings"))
		}
	default:
		return nil, host.Fail("auth-mode", errors.New("select one authentication mode"))
	}
	h, err := host.New(ctx, "gateway", c.Server, tenant, out)
	if err != nil {
		return nil, err
	}
	h.EntryTLS = true
	h.Monitor.SetTrustedProxyHops(c.TrustedProxyHops)
	h.WriteTimeout = max(45*time.Second, c.MaxEffectiveForwardTimeout()+10*time.Second)
	h.DrainDelay = c.EffectiveDrainDelay()
	h.ShutdownTimeout = c.EffectiveShutdownTimeout()

	mcpCtx, mcpCancel := context.WithCancel(context.Background())
	g := &Gateway{
		Host:           h,
		cfg:            c,
		globalSem:      resilience.NewSemaphore(c.EffectiveMaxInflightRequests()),
		clients:        make(map[string]*http.Client),
		forwardClients: make(map[string]*http.Client),
		targetSems:     make(map[string]*resilience.Semaphore),
		breakers:       make(map[string]*resilience.Breaker),
		budgets:        make(map[string]*resilience.RetryBudget),
		mcpCtx:         mcpCtx,
		mcpCancel:      mcpCancel,
		mcpSessions:    make(map[mcpEndpoint]*mcp.ClientSession),
		mcpInflight:    make(map[mcpEndpoint]*mcpDial),
		mcpCache:       newMCPHandlerCache(256),
	}
	h.OnDrain = g.markDraining
	g.directory.SetMetrics(h.Monitor)
	if c.CatalogMaxStale > 0 {
		g.directory.SetMaxStale(c.CatalogMaxStale)
	}
	if c.Mode == "local" {
		limit := c.Local.MaxConcurrentLogins
		if limit <= 0 {
			limit = config.DefaultMaxConcurrentLogins()
		}
		g.loginSem = make(chan struct{}, limit)
	}
	for name := range c.Targets {
		g.Monitor.InitToolTarget(name)
		g.initTargetResilience(name)
	}
	if err = g.load(ctx, identityTransport); err != nil {
		mcpCancel()
		h.Close()
		return nil, err
	}
	g.Monitor.RegisterConfig("policy", &g.Rules.State)
	g.Monitor.RegisterConfig("routes", &g.routes.State)
	g.Monitor.RegisterConfig("tls", &g.TLS.State)
	if g.local != nil {
		g.Monitor.RegisterConfig("users", &g.local.Accounts.State)
		g.Monitor.RegisterConfig("jwtkeys", &g.local.Keys.State)
	}
	if g.entra != nil {
		g.Monitor.RegisterConfig("entra_keys", &g.entra.State)
	}
	if g.oauth != nil {
		g.Monitor.RegisterConfig("entra_oauth", &g.oauth.State)
	}
	return g, nil
}

func (g *Gateway) initTargetResilience(name string) {
	eff := g.cfg.EffectiveTargetResilience(name)
	g.targetSems[name] = resilience.NewSemaphore(eff.MaxConcurrentRequests)
	g.Monitor.SetCircuitState(name, int(resilience.StateClosed))
	targetName := name
	g.breakers[name] = resilience.NewBreaker(resilience.BreakerConfig{
		ConsecutiveFailures: eff.Circuit.ConsecutiveFailures,
		FailureRatio:        eff.Circuit.FailureRatio,
		MinRequests:         eff.Circuit.MinRequests,
		Window:              eff.Circuit.Window,
		OpenDuration:        eff.Circuit.OpenDuration,
		HalfOpenProbes:      eff.Circuit.HalfOpenProbes,
		OnStateChange: func(from, to resilience.State) {
			g.Monitor.SetCircuitState(targetName, int(to))
			event := "circuit_closed"
			switch to {
			case resilience.StateOpen:
				event = "circuit_opened"
			case resilience.StateHalfOpen:
				event = "circuit_half_open"
			}
			g.Monitor.Events().Warn("upstream circuit state changed",
				"event", event, "component", "resilience", "target", targetName,
				"from_state", from.String(), "to_state", to.String())
		},
	})
	g.budgets[name] = resilience.NewRetryBudget(resilience.RetryBudgetConfig{
		Ratio:      eff.RetryBudget.Ratio,
		MinRetries: eff.RetryBudget.MinRetries,
		Window:     eff.RetryBudget.Window,
	})
}

func (g *Gateway) targetSemaphore(name string) *resilience.Semaphore {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s := g.targetSems[name]; s != nil {
		return s
	}
	g.initTargetResilience(name)
	return g.targetSems[name]
}

func (g *Gateway) targetBreaker(name string) *resilience.Breaker {
	g.mu.Lock()
	defer g.mu.Unlock()
	if b := g.breakers[name]; b != nil {
		return b
	}
	g.initTargetResilience(name)
	return g.breakers[name]
}

func (g *Gateway) targetBudget(name string) *resilience.RetryBudget {
	g.mu.Lock()
	defer g.mu.Unlock()
	if b := g.budgets[name]; b != nil {
		return b
	}
	g.initTargetResilience(name)
	return g.budgets[name]
}

func (g *Gateway) load(ctx context.Context, identityTransport http.RoundTripper) error {
	targets := map[string]routes.Target{}
	for id, t := range g.cfg.Targets {
		targets[id] = routes.Target{Audience: t.Audience, Anonymous: t.Anonymous}
	}
	var err error
	if g.cfg.Routes != "" {
		g.routes, err = routes.NewWithTargets(g.cfg.Routes, g.Rules, targets)
	} else {
		g.routes, err = routes.NewDerived(g.Rules, targets, g.cfg.DiscoveryServices(), g.cfg.ToolGroupSettings)
		g.directory.BindPublisher(g.routes)
	}
	if err != nil {
		return host.Fail("routes", err)
	}
	g.internal, err = auth.NewSigner(g.cfg.Internal)
	if err != nil {
		return host.Fail("internal_signer", err)
	}
	if g.internal.Matches(g.TLS.PublicKey()) {
		return host.Fail("internal_signer", errors.New("shared TLS signing key"))
	}
	if g.cfg.Mode == "local" {
		g.local, err = auth.NewLocal(ctx, *g.cfg.Local)
		if err != nil {
			return host.Fail("local_accounts_or_keys", err)
		}
		if g.local.Signer.Matches(g.TLS.PublicKey()) || g.local.Signer.SameKey(g.internal) {
			return host.Fail("local_signer", errors.New("shared signing key"))
		}
	} else {
		g.entra, err = auth.NewEntra(ctx, *g.cfg.Entra, identityTransport)
		if err != nil {
			return host.Fail("entra", err)
		}
		g.entra.SetMetrics(g.Monitor)
		g.entra.SetEvents(g.Monitor.Events())
		if g.cfg.Entra.OAuth != nil {
			g.oauth, err = auth.NewOAuthBroker(g.entra, *g.cfg.Entra.OAuth)
			if err != nil {
				return host.Fail("entra_oauth", err)
			}
		}
	}
	return nil
}

func (g *Gateway) isActiveHTTPService(name, address string) bool {
	if g.routes == nil {
		return true
	}
	return g.routes.HasServiceAddress(name, address)
}

func (g *Gateway) buildBaseClientLocked(name string, s routes.Service) *http.Client {
	maxConns := g.cfg.EffectiveTargetResilience(name).MaxConcurrentRequests
	t := g.TLS.TransportForWithOptions(s.Address, g.cfg.Targets[name].ServerName, mtls.PoolOptions{
		MaxIdleConnsPerHost: maxConns,
		MaxConnsPerHost:     maxConns,
		DisableCompression:  true,
	})
	return &http.Client{
		Transport:     t,
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (g *Gateway) client(name string, s routes.Service) *http.Client {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := name + " " + s.Address
	if c := g.clients[key]; c != nil {
		return c
	}
	c := g.buildBaseClientLocked(name, s)
	if g.isActiveHTTPService(name, s.Address) {
		g.clients[key] = c
	}
	return c
}

// acquireForwardClient shares the service's pooled mTLS transport without the
// fixed 5-second discovery client timeout so the per-request context deadline
// governs outbound REST forwarding end-to-end. If routes.yaml retired this
// endpoint after the request snapshotted its route view, the returned client is
// not inserted into the cache and cleanup closes its idle pool after the call.
func (g *Gateway) acquireForwardClient(name string, s routes.Service) (*http.Client, func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := name + " " + s.Address
	if fc := g.forwardClients[key]; fc != nil {
		return fc, func() {}
	}
	active := g.isActiveHTTPService(name, s.Address)
	base := g.clients[key]
	if base == nil {
		base = g.buildBaseClientLocked(name, s)
		if active {
			g.clients[key] = base
		}
	}
	fc := &http.Client{Transport: base.Transport, CheckRedirect: base.CheckRedirect}
	if active {
		g.forwardClients[key] = fc
		return fc, func() {}
	}
	return fc, fc.CloseIdleConnections
}

func (g *Gateway) forwardClient(name string, s routes.Service) *http.Client {
	fc, _ := g.acquireForwardClient(name, s)
	return fc
}

func (g *Gateway) markDraining() {
	g.readyMu.Lock()
	g.draining = true
	g.ready.Store(false)
	g.readyMu.Unlock()
}

func (g *Gateway) markReadyIfActive(ctx context.Context) {
	g.readyMu.Lock()
	if ctx.Err() == nil && !g.draining {
		g.ready.Store(true)
	}
	g.readyMu.Unlock()
}

func (g *Gateway) pruneEndpoints(active map[string]routes.Service) {
	var staleClients []*http.Client
	g.mu.Lock()
	for key, c := range g.clients {
		name, _, ok := strings.Cut(key, " ")
		svc, exists := active[name]
		if !ok || !exists || key != name+" "+svc.Address {
			staleClients = append(staleClients, c)
			delete(g.clients, key)
			delete(g.forwardClients, key)
		}
	}
	for key := range g.forwardClients {
		name, _, ok := strings.Cut(key, " ")
		svc, exists := active[name]
		if !ok || !exists || key != name+" "+svc.Address {
			delete(g.forwardClients, key)
		}
	}
	g.mu.Unlock()
	for _, c := range staleClients {
		c.CloseIdleConnections()
	}
	g.pruneMCPSessions(active)
}

func (g *Gateway) Close() {
	g.markDraining()
	g.closeMCPSessions()
	g.mu.Lock()
	for _, c := range g.clients {
		c.CloseIdleConnections()
	}
	g.mu.Unlock()
	g.Host.Close()
}

func (g *Gateway) Watch(ctx context.Context) {
	log := g.Monitor.Events()
	if g.cfg.Routes != "" {
		go g.routes.WatchWithHook(ctx, log, g.pruneEndpoints)
	} else {
		go g.watchApprovals(ctx)
	}
	if g.local != nil {
		go g.local.Accounts.Watch(ctx, log)
		go g.local.Keys.Watch(ctx, log)
	} else {
		go g.entra.Watch(ctx, log)
		if g.oauth != nil {
			go g.oauth.Watch(ctx, log)
		}
	}
	g.directory.Start(ctx, g.routes, g.client, g.cfg.DiscoveryInterval, log)
	g.pruneEndpoints(g.routes.Services())
	g.markReadyIfActive(ctx)
}

// Only the local Gateway registers this action. The independent login contract
// test compares this binding with review/login.openapi.yaml.
var login = struct {
	Method, Path, ID, Permission string
	Retry                        retry.Policy
}{"POST", "/auth/login", "login", "auth.login", retry.Policy{}}

func (g *Gateway) Handler() http.Handler {
	return g.Monitor.HTTP(false, g.handle)
}

func (g *Gateway) reject(w http.ResponseWriter, r *http.Request, a *telemetry.Access, status int, code, detail string) {
	a.Decision = "deny"
	a.Outcome = "denied"
	a.Reason = strings.ToLower(code)
	if a.Protocol == "MCP" {
		if status == 401 {
			if g.oauth != nil {
				group, _ := strings.CutPrefix(r.URL.Path, "/mcp/")
				if strings.Contains(group, "/") || !g.routes.HasGroup(group) || g.routes.IsAnonymousGroup(group) {
					group = ""
				}
				w.Header().Set("WWW-Authenticate", g.oauth.WWWAuthenticate(group))
			} else {
				w.Header().Set("WWW-Authenticate", "Bearer")
			}
		}
		w.WriteHeader(status)
		return
	}
	_ = restresponse.Fail(r.Context(), w, status, code, detail)
}

func reject(w http.ResponseWriter, r *http.Request, a *telemetry.Access, status int, code, detail string) {
	a.Decision = "deny"
	a.Outcome = "denied"
	a.Reason = strings.ToLower(code)
	if a.Protocol == "MCP" {
		if status == 401 {
			w.Header().Set("WWW-Authenticate", "Bearer")
		}
		w.WriteHeader(status)
		return
	}
	_ = restresponse.Fail(r.Context(), w, status, code, detail)
}

func (g *Gateway) handleHealth(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
	a.Protocol = "REST"
	a.Caller = "anonymous"
	if r.Method != http.MethodGet {
		a.Operation = "health"
		a.Decision = "deny"
		a.Outcome = "denied"
		a.Reason = "method_not_allowed"
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	a.Operation = http.MethodGet + " " + r.URL.Path
	a.Decision = "allow"
	if r.URL.Path == "/readyz" && !g.ready.Load() {
		a.Outcome = "error"
		a.Reason = "not_ready"
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (g *Gateway) handle(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
	if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
		g.handleHealth(w, r, a)
		return
	}
	releaseGlobal, ok := g.globalSem.TryAcquire()
	if !ok {
		g.Monitor.IncRequestShed("global", "none")
		w.Header().Set("Retry-After", "1")
		a.Decision = "deny"
		a.Outcome = "denied"
		a.Reason = "overloaded"
		if a.Protocol == "MCP" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = restresponse.Fail(r.Context(), w, http.StatusServiceUnavailable, "OVERLOADED", "Gateway is temporarily overloaded.")
		return
	}
	defer releaseGlobal()

	if a.Protocol == "MCP" {
		if group, ok := strings.CutPrefix(r.URL.Path, "/mcp/"); ok && g.routes.HasGroup(group) {
			a.ToolGroup = group
		}
	}
	if g.browserRequest(w, r, a) || g.handleOAuth(w, r, a) {
		return
	}
	if r.URL.Path == login.Path && g.local != nil && r.Method == login.Method {
		g.signIn(w, r, a)
		return
	}
	if r.URL.Path == login.Path || r.URL.Path == "/metrics" {
		g.reject(w, r, a, 404, "NOT_FOUND", "No such endpoint.")
		return
	}
	if a.Protocol == "MCP" {
		if group, ok := strings.CutPrefix(r.URL.Path, "/mcp/"); ok && g.routes.IsAnonymousGroup(group) {
			a.Caller = "anonymous"
			a.ToolGroup = group
			g.mcp(w, r, a, auth.User{}, g.routes.ForAnonymous())
			return
		}
	}
	token := auth.Bearer(r.Header)
	var u auth.User
	var err error
	if g.local != nil {
		u, err = g.local.Authenticate(token)
	} else if g.oauth != nil {
		u, err = g.oauth.Authenticate(r.Context(), token, r.URL.Path)
	} else {
		u, err = g.entra.Authenticate(r.Context(), token)
	}
	if err != nil {
		if errors.Is(err, auth.ErrScope) {
			g.reject(w, r, a, 403, "INSUFFICIENT_SCOPE", "Access denied.")
		} else {
			g.reject(w, r, a, 401, "UNAUTHENTICATED", "A valid access token is required.")
			a.Reason = "invalid_token"
			if r.Header.Get("Authorization") == "" {
				a.Reason = "missing_token"
			}
		}
		return
	}
	a.TenantID, a.UserID, a.Username, a.ClientID = u.Tenant, u.ID, u.Name, u.ClientID
	a.Caller, a.AuthSource = u.ClientID, u.AuthSource
	var grants policy.Grants
	if g.local != nil || (g.oauth != nil && u.AuthSource == auth.SourceBroker) {
		grants = g.Rules.Grants(u.Roles, u.Groups)
	} else {
		// Raw Entra tokens always require a registered confidential client,
		// including when the optional MCP broker is enabled.
		var registered bool
		grants, registered = g.Rules.DirectGrants(u.ClientID, u.Groups)
		if !u.ConfidentialClient || !registered {
			a.PolicyVersion = grants.Version
			g.reject(w, r, a, http.StatusForbidden, "ACCESS_DENIED", "Access denied.")
			a.Reason = "client_not_allowed"
			if !u.ConfidentialClient {
				a.Reason = "client_auth_required"
			}
			return
		}
	}
	a.PolicyVersion = grants.Version
	view := g.routes.For(grants)
	if u.GroupIssue != "" {
		defer func() {
			if a.Reason == "permission_missing" || a.Reason == "access_denied" ||
				(a.Reason == "" && (a.Operation == "tools/list" || a.Operation == "resources/list")) {
				a.Reason = u.GroupIssue
			}
		}()
	}
	if a.Protocol == "MCP" {
		group, ok := strings.CutPrefix(r.URL.Path, "/mcp/")
		if !ok || !view.HasGroup(group) {
			a.ToolGroup = ""
			g.reject(w, r, a, 404, "NOT_FOUND", "No such group.")
			return
		}
		a.ToolGroup = group
		g.mcp(w, r, a, u, view)
		return
	}
	g.rest(w, r, a, u, view)
}

func (g *Gateway) signIn(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
	a.Operation = login.Method + " " + login.Path
	a.Permission = login.Permission
	a.Caller = "anonymous"
	w.Header().Set("Cache-Control", "no-store")
	var in struct{ Username, Password string }
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	d.DisallowUnknownFields()
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" || d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || in.Username == "" || in.Password == "" {
		reject(w, r, a, 400, "INVALID_REQUEST", "Expected a username and password.")
		return
	}
	if g.loginSem != nil {
		select {
		case g.loginSem <- struct{}{}:
			defer func() { <-g.loginSem }()
		default:
			reject(w, r, a, 503, "SERVICE_UNAVAILABLE", "Sign-in is temporarily unavailable.")
			a.Reason = "login_concurrency_limit"
			return
		}
	}
	token, user, err := g.local.Login(in.Username, in.Password)
	if err != nil {
		if errors.Is(err, auth.ErrSigningUnavailable) {
			reject(w, r, a, 503, "SERVICE_UNAVAILABLE", "Sign-in is temporarily unavailable.")
			a.Reason = "signing_unavailable"
			return
		}
		reject(w, r, a, 401, "INVALID_CREDENTIALS", "Sign-in failed.")
		return
	}
	a.TenantID, a.UserID, a.Username = user.Tenant, user.ID, user.Name
	a.Decision = "allow"
	_ = restresponse.OK(r.Context(), w, map[string]any{"accessToken": token, "tokenType": "Bearer", "expiresIn": int(auth.ClientLifetime.Seconds())})
}
