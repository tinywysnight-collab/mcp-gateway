// Package gateway serves the external REST and MCP interfaces.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/catalog"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/sdk/host"
	"example.com/mcp-gateway/sdk/restresponse"
	"example.com/mcp-gateway/sdk/telemetry"
)

type Gateway struct {
	*host.Host
	cfg       config.Gateway
	directory catalog.Catalog
	routes    *routes.Gateway
	local     *auth.Local
	entra     *auth.Entra
	oauth     *auth.OAuthBroker
	internal  *auth.Signer
	mu        sync.Mutex
	clients   map[string]*http.Client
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
	g.Watch(ctx)
	return g.Host.Run(ctx, g.Handler())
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
	g := &Gateway{Host: h, cfg: c, clients: make(map[string]*http.Client)}
	if err = g.load(ctx, identityTransport); err != nil {
		h.Close()
		return nil, err
	}
	return g, nil
}

func (g *Gateway) load(ctx context.Context, identityTransport http.RoundTripper) error {
	targets := map[string]routes.Target{}
	for id, t := range g.cfg.Targets {
		targets[id] = routes.Target{Audience: t.Audience, Anonymous: t.Anonymous}
	}
	var err error
	g.routes, err = routes.NewWithTargets(g.cfg.Routes, g.Rules, targets)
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
		if g.cfg.Entra.OAuth != nil {
			g.oauth, err = auth.NewOAuthBroker(g.entra, *g.cfg.Entra.OAuth)
			if err != nil {
				return host.Fail("entra_oauth", err)
			}
		}
	}
	return nil
}

func (g *Gateway) client(name string, s routes.Service) *http.Client {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := name + " " + s.Address
	if c := g.clients[key]; c != nil {
		return c
	}
	t := g.TLS.TransportFor(s.Address, g.cfg.Targets[name].ServerName)
	c := &http.Client{Transport: t, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	g.clients[key] = c
	return c
}
func (g *Gateway) Close() {
	g.mu.Lock()
	for _, c := range g.clients {
		c.CloseIdleConnections()
	}
	g.mu.Unlock()
	g.Host.Close()
}

func (g *Gateway) Watch(ctx context.Context) {
	log := g.Monitor.Events()
	go g.routes.Watch(ctx, log)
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

func (g *Gateway) handle(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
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
		}
		return
	}
	a.TenantID, a.UserID, a.Username, a.ClientID = u.Tenant, u.ID, u.Name, u.ClientID
	a.Caller = u.ClientID
	grants := g.Rules.Grants(u.Roles, u.Groups)
	a.PolicyVersion = grants.Version
	view := g.routes.For(grants)
	if u.GroupIssue != "" {
		defer func() { a.Reason = u.GroupIssue }()
	}
	if a.Protocol == "MCP" {
		group, ok := strings.CutPrefix(r.URL.Path, "/mcp/")
		if !ok || !view.HasGroup(group) {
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
	token, user, err := g.local.Login(in.Username, in.Password)
	if err != nil {
		reject(w, r, a, 401, "INVALID_CREDENTIALS", "Sign-in failed.")
		return
	}
	a.TenantID, a.UserID, a.Username = user.Tenant, user.ID, user.Name
	a.Decision = "allow"
	_ = restresponse.OK(r.Context(), w, map[string]any{"accessToken": token, "tokenType": "Bearer", "expiresIn": int(auth.ClientLifetime.Seconds())})
}
