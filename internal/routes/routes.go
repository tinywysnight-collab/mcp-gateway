// Package routes matches Gateway HTTP routes and MCP tools to named permissions.
package routes

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/sdk/policy"
	"example.com/mcp-gateway/sdk/refresh"
	"example.com/mcp-gateway/sdk/telemetry"
	"go.yaml.in/yaml/v3"
)

type Service struct{ Address, OpenAPI, MCP string }

type Route struct {
	Method, Path, Tool, Target, Permission string
	IncludeLogin                           bool   `yaml:"includeLogin,omitempty"`
	LoginPrefixedID                        string `yaml:"loginPrefixedID,omitempty"`
	Service                                string `yaml:"-"`
}
type table struct {
	version     string
	raw         []byte
	mux         *http.ServeMux
	http, tools map[string]Route
	services    map[string]Service
	groups      map[string][]string
}

type Gateway struct {
	file        string
	permissions *policy.Store
	audiences   map[string]string
	mu          sync.Mutex
	current     atomic.Pointer[table]
}

func New(file string, permissions *policy.Store) (*Gateway, error) {
	return NewWithAudiences(file, permissions, nil)
}

// NewWithAudiences checks each target against the operator's trusted settings at
// startup and on every reload. A nil map is for metadata-only callers.
func NewWithAudiences(file string, permissions *policy.Store, audiences map[string]string) (*Gateway, error) {
	if permissions == nil {
		return nil, errors.New("permissions required")
	}
	g := &Gateway{file: file, permissions: permissions, audiences: maps.Clone(audiences)}
	if _, err := g.Reload(); err != nil {
		return nil, err
	}
	return g, nil
}

// ServeMux rejects malformed and conflicting patterns with a panic.
func register(m *http.ServeMux, pattern string) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("invalid or conflicting route")
		}
	}()
	m.Handle(pattern, http.NotFoundHandler())
	return nil
}

func (g *Gateway) Reload() (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, err := os.ReadFile(g.file)
	if err != nil {
		return false, err
	}
	if prev := g.current.Load(); prev != nil && bytes.Equal(prev.raw, b) {
		return false, nil
	}
	var doc struct {
		Version  string
		Services map[string]Service
		Routes   []Route
		Groups   map[string][]string `yaml:"toolGroups"`
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if d.Decode(&doc) != nil || d.Decode(new(any)) != io.EOF || doc.Version == "" || doc.Routes == nil {
		return false, errors.New("expected a version and a list of routes")
	}
	t := &table{version: doc.Version, raw: b, mux: http.NewServeMux(), http: map[string]Route{}, tools: map[string]Route{}, services: doc.Services}
	if doc.Services == nil {
		return false, errors.New("missing service addresses")
	}
	for name, svc := range doc.Services {
		if g.audiences != nil && strings.TrimSpace(g.audiences[name]) == "" {
			return false, errors.New("unmapped service audience")
		}
		addr := svc.Address
		for _, path := range []string{svc.OpenAPI, svc.MCP} {
			if path != "" && (!strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#") || path == "/metrics") {
				return false, errors.New("expected a local API path")
			}
		}
		host, port, err := net.SplitHostPort(addr)
		if name == "" || err != nil || host == "" || port == "" || strings.ContainsAny(addr, "/@?#") {
			return false, errors.New("each service needs a name and host:port")
		}
	}
	for _, r := range doc.Routes {
		if field := r.LoginPrefixedID; field != "" {
			if r.Tool == "" || strings.ContainsAny(field, " /{}\t\n\r") ||
				(strings.Contains(r.Path, "{") && !strings.Contains(r.Path, "{"+field+"}")) {
				return false, errors.New("loginPrefixedID requires a tool and a matching ID field")
			}
		}
		if strings.ContainsAny(r.Permission, "* \t\r\n") || r.Permission == "auth.login" || r.Permission == "catalog.read" || r.Permission == "metrics.read" || r.Path == "/auth/login" || r.Path == "/metrics" || r.Path == "/mcp" || strings.HasPrefix(r.Path, "/mcp/") {
			return false, errors.New("invalid or reserved business route")
		}
		r.Service = r.Target
		r.Target = doc.Services[r.Service].Address
		if r.Target == "" || r.Method == "" || !strings.HasPrefix(r.Path, "/") || r.Permission == "" {
			return false, errors.New("each route needs method, path, service and permission")
		}
		pattern := r.Method + " " + r.Path
		if err := register(t.mux, pattern); err != nil {
			return false, err
		}
		t.http[pattern] = r
		if r.Tool != "" {
			if _, exists := t.tools[r.Tool]; exists {
				return false, errors.New("duplicate tool name")
			}
			t.tools[r.Tool] = r
		}
	}
	for group, names := range doc.Groups {
		if group == "" || strings.ContainsAny(group, "/?# ") {
			return false, errors.New("invalid MCP group")
		}
		for _, name := range names {
			if _, exists := t.tools[name]; !exists {
				return false, errors.New("group references an unknown tool")
			}
		}
		slices.Sort(names)
		doc.Groups[group] = slices.Compact(names)
	}
	t.groups = doc.Groups
	g.current.Store(t)
	return true, nil
}

func (g *Gateway) Watch(ctx context.Context, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	log = log.With("component", "routes")
	loaded := func() {
		log.Info("routes loaded", "event", "routes_loaded", "routes_version", g.current.Load().version)
	}
	loaded()
	refresh.Run(ctx, []string{g.file}, 30*time.Second, log, func() (bool, error) {
		changed, err := g.Reload()
		if changed {
			loaded()
		}
		return false, err
	})
}

// View keeps route selection and role checks stable for one request.
type View struct {
	t      *table
	grants policy.Grants
}

func (g *Gateway) For(grants policy.Grants) View { return View{g.current.Load(), grants} }
func (v View) HasGroup(name string) bool         { _, ok := v.t.groups[name]; return ok }
func (v View) Service(name string) Service       { return v.t.services[name] }

// HTTP and Tool fill audit fields even when an authenticated caller is denied.
// Always use a new Access record per request. Caller identity comes from the host.
func (g *Gateway) HTTP(r *http.Request, roles []string, a *telemetry.Access) (Route, bool) {
	return g.For(g.permissions.Grants(roles, nil)).HTTP(r, a)
}
func (v View) HTTP(r *http.Request, a *telemetry.Access) (Route, bool) {
	t := v.t
	_, pattern := t.mux.Handler(r)
	route := t.http[pattern]
	if r.Method != route.Method {
		route = Route{}
	}
	a.Protocol = "REST"
	if route.Method != "" {
		a.Operation = route.Method + " " + route.Path
	}
	return v.check(route, a)
}

// ListTools returns the names visible at /mcp/{group}, in stable order.
// The MCP adapter uses these names to select complete upstream tool definitions.
func (g *Gateway) ListTools(group string, roles []string) []string {
	return g.For(g.permissions.Grants(roles, nil)).ListTools(group)
}
func (v View) ListTools(group string) []string {
	t := v.t
	visible := []string{}
	for _, name := range t.groups[group] {
		if v.grants.Allows(t.tools[name].Permission) {
			visible = append(visible, name)
		}
	}
	return visible
}

// Tool verifies the group and the current role again on every tools/call.
func (g *Gateway) Tool(group, name string, roles []string, a *telemetry.Access) (Route, bool) {
	return g.For(g.permissions.Grants(roles, nil)).Tool(group, name, a)
}
func (v View) Tool(group, name string, a *telemetry.Access) (Route, bool) {
	t := v.t
	a.Protocol = "MCP"
	a.Operation = name
	if _, ok := t.groups[group]; ok {
		a.ToolGroup = group
	}
	if !slices.Contains(t.groups[group], name) {
		a.Decision = "deny"
		a.Outcome = "denied"
		a.Reason = "tool_not_in_group"
		if route, known := t.tools[name]; known {
			a.Permission, a.TargetService, a.Target = route.Permission, route.Service, route.Target
		} else {
			a.Operation = "unmatched"
		}
		a.PolicyVersion = v.grants.Version
		return Route{}, false
	}
	return v.check(t.tools[name], a)
}

func (v View) check(route Route, a *telemetry.Access) (Route, bool) {
	a.Target = route.Target
	a.TargetService = route.Service
	a.Permission = route.Permission
	allowed := v.grants.Allows(route.Permission)
	a.PolicyVersion = v.grants.Version
	if !allowed || route.Target == "" {
		a.Decision = "deny"
		a.Outcome = "denied"
		a.Reason = "permission_missing"
		if route.Target == "" {
			a.Reason = "route_not_found"
			a.Operation = "unmatched"
		}
		return Route{}, false
	}
	a.Decision = "allow"
	return route, true
}

// Services returns configured destinations, including services without a public route.
func (g *Gateway) Services() map[string]Service { return maps.Clone(g.current.Load().services) }

// HasGroup reports whether group is configured in the current routes table.
func (g *Gateway) HasGroup(group string) bool {
	_, ok := g.current.Load().groups[group]
	return ok
}
