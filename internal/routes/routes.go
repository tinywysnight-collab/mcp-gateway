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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/refresh"
	"example.com/mcp-gateway/internal/telemetry"
	"go.yaml.in/yaml/v3"
)

type Service struct {
	Address, OpenAPI, MCP string
	ApprovedDigest        string `yaml:"-"`
	Anonymous             bool   `yaml:"anonymous,omitempty"`
}

type Target struct {
	Audience  string
	Anonymous bool
}

type Route struct {
	Method, Path, Tool, Target, Permission string
	ResourceParam                          string `yaml:"resourceParam,omitempty"`
	DescriptionSuffix                      string `yaml:"descriptionSuffix,omitempty"`
	Service                                string `yaml:"-"`
}

// ValidGroupName requires one unambiguous URL segment.
func ValidGroupName(group string) bool {
	return group != "" && group != "." && group != ".." && !strings.ContainsAny(group, "/?#%*\\") && strings.IndexFunc(group, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

type ToolGroupSettings struct {
	Auth              string `yaml:"auth,omitempty"`
	Instructions      string `yaml:"instructions,omitempty"`
	DescriptionSuffix string `yaml:"descriptionSuffix,omitempty"`
}

type table struct {
	gen           uint64
	version       string
	raw           []byte
	mux           *http.ServeMux
	http, tools   map[string]Route
	services      map[string]Service
	groups        map[string][]string
	groupSettings map[string]ToolGroupSettings
}

type Gateway struct {
	State         refresh.Tracker
	file          string
	permissions   *policy.Store
	targets       map[string]Target
	groupSettings map[string]ToolGroupSettings
	mu            sync.Mutex
	nextGen       uint64
	current       atomic.Pointer[table]
	changes       chan struct{}
}

func New(file string, permissions *policy.Store) (*Gateway, error) {
	return NewWithTargets(file, permissions, nil)
}

// NewWithAudiences checks each target against the operator's trusted settings at
// startup and on every reload. A nil map is for metadata-only callers.
func NewWithAudiences(file string, permissions *policy.Store, audiences map[string]string) (*Gateway, error) {
	var targets map[string]Target
	if audiences != nil {
		targets = make(map[string]Target, len(audiences))
		for name, aud := range audiences {
			targets[name] = Target{Audience: aud}
		}
	}
	return NewWithTargets(file, permissions, targets)
}

// NewWithTargets validates configured services against operator target settings
// (audience and anonymous mode) at startup and on every reload.
func NewWithTargets(file string, permissions *policy.Store, targets map[string]Target) (*Gateway, error) {
	if permissions == nil {
		return nil, errors.New("permissions required")
	}
	g := &Gateway{file: file, permissions: permissions, targets: maps.Clone(targets), changes: make(chan struct{}, 1)}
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

func validPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

func pathPlaceholders(p string) ([]string, bool) {
	var out []string
	for _, part := range strings.Split(p, "/") {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			name := part[1 : len(part)-1]
			if name == "" || strings.ContainsAny(name, " /{}\t\n\r") {
				return nil, false
			}
			out = append(out, name)
		}
	}
	return out, true
}

type document struct {
	Version       string
	Services      map[string]Service
	Routes        []Route
	Groups        map[string][]string          `yaml:"toolGroups"`
	GroupSettings map[string]ToolGroupSettings `yaml:"toolGroupSettings"`
}

func (g *Gateway) buildTable(doc document, b []byte) (*table, error) {
	t := &table{
		version:       doc.Version,
		raw:           b,
		mux:           http.NewServeMux(),
		http:          map[string]Route{},
		tools:         map[string]Route{},
		services:      doc.Services,
		groupSettings: map[string]ToolGroupSettings{},
	}
	if doc.Services == nil {
		return nil, errors.New("missing service addresses")
	}
	for name, svc := range doc.Services {
		if g.targets != nil {
			target, ok := g.targets[name]
			if !ok {
				return nil, errors.New("unmapped service audience")
			}
			if svc.Anonymous != target.Anonymous {
				return nil, errors.New("service anonymous mode does not match gateway target")
			}
			if !svc.Anonymous && strings.TrimSpace(target.Audience) == "" {
				return nil, errors.New("unmapped service audience")
			}
		}
		addr := svc.Address
		for _, path := range []string{svc.OpenAPI, svc.MCP} {
			if path != "" && (!strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#") || path == "/metrics") {
				return nil, errors.New("expected a local API path")
			}
		}
		host, port, err := net.SplitHostPort(addr)
		if name == "" || err != nil || host == "" || !validPort(port) || strings.ContainsAny(addr, "/@?#") {
			return nil, errors.New("each service needs a name and host:port")
		}
	}
	for _, r := range doc.Routes {
		if strings.ContainsAny(r.Permission, "* \t\r\n") || r.Permission == "" || r.Permission == "auth.login" || r.Permission == "catalog.read" || r.Permission == "metrics.read" {
			return nil, errors.New("invalid or reserved business route")
		}
		r.Service = r.Target
		svc, ok := doc.Services[r.Service]
		if !ok || svc.Address == "" {
			return nil, errors.New("each route needs a configured service")
		}
		r.Target = svc.Address
		r.DescriptionSuffix = strings.TrimSpace(r.DescriptionSuffix)
		if r.DescriptionSuffix != "" && r.Tool == "" {
			return nil, errors.New("descriptionSuffix requires a tool")
		}
		hasREST := r.Method != "" || r.Path != ""
		if hasREST {
			if svc.Anonymous {
				return nil, errors.New("anonymous services cannot expose REST routes")
			}
			if r.Method == "" || !strings.HasPrefix(r.Path, "/") {
				return nil, errors.New("each REST route needs method and path")
			}
			if svc.OpenAPI == "" {
				return nil, errors.New("REST route requires service openapi path")
			}
			if r.Path == "/auth/login" || r.Path == "/metrics" || r.Path == "/healthz" || r.Path == "/readyz" || r.Path == "/mcp" || strings.HasPrefix(r.Path, "/mcp/") {
				return nil, errors.New("invalid or reserved business route")
			}
		} else if r.Tool == "" {
			return nil, errors.New("each route needs REST method/path or an MCP tool")
		}
		if r.Tool != "" && svc.MCP == "" {
			return nil, errors.New("MCP tool route requires service mcp path")
		}
		if field := r.ResourceParam; field != "" {
			if svc.Anonymous || strings.ContainsAny(field, " /{}\t\n\r") {
				return nil, errors.New("resourceParam requires a non-anonymous route and a valid parameter name")
			}
		}
		if hasREST {
			params, ok := pathPlaceholders(r.Path)
			if !ok {
				return nil, errors.New("invalid path placeholder")
			}
			switch len(params) {
			case 0:
				if r.ResourceParam != "" {
					return nil, errors.New("resourceParam requires a matching path placeholder")
				}
			case 1:
				if r.ResourceParam != "" && r.ResourceParam != params[0] {
					return nil, errors.New("resourceParam must match the REST path placeholder")
				}
			default:
				if r.ResourceParam == "" || !slices.Contains(params, r.ResourceParam) {
					return nil, errors.New("multi-parameter REST route requires a matching resourceParam")
				}
			}
		}
		if hasREST {
			pattern := r.Method + " " + r.Path
			if r.Path == "/" && g.file == "" {
				pattern += "{$}"
			}
			if err := register(t.mux, pattern); err != nil {
				return nil, err
			}
			t.http[pattern] = r
		}
		if r.Tool != "" {
			if _, exists := t.tools[r.Tool]; exists {
				return nil, errors.New("duplicate tool name")
			}
			t.tools[r.Tool] = r
		}
	}
	for group, names := range doc.Groups {
		if !ValidGroupName(group) {
			return nil, errors.New("invalid MCP group")
		}
		for _, name := range names {
			if _, exists := t.tools[name]; !exists {
				return nil, errors.New("group references an unknown tool")
			}
		}
		slices.Sort(names)
		doc.Groups[group] = slices.Compact(names)
	}
	for group, cfg := range doc.GroupSettings {
		if _, exists := doc.Groups[group]; !exists {
			return nil, errors.New("toolGroupSettings references an unknown group")
		}
		switch cfg.Auth {
		case "", "required":
		case "none":
			for _, name := range doc.Groups[group] {
				if !doc.Services[t.tools[name].Service].Anonymous {
					return nil, errors.New("anonymous tool group cannot include authenticated service tools")
				}
			}
		default:
			return nil, errors.New("invalid tool group auth mode")
		}
		cfg.Instructions = strings.TrimSpace(cfg.Instructions)
		cfg.DescriptionSuffix = strings.TrimSpace(cfg.DescriptionSuffix)
		t.groupSettings[group] = cfg
	}
	t.groups = doc.Groups
	return t, nil
}

func (g *Gateway) Reload() (changed bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, err := os.ReadFile(g.file)
	defer func() {
		if !changed {
			g.State.Checked(err, b)
		}
	}()
	if err != nil {
		return false, err
	}
	prev := g.current.Load()
	if prev != nil && bytes.Equal(prev.raw, b) {
		return false, nil
	}
	var doc document
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if d.Decode(&doc) != nil || d.Decode(new(any)) != io.EOF || doc.Version == "" || doc.Routes == nil {
		return false, errors.New("expected a version and a list of routes")
	}
	t, err := g.buildTable(doc, b)
	if err != nil {
		return false, err
	}
	g.nextGen++
	t.gen = g.nextGen
	g.State.PublishVersion(doc.Version, func() { g.current.Store(t) })
	if prev != nil && (!maps.Equal(prev.services, t.services) ||
		addedDestination(prev.http, t.http) || addedDestination(prev.tools, t.tools)) {
		// Discovery reads the latest snapshot. One queued wakeup covers a
		// burst of changes without blocking route publication on network I/O.
		select {
		case g.changes <- struct{}{}:
		default:
		}
	}
	return true, nil
}

// A service can publish a new operation at the same address between polls.
func addedDestination(previous, current map[string]Route) bool {
	for op, route := range current {
		if previous[op].Service != route.Service {
			return true
		}
	}
	return false
}

func (g *Gateway) Watch(ctx context.Context, log *slog.Logger) {
	g.WatchWithHook(ctx, log, nil)
}

func (g *Gateway) WatchWithHook(ctx context.Context, log *slog.Logger, onChange func(map[string]Service)) {
	g.State.Watch(ctx, []string{g.file}, 30*time.Second, log, "routes", func() (bool, error) {
		changed, err := g.Reload()
		if changed && onChange != nil {
			onChange(g.Services())
		}
		return changed, err
	})
}

// View keeps route selection and role checks stable for one request.
type View struct {
	t         *table
	grants    policy.Grants
	anonymous bool
}

func (g *Gateway) For(grants policy.Grants) View { return View{t: g.current.Load(), grants: grants} }
func (g *Gateway) ForAnonymous() View            { return View{t: g.current.Load(), anonymous: true} }
func (v View) HasGroup(name string) bool {
	if _, ok := v.t.groups[name]; !ok {
		return false
	}
	if v.anonymous {
		return v.t.groupSettings[name].Auth == "none"
	}
	return true
}
func (v View) IsAnonymousGroup(name string) bool {
	_, ok := v.t.groups[name]
	return ok && v.t.groupSettings[name].Auth == "none"
}
func (v View) GroupInstructions(name string) string { return v.t.groupSettings[name].Instructions }
func (v View) GroupDescriptionSuffix(name string) string {
	return v.t.groupSettings[name].DescriptionSuffix
}
func (v View) EffectiveDescriptionSuffix(group string, route Route) string {
	if route.DescriptionSuffix != "" {
		return route.DescriptionSuffix
	}
	return v.t.groupSettings[group].DescriptionSuffix
}
func (v View) Service(name string) Service { return v.t.services[name] }
func (v View) Generation() uint64          { return v.t.gen }
func (v View) Allows(action string) bool {
	return !v.anonymous && action != "" && v.grants.Allows(action)
}
func (v View) Permissions() []string {
	if v.anonymous {
		return nil
	}
	return v.grants.List()
}
func (v View) GrantsFingerprint() [32]byte {
	if v.anonymous {
		return [32]byte{}
	}
	return v.grants.Fingerprint()
}

// HTTP and Tool fill audit fields even when an authenticated caller is denied.
// Always use a new Access record per request. Caller identity comes from the host.
func (g *Gateway) HTTP(r *http.Request, roles []string, a *telemetry.Access) (Route, bool) {
	return g.For(g.permissions.Grants(roles, nil)).HTTP(r, a)
}
func (v View) HTTP(r *http.Request, a *telemetry.Access) (Route, bool) {
	if v.anonymous {
		a.Protocol = "REST"
		a.Decision = "deny"
		a.Outcome = "denied"
		a.Reason = "anonymous_denied"
		return Route{}, false
	}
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
	names := t.groups[group]
	visible := make([]string, 0, len(names))
	if v.anonymous {
		if t.groupSettings[group].Auth != "none" {
			return visible
		}
		for _, name := range names {
			if route, ok := t.tools[name]; ok && t.services[route.Service].Anonymous {
				visible = append(visible, name)
			}
		}
		return visible
	}
	for _, name := range names {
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
	if v.anonymous && t.groupSettings[group].Auth != "none" {
		a.Decision = "deny"
		a.Outcome = "denied"
		a.Reason = "anonymous_denied"
		return Route{}, false
	}
	if _, ok := slices.BinarySearch(t.groups[group], name); !ok {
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
	route := t.tools[name]
	if v.anonymous {
		a.Target = route.Target
		a.TargetService = route.Service
		a.Permission = route.Permission
		if route.Target == "" || !t.services[route.Service].Anonymous {
			a.Decision = "deny"
			a.Outcome = "denied"
			a.Reason = "anonymous_denied"
			return Route{}, false
		}
		a.Decision = "allow"
		return route, true
	}
	return v.check(route, a)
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

// DiscoveryChanges wakes the catalog watcher after a source or binding change.
func (g *Gateway) DiscoveryChanges() <-chan struct{} { return g.changes }

// HasServiceAddress reports whether name is currently routed to address.
func (g *Gateway) HasServiceAddress(name, address string) bool {
	t := g.current.Load()
	if t == nil {
		return false
	}
	svc, ok := t.services[name]
	return ok && svc.Address == address
}

// HasMCPEndpoint reports whether name is currently routed to address and mcpPath.
func (g *Gateway) HasMCPEndpoint(name, address, mcpPath string) bool {
	t := g.current.Load()
	if t == nil {
		return false
	}
	svc, ok := t.services[name]
	return ok && svc.Address == address && svc.MCP != "" && svc.MCP == mcpPath
}

// HasGroup reports whether group is configured in the current routes table.
func (g *Gateway) HasGroup(group string) bool {
	_, ok := g.current.Load().groups[group]
	return ok
}

// IsAnonymousGroup reports whether group is explicitly configured with auth: none.
func (g *Gateway) IsAnonymousGroup(group string) bool {
	t := g.current.Load()
	_, ok := t.groups[group]
	return ok && t.groupSettings[group].Auth == "none"
}
