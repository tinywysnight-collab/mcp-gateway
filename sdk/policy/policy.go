// Package policy checks direct callers using one section of a shared policy.
package policy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"example.com/mcp-gateway/sdk/refresh"
	"go.yaml.in/yaml/v3"
)

type rule struct {
	Caller string
	Action string
}

type document struct {
	Version         string
	Roles           map[string][]string
	Services        map[string][]rule
	EntraGroupRoles map[string]map[string][]string `yaml:"entraGroupRoles"`
}
type snapshot struct {
	Version string
	Rules   []rule
	Groups  map[string][]string
	Roles   map[string][]string
	raw     []byte
}

type Store struct {
	file, service, tenant string
	mu                    sync.Mutex
	current               atomic.Pointer[snapshot]
}

// New requires a valid policy for this service before it can accept traffic.
func New(file, service string) (*Store, error) {
	return NewForTenant(file, service, "")
}

// NewForTenant enables group mapping only on an Entra gateway.
func NewForTenant(file, service, tenant string) (*Store, error) {
	if tenant != "" && (service != "gateway" || !ValidGroup(tenant)) {
		return nil, errors.New("invalid tenant for receiver")
	}
	p := &Store{file: file, service: service, tenant: tenant}
	if _, err := p.Reload(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Store) Reload() (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	data, err := os.ReadFile(p.file)
	if err != nil {
		return false, err
	}
	if old := p.current.Load(); old != nil && bytes.Equal(old.raw, data) {
		return false, nil
	}
	var doc document
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if d.Decode(&doc) != nil || d.Decode(new(any)) != io.EOF {
		return false, errors.New("expected one valid YAML policy")
	}
	if p.service == "" || strings.TrimSpace(doc.Version) == "" || doc.Services == nil {
		return false, errors.New("expected a local service name, version and services map")
	}
	for name, rules := range doc.Services {
		if name == "" || rules == nil {
			return false, errors.New("each service needs a list of rules")
		}
		for _, r := range rules {
			if r.Caller == "" || r.Action == "" || strings.ContainsAny(r.Caller+r.Action, "* \t\r\n") {
				return false, errors.New("each rule needs an exact caller and action")
			}
		}
	}
	for role, actions := range doc.Roles {
		if role == "" || actions == nil {
			return false, errors.New("each role needs a list of permissions")
		}
		for _, a := range actions {
			if a == "" || a == "*" {
				return false, errors.New("expected a named permission")
			}
		}
	}
	for tenant, groups := range doc.EntraGroupRoles {
		if !ValidGroup(tenant) || groups == nil {
			return false, errors.New("invalid tenant group map")
		}
		for group, roles := range groups {
			if !ValidGroup(group) || len(roles) == 0 {
				return false, errors.New("invalid group or missing roles")
			}
			for _, role := range roles {
				if _, ok := doc.Roles[role]; !ok {
					return false, errors.New("unknown role in group map")
				}
			}
		}
	}
	if p.tenant != "" && doc.EntraGroupRoles[p.tenant] == nil {
		return false, errors.New("missing group map for configured tenant")
	}
	// Only the Gateway evaluates external roles.
	if p.service != "gateway" {
		doc.Roles = nil
	}
	// No rules for this receiver means no access.
	p.current.Store(&snapshot{Version: doc.Version, Rules: doc.Services[p.service], Roles: doc.Roles, Groups: doc.EntraGroupRoles[p.tenant], raw: data})
	return true, nil
}

func (p *Store) Watch(ctx context.Context, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	log = log.With("component", "policy")
	log.Info("policy loaded", "event", "policy_loaded", "policy_version", p.current.Load().Version)
	refresh.Run(ctx, []string{p.file}, 30*time.Second, log, func() (bool, error) {
		changed, err := p.Reload()
		if changed {
			log.Info("policy loaded", "event", "policy_loaded", "policy_version", p.current.Load().Version)
		}
		return false, err
	})
}

func (r rule) matches(peer *x509.Certificate) bool {
	for _, dns := range peer.DNSNames {
		if strings.EqualFold(dns, r.Caller) {
			return true
		}
	}
	return false
}

// Admit checks the verified certificate at handshake. It grants no API action.
func (p *Store) Admit(peer *x509.Certificate) bool {
	for _, r := range p.current.Load().Rules {
		if r.matches(peer) {
			return true
		}
	}
	return false
}

// Check runs on every request, including requests on existing connections.
// The handler supplies the action and separately checks user and resource access.
func (p *Store) Check(state *tls.ConnectionState, action string) (version string, allowed bool) {
	s := p.current.Load()
	if state != nil && len(state.VerifiedChains) > 0 {
		for _, r := range s.Rules {
			if action == r.Action && r.matches(state.VerifiedChains[0][0]) {
				return s.Version, true
			}
		}
	}
	return s.Version, false
}

// ValidGroup does not normalize group names. Spaces and domain prefixes matter.
func ValidGroup(s string) bool {
	return strings.TrimSpace(s) != "" && !strings.Contains(s, "*") && strings.IndexFunc(s, unicode.IsControl) < 0
}

// Grants binds group mapping and all decisions for one request to one policy.
type Grants struct {
	Version string
	actions map[string]bool
}

func (p *Store) Grants(localRoles, groups []string) Grants {
	s := p.current.Load()
	g := Grants{Version: s.Version, actions: make(map[string]bool)}
	add := func(roles []string) {
		for _, role := range roles {
			for _, a := range s.Roles[role] {
				g.actions[a] = true
			}
		}
	}
	if p.tenant == "" {
		add(localRoles)
	} else {
		for _, group := range groups {
			add(s.Groups[group])
		}
	}
	return g
}
func (g Grants) Allows(action string) bool { return g.actions[action] }

func (p *Store) CheckRole(verifiedRoles []string, permission string) (string, bool) {
	g := p.Grants(verifiedRoles, nil)
	return g.Version, g.Allows(permission)
}
