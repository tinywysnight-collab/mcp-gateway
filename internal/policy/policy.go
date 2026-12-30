// Package policy checks direct callers using one section of a shared policy.
package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"example.com/mcp-gateway/internal/refresh"
	"example.com/mcp-gateway/pkg/gwauth"
)

type snapshot struct {
	*gwauth.ResolvedPermissions
	raw []byte
}

type Store struct {
	State                 refresh.Tracker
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

func (p *Store) Reload() (changed bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	data, err := os.ReadFile(p.file)
	defer func() {
		if !changed {
			p.State.Checked(err, data)
		}
	}()
	if err != nil {
		return false, err
	}
	if old := p.current.Load(); old != nil && bytes.Equal(old.raw, data) {
		return false, nil
	}
	doc, err := gwauth.ResolvePermissions(data, p.service, p.tenant)
	if err != nil {
		return false, err
	}
	next := &snapshot{ResolvedPermissions: doc, raw: data}
	p.State.PublishVersion(doc.Version, func() { p.current.Store(next) })
	return true, nil
}

func (p *Store) Watch(ctx context.Context, log *slog.Logger) {
	p.State.Watch(ctx, []string{p.file}, 30*time.Second, log, "policy", p.Reload)
}

func matches(r gwauth.CallerRule, peer *x509.Certificate) bool {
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
		if matches(r, peer) {
			return true
		}
	}
	return false
}

// Check runs on every request, including requests on existing connections.
// The handler supplies the action and separately checks user and resource access.
func (p *Store) Check(state *tls.ConnectionState, action string) (version string, allowed bool) {
	s := p.current.Load()
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return s.Version, false
	}
	var caller string
	for _, r := range s.Rules {
		if !matches(r, state.VerifiedChains[0][0]) {
			continue
		}
		if r.Mode == gwauth.ModeWorkload || caller != "" && !strings.EqualFold(caller, r.Caller) {
			return s.Version, false
		}
		caller = r.Caller
		allowed = allowed || action == r.Action
	}
	return s.Version, allowed
}

// ValidGroup does not normalize group names. Spaces and domain prefixes matter.
func ValidGroup(s string) bool {
	return strings.TrimSpace(s) != "" && !strings.Contains(s, "*") && strings.IndexFunc(s, unicode.IsControl) < 0
}

var entraID = regexp.MustCompile(`(?i)^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

// ValidEntraID checks the GUID format. Policy lookups still use exact keys.
func ValidEntraID(id string) bool { return entraID.MatchString(id) }

// Grants binds group mapping and all decisions for one request to one policy.
type Grants struct {
	Version string
	actions map[string]bool
}

func (p *Store) Grants(localRoles, groups []string) Grants {
	return p.current.Load().grants(localRoles, groups, nil)
}

// DirectGrants limits a delegated user to a registered application's actions.
// The bool distinguishes an unknown application from an empty intersection.
func (p *Store) DirectGrants(clientID string, groups []string) (Grants, bool) {
	s := p.current.Load()
	limit, ok := s.ClientActions[clientID]
	if !ok {
		return Grants{Version: s.Version}, false
	}
	return s.grants(nil, groups, limit), true
}

func (s *snapshot) grants(localRoles, groups []string, limit map[string]bool) Grants {
	g := Grants{Version: s.Version, actions: make(map[string]bool)}
	if s.GroupActions == nil { // Local accounts supply verified role names.
		for _, role := range localRoles {
			for _, action := range s.Roles[role] {
				g.actions[action] = true
			}
		}
	} else {
		for _, group := range groups {
			for action := range s.GroupActions[group] {
				if limit == nil || limit[action] {
					g.actions[action] = true
				}
			}
		}
	}
	return g
}
func (g Grants) Allows(action string) bool { return g.actions[action] }

// List returns the sorted list of granted permissions for this request.
func (g Grants) List() []string {
	if len(g.actions) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(g.actions))
}

// Fingerprint returns a deterministic hash of the exact granted action set.
func (g Grants) Fingerprint() [32]byte {
	h := sha256.New()
	for _, action := range slices.Sorted(maps.Keys(g.actions)) {
		_, _ = io.WriteString(h, action)
		_, _ = h.Write([]byte{0})
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func (p *Store) CheckRole(verifiedRoles []string, permission string) (string, bool) {
	g := p.Grants(verifiedRoles, nil)
	return g.Version, g.Allows(permission)
}
