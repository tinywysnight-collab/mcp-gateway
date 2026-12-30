package routes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"path"
	"slices"
	"strings"

	"example.com/mcp-gateway/internal/policy"
)

// Binding is produced by discovery after an exact contract match. The owner
// comes from the trusted target map, never from a metadata field.
type Binding struct {
	Route
	Groups []string
}

func NewDerived(permissions *policy.Store, targets map[string]Target, services map[string]Service, settings map[string]ToolGroupSettings) (*Gateway, error) {
	if permissions == nil || len(services) == 0 || len(services) != len(targets) {
		return nil, errors.New("missing trusted services or permissions")
	}
	g := &Gateway{permissions: permissions, targets: maps.Clone(targets), groupSettings: maps.Clone(settings), changes: make(chan struct{}, 1)}
	if _, err := g.PublishApproved(services, nil); err != nil {
		return nil, err
	}
	return g, nil
}

// ValidateCandidates applies the publication rules to the selected review
// packet. It does not install a route table or change a running Gateway.
func ValidateCandidates(services map[string]Service, bindings map[string][]Binding, settings map[string]ToolGroupSettings) error {
	g := Gateway{groupSettings: settings}
	_, err := g.derivedTable(services, bindings, slices.Sorted(maps.Keys(bindings)))
	return err
}

func (g *Gateway) derivedTable(services map[string]Service, bindings map[string][]Binding, names []string) (*table, error) {
	doc := document{Services: services, Groups: map[string][]string{}, GroupSettings: map[string]ToolGroupSettings{}}
	for _, name := range names {
		svc, ok := services[name]
		if !ok || svc.ApprovedDigest == "" {
			return nil, errors.New("target has no approval")
		}
		for _, b := range bindings[name] {
			r := b.Route
			r.Target = name
			if r.Tool != "" {
				if len(b.Groups) == 0 || r.Path != "" || r.Method != "" {
					return nil, errors.New("expected a grouped MCP tool")
				}
				for _, group := range b.Groups {
					settings := g.groupSettings[group]
					if svc.Anonymous != (settings.Auth == "none") {
						return nil, errors.New("group auth does not match target")
					}
					doc.Groups[group] = append(doc.Groups[group], r.Tool)
					doc.GroupSettings[group] = settings
				}
			} else if len(b.Groups) != 0 || r.Path == svc.OpenAPI || r.Path == svc.MCP || path.Clean(r.Path) != r.Path || strings.ContainsAny(r.Path, "?#%\\ \t\r\n") || strings.Contains(r.Path, "...}") || strings.Contains(r.Path, "{$}") {
				return nil, errors.New("non-canonical or reserved discovered route")
			}
			doc.Routes = append(doc.Routes, r)
		}
	}
	return g.buildTable(doc, nil)
}

// ApprovalRevision identifies only the public per-service approval set. It
// intentionally excludes credentials, addresses and all other settings.
func ApprovalRevision(services map[string]Service) string {
	approvals := make(map[string]string, len(services))
	for name, svc := range services {
		approvals[name] = svc.ApprovedDigest
	}
	encoded, _ := json.Marshal(approvals)
	digest := sha256.Sum256(encoded)
	return "approved-" + hex.EncodeToString(digest[:16])
}

// PublishApproved is serialized by the catalog with operation lookup. A
// configuration change is distinct from an upstream refresh. Only the former
// increments the settings reload counter and triggers fresh discovery.
func (g *Gateway) PublishApproved(services map[string]Service, bindings map[string][]Binding) (map[string]bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.file != "" {
		return nil, errors.New("cannot derive a file-based table")
	}
	prev := g.current.Load()
	services = maps.Clone(services)
	names := slices.Sorted(maps.Keys(bindings))
	rejected := make(map[string]bool)
	t, err := g.derivedTable(services, bindings, names)
	if err != nil {
		// The normal case builds just one table. On error isolate malformed
		// services, then reject both owners of any conflicting path or tool.
		var valid []string
		for _, name := range names {
			if _, err := g.derivedTable(services, bindings, []string{name}); err != nil {
				rejected[name] = true
				continue
			}
			valid = append(valid, name)
		}
		for i, a := range valid {
			for _, b := range valid[i+1:] {
				if _, err := g.derivedTable(services, bindings, []string{a, b}); err != nil {
					rejected[a], rejected[b] = true, true
				}
			}
		}
		names = slices.DeleteFunc(names, func(name string) bool { return rejected[name] })
		t, err = g.derivedTable(services, bindings, names)
		if err != nil {
			return nil, err
		}
	}
	changed := prev == nil || !maps.Equal(prev.services, services)
	if !changed && maps.Equal(prev.http, t.http) && maps.Equal(prev.tools, t.tools) && maps.EqualFunc(prev.groups, t.groups, slices.Equal[[]string]) {
		return rejected, nil
	}
	g.nextGen++
	t.gen = g.nextGen
	if changed {
		t.version = ApprovalRevision(services)
		g.State.Publish(t.version, func() { g.current.Store(t) })
		if prev != nil {
			select {
			case g.changes <- struct{}{}:
			default:
			}
		}
	} else {
		t.version = prev.version
		g.current.Store(t)
	}
	return rejected, nil
}
