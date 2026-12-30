package catalog

import (
	"errors"
	"maps"
	"slices"
	"strings"

	"example.com/mcp-gateway/internal/routes"
)

// BindPublisher selects approval-based discovery. Call once during startup,
// before any refresh or observer is started. File-based catalogs leave it nil.
func (c *Catalog) BindPublisher(g *routes.Gateway) { c.publisher = g }

func bindings(active map[string]ServiceCatalog) map[string][]routes.Binding {
	out := make(map[string][]routes.Binding, len(active))
	for name, sc := range active {
		for _, key := range slices.Sorted(maps.Keys(sc.Operations)) {
			op := sc.Operations[key]
			if !op.Expose || !slices.Contains(op.Modes, "user") || strings.HasPrefix(key, ResourcePrefix) {
				continue
			}
			route := routes.Route{Permission: op.Permission, ResourceParam: op.ResourceParam}
			if op.Tool != nil {
				route.Tool = op.ID
			} else {
				route.Method, route.Path, _ = strings.Cut(key, " ")
			}
			out[name] = append(out[name], routes.Binding{Route: route, Groups: op.Groups})
		}
	}
	return out
}

func (c *Catalog) removeLocked(name string) {
	delete(c.staleUntil, name)
	delete(c.services, name)
	delete(c.sources, name)
	delete(c.updated, name)
	delete(c.fingerprints, name)
	delete(c.quarantined, name)
	delete(c.stateful, name)
}

// ReplaceApprovals withdraws all changed services before the next network
// pass. No old discovery or cached MCP view may authorize a replacement.
func (c *Catalog) ReplaceApprovals(services map[string]routes.Service) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.publisher == nil {
		return false, errors.New("missing approval publisher")
	}
	prev := c.publisher.Services()
	if maps.Equal(prev, services) {
		return false, nil
	}
	if len(prev) != len(services) {
		return false, errors.New("target changes require restart")
	}
	active := maps.Clone(c.services)
	for name, old := range prev {
		next, ok := services[name]
		if old != next {
			delete(active, name)
		}
		old.ApprovedDigest = next.ApprovedDigest
		if !ok || old != next {
			return false, errors.New("target changes require restart")
		}
	}
	if _, err := c.publisher.PublishApproved(services, bindings(active)); err != nil {
		return false, err
	}
	for name := range prev {
		if prev[name] != services[name] {
			c.removeLocked(name)
		}
	}
	c.nextExpiry = computeNextExpiry(c.staleUntil)
	c.gen++
	return true, nil
}
