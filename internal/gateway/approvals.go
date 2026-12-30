package gateway

import (
	"context"
	"errors"
	"maps"
	"os"
	"reflect"
	"time"

	"example.com/mcp-gateway/internal/config"
)

func (g *Gateway) watchApprovals(ctx context.Context) {
	g.routes.State.Watch(ctx, []string{g.cfg.SettingsFile}, 30*time.Second, g.Monitor.Events(), "routes", g.reloadApprovals)
}

// Settings are parsed by the startup validator. Only approvals can change
// without rebuilding transports, authentication providers and signing keys.
func (g *Gateway) reloadApprovals() (changed bool, err error) {
	defer func() {
		if !changed {
			if err != nil {
				raw, _ := os.ReadFile(g.cfg.SettingsFile)
				g.routes.State.Checked(err, raw)
			} else {
				g.routes.State.Checked(nil)
			}
		}
	}()
	next, err := config.GatewayArgs([]string{"--config=" + g.cfg.SettingsFile, "--auth-mode=" + g.cfg.Mode})
	if err != nil {
		return false, err
	}
	comparison := g.cfg
	comparison.Targets = maps.Clone(g.cfg.Targets)
	for name, t := range comparison.Targets {
		t.ApprovedDigest = next.Targets[name].ApprovedDigest
		comparison.Targets[name] = t
	}
	if !reflect.DeepEqual(comparison, next) {
		return false, errors.New("settings changes beyond approvals require restart")
	}
	return g.directory.ReplaceApprovals(next.DiscoveryServices())
}
