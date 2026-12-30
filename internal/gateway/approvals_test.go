package gateway

import (
	"path/filepath"
	"strings"
	"testing"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/internal/testkit"
)

func TestOnlyApprovalsReload(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "gateway.yaml")
	permissions := filepath.Join(dir, "permissions.yaml")
	testkit.Write(t, permissions, []byte("version: v1\nservices: {}\n"))
	p, err := policy.New(permissions, "gateway")
	testkit.Check(t, err)
	const base = `listen: :8443
metrics: :9090
tls: {cert: tls.crt, key: tls.key, ca: ca.crt, dns: gateway.test, companyDNS: gateway.example.com}
permissions: permissions.yaml
targets:
  notes: {protocols: [mcp]}
internal: {issuer: gateway, signingKey: internal.key, kid: k1, audience: shared}
entra: {tenant: tenant, application: api, scope: gateway.access}
`
	testkit.Write(t, file, []byte(base))
	cfg, err := config.GatewayArgs([]string{"--config=" + file, "--auth-mode=entra"})
	testkit.Check(t, err)
	g := Gateway{cfg: cfg}
	g.routes, err = routes.NewDerived(p, map[string]routes.Target{"notes": {Audience: "shared"}}, cfg.DiscoveryServices(), nil)
	testkit.Check(t, err)
	g.directory.BindPublisher(g.routes)
	digest := "sha256:" + strings.Repeat("f", 64)
	approved := strings.Replace(base, "[mcp]", "[mcp], approvedDigest: "+digest, 1)
	testkit.Write(t, file, []byte(approved))
	if changed, err := g.reloadApprovals(); err != nil || !changed {
		t.Fatalf("approval: %v", err)
	}
	revision := g.routes.State.Snapshot().Revision
	for _, bad := range []string{strings.Replace(approved, digest, "malformed", 1), strings.Replace(base, "shared", "other", 1), strings.Replace(base, "[mcp]", "[rest]", 1), base + "routes: routes.yaml\n"} {
		testkit.Write(t, file, []byte(bad))
		if changed, err := g.reloadApprovals(); err == nil || changed || g.routes.Services()["notes"].ApprovedDigest != digest || g.routes.State.Snapshot().Revision != revision {
			t.Fatal("invalid replacement changed approved settings")
		}
	}
	testkit.Write(t, file, []byte(base))
	if changed, err := g.reloadApprovals(); err != nil || !changed || g.routes.Services()["notes"].ApprovedDigest != "" {
		t.Fatalf("withdrawal: %v", err)
	}
}
