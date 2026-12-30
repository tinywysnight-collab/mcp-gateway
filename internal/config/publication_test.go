package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiscoverySettings(t *testing.T) {
	f := filepath.Join(t.TempDir(), "gateway.yaml")
	load := func(body string) (Gateway, error) {
		t.Helper()
		if err := os.WriteFile(f, []byte(body+entra), 0600); err != nil {
			t.Fatal(err)
		}
		return GatewayArgs([]string{"--config=" + f, "--auth-mode=entra"})
	}
	derived := strings.Replace(strings.Replace(base, "routes: routes.yaml\n", "", 1), "audience: orders", "protocols: [rest, mcp]", 1)
	c, err := load(derived)
	if err != nil {
		t.Fatal(err)
	}
	order := c.Targets["order"]
	if order.ServerName != "order.business.svc.cluster.local" || order.Address != order.ServerName+":8443" || order.OpenAPI != "/openapi.json" || order.MCP != "/mcp" || order.Audience != "order-api" || c.Routes != "" || order.ApprovedDigest != "" {
		t.Fatalf("wrong defaults: %+v", order)
	}
	shared := strings.Replace(derived, "issuer: internal", "issuer: internal, audience: shared", 1)
	multi := strings.Replace(shared, "targets: {order: {protocols: [rest, mcp]}}", `targets:
  order: {protocols: [rest], address: "127.0.0.1:5443", serverName: order.test, openapi: /spec, approvedDigest: sha256:`+strings.Repeat("a", 64)+`}
  stock: {protocols: [mcp], audience: stock-only, mcp: /api/mcp}
  public: {protocols: [mcp], anonymous: true}
toolGroupSettings:
  public: {auth: none}`, 1)
	c, err = load(multi)
	if err != nil {
		t.Fatal(err)
	}
	s := c.DiscoveryServices()
	if s["order"].MCP != "" || s["order"].OpenAPI != "/spec" || s["stock"].OpenAPI != "" || s["stock"].MCP != "/api/mcp" || c.Targets["order"].Audience != "shared" || c.Targets["stock"].Audience != "stock-only" || c.Targets["public"].Audience != "" || !s["public"].Anonymous {
		t.Fatalf("overrides: %+v", c.Targets)
	}
	for _, fields := range []string{
		"", "protocols: [rest, null]", "protocols: [rest, rest]", "protocols: [rest, other]", "protocols: [graphql]", "protocols: [mcp], openapi: /spec", "protocols: [rest], mcp: /mcp",
		"protocols: [rest], anonymous: true", "protocols: [mcp], anonymous: true, audience: public",
		"protocols: [rest], address: invalid", "protocols: [rest], address: 'admin@server:80'", "protocols: [rest], address: 'host:0'",
		"protocols: [mcp], serverName: '*'", "protocols: [mcp], mcp: /a/../metrics", "protocols: [rest], openapi: //other", "protocols: [rest], openapi: /metrics", "protocols: [rest], audience: 'bad aud'",
		"protocols: [mcp], approvedDigest: latest", "protocols: [mcp], approvedDigest: sha256:" + strings.Repeat("A", 64),
	} {
		if _, err := load(strings.Replace(shared, "protocols: [rest, mcp]", fields, 1)); err == nil {
			t.Errorf("accepted %q", fields)
		}
	}
	for _, extra := range []string{"routes: routes.yaml\n", "toolGroupSettings: {notes: {auth: public}}\n", "toolGroupSettings: {a/b: {auth: none}}\n"} {
		if _, err := load(derived + extra); err == nil {
			t.Errorf("accepted %q", extra)
		}
	}
}
