package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const base = `listen: 127.0.0.1:8443
metrics: 127.0.0.1:9090
tls: {cert: tls.crt, key: tls.key, ca: ca.crt, dns: gateway.test, companyDNS: gateway.example.com}
routes: routes.yaml
permissions: permissions.yaml
targets: {order: {audience: orders}}
internal: {issuer: internal, signingKey: internal.key, kid: s1}
`
const local = `local: {users: users.yaml, issuer: local, audience: gateway, signingKey: local.key, kid: c1, verify: {publicKey: client.pem, kid: c1}}
`
const entra = `entra: {tenant: tenant, application: api, scope: gateway.access}
`

func TestStartupMode(t *testing.T) {
	dir := t.TempDir()
	load := func(content string, args ...string) (Gateway, error) {
		f := filepath.Join(dir, "gateway.yaml")
		if err := os.WriteFile(f, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return GatewayArgs(append([]string{"--config=" + f}, args...))
	}
	for _, args := range [][]string{nil, {"--auth-mode=local", "--auth-mode=local"}, {"--auth-mode=local", "--auth-mode=entra"}, {"--auth-mode=local,entra"}, {"--auth-mode="}, {"--auth-mode=other"}} {
		if _, err := load(base+local+entra, args...); err == nil || Component(err) != "auth-mode" {
			t.Fatal("expected an auth-mode error", args)
		}
	}
	for _, mode := range []string{"local", "entra"} {
		flag := "--auth-mode=" + mode
		if _, err := load(base, flag); err == nil || Component(err) != mode {
			t.Fatal("expected an error identifying missing settings for", mode)
		}
		c, err := load(base+local+entra, flag)
		if err != nil || c.Mode != mode || (c.Local == nil) != (mode == "entra") || (c.Entra == nil) != (mode == "local") {
			t.Fatal("wrong provider", mode, err)
		}
		if c.Routes != filepath.Join(dir, "routes.yaml") {
			t.Fatal("wrong base directory")
		}
	}
}

func TestEntraOAuthConfig(t *testing.T) {
	dir := t.TempDir()
	load := func(extra string) (Gateway, error) {
		f := filepath.Join(dir, "gateway.yaml")
		if err := os.WriteFile(f, []byte(base+extra), 0600); err != nil {
			t.Fatal(err)
		}
		return GatewayArgs([]string{"--config=" + f, "--auth-mode=entra"})
	}
	good := `entra:
  tenant: tenant
  application: api
  scope: gateway.access
  oauth:
    publicURL: https://gateway.example.com
    clientSecretFile: oauth/client-secret
    stateKeyFile: oauth/state-key
    allowedRedirectURIs: [https://vscode.dev/redirect]
`
	c, err := load(good)
	if err != nil {
		t.Fatal(err)
	}
	if c.Entra.OAuth.IssuerURL != "https://gateway.example.com" ||
		c.Entra.OAuth.ClientSecretFile != filepath.Join(dir, "oauth/client-secret") ||
		c.Entra.OAuth.StateKeyFile != filepath.Join(dir, "oauth/state-key") {
		t.Fatalf("unexpected oauth config: %+v", c.Entra.OAuth)
	}
	for _, tc := range []struct{ name, old, repl string }{
		{"path publicURL", "https://gateway.example.com", "https://gateway.example.com/nested"},
		{"invalid origin", "allowedRedirectURIs: [https://vscode.dev/redirect]", "allowedBrowserOrigins: [https://vscode.dev/redirect]"},
		{"script with authority", "https://vscode.dev/redirect", "javascript://host/x"},
		{"data with authority", "https://vscode.dev/redirect", "data://host/x"},
		{"script redirect", "https://vscode.dev/redirect", "javascript:alert(1)"},
		{"http publicURL", "https://gateway.example.com", "http://gateway.example.com"},
		{"trailing slash", "https://gateway.example.com", "https://gateway.example.com/"},
		{"missing secret", "clientSecretFile: oauth/client-secret", ""},
		{"missing state key", "stateKeyFile: oauth/state-key", ""},
		{"http redirect", "https://vscode.dev/redirect", "http://evil.example.com/cb"},
		{"wildcard redirect", "https://vscode.dev/redirect", "https://*.example.com/cb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := load(strings.Replace(good, tc.old, tc.repl, 1)); err == nil || Component(err) != "entra_oauth" {
				t.Fatalf("expected entra_oauth error, got %v (component=%s)", err, Component(err))
			}
		})
	}
}

func TestPreauthorizedClients(t *testing.T) {
	for _, clients := range []map[string][]string{
		{}, {"vscode": {}}, {"bad id": {"https://vscode.dev/redirect"}},
		{"client": {"http://nonlocal.example.org/callback"}},
		{"client": {"http://127.0.0.1:5000/callback"}},
		{"client": {"https://*.example.org/callback"}},
		{"client": {"https://evil@example.org/callback"}},
		{"client": {"https://example.org/callback?next=/other"}},
		{"client": {"app://auth/redirect"}},
	} {
		if (EntraOAuth{PreauthorizedClients: clients}).ValidateClients() == nil {
			t.Fatal("accepted unsafe client configuration")
		}
	}
}

func TestAnonymousTargetConfig(t *testing.T) {
	dir := t.TempDir()
	load := func(targets string) (Gateway, error) {
		f := filepath.Join(dir, "gateway.yaml")
		content := strings.Replace(base, "targets: {order: {audience: orders}}", targets, 1) + local
		if err := os.WriteFile(f, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return GatewayArgs([]string{"--config=" + f, "--auth-mode=local"})
	}
	c, err := load("targets:\n  order: {audience: orders}\n  a2ui: {anonymous: true, serverName: a2ui.test}")
	if err != nil {
		t.Fatalf("valid anonymous target rejected: %v", err)
	}
	if !c.Targets["a2ui"].Anonymous || c.Targets["a2ui"].Audience != "" || c.Targets["a2ui"].ServerName != "a2ui.test" {
		t.Fatalf("unexpected target config: %+v", c.Targets["a2ui"])
	}
	for _, tc := range []struct {
		name, targets string
	}{
		{"anonymous with audience", "targets:\n  order: {audience: orders}\n  a2ui: {anonymous: true, audience: a2ui-api}"},
		{"non-anonymous without audience", "targets:\n  order: {audience: orders}\n  a2ui: {serverName: a2ui.test}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := load(tc.targets); err == nil || Component(err) != "targets" {
				t.Fatalf("expected targets error, got %v (component=%s)", err, Component(err))
			}
		})
	}
}
