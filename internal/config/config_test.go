package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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
		if mode == "local" {
			t.Setenv(LocalAuthEnvVar, LocalAuthDevValue)
		}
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

func TestLocalAuthGuard(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "gateway.yaml")
	if err := os.WriteFile(f, []byte(base+local+entra), 0600); err != nil {
		t.Fatal(err)
	}
	for _, val := range []string{"", "true", "production", "dev"} {
		t.Run("reject_"+val, func(t *testing.T) {
			t.Setenv(LocalAuthEnvVar, val)
			if _, err := GatewayArgs([]string{"--config=" + f, "--auth-mode=local"}); err == nil || Component(err) != "auth-mode" {
				t.Fatalf("expected auth-mode error for %q, got %v (component=%s)", val, err, Component(err))
			}
		})
	}
	t.Run("entra_unaffected_without_env", func(t *testing.T) {
		t.Setenv(LocalAuthEnvVar, "")
		if _, err := GatewayArgs([]string{"--config=" + f, "--auth-mode=entra"}); err != nil {
			t.Fatalf("entra mode should not require %s: %v", LocalAuthEnvVar, err)
		}
	})
	t.Run("local_allowed_with_development", func(t *testing.T) {
		t.Setenv(LocalAuthEnvVar, LocalAuthDevValue)
		c, err := GatewayArgs([]string{"--config=" + f, "--auth-mode=local"})
		if err != nil {
			t.Fatalf("local mode with %s=%s failed: %v", LocalAuthEnvVar, LocalAuthDevValue, err)
		}
		wantCap := min(4, max(2, runtime.GOMAXPROCS(0)))
		if c.Local.MaxConcurrentLogins != wantCap || c.Local.MaxConcurrentLogins > 4 {
			t.Fatalf("unexpected default maxConcurrentLogins=%d, want %d (<=4)", c.Local.MaxConcurrentLogins, wantCap)
		}
	})
}

func TestResilienceAndTimeoutConfig(t *testing.T) {
	dir := t.TempDir()
	load := func(extra string) (Gateway, error) {
		f := filepath.Join(dir, "gateway.yaml")
		if err := os.WriteFile(f, []byte(base+entra+extra), 0600); err != nil {
			t.Fatal(err)
		}
		return GatewayArgs([]string{"--config=" + f, "--auth-mode=entra"})
	}

	// Defaults when omitted.
	def, err := load("")
	if err != nil {
		t.Fatalf("default config rejected: %v", err)
	}
	if def.EffectiveMaxInflightRequests() != DefaultMaxInflightRequests {
		t.Fatalf("maxInflight=%d", def.EffectiveMaxInflightRequests())
	}
	eff := def.EffectiveTargetResilience("order")
	if eff.MaxConcurrentRequests != DefaultMaxConcurrentRequests ||
		eff.Circuit.ConsecutiveFailures != DefaultCircuitConsecutiveFailures ||
		eff.Circuit.FailureRatio != DefaultCircuitFailureRatio ||
		eff.Circuit.MinRequests != DefaultCircuitMinRequests ||
		eff.Circuit.Window != DefaultCircuitWindow ||
		eff.Circuit.OpenDuration != DefaultCircuitOpenDuration ||
		eff.Circuit.HalfOpenProbes != DefaultCircuitHalfOpenProbes ||
		eff.RetryBudget.Ratio != DefaultRetryBudgetRatio ||
		eff.RetryBudget.MinRetries != DefaultRetryBudgetMinRetries ||
		eff.RetryBudget.Window != DefaultRetryBudgetWindow {
		t.Fatalf("unexpected resilience defaults: %+v", eff)
	}
	if def.EffectiveRESTTimeout("order") != DefaultRESTTimeout ||
		def.EffectiveMCPTimeout("order") != DefaultMCPTimeout ||
		def.EffectiveDrainDelay() != DefaultDrainDelay ||
		def.EffectiveShutdownTimeout() != DefaultShutdownTimeout ||
		def.TrustedProxyHops != 0 ||
		def.Entra.EffectiveMaxKeyAge() != DefaultEntraMaxKeyAge {
		t.Fatalf("unexpected timeout/drain/entra defaults: %+v", def)
	}

	// Global + partial per-target overrides replace only set fields.
	overrideYAML := strings.Replace(base, "targets: {order: {audience: orders}}", `targets:
  order:
    audience: orders
    restTimeout: 35s
    mcpTimeout: 60s
    resilience:
      maxConcurrentRequests: 64
      circuit:
        openDuration: 45s
  other:
    audience: others`, 1) + `entra: {tenant: tenant, application: api, scope: gateway.access, maxKeyAge: 12h}
drainDelay: 10s
shutdownTimeout: 25s
trustedProxyHops: 2
resilience:
  maxInflightRequests: 256
  maxConcurrentRequests: 96
  circuit:
    consecutiveFailures: 8
    failureRatio: 0.4
    minRequests: 30
    window: 15s
    openDuration: 20s
    halfOpenProbes: 2
  retryBudget:
    ratio: 0.15
    minRetries: 5
    window: 20s
`
	f := filepath.Join(dir, "override.yaml")
	if err := os.WriteFile(f, []byte(overrideYAML), 0600); err != nil {
		t.Fatal(err)
	}
	ov, err := GatewayArgs([]string{"--config=" + f, "--auth-mode=entra"})
	if err != nil {
		t.Fatalf("override config rejected: %v", err)
	}
	if ov.EffectiveMaxInflightRequests() != 256 || ov.EffectiveDrainDelay() != 10*time.Second ||
		ov.EffectiveShutdownTimeout() != 25*time.Second || ov.TrustedProxyHops != 2 ||
		ov.Entra.EffectiveMaxKeyAge() != 12*time.Hour {
		t.Fatalf("unexpected global overrides: %+v", ov)
	}
	orderEff := ov.EffectiveTargetResilience("order")
	if orderEff.MaxConcurrentRequests != 64 ||
		orderEff.Circuit.OpenDuration != 45*time.Second ||
		orderEff.Circuit.ConsecutiveFailures != 8 ||
		orderEff.Circuit.FailureRatio != 0.4 ||
		orderEff.Circuit.HalfOpenProbes != 2 ||
		orderEff.RetryBudget.Ratio != 0.15 {
		t.Fatalf("partial target override did not inherit global fields: %+v", orderEff)
	}
	otherEff := ov.EffectiveTargetResilience("other")
	if otherEff.MaxConcurrentRequests != 96 || otherEff.Circuit.OpenDuration != 20*time.Second {
		t.Fatalf("unoverridden target did not inherit global resilience: %+v", otherEff)
	}
	if ov.EffectiveRESTTimeout("order") != 35*time.Second || ov.EffectiveMCPTimeout("order") != 60*time.Second ||
		ov.EffectiveRESTTimeout("other") != DefaultRESTTimeout || ov.EffectiveMCPTimeout("other") != DefaultMCPTimeout ||
		ov.MaxEffectiveForwardTimeout() != 60*time.Second {
		t.Fatalf("unexpected effective timeouts")
	}

	// Table of invalid values.
	badCases := []struct {
		name, yaml, wantComp string
	}{
		{"global restTimeout > 300s", base + entra + "restTimeout: 301s\n", "restTimeout"},
		{"drainDelay zero", base + entra + "drainDelay: 0s\n", "drainDelay"},
		{"drainDelay negative", base + entra + "drainDelay: -1s\n", "drainDelay"},
		{"shutdownTimeout zero", base + entra + "shutdownTimeout: 0s\n", "shutdownTimeout"},
		{"trustedProxyHops negative", base + entra + "trustedProxyHops: -1\n", "trustedProxyHops"},
		{"maxInflight zero", base + entra + "resilience: {maxInflightRequests: 0}\n", "resilience"},
		{"maxConcurrent negative", base + entra + "resilience: {maxConcurrentRequests: -2}\n", "resilience"},
		{"circuit consecutive zero", base + entra + "resilience: {circuit: {consecutiveFailures: 0}}\n", "resilience"},
		{"circuit ratio zero", base + entra + "resilience: {circuit: {failureRatio: 0}}\n", "resilience"},
		{"circuit ratio > 1", base + entra + "resilience: {circuit: {failureRatio: 1.1}}\n", "resilience"},
		{"circuit minRequests zero", base + entra + "resilience: {circuit: {minRequests: 0}}\n", "resilience"},
		{"circuit window zero", base + entra + "resilience: {circuit: {window: 0s}}\n", "resilience"},
		{"circuit openDuration negative", base + entra + "resilience: {circuit: {openDuration: -5s}}\n", "resilience"},
		{"circuit halfOpenProbes zero", base + entra + "resilience: {circuit: {halfOpenProbes: 0}}\n", "resilience"},
		{"retryBudget ratio zero", base + entra + "resilience: {retryBudget: {ratio: 0}}\n", "resilience"},
		{"retryBudget ratio > 1", base + entra + "resilience: {retryBudget: {ratio: 1.5}}\n", "resilience"},
		{"retryBudget minRetries zero", base + entra + "resilience: {retryBudget: {minRetries: 0}}\n", "resilience"},
		{"retryBudget window zero", base + entra + "resilience: {retryBudget: {window: 0s}}\n", "resilience"},
		{"entra maxKeyAge zero", base + "entra: {tenant: tenant, application: api, scope: gateway.access, maxKeyAge: 0s}\n", "entra"},
		{"entra maxKeyAge negative", base + "entra: {tenant: tenant, application: api, scope: gateway.access, maxKeyAge: -1m}\n", "entra"},
		{"target restTimeout zero", strings.Replace(base, "targets: {order: {audience: orders}}", "targets: {order: {audience: orders, restTimeout: 0s}}", 1) + entra, "targets"},
		{"target restTimeout > 300s", strings.Replace(base, "targets: {order: {audience: orders}}", "targets: {order: {audience: orders, restTimeout: 301s}}", 1) + entra, "targets"},
		{"target mcpTimeout negative", strings.Replace(base, "targets: {order: {audience: orders}}", "targets: {order: {audience: orders, mcpTimeout: -1s}}", 1) + entra, "targets"},
		{"target mcpTimeout > 300s", strings.Replace(base, "targets: {order: {audience: orders}}", "targets: {order: {audience: orders, mcpTimeout: 301s}}", 1) + entra, "targets"},
		{"target circuit ratio > 1", strings.Replace(base, "targets: {order: {audience: orders}}", "targets: {order: {audience: orders, resilience: {circuit: {failureRatio: 2}}}}", 1) + entra, "targets"},
		{"target maxConcurrent zero", strings.Replace(base, "targets: {order: {audience: orders}}", "targets: {order: {audience: orders, resilience: {maxConcurrentRequests: 0}}}", 1) + entra, "targets"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			bf := filepath.Join(dir, "bad.yaml")
			if err := os.WriteFile(bf, []byte(tc.yaml), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := GatewayArgs([]string{"--config=" + bf, "--auth-mode=entra"}); err == nil || Component(err) != tc.wantComp {
				t.Fatalf("expected %s error, got err=%v component=%q", tc.wantComp, err, Component(err))
			}
		})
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
	t.Setenv(LocalAuthEnvVar, LocalAuthDevValue)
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

func TestMCPPageSizeConfig(t *testing.T) {
	t.Setenv(LocalAuthEnvVar, LocalAuthDevValue)
	dir := t.TempDir()
	load := func(extra string) (Gateway, error) {
		f := filepath.Join(dir, "gateway.yaml")
		if err := os.WriteFile(f, []byte(base+local+extra), 0600); err != nil {
			t.Fatal(err)
		}
		return GatewayArgs([]string{"--config=" + f, "--auth-mode=local"})
	}
	for _, tc := range []struct {
		name, extra string
		want        int
	}{
		{"omitted uses default", "", DefaultMCPPageSize},
		{"zero uses default", "mcpPageSize: 0\n", DefaultMCPPageSize},
		{"explicit single item", "mcpPageSize: 1\n", 1},
		{"explicit max", "mcpPageSize: 256\n", MaxMCPPageSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := load(tc.extra)
			if err != nil || c.MCPPageSize != tc.want {
				t.Fatalf("got pageSize=%d err=%v, want %d", c.MCPPageSize, err, tc.want)
			}
		})
	}
	for _, bad := range []string{"mcpPageSize: -1\n", "mcpPageSize: 257\n"} {
		if _, err := load(bad); err == nil || Component(err) != "mcpPageSize" {
			t.Fatalf("expected mcpPageSize error for %q, got %v (component=%s)", bad, err, Component(err))
		}
	}
	c, err := load("")
	if err != nil || c.RESTTimeout != DefaultRESTTimeout || c.CatalogMaxStale != DefaultCatalogMaxStale || c.Local.MaxConcurrentLogins != DefaultMaxConcurrentLogins() {
		t.Fatalf("unexpected defaults: rest=%v stale=%v logins=%d err=%v", c.RESTTimeout, c.CatalogMaxStale, c.Local.MaxConcurrentLogins, err)
	}
	if _, err := load("restTimeout: -1s\n"); err == nil || Component(err) != "restTimeout" {
		t.Fatalf("expected restTimeout error, got %v", err)
	}
	if _, err := load("catalogMaxStale: -1s\n"); err == nil || Component(err) != "catalogMaxStale" {
		t.Fatalf("expected catalogMaxStale error, got %v", err)
	}
}

func TestEntraMaxKeyAgeMinimum15Minutes(t *testing.T) {
	dir := t.TempDir()
	loadEntra := func(extra string) (Gateway, error) {
		f := filepath.Join(dir, "gateway-entra.yaml")
		doc := base + "entra:\n  tenant: 11111111-1111-4111-8111-111111111111\n  application: app\n  scope: gateway.access\n" + extra
		if err := os.WriteFile(f, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		return GatewayArgs([]string{"--config=" + f, "--auth-mode=entra"})
	}
	for _, bad := range []string{"  maxKeyAge: 0s\n", "  maxKeyAge: 1m\n", "  maxKeyAge: 14m59s\n"} {
		if _, err := loadEntra(bad); err == nil || Component(err) != "entra" {
			t.Fatalf("expected entra maxKeyAge rejection for %q, got %v (component=%s)", bad, err, Component(err))
		}
	}
	c, err := loadEntra("  maxKeyAge: 15m\n")
	if err != nil || c.Entra.EffectiveMaxKeyAge() != 15*time.Minute {
		t.Fatalf("15m maxKeyAge rejected: cfg=%v err=%v", c.Entra, err)
	}
}
