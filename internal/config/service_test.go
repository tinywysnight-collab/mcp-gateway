package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const serviceYAML = `listen: 127.0.0.1:8443
metrics: 127.0.0.1:9090
permissions: permissions.yaml
tls:
  cert: tls/cert.pem
  key: tls/key.pem
  ca: tls/ca.pem
  dns: order.test
  companyDNS: order.example.com
issuer: gateway
audience: order
verify:
  publicKey: keys/verify.pem
  kid: internal
`

func TestServiceArgs(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "order.yaml")
	load := func(t *testing.T, doc string) (Service, error) {
		t.Helper()
		if err := os.WriteFile(file, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		return ServiceArgs("order", []string{"--config=" + file})
	}
	c, err := load(t, serviceYAML)
	if err != nil {
		t.Fatal(err)
	}
	if c.Permissions != filepath.Join(dir, "permissions.yaml") ||
		c.TLS.Cert != filepath.Join(dir, "tls/cert.pem") ||
		c.TLS.Key != filepath.Join(dir, "tls/key.pem") ||
		c.TLS.CA != filepath.Join(dir, "tls/ca.pem") ||
		c.Verify.PublicKey != filepath.Join(dir, "keys/verify.pem") {
		t.Fatal("paths must resolve relative to the configuration file")
	}
	if c.Issuer != "gateway" || c.Audience != "order" || c.Verify.Kid != "internal" || c.TLS.CompanyDNS != "order.example.com" {
		t.Fatal("incorrect service identity or verification settings")
	}
	noMetricsDoc := strings.Replace(serviceYAML, "metrics: 127.0.0.1:9090\n", "healthListen: 127.0.0.1:8081\ndrainDelay: 5s\n", 1)
	if noMetrics, err := load(t, noMetricsDoc); err != nil || noMetrics.HealthListen != "127.0.0.1:8081" || noMetrics.DrainDelay == nil {
		t.Fatalf("expected metrics-free service config to succeed: %v", err)
	}
	for _, tc := range []struct {
		name, old, replacement, component string
	}{
		{"missing listen", "listen: 127.0.0.1:8443", "", "listener"},
		{"invalid metrics", "metrics: 127.0.0.1:9090", "metrics: bad-port", "listener"},
		{"shared listener", "127.0.0.1:9090", "127.0.0.1:8443", "metrics"},
		{"shared health listener", "metrics: 127.0.0.1:9090", "healthListen: 127.0.0.1:8443", "health_listener"},
		{"negative drain delay", "metrics: 127.0.0.1:9090", "drainDelay: -1s", "drainDelay"},
		{"missing permissions", "permissions: permissions.yaml", "", "permissions"},
		{"missing TLS key", "key: tls/key.pem", "", "tls"},
		{"missing company DNS", "companyDNS: order.example.com", "", "tls"},
		{"missing issuer", "issuer: gateway", "", "internal_verifier"},
		{"missing audience", "audience: order", "", "internal_verifier"},
		{"missing key source", "publicKey: keys/verify.pem", "", "internal_verifier"},
		{"two key sources", "kid: internal", "keysURL: https://keys.test/jwks", "internal_verifier"},
		{"invalid algorithm", "kid: internal", "kid: internal\n  algorithm: HS256", "internal_verifier"},
		{"unknown field", "kid: internal", "unknown: value", "config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(t, strings.Replace(serviceYAML, tc.old, tc.replacement, 1))
			if err == nil {
				t.Fatal("invalid configuration accepted")
			}
			if got := Component(fmt.Errorf("startup: %w", err)); got != tc.component {
				t.Fatalf("got component %q, want %q", got, tc.component)
			}
		})
	}
}
