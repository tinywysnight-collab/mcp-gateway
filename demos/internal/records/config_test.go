package records

import (
	"path/filepath"
	"strings"
	"testing"

	"example.com/mcp-gateway/sdk/config"
	"example.com/mcp-gateway/sdk/testkit"
)

func TestConfigArgs(t *testing.T) {
	const settings = `listen: 127.0.0.1:8443
metrics: 127.0.0.1:9090
permissions: permissions.yaml
tls: {cert: tls.crt, key: tls.key, ca: ca.crt, dns: order.test, companyDNS: order.example.com}
issuer: gateway
audience: order
verify: {publicKey: internal.pem}
`
	dir := t.TempDir()
	file := filepath.Join(dir, "order.yaml")
	for _, tc := range []struct{ name, extra, component string }{
		{"local only", "", ""},
		{"automatic owners", "demoTenant: tenant\nautoDemoRecords: true", ""},
		{"automatic and fixed owners", "demoTenant: tenant\nautoDemoRecords: true\ndemoAlex: alex\ndemoSam: sam", ""},
		{"automatic without tenant", "autoDemoRecords: true", "demo_owners"},
		{"automatic local tenant", "demoTenant: local\nautoDemoRecords: true", "demo_owners"},
		{"automatic partial override", "demoTenant: tenant\nautoDemoRecords: true\ndemoSam: sam", "demo_owners"},
		{"tenant alone", "demoTenant: tenant", "demo_owners"},
		{"Entra owners", "demoTenant: tenant\ndemoAlex: alex\ndemoSam: sam", ""},
		{"missing tenant", "demoAlex: alex\ndemoSam: sam", "demo_owners"},
		{"local tenant", "demoTenant: local\ndemoAlex: alex\ndemoSam: sam", "demo_owners"},
		{"missing Alex", "demoTenant: tenant\ndemoSam: sam", "demo_owners"},
		{"missing Sam", "demoTenant: tenant\ndemoAlex: alex", "demo_owners"},
		{"same owner", "demoTenant: tenant\ndemoAlex: alex\ndemoSam: alex", "demo_owners"},
		{"unknown field", "demoUnknown: alex", "config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testkit.Write(t, file, []byte(settings+tc.extra))
			c, err := ConfigArgs("order", []string{"--config=" + file})
			if tc.component != "" {
				if err == nil || config.Component(err) != tc.component {
					t.Fatalf("expected a %s error, got %v", tc.component, err)
				}
				return
			}
			testkit.Check(t, err)
			if c.Verify.PublicKey != filepath.Join(dir, "internal.pem") || c.Permissions != filepath.Join(dir, "permissions.yaml") {
				t.Fatal("service paths were not resolved relative to the settings file")
			}
			if tc.extra != "" && c.DemoTenant != "tenant" {
				t.Fatal("incorrect demo tenant")
			}
			if c.AutoDemoRecords != strings.Contains(tc.extra, "autoDemoRecords: true") {
				t.Fatal("incorrect automatic record setting")
			}
			if strings.Contains(tc.extra, "demoAlex:") && (c.DemoAlex != "alex" || c.DemoSam != "sam") {
				t.Fatal("incorrect Entra owner settings")
			}
		})
	}
}
