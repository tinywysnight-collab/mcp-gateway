package records

import (
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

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


func TestBuildOrderAndTicketInvariants(t *testing.T) {
	for _, id := range []string{"42", "77", "100000000000000000", "100000000000000001", "100000000000000002"} {
		ord, ok := BuildOrder(id).(Order)
		if !ok || ord.OrderID != id || ord.OrderNumber == "" || ord.Title == "" || ord.Currency != "USD" || len(ord.Items) < 2 || len(ord.Timeline) != 4 || len(ord.Tags) == 0 {
			t.Fatalf("incomplete order %s: %+v", id, ord)
		}
		var qty int
		var sub float64
		for _, item := range ord.Items {
			if item.SKU == "" || item.Name == "" || item.Quantity <= 0 || math.Abs(float64(item.Quantity)*item.UnitPrice-item.LineTotal) > 0.001 {
				t.Fatalf("invalid order item in %s: %+v", id, item)
			}
			qty += item.Quantity
			sub += item.LineTotal
		}
		if qty != ord.ItemCount || math.Abs(sub-ord.Subtotal) > 0.001 || math.Abs(ord.Subtotal+ord.ShippingFee+ord.Tax-ord.Total) > 0.001 {
			t.Fatalf("order totals mismatch for %s: %+v", id, ord)
		}
		for _, ts := range []string{ord.CreatedAt, ord.UpdatedAt, ord.EstimatedDeliveryAt} {
			if _, err := time.Parse(time.RFC3339, ts); err != nil {
				t.Fatalf("non-RFC3339 order timestamp %q: %v", ts, err)
			}
		}
	}

	for _, id := range []string{"T8", "T9", "T100000000000000000", "T100000000000000001", "T100000000000000002"} {
		tk, ok := BuildTicket(id).(Ticket)
		if !ok || tk.TicketID != id || tk.TicketNumber == "" || tk.Subject == "" || tk.Summary == "" || tk.Priority == "" || tk.Severity == "" || len(tk.Checklist) < 3 || len(tk.Comments) < 2 || len(tk.Tags) == 0 {
			t.Fatalf("incomplete ticket %s: %+v", id, tk)
		}
		for _, ts := range []string{tk.CreatedAt, tk.UpdatedAt, tk.SLA.FirstResponseAt, tk.SLA.ResolveBy} {
			if _, err := time.Parse(time.RFC3339, ts); err != nil {
				t.Fatalf("non-RFC3339 ticket timestamp %q: %v", ts, err)
			}
		}
	}
}
