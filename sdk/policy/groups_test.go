package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTenantGrantSnapshot(t *testing.T) {
	file := filepath.Join(t.TempDir(), "permissions.yaml")
	const raw = `version: v1
roles:
  OrderReader: [order.read]
  SupportReader: [ticket.read]
services:
  order: []
  support: []
`
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(raw)
	for _, svc := range []string{"gateway", "order", "support"} {
		if _, err := New(file, svc); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewForTenant(file, "gateway", "tenant"); err == nil {
		t.Fatal("missing tenant")
	}
	const groups = `
entraGroupRoles:
  tenant:
    'CORP\Order Readers': [OrderReader]
    'tickets': [SupportReader, OrderReader]
`
	write(raw + groups)
	s, err := NewForTenant(file, "gateway", "tenant")
	if err != nil {
		t.Fatal(err)
	}
	old := s.Grants(nil, []string{`CORP\Order Readers`, "tickets", "tickets"})
	if !old.Allows("order.read") || !old.Allows("ticket.read") || len(old.actions) != 2 {
		t.Fatal(old)
	}
	for _, name := range []string{"Order Readers", `CORP\OrderReaders`, "tickets ", "unknown"} {
		if s.Grants([]string{"OrderReader"}, []string{name}).Allows("order.read") {
			t.Fatal("untrusted role or fuzzy match", name)
		}
	}
	for _, bad := range []string{"", "other: {}", "tenant:", "tenant: {' ': [OrderReader]}", "tenant: {'*': [OrderReader]}", `tenant: {"a\tb": [OrderReader]}`, "tenant: {X: [Missing]}", "tenant: {X: []}"} {
		write(raw + "\nentraGroupRoles:\n  " + bad + "\n")
		if _, err := s.Reload(); err == nil || !s.Grants(nil, []string{"tickets"}).Allows("order.read") {
			t.Fatal("bad replacement", bad)
		}
		if bad != "" && bad != "other: {}" {
			if _, err := New(file, "order"); err == nil {
				t.Fatal("receiver accepted invalid map")
			}
		}
	}
	write(strings.Replace(raw, "v1", "v2", 1) + "\nentraGroupRoles:\n  tenant: {}\n")
	if _, err = s.Reload(); err != nil {
		t.Fatal(err)
	}
	revoked := s.Grants(nil, []string{"tickets"})
	if revoked.Version != "v2" || revoked.Allows("order.read") || old.Version != "v1" || !old.Allows("order.read") {
		t.Fatal("mixed policy versions")
	}
	write(strings.Replace(raw, "order.read", "order.new", 1) + groups)
	if _, err = s.Reload(); err != nil || !s.Grants(nil, []string{`CORP\Order Readers`}).Allows("order.new") {
		t.Fatal("grant and mapping update", err)
	}
}
