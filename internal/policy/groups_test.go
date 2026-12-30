package policy

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"log/slog"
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

func TestRoleAndPermissionValidation(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "permissions.yaml")
	badStart := filepath.Join(dir, "bad.yaml")
	const valid = `version: v1
roles:
  OrderReader: [order.read]
  SupportReader: [ticket.read]
services:
  order:
    - {caller: gateway.test, action: order.read}
entraGroupRoles:
  tenant:
    'CORP\Order Readers': [OrderReader]
    'CORP\Support Team': [SupportReader]
`
	write := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(file, valid)
	localStore, err := New(file, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	entraStore, err := NewForTenant(file, "gateway", "tenant")
	if err != nil {
		t.Fatal(err)
	}
	svcStore, err := New(file, "order")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, roles string
	}{
		{"space in role", "  'Order Reader': [order.read]\n  OrderReader: [order.read]"},
		{"leading space in role", "  ' OrderReader': [order.read]\n  OrderReader: [order.read]"},
		{"tab in role", "  \"OrderReader\\t\": [order.read]\n  OrderReader: [order.read]"},
		{"wildcard role", "  '*': [order.read]\n  OrderReader: [order.read]"},
		{"prefix wildcard role", "  'Order*': [order.read]\n  OrderReader: [order.read]"},
		{"wildcard permission", "  OrderReader: ['*']"},
		{"partial wildcard permission", "  OrderReader: ['order.*']"},
		{"space in permission", "  OrderReader: ['order read']"},
		{"trailing space in permission", "  OrderReader: ['order.read ']"},
		{"tab in permission", "  OrderReader: [\"order.read\\t\"]"},
		{"empty permission", "  OrderReader: ['']"},
		{"null permission list", "  OrderReader:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := strings.Replace(valid, "version: v1", "version: v2", 1)
			doc = strings.Replace(doc, "  OrderReader: [order.read]", tc.roles, 1)
			write(badStart, doc)
			if _, err := New(badStart, "gateway"); err == nil {
				t.Fatalf("expected local gateway startup error for %s", tc.name)
			}
			if _, err := NewForTenant(badStart, "gateway", "tenant"); err == nil {
				t.Fatalf("expected entra gateway startup error for %s", tc.name)
			}
			if _, err := New(badStart, "order"); err == nil {
				t.Fatalf("expected service startup error for %s", tc.name)
			}

			write(file, doc)
			for _, st := range []*Store{localStore, entraStore, svcStore} {
				if changed, err := st.Reload(); err == nil || changed {
					t.Fatalf("expected reload error for %s, got changed=%v err=%v", tc.name, changed, err)
				}
			}
			if ver, ok := localStore.CheckRole([]string{"OrderReader"}, "order.read"); ver != "v1" || !ok {
				t.Fatalf("local store lost v1 grant after %s: ver=%q ok=%v", tc.name, ver, ok)
			}
			eg := entraStore.Grants(nil, []string{`CORP\Order Readers`})
			if eg.Version != "v1" || !eg.Allows("order.read") {
				t.Fatalf("entra store lost v1 grant after %s: %+v", tc.name, eg)
			}
		})
	}

	// Explicit [] revocation succeeds while keeping Entra group names with spaces intact.
	revokedDoc := strings.Replace(valid, "version: v1", "version: v3", 1)
	revokedDoc = strings.Replace(revokedDoc, "  OrderReader: [order.read]", "  OrderReader: []", 1)
	write(file, revokedDoc)
	if changed, err := localStore.Reload(); err != nil || !changed {
		t.Fatalf("expected valid empty-list revocation on local store, got changed=%v err=%v", changed, err)
	}
	if changed, err := entraStore.Reload(); err != nil || !changed {
		t.Fatalf("expected valid empty-list revocation on entra store, got changed=%v err=%v", changed, err)
	}
	if ver, ok := localStore.CheckRole([]string{"OrderReader"}, "order.read"); ver != "v3" || ok {
		t.Fatalf("expected v3 revocation on local store, got ver=%q ok=%v", ver, ok)
	}
	eg := entraStore.Grants(nil, []string{`CORP\Order Readers`, `CORP\Support Team`})
	if eg.Version != "v3" || eg.Allows("order.read") || !eg.Allows("ticket.read") {
		t.Fatalf("expected OrderReader revoked and Support Team preserved at v3, got %+v", eg)
	}
}

func TestPolicyRejectsReservedRolePermissions(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "permissions.yaml")
	badStart := filepath.Join(dir, "bad.yaml")
	const valid = `version: v1
roles:
  OrderReader: [order.read]
services:
  gateway:
    - {caller: prometheus.test, action: metrics.read}
  order:
    - {caller: gateway.test, action: catalog.read}
    - {caller: gateway.test, action: order.read}
entraGroupRoles:
  tenant:
    'CORP\Order Readers': [OrderReader]
`
	if err := os.WriteFile(file, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	localStore, err := New(file, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	entraStore, err := NewForTenant(file, "gateway", "tenant")
	if err != nil {
		t.Fatal(err)
	}
	svcStore, err := New(file, "order")
	if err != nil {
		t.Fatal(err)
	}

	for _, reserved := range []string{"catalog.read", "metrics.read", "auth.login"} {
		t.Run(reserved, func(t *testing.T) {
			doc := strings.Replace(valid, "version: v1", "version: v2", 1)
			doc = strings.Replace(doc, "OrderReader: [order.read]", "OrderReader: [order.read, "+reserved+"]", 1)
			if err := os.WriteFile(badStart, []byte(doc), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := New(badStart, "gateway"); err == nil {
				t.Fatalf("New accepted reserved role action %s", reserved)
			}
			if _, err := NewForTenant(badStart, "gateway", "tenant"); err == nil {
				t.Fatalf("NewForTenant accepted reserved role action %s", reserved)
			}
			if _, err := New(badStart, "order"); err == nil {
				t.Fatalf("service New accepted reserved role action %s", reserved)
			}

			if err := os.WriteFile(file, []byte(doc), 0600); err != nil {
				t.Fatal(err)
			}
			for _, st := range []*Store{localStore, entraStore, svcStore} {
				if changed, err := st.Reload(); err == nil || changed {
					t.Fatalf("Reload accepted reserved role action %s: changed=%v err=%v", reserved, changed, err)
				}
			}
			if ver, ok := localStore.CheckRole([]string{"OrderReader"}, "order.read"); ver != "v1" || !ok {
				t.Fatalf("last valid v1 role grant lost after rejecting %s", reserved)
			}
		})
	}
}

func TestPolicyRejectsInvalidServiceKeysAndDeduplicatesWatchRejections(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "permissions.yaml")
	const v1 = `version: v1
roles:
  Reader: [item.read]
services:
  demo:
    - {caller: allowed.test, action: item.read}
`
	if err := os.WriteFile(file, []byte(v1), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := New(file, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	for _, badSvc := range []string{"other ", "*", "a b", "\tbad"} {
		doc := "version: v2\nroles:\n  Reader: []\nservices:\n  demo: []\n  \"" + badSvc + "\": []\n"
		if err := os.WriteFile(file, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		if changed, rerr := store.Reload(); rerr == nil || changed {
			t.Fatalf("Reload accepted invalid service key %q: changed=%v err=%v", badSvc, changed, rerr)
		}
		if ver, ok := store.CheckRole([]string{"Reader"}, "item.read"); ver != "v1" || !ok {
			t.Fatalf("v1 policy lost after rejecting service key %q: ver=%s ok=%v", badSvc, ver, ok)
		}
	}

	// Unchanged invalid file across startup recheck and multiple directory events emits reload_rejected once.
	if err := os.WriteFile(file, []byte("version: broken\nservices:\n  demo: [{caller: allowed.test, acton: item.read}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil)).With("log_type", "event")
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		store.Watch(ctx, logger)
	}()
	for i := range 3 {
		time.Sleep(350 * time.Millisecond)
		if err := os.WriteFile(filepath.Join(dir, "sibling-trigger"), []byte{byte('0' + i)}, 0600); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(350 * time.Millisecond)
	cancel()
	wg.Wait()

	if count := strings.Count(logBuf.String(), `"reload_rejected"`); count != 1 {
		t.Fatalf("expected exactly 1 deduplicated reload_rejected event for unchanged bad policy, got %d:\n%s", count, logBuf.String())
	}
}
