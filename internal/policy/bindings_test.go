package policy

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const bindingPolicy = `version: v1
roles:
  Notes: [note.list, note.read]
  Shared: [note.list, report.read]
  Disabled: []
services:
  notes:
    - {caller: gateway.test, action: catalog.read, roles: [Notes, Notes]}
    - {caller: gateway.test, action: note.list}
    - {caller: worker.test, roles: [Notes]}
    - {caller: dormant.test, roles: [Disabled]}
  reports:
    - {caller: gateway.test, roles: [Shared]}
entraGroupRoles:
  "` + clientTenant + `":
    staff: {action: project.read, roles: [Notes]}
    audit: {action: report.read}
    reader: {roles: [Notes]}
    legacy: [Shared]
entraClientRoles:
  "` + clientTenant + `":
    "` + clientA + `": {action: note.read, roles: [Shared]}
    "` + clientB + `": {action: report.read}
`

func TestMixedBindings(t *testing.T) {
	file := filepath.Join(t.TempDir(), "permissions.yaml")
	write := func(raw string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(bindingPolicy)
	gw, err := NewForTenant(file, "gateway", clientTenant)
	if err != nil {
		t.Fatal(err)
	}
	notes, err := New(file, "notes")
	if err != nil {
		t.Fatal(err)
	}
	want := func(g Grants, actions ...string) {
		t.Helper()
		if got := g.List(); !slices.Equal(got, actions) {
			t.Fatalf("grants = %v, want %v", got, actions)
		}
	}
	direct := func(client string, groups ...string) Grants {
		t.Helper()
		g, ok := gw.DirectGrants(client, groups)
		if !ok {
			t.Fatal("registered client disappeared")
		}
		return g
	}
	old := direct(clientA, "staff", "staff")
	want(old, "note.list", "note.read")
	want(direct(clientA, "audit"), "report.read")
	want(direct(clientB, "staff"))
	want(direct(clientB, "audit", "reader"), "report.read")
	want(direct(clientA, "legacy"), "note.list", "report.read")
	want(gw.Grants(nil, []string{"staff", "audit"}), "note.list", "note.read", "project.read", "report.read")
	want(gw.Grants([]string{"Shared"}, []string{"reader"}), "note.list", "note.read")
	want(notes.Grants([]string{"Notes"}, []string{"staff"}))

	peer := func(name string) *tls.ConnectionState {
		return &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{name}}}}}
	}
	gateway, worker := peer("GATEWAY.test"), peer("worker.test")
	check := func(state *tls.ConnectionState, action, version string, allowed bool) {
		t.Helper()
		if v, ok := notes.Check(state, action); v != version || ok != allowed {
			t.Fatalf("%s: got (%s, %v), want (%s, %v)", action, v, ok, version, allowed)
		}
	}
	check(gateway, "catalog.read", "v1", true)
	check(gateway, "note.read", "v1", true)
	check(gateway, "report.read", "v1", false)
	check(worker, "note.read", "v1", true)
	check(worker, "catalog.read", "v1", false)
	check(nil, "note.read", "v1", false)
	if !notes.Admit(worker.VerifiedChains[0][0]) || notes.Admit(peer("dormant.test").VerifiedChains[0][0]) {
		t.Fatal("only a caller with effective grants can be admitted")
	}

	write(strings.NewReplacer("version: v1", "version: v2", "Notes: [note.list, note.read]", "Notes: []").Replace(bindingPolicy))
	for _, reader := range []*Store{gw, notes} {
		if changed, err := reader.Reload(); !changed || err != nil {
			t.Fatalf("reload: changed=%v err=%v", changed, err)
		}
	}
	check(gateway, "note.read", "v2", false)
	check(gateway, "catalog.read", "v2", true)
	check(gateway, "note.list", "v2", true)
	check(worker, "note.list", "v2", false)
	if notes.Admit(worker.VerifiedChains[0][0]) {
		t.Fatal("revoked role still admitted the worker")
	}
	want(gw.Grants(nil, []string{"staff"}), "project.read")
	want(direct(clientA, "staff"))
	want(old, "note.list", "note.read")
}

func TestExampleReceiverBindings(t *testing.T) {
	file := filepath.Join("..", "..", "deploy", "kubernetes", "v1", "permissions.example.yaml")
	gateway := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"gateway.business.svc.cluster.local"}}}}}
	monitor := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"prometheus.observability.svc.cluster.local"}}}}}
	receivers := map[string]string{
		"mcp-notes": "note.read", "mcp-projects": "project.read",
		"rest-profile": "profile.read", "rest-reports": "report.read",
	}
	for receiver, permission := range receivers {
		store, err := New(file, receiver)
		if err != nil {
			t.Fatal(err)
		}
		for _, action := range []string{"catalog.read", "metrics.read", "note.read", "project.read", "profile.read", "report.read"} {
			if _, ok := store.Check(gateway, action); ok != (action == "catalog.read" || action == permission) {
				t.Errorf("Gateway -> %s: %s allowed=%v", receiver, action, ok)
			}
			if _, ok := store.Check(monitor, action); ok != (action == "metrics.read") {
				t.Errorf("monitor -> %s: %s allowed=%v", receiver, action, ok)
			}
		}
	}
}

func TestRejectInvalidBindingWithoutPublishing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "permissions.yaml")
	if err := os.WriteFile(file, []byte(bindingPolicy), 0600); err != nil {
		t.Fatal(err)
	}
	gw, err := NewForTenant(file, "gateway", clientTenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ find, replacement string }{
		{"Notes: [note.list, note.read]", "Notes: [null]"},
		{"Notes: [note.list, note.read]", "Notes: [note.read, null]"},
		{"- {caller: worker.test, roles: [Notes]}", "- null"},
		{"roles: [Shared]", "roles: [Missing]"},
		{"caller: worker.test, roles: [Notes]", "roles: [Notes]"},
		{"roles: [Notes, Notes]", "roles: []"},
		{"roles: [Notes, Notes]", "roles: null"},
		{"roles: [Notes, Notes]", "roles: Notes"},
		{"roles: [Notes, Notes]", "roles: [Notes, null]"},
		{"action: catalog.read", "action: null"},
		{"action: catalog.read", "action: ''"},
		{"action: catalog.read", "acton: note.read"},
		{"action: project.read", "action: note.*"},
		{"action: project.read", "action: [note.read]"},
		{"action: project.read", "action: note.read, caller: someone.test"},
		{"action: project.read", "action: project.read, action: note.read"},
		{"audit: {action: report.read}", "audit: {}"},
		{"reader: {roles: [Notes]}", "reader: {action: note.read, roles: []}"},
		{"reader: {roles: [Notes]}", "reader: {roles: [Missing]}"},
		{"action: note.read, roles: [Shared]", "action: note.read, roles: [Missing]"},
		{"action: note.read, roles: [Shared]", "action: note.read, roels: [Shared]"},
		{"action: note.read, roles: [Shared]", "action: null, roles: [Shared]"},
		{"action: note.read, roles: [Shared]", "action: note.read, roles: null"},
	} {
		t.Run(tc.replacement, func(t *testing.T) {
			bad := strings.Replace(bindingPolicy, tc.find, tc.replacement, 1)
			if bad == bindingPolicy {
				t.Fatal("fixture mismatch")
			}
			bad = strings.Replace(bad, "version: v1", "version: v2", 1)
			if err := os.WriteFile(file, []byte(bad), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := New(file, "notes"); err == nil {
				t.Fatal("receiver accepted invalid policy at startup")
			}
			if changed, err := gw.Reload(); changed || err == nil {
				t.Fatal("Gateway accepted invalid replacement")
			}
			if g, ok := gw.DirectGrants(clientA, []string{"staff"}); !ok || g.Version != "v1" || !g.Allows("note.read") {
				t.Fatalf("lost last good policy: %+v", g)
			}
		})
	}
}
