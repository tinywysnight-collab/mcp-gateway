package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	clientTenant   = "11111111-1111-4111-8111-111111111111"
	clientA        = "33333333-3333-4333-8333-333333333333"
	clientB        = "44444444-4444-4444-8444-444444444444"
	employeePolicy = `version: v1
roles:
  Employee: [note.read, project.read]
  Auditor: [report.read]
  Notes: [note.read, note.write]
  Projects: [project.read]
  Disabled: []
services:
  notes: []
entraGroupRoles:
  "` + clientTenant + `":
    staff: [Employee]
    audit: [Auditor]
`
	clientPolicy = `entraClientRoles:
  "` + clientTenant + `":
    "` + clientA + `": [Notes, Auditor]
    "` + clientB + `": [Projects]
  "55555555-5555-4555-8555-555555555555":
    "66666666-6666-4666-8666-666666666666": [Employee]
`
)

func TestExampleClientPolicy(t *testing.T) {
	file := filepath.Join("..", "..", "deploy", "kubernetes", "v1", "permissions.example.yaml")
	s, err := NewForTenant(file, "gateway", clientTenant)
	if err != nil {
		t.Fatal(err)
	}
	groups := []string{`CORP\NotesReaders`, `CORP\ProjectsReaders`, `CORP\ProfileReaders`, `CORP\ReportsReaders`}
	for client, want := range map[string][]string{
		clientA: {"note.read", "profile.read"},
		clientB: {"project.read", "report.read"},
	} {
		if g, ok := s.DirectGrants(client, groups); !ok || !slices.Equal(g.List(), want) {
			t.Errorf("example grants for %s = %v, want %v", client, g.List(), want)
		}
	}
}

func TestDirectClientGrants(t *testing.T) {
	file := filepath.Join(t.TempDir(), "permissions.yaml")
	write := func(doc string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(employeePolicy + clientPolicy)
	store, err := NewForTenant(file, "gateway", clientTenant)
	if err != nil {
		t.Fatal(err)
	}
	groups := []string{"staff", "audit", "staff"}
	old, ok := store.DirectGrants(clientA, groups)
	if !ok || !slices.Equal(old.List(), []string{"note.read", "report.read"}) {
		t.Fatalf("intersect permissions after expanding roles: %v", old)
	}
	if g, ok := store.DirectGrants(clientB, groups); !ok || !slices.Equal(g.List(), []string{"project.read"}) {
		t.Fatalf("wrong client grants: %v", g)
	}
	for _, groups := range [][]string{nil, {"unmapped"}, {"audit"}} {
		if g, ok := store.DirectGrants(clientB, groups); !ok || len(g.List()) != 0 {
			t.Fatal("client granted an employee new rights", g)
		}
	}
	for _, id := range []string{"", "unknown", "66666666-6666-4666-8666-666666666666"} {
		if g, ok := store.DirectGrants(id, groups); ok || len(g.List()) != 0 || g.Version != "v1" {
			t.Fatal("unregistered client", g)
		}
	}
	for _, service := range []string{"gateway", "notes"} {
		reader, err := New(file, service)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := reader.DirectGrants(clientA, groups); ok {
			t.Fatal("client role available outside Entra")
		}
	}
	for _, bad := range []string{
		strings.Replace(clientPolicy, clientTenant, "*", 1),
		"entraClientRoles:\n  " + clientTenant + ": null\n",
		strings.Replace(clientPolicy, clientA, "not-a-guid", 1),
		strings.Replace(clientPolicy, clientA, "*", 1),
		strings.Replace(clientPolicy, "[Projects]", "[]", 1),
		strings.Replace(clientPolicy, "[Projects]", "null", 1),
		strings.Replace(clientPolicy, "[Projects]", "[Missing]", 1),
	} {
		write(employeePolicy + bad)
		if changed, err := store.Reload(); err == nil || changed {
			t.Fatalf("accepted invalid policy: %s", bad)
		}
		if _, err := New(file, "notes"); err == nil {
			t.Fatal("receiver accepted invalid policy")
		}
		if g, ok := store.DirectGrants(clientA, groups); !ok || !slices.Equal(g.List(), old.List()) {
			t.Fatalf("invalid update changed active policy: %v", g)
		}
	}
	write(strings.Replace(employeePolicy, "v1", "v2", 1) + strings.Replace(clientPolicy, "[Notes, Auditor]", "[Disabled]", 1))
	if _, err := store.Reload(); err != nil {
		t.Fatal(err)
	}
	if g, ok := store.DirectGrants(clientA, groups); !ok || g.Version != "v2" || len(g.List()) != 0 ||
		old.Version != "v1" || !old.Allows("note.read") {
		t.Fatalf("empty client limit or snapshot changed: %v %v", g, old)
	}
	for _, removed := range []string{"entraClientRoles:\n  " + clientTenant + ": {}\n", "entraClientRoles: {}\n", ""} {
		write(employeePolicy + removed)
		if _, err := store.Reload(); err != nil {
			t.Fatal(err)
		}
		if g, ok := store.DirectGrants(clientA, groups); ok || len(g.List()) != 0 {
			t.Fatal("removed policy restored direct grants")
		}
		if !store.Grants(nil, groups).Allows("project.read") {
			t.Fatal("broker group grants changed")
		}
	}
}
