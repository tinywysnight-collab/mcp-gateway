package e2e

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *stack) outage(t *testing.T, notes, workspace *mcp.ClientSession) {
	s.apps["mcp-notes"].stop(t)
	gw := s.apps["gateway"]
	gw.waitFor(t, `"event":"catalog_unavailable"`)
	waitFor(t, "loss of mcp-notes metadata", func() bool { return len(testkit.Tools(t, notes)) == 0 })
	expectTools(t, workspace, "get_project", "get_project_metrics", "list_projects")
	call(t, notes, "get_note", "noteID", "N-101", "hidden")
	call(t, workspace, "get_project", "projectID", "PRJ-01", "success")
	s.get(t, s.alex, "/profile", 200)

	s.start(t, "mcp-notes")
	waitFor(t, "mcp-notes recovery", func() bool { return len(testkit.Tools(t, notes)) == 2 })
	expectTools(t, workspace, "get_note", "get_project", "get_project_metrics", "list_notes", "list_projects")
}

func (p *process) update(t *testing.T, name, version string, body []byte) {
	t.Helper()
	field := map[string]string{"routes": "routes_version", "users": "users_version", "permissions": "policy_version"}[name]
	first, _, _ := bytes.Cut(body, []byte("\n"))
	if !bytes.HasPrefix(first, []byte("version: ")) {
		t.Fatal("expected version header")
	}
	testkit.Write(t, filepath.Join(p.dir, name+".yaml"), replace(t, body, string(first), "version: "+version))
	p.waitFor(t, `"`+field+`":"`+version+`"`)
}

func (p *process) rejectPolicy(t *testing.T, body []byte) {
	t.Helper()
	const marker = `"event":"reload_rejected"`
	n := strings.Count(p.logs(t), marker)
	testkit.Write(t, filepath.Join(p.dir, "permissions.yaml"), body)
	waitFor(t, "rejected permission reload", func() bool { return strings.Count(p.logs(t), marker) > n })
}

func (s *stack) reloadLocal(t *testing.T, notes, workspace *mcp.ClientSession) {
	gw, notesApp := s.apps["gateway"], s.apps["mcp-notes"]
	routes := testkit.Read(t, filepath.Join(gw.dir, "routes.yaml"))
	changed := replace(t, routes, "workspace:\n        - get_note\n", "workspace:\n")
	gw.update(t, "routes", "group-removed", changed)
	expectTools(t, workspace, "get_project", "get_project_metrics", "list_notes", "list_projects")
	n := notesApp.businessCount(t)
	call(t, workspace, "get_note", "noteID", "N-101", "hidden")
	if notesApp.businessCount(t) != n {
		t.Fatal("removed tool reached service")
	}
	call(t, notes, "get_note", "noteID", "N-101", "success")
	gw.update(t, "routes", "group-restored", routes)

	rules := testkit.Read(t, filepath.Join(notesApp.dir, "permissions.yaml"))
	notesApp.update(t, "permissions", "caller-removed", replace(t, rules, "action: note.read", "action: note.revoked"))
	call(t, notes, "get_note", "noteID", "N-101", "failure")
	notesApp.rejectPolicy(t, []byte("services: [secret-marker"))
	call(t, notes, "get_note", "noteID", "N-101", "failure")
	s.get(t, s.sam, "/profile", 200)
	if strings.Contains(notesApp.logs(t), "secret-marker") {
		t.Fatal("rejection leaked file contents")
	}

	users := testkit.Read(t, filepath.Join(gw.dir, "users.yaml"))
	gw.update(t, "users", "role-removed", replace(t, users, "            - NotesReader\n", ""))
	expectTools(t, notes)
	expectTools(t, workspace, "get_project", "get_project_metrics", "list_projects")
	// Restoring a valid caller policy must not re-grant a revoked user role.
	notesApp.update(t, "permissions", "caller-restored", rules)
	n = notesApp.businessCount(t)
	call(t, notes, "get_note", "noteID", "N-101", "hidden")
	if notesApp.businessCount(t) != n {
		t.Fatal("revoked user still reached service")
	}
	gw.update(t, "users", "account-disabled", replace(t, users, "enabled: true", "enabled: false"))
	s.get(t, s.alex, "/profile", 401)
	if _, err := workspace.ListTools(t.Context(), nil); err == nil {
		t.Fatal("disabled account listed tools")
	}
	testkit.Request(t, s.user, "POST", s.root+"/auth/login", "", testkit.Read(t, filepath.Join(s.dir, "client/alex.json")), 401)
	s.get(t, s.sam, "/profile", 200)
}

func (s *stack) reloadEntra(t *testing.T, notes, workspace *mcp.ClientSession) {
	p := s.issuer
	gw, notesApp := s.apps["gateway"], s.apps["mcp-notes"]
	n := notesApp.businessCount(t)
	discoveryRequests := p.Requests.Load()
	for _, fields := range []map[string]any{{"groups": nil}, {"groups": []string{}}, {"groups": "groups-secret"}, {"groups": []string{"unmapped"}, "roles": []string{"NotesReader"}}, {"hasgroups": true}, {"_claim_names": map[string]any{"groups": "src1"}}} {
		token := p.Token(t, fields)
		s.get(t, token, "/reports", 403)
		sess := s.group(t, token, "notes", "")
		expectTools(t, sess)
		call(t, sess, "get_note", "noteID", "N-101", "hidden")
	}
	if p.Requests.Load() != discoveryRequests {
		t.Fatal("unexpected directory call")
	}
	for _, field := range []map[string]any{{"iss": "wrong"}, {"tid": "wrong"}, {"aud": "wrong"}, {"iat": nil}, {"exp": time.Now().Unix() - 1}, {"oid": nil}, {"scp": nil}, {"idtyp": "app"}} {
		s.get(t, p.Token(t, field), "/reports", 401)
	}
	s.get(t, p.Token(t, map[string]any{"scp": "different"}), "/reports", 403)
	other := testkit.NewProvider(t)
	s.get(t, other.Token(t, nil), "/reports", 401)
	if n != notesApp.businessCount(t) {
		t.Fatal("invalid identity reached service")
	}

	fresh := p.Token(t, map[string]any{"oid": "entra-alex", "groups": []string{"projects"}})
	s.get(t, fresh, "/reports", 403)
	s.get(t, s.alex, "/reports", 200)
	rules := testkit.Read(t, filepath.Join(gw.dir, "permissions.yaml"))
	base, _, ok := bytes.Cut(rules, []byte(groupMapping))
	if !ok {
		t.Fatal("missing tenant test data")
	}
	gw.rejectPolicy(t, append(bytes.Clone(base), "\nentraGroupRoles: {}\n"...))
	s.get(t, s.alex, "/reports", 200)
	gw.update(t, "permissions", "empty-tenant", append(bytes.Clone(base), "\nentraGroupRoles:\n    '"+testkit.Tenant+"': {}\n"...))
	n = notesApp.businessCount(t)
	expectTools(t, notes)
	expectTools(t, workspace)
	call(t, workspace, "get_note", "noteID", "N-101", "hidden")
	s.get(t, s.alex, "/reports", 403)
	if n != notesApp.businessCount(t) {
		t.Fatal("stale mapping reached service")
	}
	gw.update(t, "permissions", "mapping-restored", rules)
	call(t, workspace, "get_note", "noteID", "N-101", "success")
	p.Rotate(t, "rotated")
	s.get(t, p.Token(t, map[string]any{"oid": "entra-alex", "preferred_username": "alex", "groups": []string{"reports"}}), "/reports", 200)
	s.get(t, s.alex, "/reports", 401)
	other.Rotate(t, "unknown")
	s.get(t, other.Token(t, nil), "/reports", 401)
	if p.Requests.Load() <= discoveryRequests {
		t.Fatal("expected key refresh")
	}
	if strings.Contains(gw.logs(t), "groups-secret") {
		t.Fatal("raw claims leaked")
	}
}
