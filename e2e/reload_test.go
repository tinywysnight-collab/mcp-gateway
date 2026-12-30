package e2e

import (
	"bytes"
	"crypto/tls"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *stack) outage(t *testing.T, notes, workspace *mcp.ClientSession) {
	s.apps["mcp-notes"].stop(t)
	gw := s.apps["gateway"]
	gw.waitFor(t, `"event":"catalog_unavailable"`)
	waitFor(t, "loss of mcp-notes metadata", func() bool { return len(testkit.Tools(t, workspace)) == 3 })
	expectTools(t, workspace, "get_project", "get_project_metrics", "list_projects")
	call(t, notes, "get_note", "noteID", "N-101", "hidden")
	call(t, workspace, "get_project", "projectID", "PRJ-01", "success")
	s.get(t, s.alex, "/profile", 200)

	s.start(t, "mcp-notes")
	waitFor(t, "mcp-notes recovery", func() bool { return len(testkit.Tools(t, workspace)) == 5 })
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

func (s *stack) reloadApprovals(t *testing.T, notes, workspace *mcp.ClientSession) {
	gw, notesApp := s.apps["gateway"], s.apps["mcp-notes"]
	file := filepath.Join(gw.dir, "gateway.yaml")
	var settings config.Gateway
	testkit.Check(t, config.Read(file, &settings))
	body := testkit.Read(t, file)
	approved := settings.Targets["mcp-notes"].ApprovedDigest
	if approved == "" {
		t.Fatal("expected a reviewed contract")
	}
	const rejected = `"event":"reload_rejected"`
	before := strings.Count(gw.logs(t), rejected)
	testkit.Write(t, file, replace(t, body, approved, "malformed"))
	waitFor(t, "invalid digest rejected", func() bool { return strings.Count(gw.logs(t), rejected) > before })
	call(t, notes, "get_note", "noteID", "N-101", "success")
	testkit.Write(t, file, replace(t, body, approved, `""`))
	waitFor(t, "approval withdrawal", func() bool { return len(testkit.Tools(t, workspace)) == 3 })
	expectTools(t, workspace, "get_project", "get_project_metrics", "list_projects")
	n := notesApp.businessCount(t)
	call(t, workspace, "get_note", "noteID", "N-101", "hidden")
	call(t, notes, "get_note", "noteID", "N-101", "hidden")
	if notesApp.businessCount(t) != n {
		t.Fatal("withdrawn tool reached service")
	}
	s.get(t, s.alex, "/profile", 200)
	testkit.Write(t, file, body)
	waitFor(t, "approval recovery", func() bool { return len(testkit.Tools(t, workspace)) == 5 })
	call(t, notes, "get_note", "noteID", "N-101", "success")
}

func (s *stack) reloadLocal(t *testing.T, notes, workspace *mcp.ClientSession) {
	gw, notesApp := s.apps["gateway"], s.apps["mcp-notes"]
	rules := testkit.Read(t, filepath.Join(notesApp.dir, "permissions.yaml"))
	// Change only the receiver's role definition. The open session still has
	// a valid user token and catalog.read remains an explicit caller action.
	notesApp.update(t, "permissions", "caller-removed", replace(t, rules, "- note.read", "- note.revoked"))
	call(t, notes, "get_note", "noteID", "N-101", "failure")
	notesApp.rejectPolicy(t, replace(t, rules, "- NotesReader", "- Missing"))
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
	n := notesApp.businessCount(t)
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
	s.reloadEntraClient(t, workspace, rules)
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

func (s *stack) reloadEntraClient(t *testing.T, full *mcp.ClientSession, rules []byte) {
	t.Helper()
	gw := s.apps["gateway"]
	const secondID = "44444444-4444-4444-8444-444444444444"
	const second = "        '" + secondID + "': {action: profile.read, roles: [NotesReader]}\n"
	added := replace(t, rules, clientMapping, clientMapping+second)
	added = replace(t, added, "notes: [NotesReader]", "notes: {action: note.read}")
	gw.update(t, "permissions", "second-agent", added)
	token := s.issuer.Token(t, map[string]any{
		"azp": secondID, "azpacr": "2", "groups": []string{"notes", "projects", "profile", "reports"},
	})
	limited := s.group(t, token, "workspace", "")
	expectTools(t, limited, "get_note", "list_notes")
	expectTools(t, full, "get_note", "get_project", "get_project_metrics", "list_notes", "list_projects")
	call(t, limited, "get_note", "noteID", "N-101", "success")
	s.get(t, token, "/profile", 200)
	projects, reports := s.apps["mcp-projects"], s.apps["rest-reports"]
	beforeProjects, beforeReports := projects.businessCount(t), reports.businessCount(t)
	call(t, limited, "get_project", "projectID", "PRJ-01", "hidden")
	s.get(t, token, "/reports", 403)
	if beforeProjects != projects.businessCount(t) || beforeReports != reports.businessCount(t) {
		t.Fatal("restricted application reached business service")
	}

	// Keep both live sessions and the same user tokens throughout the reload.
	gw.rejectPolicy(t, replace(t, added, second, "        '"+secondID+"': {action: profile.read, roles: [Missing]}\n"))
	expectTools(t, limited, "get_note", "list_notes")
	gw.update(t, "permissions", "narrow-agent", replace(t, added, second, "        '"+secondID+"': {action: profile.read}\n"))
	expectTools(t, limited)
	call(t, limited, "get_note", "noteID", "N-101", "hidden")
	s.get(t, token, "/profile", 200)
	call(t, full, "get_note", "noteID", "N-101", "success")

	// Restore the client's role but remove the user's direct action instead.
	gw.update(t, "permissions", "narrow-group", replace(t, added, "notes: {action: note.read}", "notes: {roles: [ProjectsReader]}"))
	expectTools(t, limited)
	expectTools(t, full, "get_project", "get_project_metrics", "list_projects")
	call(t, limited, "get_note", "noteID", "N-101", "hidden")
	s.get(t, token, "/profile", 200)
	gw.update(t, "permissions", "remove-agent", rules)
	s.get(t, token, "/profile", 403)
	if _, err := limited.ListTools(t.Context(), nil); err == nil {
		t.Fatal("removed client listed tools")
	}
	call(t, full, "get_note", "noteID", "N-101", "success")
	s.get(t, s.alex, "/reports", 200)
}

func TestPrivateReloadEvidence(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-process acceptance test")
	}
	bin := buildDemos(t)
	foreignDir := t.TempDir()
	testkit.Check(t, demokit.Generate(foreignDir, "../review", demokit.DefaultPorts()))
	foreign, err := tls.LoadX509KeyPair(filepath.Join(foreignDir, "client/tls.crt"), filepath.Join(foreignDir, "client/tls.key"))
	testkit.Check(t, err)
	for _, mode := range []string{"local", "entra"} {
		t.Run(mode, func(t *testing.T) {
			s := startStack(t, bin, mode)
			gateway := s.readerEvidence(t, "gateway")
			var keyset string
			for name := range s.ports.ReceiverMetrics {
				rows := s.readerEvidence(t, name)
				if len(rows) != 3 || rows["policy"].Revision != "v1" || rows["tls"].Revision == gateway["tls"].Revision || rows["jwtkeys"].Revision == gateway["jwtkeys"].Revision {
					t.Fatal(name, rows)
				}
				if keyset != "" && keyset != rows["jwtkeys"].Revision {
					t.Fatal("inconsistent internal key set")
				}
				keyset = rows["jwtkeys"].Revision
				for _, r := range rows {
					if !r.OK || r.Origin != "startup" || r.Rejections != 0 || r.Reloads != 0 {
						t.Fatal(r)
					}
				}
			}
			receiver := s.apps["mcp-notes"]
			rules := testkit.Read(t, filepath.Join(receiver.dir, "permissions.yaml"))
			receiver.update(t, "permissions", "isolated", rules)
			before := s.readerEvidence(t, "mcp-notes")
			receiver.rejectPolicy(t, []byte("services: [secret-marker"))
			after := s.readerEvidence(t, "mcp-notes")
			if r := after["policy"]; r.OK || r.Revision != "isolated" || r.Applied != before["policy"].Applied || r.Reloads != 1 || r.Rejections != 1 {
				t.Fatal(r)
			}
			receiver.update(t, "permissions", "recovered", rules)
			for _, key := range []string{"tls", "jwtkeys"} {
				if after[key].Applied != before[key].Applied {
					t.Fatal("unrelated activation")
				}
			}
			if s.readerEvidence(t, "gateway")["policy"].Applied != gateway["policy"].Applied || s.readerEvidence(t, "rest-profile")["policy"].Revision != "v1" {
				t.Fatal("reader cross talk")
			}
			s.receiverBoundaries(t, foreign)
		})
	}
}

// No Prometheus process or scrape is needed to validate, apply or reject policy.
func TestEntraRevocationWithoutCollector(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-process acceptance test")
	}
	s := startStack(t, buildDemos(t), "entra")
	gw := s.apps["gateway"]
	workspace := s.group(t, s.alex, "workspace", "")
	waitFor(t, "catalog before revocation", func() bool { return len(testkit.Tools(t, workspace)) == 5 })
	probes := func() {
		for _, path := range []string{"/healthz", "/readyz"} {
			testkit.Request(t, s.user, "GET", s.root+path, "", nil, 200)
		}
	}
	probes()
	s.get(t, s.alex, "/reports", 200)
	call(t, workspace, "get_note", "noteID", "N-101", "success")
	initial := testkit.Read(t, filepath.Join(gw.dir, "permissions.yaml"))
	revoked := replace(t, initial, "        notes: [NotesReader]\n", "")
	revoked = replace(t, revoked, "        reports: [ReportsReader]\n", "")
	gw.update(t, "permissions", "withdrawn", revoked)
	check := func() {
		probes()
		s.get(t, s.alex, "/reports", 403)
		s.get(t, s.alex, "/profile", 200)
		call(t, workspace, "get_note", "noteID", "N-101", "hidden")
		call(t, workspace, "get_project", "projectID", "PRJ-01", "success")
	}
	check()
	gw.rejectPolicy(t, []byte("version: secret-marker\nservices: ["))
	check()
	logs := gw.logs(t)
	if !strings.Contains(logs, `"revision":"withdrawn"`) || !strings.Contains(logs, `"origin":"reload"`) || !strings.Contains(logs, `"event":"reload_rejected"`) || strings.Contains(logs, "secret-marker") {
		t.Fatal("missing or unsafe event history")
	}
	first := s.readerEvidence(t, "gateway")["policy"]
	if first.Revision != "withdrawn" || first.OK || first.Origin != "reload" || first.Reloads != 1 || first.Rejections != 1 {
		t.Fatal(first)
	}
	// Leave the scrape client idle while a second approved release preserves
	// the revocation and replaces the malformed file.
	gw.update(t, "permissions", "withdrawn-v2", revoked)
	check()
	resumed := s.readerEvidence(t, "gateway")["policy"]
	if resumed.Revision != "withdrawn-v2" || !resumed.OK || resumed.Reloads != 2 || resumed.Rejections != 1 || resumed.Applied <= first.Applied {
		t.Fatal(resumed)
	}
}
