package e2e

import (
	"encoding/json"
	"net/http"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/restresponse"
	"example.com/mcp-gateway/internal/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func buildDemos(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	if output, err := exec.Command("go", "build", "-o", bin, "../demos/mcp-notes", "../demos/mcp-projects", "../demos/rest-profile", "../demos/rest-reports").CombinedOutput(); err != nil {
		t.Fatalf("build demo servers: %s", output)
	}
	return bin
}

func TestFiveProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-process acceptance test")
	}
	bin := buildDemos(t)
	for _, mode := range []string{"local", "entra"} {
		t.Run(mode, func(t *testing.T) {
			s := startStack(t, bin, mode)
			s.walkthrough(t)
		})
	}
}

func expectTools(t *testing.T, sess *mcp.ClientSession, want ...string) {
	t.Helper()
	got := testkit.Tools(t, sess)
	if !slices.Equal(got, want) {
		t.Fatalf("tools %v, want %v", got, want)
	}
}

func call(t *testing.T, s *mcp.ClientSession, name, key, id string, expect string) []byte {
	t.Helper()
	args := map[string]string{}
	if key != "" {
		args[key] = id
	}
	res, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	if expect == "hidden" {
		if err == nil || res != nil {
			t.Fatalf("expected protocol error for %s", name)
		}
		return nil
	}
	testkit.Check(t, err)
	if res.IsError != (expect == "failure") || len(res.Content) != 1 {
		t.Fatalf("unexpected result of %s, wanted %s (len=%d isError=%v)", name, expect, len(res.Content), res.IsError)
	}
	return []byte(res.Content[0].(*mcp.TextContent).Text)
}

func (s *stack) get(t *testing.T, token, path string, status int) (string, []byte) {
	t.Helper()
	h, b := testkit.Request(t, s.user, "GET", s.root+path, token, nil, status)
	trace := h.Get("X-Trace-Id")
	var r struct {
		Data          json.RawMessage
		Meta          struct{ TraceID string }
		TraceID, Code string
		Status        int
	}
	testkit.Check(t, json.Unmarshal(b, &r))
	if len(trace) != 32 || status == 200 && (r.Meta.TraceID != trace || len(r.Data) == 0) || status != 200 && (r.TraceID != trace || r.Status != status || r.Code == "" || len(r.Data) != 0) {
		t.Fatalf("invalid REST envelope for status %d: %s", status, b)
	}
	return trace, r.Data
}

func (s *stack) group(t *testing.T, token, group, version string) *mcp.ClientSession {
	return testkit.Session(t, s.user, s.root+"/mcp/"+group, token, version)
}

// Check each cursor directly to confirm Gateway pagination preserves complete
// upstream tool definitions without empty leading pages.
func (s *stack) projectPages(t *testing.T, sam *mcp.ClientSession) {
	t.Helper()
	c := testkit.Client(t, s.dir, "gateway", demokit.DNS("mcp-projects"))
	source := testkit.Session(t, c, "https://"+s.ports.MCPProjects+"/mcp", "", "2026-07-28")
	definitions := map[string]*mcp.Tool{}
	for tool, err := range source.Tools(t.Context(), nil) {
		testkit.Check(t, err)
		definitions[tool.Name] = tool
	}
	params := &mcp.ListToolsParams{}
	wantPages := []string{"get_project", "get_project_metrics", "list_projects"}
	for i, name := range wantPages {
		page, err := sam.ListTools(t.Context(), params)
		testkit.Check(t, err)
		if len(page.Tools) != 1 || page.Tools[0].Name != name || !reflect.DeepEqual(page.Tools[0], definitions[name]) {
			t.Fatalf("page %d must contain only the complete %s definition", i+1, name)
		}
		if (page.NextCursor != "") != (i < len(wantPages)-1) {
			t.Fatalf("unexpected cursor on page %d", i+1)
		}
		params.Cursor = page.NextCursor
	}
}

func (s *stack) checkEntraIdentityIsolation(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		oid, login, wantID string
	}{
		{"entra-alex", "alice@example.test", "N-101"},
		{"other-user", "alice@example.test", ""},
		{"entra-alex", "", "N-101"},
	} {
		token := s.issuer.Token(t, map[string]any{
			"oid": tc.oid, "preferred_username": tc.login, "groups": []string{"notes"},
		})
		session := s.group(t, token, "workspace", "")
		expectTools(t, session, "get_note", "list_notes")
		rawList := call(t, session, "list_notes", "", "", "success")
		var rows []struct {
			NoteID        string `json:"noteID"`
			OwnerUsername string `json:"ownerUsername"`
		}
		testkit.Check(t, json.Unmarshal(rawList, &rows))
		if tc.wantID == "" {
			if len(rows) != 0 {
				t.Fatalf("display login granted another user's notes: %s", rawList)
			}
			continue
		}
		if len(rows) != 1 || rows[0].NoteID != tc.wantID || rows[0].OwnerUsername != tc.login {
			t.Fatalf("unexpected note payload for oid=%s login=%q: %s", tc.oid, tc.login, rawList)
		}
		detail := call(t, session, "get_note", "noteID", rows[0].NoteID, "success")
		if "["+string(detail)+"]" != string(rawList) {
			t.Fatal("note from list did not round-trip")
		}
		call(t, session, "get_note", "noteID", "N-202", "failure")
		if tc.login != "" && !strings.Contains(s.apps["mcp-notes"].logs(t), `"username":"`+tc.login+`"`) {
			t.Fatal("verified preferred_username missing from downstream mcp-notes logs")
		}
	}
}

func (s *stack) walkthrough(t *testing.T) {
	notes := s.group(t, s.alex, "notes", "2026-07-28")
	workspace := s.group(t, s.alex, "workspace", "2025-11-25")
	samNotes := s.group(t, s.sam, "notes", "2025-11-25")
	samWorkspace := s.group(t, s.sam, "workspace", "2026-07-28")
	waitFor(t, "initial catalogs", func() bool { return len(testkit.Tools(t, workspace)) == 5 })

	if s.mode == "entra" {
		s.checkEntraIdentityIsolation(t)
		tok := s.issuer.Token(t, map[string]any{"oid": "entra-alex", "preferred_username": "alex", "groups": []string{"notes"}})
		notesOnly := s.group(t, tok, "workspace", "")
		expectTools(t, notesOnly, "get_note", "list_notes")
		n := s.apps["mcp-projects"].businessCount(t)
		call(t, notesOnly, "list_projects", "", "", "hidden")
		if s.apps["mcp-projects"].businessCount(t) != n {
			t.Fatal("unauthorized call through workspace reached mcp-projects")
		}
	}

	s.projectPages(t, samWorkspace)
	for range 2 {
		expectTools(t, notes, "get_note", "list_notes")
		expectTools(t, s.group(t, s.alex, "projects", ""), "get_project", "get_project_metrics", "list_projects")
		expectTools(t, workspace, "get_note", "get_project", "get_project_metrics", "list_notes", "list_projects")
		expectTools(t, samNotes)
		expectTools(t, s.group(t, s.sam, "projects", ""), "get_project", "get_project_metrics", "list_projects")
		expectTools(t, samWorkspace, "get_project", "get_project_metrics", "list_projects")
	}

	before := s.apps["mcp-notes"].businessCount(t)
	call(t, s.group(t, s.alex, "projects", ""), "list_notes", "", "", "hidden")
	call(t, samWorkspace, "get_note", "noteID", "N-101", "hidden")
	call(t, samWorkspace, "secret-marker", "", "", "hidden")
	s.checkHiddenCalls(t)
	if before != s.apps["mcp-notes"].businessCount(t) {
		t.Fatal("hidden call reached mcp-notes")
	}

	// Verify MCP ownership and verified login username on both standalone MCP servers.
	noteBody := call(t, workspace, "get_note", "noteID", "N-101", "success")
	if !strings.Contains(string(noteBody), `"noteID":"N-101"`) || !strings.Contains(string(noteBody), `"ownerUsername":"alex"`) {
		t.Fatalf("unexpected get_note body: %s", noteBody)
	}
	call(t, workspace, "get_note", "noteID", "N-202", "failure")
	call(t, workspace, "get_note", "noteID", "N-404", "failure")

	projBody := call(t, samWorkspace, "get_project", "projectID", "PRJ-02", "success")
	if !strings.Contains(string(projBody), `"projectID":"PRJ-02"`) || !strings.Contains(string(projBody), `"ownerUsername":"sam"`) {
		t.Fatalf("unexpected get_project body: %s", projBody)
	}
	call(t, samWorkspace, "get_project", "projectID", "PRJ-01", "failure")
	metricsBody := call(t, samWorkspace, "get_project_metrics", "projectID", "PRJ-02", "success")
	if !strings.Contains(string(metricsBody), `"projectID":"PRJ-02"`) || !strings.Contains(string(metricsBody), `"monthlyTrend"`) || !strings.Contains(string(metricsBody), `"budgetComparison"`) || !strings.Contains(string(metricsBody), `"taskDistribution"`) {
		t.Fatalf("unexpected get_project_metrics body: %s", metricsBody)
	}
	call(t, samWorkspace, "get_project_metrics", "projectID", "PRJ-01", "failure")

	// Generic resourceParam safety checks reject path separators before contacting upstreams.
	notesBefore, projectsBefore := s.apps["mcp-notes"].businessCount(t), s.apps["mcp-projects"].businessCount(t)
	call(t, notes, "get_note", "noteID", "../secret-marker", "hidden")
	call(t, samWorkspace, "get_project", "projectID", "bad\\secret-marker", "hidden")
	if s.apps["mcp-notes"].businessCount(t) != notesBefore || s.apps["mcp-projects"].businessCount(t) != projectsBefore {
		t.Fatal("unsafe MCP resourceParam reached downstream service")
	}

	// Verify both standalone REST API servers follow docs/API-Responses.html and log/return verified username.
	for _, tc := range []struct {
		tok, username, ws, mine, other string
	}{
		{s.alex, "alex", "ws-eng", "RPT-101", "RPT-202"},
		{s.sam, "sam", "ws-ops", "RPT-202", "RPT-101"},
	} {
		_, profData := s.get(t, tc.tok, "/profile", 200)
		var prof struct {
			Username string `json:"username"`
		}
		testkit.Check(t, json.Unmarshal(profData, &prof))
		if prof.Username != tc.username {
			t.Fatalf("unexpected /profile username: got %q want %q", prof.Username, tc.username)
		}

		_, listData := s.get(t, tc.tok, "/reports", 200)
		if !strings.Contains(string(listData), `"`+tc.mine+`"`) || !strings.Contains(string(listData), `"username":"`+tc.username+`"`) {
			t.Fatalf("unexpected /reports list for %s: %s", tc.username, listData)
		}

		trace, itemData := s.get(t, tc.tok, "/workspaces/"+tc.ws+"/reports/"+tc.mine, 200)
		if !strings.Contains(string(itemData), `"workspaceId":"`+tc.ws+`"`) || !strings.Contains(string(itemData), `"reportId":"`+tc.mine+`"`) || !strings.Contains(string(itemData), `"username":"`+tc.username+`"`) {
			t.Fatalf("unexpected nested report response: %s", itemData)
		}
		otherWS := "ws-ops"
		if tc.ws == "ws-ops" {
			otherWS = "ws-eng"
		}
		denyTrace, _ := s.get(t, tc.tok, "/workspaces/"+otherWS+"/reports/"+tc.other, 403)
		if tc.username == "alex" {
			s.checkTrace(t, trace, tc.mine, "allow")
			s.checkTrace(t, denyTrace, tc.other, "deny")
		}
		assertDemoLogSeparation(t, s.apps["rest-profile"].logs(t), "profile_read", tc.username)
		assertDemoLogSeparation(t, s.apps["rest-reports"].logs(t), "report_read", tc.username)
	}

	// Verify pure REST passthrough preserves rest-reports' 404 REPORT_NOT_FOUND verbatim.
	h404, body404 := testkit.Request(t, s.user, "GET", s.root+"/workspaces/ws-eng/reports/RPT-999", s.alex, nil, http.StatusNotFound)
	var prob restresponse.Problem
	testkit.Check(t, json.Unmarshal(body404, &prob))
	if h404.Get("Content-Type") != "application/problem+json" || prob.Code != "REPORT_NOT_FOUND" || prob.Detail != "The requested report was not found." || prob.TraceID != h404.Get("X-Trace-Id") {
		t.Fatalf("passthrough modified 404 problem: %+v", prob)
	}
	assertExactEventCount(t, s.apps["rest-reports"].logs(t), "report_read", 2)
	s.get(t, "", "/profile", 401)

	for _, p := range s.apps {
		for _, bad := range []string{s.alex, s.sam, "secret-marker", "spoof", "groups-secret", "passwordHash", "Authorization", "Bearer "} {
			if strings.Contains(p.logs(t), bad) {
				t.Fatalf("sensitive value %q leaked into %s logs", bad, p.dir)
			}
		}
	}

	s.profiles(t)
	s.metrics(t, notes, samWorkspace)
	s.outage(t, notes, workspace)
	s.reloadApprovals(t, notes, workspace)
	if s.mode == "local" {
		s.reloadLocal(t, notes, workspace)
	} else {
		s.reloadEntra(t, notes, workspace)
	}
	for name, proc := range s.apps {
		for _, line := range strings.Split(proc.logs(t), "\n") {
			if !strings.Contains(line, `"log_type":"access"`) {
				continue
			}
			var rec struct {
				Outcome, Reason, Operation string
				TraceID                    string `json:"trace_id"`
			}
			testkit.Check(t, json.Unmarshal([]byte(line), &rec))
			if rec.Outcome != "success" && rec.Reason == "" {
				t.Errorf("%s: missing %s reason for %s (trace %s)", name, rec.Outcome, rec.Operation, rec.TraceID)
			}
		}
	}
}

func (s *stack) checkHiddenCalls(t *testing.T) {
	t.Helper()
	seen := map[string]int{}
	for _, line := range strings.Split(s.apps["gateway"].logs(t), "\n") {
		if !strings.Contains(line, `"outcome":"denied"`) {
			continue
		}
		var audit struct {
			Operation, Decision, Permission string
			Group                           string `json:"tool_group"`
			Code                            int    `json:"mcp_error"`
		}
		testkit.Check(t, json.Unmarshal([]byte(line), &audit))
		if audit.Group != "workspace" && audit.Group != "projects" {
			continue
		}
		if audit.Code == 0 || audit.Decision != "deny" {
			t.Fatal("expected protocol error and denial")
		}
		if audit.Operation == "get_note" && audit.Permission != "note.read" {
			t.Fatal("missing permission for hidden note")
		}
		seen[audit.Operation]++
	}
	for _, name := range []string{"get_note", "list_notes", "unmatched"} {
		if seen[name] != 1 {
			t.Errorf("expected one denial for %s, got %d", name, seen[name])
		}
	}
}

func (p *process) businessCount(t *testing.T) int {
	b := p.logs(t)
	total := 0
	for _, op := range []string{"get_note", "list_notes", "get_project", "get_project_metrics", "list_projects", "GET /profile", "GET /reports", "GET /workspaces/{workspaceID}/reports/{reportID}"} {
		total += strings.Count(b, `"operation":"`+op+`"`)
	}
	return total
}

func (s *stack) checkTrace(t *testing.T, trace, id, decision string) {
	t.Helper()
	tenant, subject := "local", "u-17"
	if s.mode == "entra" {
		tenant, subject = testkit.Tenant, "entra-alex"
	}
	spanIDs := map[string]string{}
	for _, name := range []string{"gateway", "rest-reports"} {
		count := 0
		for _, line := range strings.Split(s.apps[name].logs(t), "\n") {
			if !strings.Contains(line, trace) || !strings.Contains(line, `"log_type":"access"`) {
				continue
			}
			count++
			var log map[string]any
			testkit.Check(t, json.Unmarshal([]byte(line), &log))
			want, wantTargetSvc, wantTarget := "allow", "rest-reports", s.ports.RESTReports
			if name == "rest-reports" {
				want, wantTargetSvc, wantTarget = decision, "none", ""
			}
			spanID, _ := log["span_id"].(string)
			if len(spanID) != 16 {
				t.Fatalf("missing valid span_id on %s: %v", name, log)
			}
			spanIDs[name] = spanID
			if log["log_type"] != "access" || log["service"] != name || log["target_service"] != wantTargetSvc || log["target"] != wantTarget || log["tenant_id"] != tenant || log["user_id"] != subject || log["username"] != "alex" || log["trace_id"] != trace || log["decision"] != want || log["resource_id"] != id || log["policy_version"] != "v1" {
				t.Fatalf("wrong identity, scope or decision on %s for %s: %v", name, decision, log)
			}
		}
		if count != 1 {
			t.Fatalf("%d access audit records for %s (trace=%s)", count, name, trace)
		}
	}
	if spanIDs["gateway"] == spanIDs["rest-reports"] {
		t.Fatalf("downstream must create a distinct child span_id under shared trace_id: %v", spanIDs)
	}
}

func assertDemoLogSeparation(t *testing.T, rawLogs, wantEvent, wantUsername string) {
	t.Helper()
	sawEvent := false
	sawAccessUsername := false
	for _, line := range strings.Split(strings.TrimSpace(rawLogs), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry map[string]any
		testkit.Check(t, json.Unmarshal([]byte(line), &entry))
		switch entry["log_type"] {
		case "event":
			for _, forbidden := range []string{"tenant_id", "user_id", "username"} {
				if _, exists := entry[forbidden]; exists {
					t.Fatalf("user identity field %q leaked into event log: %s", forbidden, line)
				}
			}
			if entry["event"] == wantEvent {
				sawEvent = true
			}
		case "access":
			if entry["username"] == wantUsername {
				sawAccessUsername = true
			}
		}
	}
	if !sawEvent || !sawAccessUsername {
		t.Fatalf("missing clean %s event (%v) or verified access username %q (%v) in logs:\n%s", wantEvent, sawEvent, wantUsername, sawAccessUsername, rawLogs)
	}
}

func assertExactEventCount(t *testing.T, rawLogs, wantEvent string, wantCount int) {
	t.Helper()
	got := 0
	for _, line := range strings.Split(strings.TrimSpace(rawLogs), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry map[string]any
		testkit.Check(t, json.Unmarshal([]byte(line), &entry))
		if entry["log_type"] == "event" && entry["event"] == wantEvent {
			got++
		}
	}
	if got != wantCount {
		t.Fatalf("event %q count=%d, want %d (403/404 must not emit %s)", wantEvent, got, wantCount, wantEvent)
	}
}
