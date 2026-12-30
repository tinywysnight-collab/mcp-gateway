package review_test

import (
	"os"
	"slices"
	"testing"

	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/internal/telemetry"
	"go.yaml.in/yaml/v3"
)

// This test loads the proposed configs through the real filters. It does not
// authenticate users, sign tokens, or start HTTP servers.
func TestVisibilityMatrix(t *testing.T) {
	b, err := os.ReadFile("users.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var accounts struct {
		Users map[string]struct{ Roles []string }
	}
	if err = yaml.Unmarshal(b, &accounts); err != nil {
		t.Fatal(err)
	}
	p, err := policy.New("permissions.yaml", "gateway")
	if err != nil {
		t.Fatal(err)
	}
	g, err := routes.New("routes.yaml", p)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		user, group string
		want        []string
	}{
		{"alex", "notes", []string{"get_note", "list_notes"}},
		{"alex", "projects", []string{"get_project", "get_project_metrics", "list_projects"}},
		{"alex", "workspace", []string{"get_note", "get_project", "get_project_metrics", "list_notes", "list_projects"}},
		{"sam", "notes", []string{}},
		{"sam", "projects", []string{"get_project", "get_project_metrics", "list_projects"}},
		{"sam", "workspace", []string{"get_project", "get_project_metrics", "list_projects"}},
	} {
		t.Run(tc.user+"-"+tc.group, func(t *testing.T) {
			roles := accounts.Users[tc.user].Roles
			if got := g.ListTools(tc.group, roles); !slices.Equal(got, tc.want) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
			for _, name := range []string{"get_note", "list_notes", "get_project", "get_project_metrics", "list_projects"} {
				r, ok := g.Tool(tc.group, name, roles, &telemetry.Access{})
				if ok != slices.Contains(tc.want, name) {
					t.Fatalf("call differs from list: %s", name)
				}
				if ok && name == "get_note" && r.Service != "mcp-notes" {
					t.Fatal("tool routed to wrong service")
				}
				if ok && (name == "get_project" || name == "get_project_metrics") && r.Service != "mcp-projects" {
					t.Fatal("tool routed to wrong service")
				}
			}
		})
	}
}
