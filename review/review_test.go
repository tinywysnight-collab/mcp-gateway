package review_test

import (
	"example.com/mcp-gateway/sdk/policy"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/sdk/telemetry"
	"go.yaml.in/yaml/v3"
	"os"
	"slices"
	"testing"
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
		{"alex", "orders", []string{"get_order", "list_orders"}},
		{"alex", "support", []string{"get_order", "get_ticket", "list_tickets"}},
		{"sam", "orders", []string{}},
		{"sam", "support", []string{"get_ticket", "list_tickets"}},
	} {
		t.Run(tc.user+"-"+tc.group, func(t *testing.T) {
			roles := accounts.Users[tc.user].Roles
			if got := g.ListTools(tc.group, roles); !slices.Equal(got, tc.want) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
			for _, name := range []string{"get_order", "list_orders", "get_ticket", "list_tickets"} {
				r, ok := g.Tool(tc.group, name, roles, &telemetry.Access{})
				if ok != slices.Contains(tc.want, name) {
					t.Fatalf("call differs from list: %s", name)
				}
				if ok && name == "get_order" && r.Service != "order" {
					t.Fatal("shared tool routed to wrong service")
				}
			}
		})
	}
}
