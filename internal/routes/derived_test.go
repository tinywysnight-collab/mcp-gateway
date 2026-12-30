package routes

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/telemetry"
)

func TestApprovedGroupsAndConflicts(t *testing.T) {
	file := filepath.Join(t.TempDir(), "permissions.yaml")
	if err := os.WriteFile(file, []byte("version: v1\nroles: {reader: [a.read, b.read], limited: [a.read]}\nservices: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := policy.New(file, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	svcs := map[string]Service{}
	targets := map[string]Target{}
	for _, n := range []string{"a", "b", "public"} {
		svcs[n] = Service{Address: n + ".test:8443", OpenAPI: "/openapi.json", MCP: "/mcp", ApprovedDigest: "approved", Anonymous: n == "public"}
		targets[n] = Target{Audience: "demo", Anonymous: n == "public"}
	}
	g, err := NewDerived(p, targets, svcs, map[string]ToolGroupSettings{"public": {Auth: "none"}, "workspace": {Instructions: "combined"}})
	if err != nil {
		t.Fatal(err)
	}
	tool := func(name, group string) []Binding {
		return []Binding{{Route: Route{Tool: name, Permission: name + ".read"}, Groups: []string{group}}}
	}
	entries := map[string][]Binding{"a": tool("a", "workspace"), "b": tool("b", "workspace"), "public": tool("public", "public")}
	publish := func(reject ...string) {
		t.Helper()
		rejected, err := g.PublishApproved(svcs, entries)
		if err != nil || len(rejected) != len(reject) {
			t.Fatalf("unexpected rejections %v %v", rejected, err)
		}
		for _, name := range reject {
			if !rejected[name] {
				t.Errorf("did not reject %s", name)
			}
		}
	}
	publish()
	if !slices.Equal(g.ListTools("workspace", []string{"reader"}), []string{"a", "b"}) || !slices.Equal(g.ListTools("workspace", []string{"limited"}), []string{"a"}) {
		t.Fatal("wrong visibility")
	}
	if _, ok := g.Tool("workspace", "b", []string{"limited"}, &telemetry.Access{}); ok {
		t.Fatal("unauthorized tools/call")
	}
	if !slices.Equal(g.ForAnonymous().ListTools("public"), []string{"public"}) || g.ForAnonymous().HasGroup("workspace") {
		t.Fatal("anonymous group isolation")
	}
	entries["a"] = tool("a", "public")
	entries["public"] = tool("public", "workspace")
	publish("a", "public")
	if g.HasGroup("public") || !slices.Equal(g.ListTools("workspace", []string{"reader"}), []string{"b"}) {
		t.Fatal("unrelated group affected")
	}
	entries["public"] = tool("public", "public")
	entries["a"] = tool("b", "another")
	publish("a", "b")
	if g.HasGroup("workspace") || !g.HasGroup("public") {
		t.Fatal("tool conflict leaked")
	}
	entries["a"] = []Binding{{Route: Route{Method: "GET", Path: "/orders/{orderID}", Permission: "a.read"}}}
	entries["b"] = []Binding{{Route: Route{Method: "GET", Path: "/orders/{id}", Permission: "b.read"}}}
	publish("a", "b")
	entries["a"][0].Path = "/metrics"
	publish("a")
	entries["a"][0].Path = "/"
	publish()
}
