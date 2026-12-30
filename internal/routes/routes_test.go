package routes

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/telemetry"
)

func TestRoutesAndPermissions(t *testing.T) {
	dir := t.TempDir()
	copyExample := func(file string) (string, string) {
		data, err := os.ReadFile("../../deploy/gateway/" + file)
		if err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(dir, file)
		if err := os.WriteFile(dest, data, 0600); err != nil {
			t.Fatal(err)
		}
		return dest, string(data)
	}
	rules, py := copyExample("permissions.yaml")
	file, ry := copyExample("routes.yaml")
	p, err := policy.New(rules, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(file, p)
	if err != nil {
		t.Fatal(err)
	}
	roles := []string{"OrderReader"}
	r := httptest.NewRequest("GET", "https://gateway/orders/42", nil)
	check := func(want bool) {
		t.Helper()
		a, ok := g.HTTP(r, roles, &telemetry.Access{})
		b, ok2 := g.Tool("orders", "get_order", roles, &telemetry.Access{})
		if ok != want || ok2 != want || a != b || (want && a.Target != "order.business.svc.cluster.local:8443") {
			t.Fatal("REST and MCP should share the same grant")
		}
	}
	check(true)
	var denied telemetry.Access
	if _, ok := g.HTTP(r, nil, &denied); ok || denied.Operation != "GET /orders/{orderID}" || denied.PolicyVersion != "v1" || denied.Decision != "deny" || denied.Permission != "order.read" {
		t.Fatal("no role")
	}
	if _, ok := g.Tool("orders", "get_stock", roles, &telemetry.Access{}); ok {
		t.Fatal("unlisted tool")
	}
	if _, ok := g.HTTP(httptest.NewRequest("POST", "/orders/42", nil), roles, &telemetry.Access{}); ok {
		t.Fatal("wrong method")
	}
	if err := os.WriteFile(file, []byte(strings.Replace(ry, "target: order", "target: unknown", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Reload(); err == nil {
		t.Fatal("unknown target accepted")
	}
	check(true)
	if err := os.WriteFile(rules, []byte(strings.Replace(py, "[order.read]", "[]", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err := os.WriteFile(rules, []byte(py), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	check(true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go g.Watch(ctx, nil)
	if err := os.WriteFile(file, []byte(ry[:strings.Index(ry, "routes:")]+"routes: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(4 * time.Second); ; {
		if _, ok := g.HTTP(r, roles, &telemetry.Access{}); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("route removal not observed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	check(false)
}

func TestToolGroups(t *testing.T) {
	file := filepath.Join(t.TempDir(), "routes.yaml")
	data, err := os.ReadFile("../../deploy/gateway/routes.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	p, err := policy.New("../../deploy/gateway/permissions.yaml", "gateway")
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(file, p)
	if err != nil {
		t.Fatal(err)
	}
	roles := []string{"OrderReader"}
	for _, name := range []string{"orders", "support"} {
		want := "get_order"
		if name == "orders" {
			want += ",list_orders"
		}
		if names := g.ListTools(name, roles); strings.Join(names, ",") != want {
			t.Fatal("expected shared tool")
		}
		if len(g.ListTools(name, nil)) != 0 {
			t.Fatal("unauthorized list")
		}
		var a telemetry.Access
		if _, ok := g.Tool(name, "get_order", roles, &a); !ok || a.ToolGroup != name {
			t.Fatal("missing group in audit record")
		}
		if _, ok := g.Tool(name, "get_order", nil, &telemetry.Access{}); ok {
			t.Fatal("missing role accepted")
		}
	}
	if _, ok := g.Tool("support", "list_orders", roles, &telemetry.Access{}); ok {
		t.Fatal("cross-group call allowed")
	}
	if _, ok := g.Tool("orders", "list_orders", roles, &telemetry.Access{}); !ok {
		t.Fatal("orders group should allow list_orders")
	}
	updated := strings.Replace(string(data), "support: [get_order]", "support: []", 1)
	if err = os.WriteFile(file, []byte(updated), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = g.Reload(); err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{"unknown", "support", ""} {
		if len(g.ListTools(group, roles)) != 0 {
			t.Fatal("tool remains visible")
		}
		if _, ok := g.Tool(group, "get_order", roles, &telemetry.Access{}); ok {
			t.Fatal("direct call bypassed group")
		}
	}
	if _, ok := g.Tool("orders", "get_order", roles, &telemetry.Access{}); !ok {
		t.Fatal("unrelated group lost access")
	}
	if len(g.DiscoveryChanges()) != 0 {
		t.Fatal("group-only edit scheduled redundant discovery")
	}
	invalid := strings.Replace(updated, "order.business.svc.cluster.local:8443", "missing-port", 1)
	if err := os.WriteFile(file, []byte(invalid), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Reload(); err == nil || len(g.DiscoveryChanges()) != 0 {
		t.Fatal("invalid source was accepted or scheduled discovery")
	}
	for _, path := range []string{"/mcp-v2", "/mcp-v3"} {
		edit := strings.Replace(updated, "mcp: /mcp", "mcp: "+path, 1)
		if err := os.WriteFile(file, []byte(edit), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := g.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	if len(g.DiscoveryChanges()) != 1 || g.Services()["order"].MCP != "/mcp-v3" {
		t.Fatal("consecutive source changes should queue one refresh of the latest snapshot")
	}
}

func TestTrustedTargetAndReservedPaths(t *testing.T) {
	p, err := policy.New("../../review/permissions.yaml", "gateway")
	if err != nil {
		t.Fatal(err)
	}
	const file = "../../review/routes.yaml"
	if _, err = NewWithAudiences(file, p, map[string]string{"mcp-notes": "mcp-notes-api"}); err == nil {
		t.Fatal("accepted missing target audience")
	}
	buf, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "routes.yaml")
	write := func(b string) {
		if err := os.WriteFile(f, []byte(b), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(string(buf))
	g, err := NewWithAudiences(f, p, map[string]string{
		"mcp-notes":    "mcp-notes-api",
		"mcp-projects": "mcp-projects-api",
		"rest-profile": "rest-profile-api",
		"rest-reports": "rest-reports-api",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"/profile", "/metrics"}, {"note.read", "auth.login"}, {"note.read", "metrics.read"}, {"note.read", "catalog.read"}, {"mcp-projects:", "unexpected:"}} {
		write(strings.Replace(string(buf), pair[0], pair[1], 1))
		if _, err := g.Reload(); err == nil {
			t.Fatal("bad update", pair)
		}
	}
	// Legacy business-formatting keys must be rejected by strict YAML decoding.
	for _, legacy := range []string{"    loginPrefixedID: noteID\n", "    includeLogin: true\n"} {
		write(strings.Replace(string(buf), "  - tool: get_note\n", "  - tool: get_note\n"+legacy, 1))
		if _, err := g.Reload(); err == nil {
			t.Fatalf("legacy route key accepted: %q", legacy)
		}
	}
	if len(g.ListTools("notes", []string{"NotesReader"})) != 2 {
		t.Fatal("old routes lost")
	}
}

func TestResourceParamValidationAndGeneration(t *testing.T) {
	p, err := policy.New("../../review/permissions.yaml", "gateway")
	if err != nil {
		t.Fatal(err)
	}
	const valid = `version: v1
services:
  order:
    address: order.business.svc.cluster.local:8443
    openapi: /openapi.json
    mcp: /mcp
  a2ui:
    address: a2ui.business.svc.cluster.local:8443
    mcp: /mcp
    anonymous: true
routes:
  - method: GET
    path: /workspaces/{workspaceID}/orders/{orderID}
    resourceParam: orderID
    target: order
    permission: order.read
  - tool: get_order
    resourceParam: orderID
    target: order
    permission: order.read
  - tool: render_a2ui
    target: a2ui
    permission: a2ui.render
toolGroups:
  orders: [get_order]
  a2ui: [render_a2ui]
toolGroupSettings:
  a2ui:
    auth: none
`
	f := filepath.Join(t.TempDir(), "routes.yaml")
	write := func(s string) {
		if err := os.WriteFile(f, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(valid)
	g, err := NewWithTargets(f, p, map[string]Target{
		"order": {Audience: "order-api"},
		"a2ui":  {Anonymous: true},
	})
	if err != nil {
		t.Fatalf("expected valid resourceParam routes, got %v", err)
	}
	gen1 := g.For(p.Grants([]string{"OrderReader"}, nil)).Generation()
	if gen1 == 0 {
		t.Fatal("expected positive generation")
	}
	write(strings.Replace(valid, "version: v1", "version: v2", 1))
	changed, err := g.Reload()
	if err != nil || !changed {
		t.Fatalf("expected reload success, got changed=%v err=%v", changed, err)
	}
	if gen2 := g.For(p.Grants([]string{"OrderReader"}, nil)).Generation(); gen2 <= gen1 {
		t.Fatalf("expected generation increment: %d -> %d", gen1, gen2)
	}

	for _, tc := range []struct {
		name, old, repl string
	}{
		{"multi-param REST missing resourceParam", "    path: /workspaces/{workspaceID}/orders/{orderID}\n    resourceParam: orderID\n", "    path: /workspaces/{workspaceID}/orders/{orderID}\n"},
		{"multi-param REST mismatched resourceParam", "    path: /workspaces/{workspaceID}/orders/{orderID}\n    resourceParam: orderID\n", "    path: /workspaces/{workspaceID}/orders/{orderID}\n    resourceParam: missingID\n"},
		{"collection REST with resourceParam", "    path: /workspaces/{workspaceID}/orders/{orderID}\n    resourceParam: orderID\n", "    path: /orders\n    resourceParam: orderID\n"},
		{"anonymous tool with resourceParam", "  - tool: render_a2ui\n", "  - tool: render_a2ui\n    resourceParam: viewID\n"},
		{"invalid resourceParam characters", "  - tool: get_order\n    resourceParam: orderID\n", "  - tool: get_order\n    resourceParam: bad/id\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := strings.Replace(valid, tc.old, tc.repl, 1)
			if doc == valid {
				t.Fatalf("replacement %q did not match", tc.old)
			}
			write(doc)
			if _, err := g.Reload(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestAnonymousGroupsMCPOnlyAndSettings(t *testing.T) {
	p, err := policy.New("../../deploy/gateway/permissions.yaml", "gateway")
	if err != nil {
		t.Fatal(err)
	}
	valid := `version: v2
services:
  order:
    address: order.business.svc.cluster.local:8443
    openapi: /openapi.json
    mcp: /mcp
  a2ui:
    address: a2ui.business.svc.cluster.local:8443
    mcp: /mcp
    anonymous: true
routes:
  - method: GET
    path: /orders/{orderID}
    tool: get_order
    target: order
    permission: order.read
  - method: GET
    path: /orders
    tool: list_orders
    target: order
    permission: order.read
    descriptionSuffix: "Prefer render_table_view if available."
  - tool: render_table_view
    target: a2ui
    permission: a2ui.render
  - tool: render_a2ui
    target: a2ui
    permission: a2ui.render
toolGroups:
  orders: [get_order, list_orders]
  a2ui: [render_table_view, render_a2ui]
toolGroupSettings:
  a2ui:
    auth: none
  orders:
    instructions: "Use A2UI tools when present."
    descriptionSuffix: "Use A2UI if available."
`
	f := filepath.Join(t.TempDir(), "routes.yaml")
	write := func(s string) {
		if err := os.WriteFile(f, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(valid)
	targets := map[string]Target{
		"order": {Audience: "order-api"},
		"a2ui":  {Anonymous: true},
	}
	g, err := NewWithTargets(f, p, targets)
	if err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
	if !g.IsAnonymousGroup("a2ui") || g.IsAnonymousGroup("orders") || g.IsAnonymousGroup("missing") {
		t.Fatal("unexpected IsAnonymousGroup result")
	}
	anon := g.ForAnonymous()
	if !anon.HasGroup("a2ui") || anon.HasGroup("orders") {
		t.Fatal("anonymous view should expose only auth:none groups")
	}
	if got := strings.Join(anon.ListTools("a2ui"), ","); got != "render_a2ui,render_table_view" {
		t.Fatalf("unexpected anonymous tools: %q", got)
	}
	if len(anon.ListTools("orders")) != 0 {
		t.Fatal("anonymous view must not list authenticated group tools")
	}
	var a telemetry.Access
	route, ok := anon.Tool("a2ui", "render_table_view", &a)
	if !ok || route.Service != "a2ui" || route.Permission != "a2ui.render" || a.Decision != "allow" || a.ToolGroup != "a2ui" {
		t.Fatalf("expected anonymous tool allowed, got ok=%v route=%+v access=%+v", ok, route, a)
	}
	if _, ok := anon.Tool("orders", "get_order", &telemetry.Access{}); ok {
		t.Fatal("anonymous view must reject authenticated group tools")
	}
	if _, ok := anon.HTTP(httptest.NewRequest("GET", "/orders/42", nil), &telemetry.Access{}); ok {
		t.Fatal("anonymous view must reject REST requests")
	}
	authView := g.For(p.Grants([]string{"OrderReader"}, nil))
	if authView.GroupInstructions("orders") != "Use A2UI tools when present." {
		t.Fatalf("unexpected group instructions: %q", authView.GroupInstructions("orders"))
	}
	if authView.GroupDescriptionSuffix("orders") != "Use A2UI if available." {
		t.Fatalf("unexpected group descriptionSuffix: %q", authView.GroupDescriptionSuffix("orders"))
	}
	listRoute, ok := authView.Tool("orders", "list_orders", &telemetry.Access{})
	if !ok || authView.EffectiveDescriptionSuffix("orders", listRoute) != "Prefer render_table_view if available." {
		t.Fatalf("expected route descriptionSuffix precedence, got %q", authView.EffectiveDescriptionSuffix("orders", listRoute))
	}
	getRoute, ok := authView.Tool("orders", "get_order", &telemetry.Access{})
	if !ok || authView.EffectiveDescriptionSuffix("orders", getRoute) != "Use A2UI if available." {
		t.Fatalf("expected group descriptionSuffix fallback, got %q", authView.EffectiveDescriptionSuffix("orders", getRoute))
	}

	// Negative cases must fail validation and keep previous valid table.
	for _, tc := range []struct {
		name, old, repl string
	}{
		{"mix authenticated tool in anonymous group", "a2ui: [render_table_view, render_a2ui]", "a2ui: [render_table_view, get_order]"},
		{"invalid auth mode", "auth: none", "auth: public"},
		{"unknown group in toolGroupSettings", "  orders:\n    instructions:", "  ghost:\n    instructions:"},
		{"anonymous mismatch with gateway target", "    anonymous: true\n", ""},
		{"anonymous service with REST route", "  - tool: render_table_view\n", "  - method: GET\n    path: /render\n    tool: render_table_view\n"},
		{"partial REST route", "  - method: GET\n    path: /orders/{orderID}\n", "  - method: GET\n"},
		{"descriptionSuffix without tool", "    tool: list_orders\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(strings.Replace(valid, tc.old, tc.repl, 1))
			if _, err := g.Reload(); err == nil {
				t.Fatalf("expected reload error for %s", tc.name)
			}
		})
	}
	if !g.IsAnonymousGroup("a2ui") {
		t.Fatal("previous valid routes lost after failed reloads")
	}
}

func TestLargeGroupBinarySearchMembership(t *testing.T) {
	p, err := policy.New("../../review/permissions.yaml", "gateway")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("version: v1\nservices:\n  mcp-notes:\n    address: mcp-notes.business.svc.cluster.local:8443\n    mcp: /mcp\nroutes:\n")
	var entries []string
	for i := 255; i >= 0; i-- {
		name, perm := fmt.Sprintf("tool_%03d", i), "note.read"
		if i == 127 {
			perm = "project.read"
		}
		fmt.Fprintf(&b, "  - {tool: %s, target: mcp-notes, permission: %s}\n", name, perm)
		entries = append(entries, name)
	}
	b.WriteString("toolGroups:\n  large: [" + strings.Join(append(entries, "tool_000", "tool_128"), ", ") + "]\n")
	routesFile := filepath.Join(t.TempDir(), "routes.yaml")
	if err := os.WriteFile(routesFile, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	g, err := New(routesFile, p)
	if err != nil {
		t.Fatal(err)
	}
	view := g.For(p.Grants([]string{"NotesReader"}, nil))
	if visible := view.ListTools("large"); len(visible) != 255 || visible[0] != "tool_000" || visible[254] != "tool_255" {
		t.Fatalf("unexpected visible tools: count=%d", len(visible))
	}
	for _, name := range []string{"tool_000", "tool_128", "tool_255"} {
		if route, ok := view.Tool("large", name, &telemetry.Access{}); !ok || route.Tool != name {
			t.Fatalf("expected %s allowed", name)
		}
	}
	var denied telemetry.Access
	if _, ok := view.Tool("large", "tool_127", &denied); ok || denied.Reason != "permission_missing" {
		t.Fatalf("expected permission_missing, got %+v", denied)
	}
	for _, missing := range []string{"", "a_before", "tool_128_mid", "z_after"} {
		var a telemetry.Access
		if _, ok := view.Tool("large", missing, &a); ok || a.Reason != "tool_not_in_group" || a.Operation != "unmatched" {
			t.Fatalf("expected unmatched tool_not_in_group for %q, got %+v", missing, a)
		}
	}
}

func TestProtocolPathsAndServicePorts(t *testing.T) {
	p, err := policy.New("../../deploy/gateway/permissions.yaml", "gateway")
	if err != nil {
		t.Fatal(err)
	}
	const valid = `version: v1
services:
  rest_only:
    address: order.business.svc.cluster.local:1
    openapi: /openapi.json
  mcp_only:
    address: mcp.business.svc.cluster.local:65535
    mcp: /mcp
  discovery_only:
    address: inventory.business.svc.cluster.local:08443
    openapi: /openapi.json
routes:
  - method: GET
    path: /orders/{orderID}
    target: rest_only
    permission: order.read
  - tool: list_orders
    target: mcp_only
    permission: order.read
toolGroups:
  orders: [list_orders]
`
	dir := t.TempDir()
	file := filepath.Join(dir, "routes.yaml")
	write := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(file, valid)
	g, err := New(file, p)
	if err != nil {
		t.Fatalf("expected valid single-protocol and discovery-only config, got %v", err)
	}
	assertActive := func() {
		t.Helper()
		r, ok := g.HTTP(httptest.NewRequest("GET", "/orders/42", nil), []string{"OrderReader"}, &telemetry.Access{})
		if !ok || r.Service != "rest_only" || r.Target != "order.business.svc.cluster.local:1" {
			t.Fatalf("REST-only route lost: ok=%v route=%+v", ok, r)
		}
		tr, ok := g.Tool("orders", "list_orders", []string{"OrderReader"}, &telemetry.Access{})
		if !ok || tr.Service != "mcp_only" || tr.Target != "mcp.business.svc.cluster.local:65535" {
			t.Fatalf("MCP-only route lost: ok=%v route=%+v", ok, tr)
		}
		if g.Services()["discovery_only"].Address != "inventory.business.svc.cluster.local:08443" {
			t.Fatalf("discovery-only service lost: %+v", g.Services())
		}
	}
	assertActive()

	badFile := filepath.Join(dir, "bad-startup.yaml")
	for _, tc := range []struct {
		name, old, repl string
	}{
		{"zero port", ":1\n", ":0\n"},
		{"port above 65535", ":65535\n", ":65536\n"},
		{"named service port", ":08443\n", ":https\n"},
		{"hex port", ":08443\n", ":0x1bb\n"},
		{"negative port", ":08443\n", ":-1\n"},
		{"plus-prefixed port", ":08443\n", ":+8443\n"},
		{"alphanumeric port", ":08443\n", ":8443a\n"},
		{"REST route without openapi", "    openapi: /openapi.json\n  mcp_only:", "  mcp_only:"},
		{"tool route without mcp", "    mcp: /mcp\n", ""},
		{"paired tool on openapi-only service", "    target: rest_only\n", "    tool: get_order\n    target: rest_only\n"},
		{"paired REST on mcp-only service", "  - tool: list_orders\n", "  - method: GET\n    path: /orders\n    tool: list_orders\n"},
		{"reserved healthz route", "    path: /orders/{orderID}\n", "    path: /healthz\n"},
		{"reserved readyz route", "    path: /orders/{orderID}\n", "    path: /readyz\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := strings.Replace(valid, tc.old, tc.repl, 1)
			if doc == valid {
				t.Fatalf("fixture replacement %q not applied", tc.old)
			}
			write(badFile, doc)
			if _, err := New(badFile, p); err == nil {
				t.Fatalf("expected startup failure for %s", tc.name)
			}
			write(file, doc)
			if changed, err := g.Reload(); err == nil || changed {
				t.Fatalf("expected reload failure for %s, got changed=%v err=%v", tc.name, changed, err)
			}
			assertActive()
		})
	}
}
