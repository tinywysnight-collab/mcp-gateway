package routes

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/mcp-gateway/sdk/policy"
	"example.com/mcp-gateway/sdk/telemetry"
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
}

func TestTrustedTargetAndReservedPaths(t *testing.T) {
	p, err := policy.New("../../review/permissions.yaml", "gateway")
	if err != nil {
		t.Fatal(err)
	}
	const file = "../../review/routes.yaml"
	if _, err = NewWithAudiences(file, p, map[string]string{"order": "order-api"}); err == nil {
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
	g, err := NewWithAudiences(f, p, map[string]string{"order": "order-api", "support": "support-api"})
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"/orders/{orderID}", "/metrics"}, {"order.read", "auth.login"}, {"order.read", "metrics.read"}, {"order.read", "catalog.read"}, {"support:", "unexpected:"}, {"loginPrefixedID: orderID", "loginPrefixedID: ticketID"}} {
		write(strings.Replace(string(buf), pair[0], pair[1], 1))
		if _, err := g.Reload(); err == nil {
			t.Fatal("bad update", pair)
		}
	}
	if len(g.ListTools("orders", []string{"OrderReader"})) != 2 {
		t.Fatal("old routes lost")
	}
}
