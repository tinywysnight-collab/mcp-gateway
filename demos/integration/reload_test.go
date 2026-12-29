package integration

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/mcp-gateway/sdk/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *stack) outage(t *testing.T, orders, support *mcp.ClientSession) {
	s.apps["order"].stop(t)
	gw := s.apps["gateway"]
	gw.waitFor(t, `"event":"catalog_unavailable"`)
	waitFor(t, "loss of Orders metadata", func() bool { return len(testkit.Tools(t, orders)) == 0 })
	expectTools(t, support, "get_ticket", "list_tickets")
	s.get(t, s.alex, "/orders/42", 503)
	call(t, orders, "get_order", "orderID", "42", "hidden")
	s.get(t, s.alex, "/tickets/T8", 200)
	call(t, support, "get_ticket", "ticketID", "T8", "success")
	s.start(t, "order")
	waitFor(t, "Orders recovery", func() bool { return len(testkit.Tools(t, orders)) == 2 })
	s.get(t, s.alex, "/orders/42", 200)
	expectTools(t, support, "get_order", "get_ticket", "list_tickets")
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

func (s *stack) reloadLocal(t *testing.T, orders, support *mcp.ClientSession) {
	gw, order := s.apps["gateway"], s.apps["order"]
	routes := testkit.Read(t, filepath.Join(gw.dir, "routes.yaml"))
	changed := replace(t, routes, "support:\n        - get_order\n", "support:\n")
	gw.update(t, "routes", "group-removed", changed)
	expectTools(t, support, "get_ticket", "list_tickets")
	n := order.businessCount(t)
	call(t, support, "get_order", "orderID", "42", "hidden")
	if order.businessCount(t) != n {
		t.Fatal("removed tool reached service")
	}
	call(t, orders, "get_order", "orderID", "42", "success")
	gw.update(t, "routes", "group-restored", routes)

	rules := testkit.Read(t, filepath.Join(order.dir, "permissions.yaml"))
	order.update(t, "permissions", "caller-removed", replace(t, rules, "action: order.read", "action: order.revoked"))
	s.get(t, s.alex, "/orders/42", 403)
	call(t, orders, "get_order", "orderID", "42", "failure")
	order.rejectPolicy(t, []byte("services: [secret-marker"))
	s.get(t, s.alex, "/orders/42", 403)
	s.get(t, s.sam, "/tickets/T9", 200)
	if strings.Contains(order.logs(t), "secret-marker") {
		t.Fatal("rejection leaked file contents")
	}

	users := testkit.Read(t, filepath.Join(gw.dir, "users.yaml"))
	gw.update(t, "users", "role-removed", replace(t, users, "            - OrderReader\n", ""))
	expectTools(t, orders)
	expectTools(t, support, "get_ticket", "list_tickets")
	// Restoring a valid caller policy must not re-grant a revoked user role.
	order.update(t, "permissions", "caller-restored", rules)
	n = order.businessCount(t)
	s.get(t, s.alex, "/orders/42", 403)
	call(t, orders, "get_order", "orderID", "42", "hidden")
	if order.businessCount(t) != n {
		t.Fatal("revoked user still reached service")
	}
	gw.update(t, "users", "account-disabled", replace(t, users, "enabled: true", "enabled: false"))
	s.get(t, s.alex, "/tickets/T8", 401)
	if _, err := support.ListTools(t.Context(), nil); err == nil {
		t.Fatal("disabled account listed tools")
	}
	testkit.Request(t, s.user, "POST", s.root+"/auth/login", "", testkit.Read(t, filepath.Join(s.dir, "client/alex.json")), 401)
	s.get(t, s.sam, "/tickets/T9", 200)
}

func (s *stack) reloadEntra(t *testing.T, orders, support *mcp.ClientSession) {
	p := s.issuer
	gw, order := s.apps["gateway"], s.apps["order"]
	n := order.businessCount(t)
	discoveryRequests := p.Requests.Load()
	for _, fields := range []map[string]any{{"groups": nil}, {"groups": []string{}}, {"groups": "groups-secret"}, {"groups": []string{"unmapped"}, "roles": []string{"OrderReader"}}, {"hasgroups": true}, {"_claim_names": map[string]any{"groups": "src1"}}} {
		token := p.Token(t, fields)
		s.get(t, token, "/orders/42", 403)
		sess := s.group(t, token, "orders", "")
		expectTools(t, sess)
		call(t, sess, "get_order", "orderID", "42", "hidden")
	}
	if p.Requests.Load() != discoveryRequests {
		t.Fatal("unexpected directory call")
	}
	for _, field := range []map[string]any{{"iss": "wrong"}, {"tid": "wrong"}, {"aud": "wrong"}, {"iat": nil}, {"exp": time.Now().Unix() - 1}, {"oid": nil}, {"scp": nil}, {"idtyp": "app"}} {
		s.get(t, p.Token(t, field), "/orders/42", 401)
	}
	s.get(t, p.Token(t, map[string]any{"scp": "different"}), "/orders/42", 403)
	other := testkit.NewProvider(t)
	s.get(t, other.Token(t, nil), "/orders/42", 401)
	if n != order.businessCount(t) {
		t.Fatal("invalid identity reached service")
	}

	// A membership change needs a fresh token. Old tokens still carry their
	// signed claims until expiry. A policy change affects both immediately.
	fresh := p.Token(t, map[string]any{"groups": []string{"tickets"}})
	s.get(t, fresh, "/orders/42", 403)
	s.get(t, s.alex, "/orders/42", 200)
	rules := testkit.Read(t, filepath.Join(gw.dir, "permissions.yaml"))
	base, _, ok := bytes.Cut(rules, []byte(groupMapping))
	if !ok {
		t.Fatal("missing tenant test data")
	}
	gw.rejectPolicy(t, append(bytes.Clone(base), "\nentraGroupRoles: {}\n"...))
	s.get(t, s.alex, "/orders/42", 200)
	gw.update(t, "permissions", "empty-tenant", append(bytes.Clone(base), "\nentraGroupRoles:\n    '"+testkit.Tenant+"': {}\n"...))
	n = order.businessCount(t)
	expectTools(t, orders)
	expectTools(t, support)
	call(t, support, "get_order", "orderID", "42", "hidden")
	s.get(t, s.alex, "/orders/42", 403)
	if n != order.businessCount(t) {
		t.Fatal("stale mapping reached service")
	}
	gw.update(t, "permissions", "mapping-restored", rules)
	call(t, support, "get_order", "orderID", "42", "success")
	p.Rotate(t, "rotated")
	s.get(t, p.Token(t, nil), "/orders/42", 200)
	s.get(t, s.alex, "/orders/42", 401)
	other.Rotate(t, "unknown")
	s.get(t, other.Token(t, nil), "/orders/42", 401)
	if p.Requests.Load() <= discoveryRequests {
		t.Fatal("expected key refresh")
	}
	if strings.Contains(gw.logs(t), "groups-secret") {
		t.Fatal("raw claims leaked")
	}
}
