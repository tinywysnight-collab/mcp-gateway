package integration

import (
	"encoding/json"
	"strings"
	"testing"

	"example.com/mcp-gateway/sdk/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Keep two MCP connections open with distinct identities and group grants.
// Order includes the existing fixed owners. Support has no owner configuration.
func (s *stack) checkAutoRecords(t *testing.T) {
	t.Helper()
	identity := func(oid, login string, groups ...string) string {
		return s.issuer.Token(t, map[string]any{
			"oid": oid, "preferred_username": login, "groups": groups,
		})
	}
	const readers = `CORP\Order Readers`
	const buyer, agent = "buyer@example.test", "help-desk@example.test"
	a := identity("new-a", buyer, readers)
	b := identity("new-b", agent, "tickets")
	orders := s.group(t, a, "orders", "")
	support := s.group(t, b, "support", "")
	waitFor(t, "both catalogs", func() bool {
		return len(testkit.Tools(t, orders)) == 2 && len(testkit.Tools(t, support)) == 2
	})
	expectTools(t, orders, "get_order", "list_orders")
	expectTools(t, support, "get_ticket", "list_tickets")
	call(t, support, "get_order", "orderID", "42", "hidden")
	call(t, s.group(t, a, "all", ""), "list_tickets", "", "", "hidden")

	read := func(sess *mcp.ClientSession, name, field, login string) string {
		t.Helper()
		res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_" + name + "s", Arguments: map[string]string{}})
		testkit.Check(t, err)
		if res.IsError || len(res.Content) == 0 {
			t.Fatalf("list %s failed", name)
		}
		var rows []map[string]any
		testkit.Check(t, json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &rows))
		if len(rows) != 1 {
			t.Fatalf("expected one user-specific %s", name)
		}
		display, _ := rows[0][field].(string)
		if !strings.HasPrefix(display, login+"-") || len(rows[0]) < 15 {
			t.Fatalf("expected one rich user-specific %s", name)
		}
		detail := call(t, sess, "get_"+name, field, display, "success")
		var row map[string]any
		testkit.Check(t, json.Unmarshal(detail, &row))
		if row[field] != display || len(row) != len(rows[0]) {
			t.Fatalf("wrong %s returned", name)
		}
		return strings.TrimPrefix(display, login+"-")
	}
	order := read(orders, "order", "orderID", buyer)
	ticket := read(support, "ticket", "ticketID", agent)
	if len(order) != 18 || len(ticket) != 19 || ticket[0] != 'T' {
		t.Fatal("generated IDs have the wrong format")
	}
	s.get(t, a, "/orders/"+order, 200)
	s.get(t, b, "/tickets/"+ticket, 200)
	s.get(t, a, "/tickets/"+ticket, 403)
	s.get(t, b, "/orders/"+order, 403)
	if got := read(s.group(t, s.alex, "all", ""), "order", "orderID", "alex"); got != "42" {
		t.Fatal("automatic records replaced a fixed assignment")
	}

	// The caller cannot get another user's records by sharing a login name
	// or by replacing the prefix on a copied number.
	c := identity("new-c", agent, readers, "tickets")
	both := s.group(t, c, "all", "")
	if read(both, "order", "orderID", agent) == order || read(both, "ticket", "ticketID", agent) == ticket {
		t.Fatal("different users received the same record")
	}
	call(t, both, "get_ticket", "ticketID", agent+"-"+ticket, "failure")
	call(t, both, "get_order", "orderID", agent+"-"+order, "failure")
	s.get(t, c, "/tickets/"+ticket, 404)
	s.get(t, c, "/orders/"+order, 404)

	s.apps["support"].stop(t)
	s.start(t, "support")
	renamed := s.group(t, identity("new-b", "renamed", "tickets"), "all", "")
	waitFor(t, "Support after restart", func() bool { return len(testkit.Tools(t, renamed)) == 2 })
	if read(renamed, "ticket", "ticketID", "renamed") != ticket || read(orders, "order", "orderID", buyer) != order {
		t.Fatal("record changed after a restart or a login name change")
	}
}
