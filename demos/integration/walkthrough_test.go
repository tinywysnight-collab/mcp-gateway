package integration

import (
	"encoding/json"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"example.com/mcp-gateway/demos/internal/records"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/sdk/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestThreeProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("three-process acceptance test")
	}
	bin := t.TempDir()
	if output, err := exec.Command("go", "build", "-o", bin, "../orders", "../support").CombinedOutput(); err != nil {
		t.Fatalf("build demo servers: %s", output)
	}
	for _, mode := range []string{"local", "entra"} {
		t.Run(mode, func(t *testing.T) {
			s := startStack(t, bin, mode, false)
			s.walkthrough(t)
		})
	}
	t.Run("automatic records", func(t *testing.T) {
		s := startStack(t, bin, "entra", true)
		s.checkAutoRecords(t)
	})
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
	blocks := 1
	if name == "list_orders" && expect == "success" {
		blocks = 2
	}
	if res.IsError != (expect == "failure") || len(res.Content) != blocks {
		t.Fatalf("unexpected result of %s, wanted %s", name, expect)
	}
	if blocks == 2 && res.Content[1].(*mcp.TextContent).Text != `{"loggedInAs":"alex"}` {
		t.Fatal("list_orders omitted the verified login")
	}
	return []byte(res.Content[0].(*mcp.TextContent).Text)
}

func (s *stack) checkOrderLogin(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		oid, login, wantID string
	}{
		{"entra-alex", "alice@example.test", "alice@example.test-42"},
		{"other-user", "alice@example.test", ""},
		{"entra-alex", "", "42"},
	} {
		token := s.issuer.Token(t, map[string]any{
			"oid": tc.oid, "preferred_username": tc.login, "groups": []string{`CORP\Order Readers`},
		})
		session := s.group(t, token, "all", "")
		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_orders", Arguments: map[string]string{}})
		testkit.Check(t, err)
		if res.IsError || len(res.Content) == 0 {
			t.Fatal("list_orders failed")
		}
		rawList := res.Content[0].(*mcp.TextContent).Text
		var orders []records.Order
		testkit.Check(t, json.Unmarshal([]byte(rawList), &orders))
		if tc.wantID == "" {
			if rawList != "[]" || len(orders) != 0 {
				t.Fatal("display login changed order ownership")
			}
		} else if len(orders) != 1 || orders[0].OrderID != tc.wantID || orders[0].OrderNumber != "ORD-2026-0042" || len(orders[0].Items) != 3 || len(orders[0].Timeline) != 4 || orders[0].Total <= 0 {
			t.Fatalf("unexpected rich order payload: %+v", orders)
		}
		if tc.login == "" {
			if len(res.Content) != 1 {
				t.Fatal("unexpected identity fallback for missing login")
			}
		} else if len(res.Content) != 2 || res.Content[1].(*mcp.TextContent).Text != `{"loggedInAs":"alice@example.test"}` {
			t.Fatal("expected the complete verified account, even for an empty list")
		}
		if tc.login != "" && tc.oid == "entra-alex" {
			detail := call(t, session, "get_order", "orderID", orders[0].OrderID, "success")
			if "["+string(detail)+"]" != rawList {
				t.Fatal("order number from list did not round-trip")
			}
			call(t, session, "get_order", "orderID", tc.login+"-77", "failure")
			n := s.apps["order"].businessCount(t)
			call(t, session, "get_order", "orderID", "someone-else@example.test-42", "hidden")
			if s.apps["order"].businessCount(t) != n {
				t.Fatal("foreign login prefix reached Order")
			}
		}
	}
}

func (s *stack) checkTicketLogin(t *testing.T) {
	t.Helper()
	const login = "sam-guest@outlook.example"
	session := func(oid, username string) *mcp.ClientSession {
		token := s.issuer.Token(t, map[string]any{
			"oid": oid, "preferred_username": username, "groups": []string{"tickets"},
		})
		return s.group(t, token, "all", "")
	}
	sam := session("entra-sam", login)
	expectTools(t, sam, "get_ticket", "list_tickets")
	list := call(t, sam, "list_tickets", "", "", "success")
	var tickets []records.Ticket
	testkit.Check(t, json.Unmarshal(list, &tickets))
	if len(tickets) != 1 || tickets[0].TicketID != login+"-T9" || tickets[0].TicketNumber != "SUP-2026-0009" || len(tickets[0].Comments) < 2 || len(tickets[0].Checklist) != 3 {
		t.Fatalf("expected verified login and rich ticket payload: %+v", tickets)
	}
	detail := call(t, sam, "get_ticket", "ticketID", tickets[0].TicketID, "success")
	if "["+string(detail)+"]" != string(list) {
		t.Fatal("ticket number from list did not round-trip")
	}
	call(t, sam, "get_ticket", "ticketID", login+"-T8", "failure")
	n := s.apps["support"].businessCount(t)
	for _, bad := range []string{"someone-else@example.test-T9", login + "-9", "9"} {
		call(t, sam, "get_ticket", "ticketID", bad, "hidden")
	}
	if s.apps["support"].businessCount(t) != n {
		t.Fatal("invalid ticket number reached Support")
	}
	if string(call(t, session("other-user", login), "list_tickets", "", "", "success")) != "[]" {
		t.Fatal("shared login granted another user's tickets")
	}
	var unprefixed []records.Ticket
	testkit.Check(t, json.Unmarshal(call(t, session("entra-sam", ""), "list_tickets", "", "", "success"), &unprefixed))
	if len(unprefixed) != 1 || unprefixed[0].TicketID != "T9" || unprefixed[0].Subject == "" {
		t.Fatal("missing login should preserve the original ticket number")
	}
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
		t.Fatalf("invalid REST envelope for status %d", status)
	}
	return trace, r.Data
}
func (s *stack) group(t *testing.T, token, group, version string) *mcp.ClientSession {
	return testkit.Session(t, s.user, s.root+"/mcp/"+group, token, version)
}

// Check each cursor directly. An iterator over all names would miss an
// empty leading page when get_order is hidden from the Support reader.
func (s *stack) supportPages(t *testing.T, sam *mcp.ClientSession) {
	t.Helper()
	c := testkit.Client(t, s.dir, "gateway", demokit.DNS("support"))
	source := testkit.Session(t, c, "https://"+s.ports.Support+"/mcp", "", "2026-07-28")
	definitions := map[string]*mcp.Tool{}
	for tool, err := range source.Tools(t.Context(), nil) {
		testkit.Check(t, err)
		definitions[tool.Name] = tool
	}
	params := &mcp.ListToolsParams{}
	for i, name := range []string{"get_ticket", "list_tickets"} {
		page, err := sam.ListTools(t.Context(), params)
		testkit.Check(t, err)
		if len(page.Tools) != 1 || page.Tools[0].Name != name || !reflect.DeepEqual(page.Tools[0], definitions[name]) {
			t.Fatalf("page %d must contain only the complete %s definition", i+1, name)
		}
		if (page.NextCursor != "") != (i == 0) {
			t.Fatalf("unexpected cursor on page %d", i+1)
		}
		params.Cursor = page.NextCursor
	}
}

func (s *stack) walkthrough(t *testing.T) {
	orders := s.group(t, s.alex, "orders", "2026-07-28")
	support := s.group(t, s.alex, "support", "2025-11-25")
	samOrders := s.group(t, s.sam, "orders", "2025-11-25")
	samSupport := s.group(t, s.sam, "support", "2026-07-28")
	waitFor(t, "initial catalogs", func() bool { return len(testkit.Tools(t, support)) == 3 })
	all := s.group(t, s.alex, "all", "2025-11-25")
	expectTools(t, all, "get_order", "get_ticket", "list_orders", "list_tickets")
	call(t, all, "list_orders", "", "", "success")
	call(t, all, "list_tickets", "", "", "success")
	expectTools(t, s.group(t, s.sam, "all", ""), "get_ticket", "list_tickets")
	if s.mode == "entra" {
		s.checkOrderLogin(t)
		s.checkTicketLogin(t)
		token := s.issuer.Token(t, map[string]any{"groups": []string{`CORP\Order Readers`}})
		orderOnly := s.group(t, token, "all", "")
		expectTools(t, orderOnly, "get_order", "list_orders")
		n := s.apps["support"].businessCount(t)
		call(t, orderOnly, "list_tickets", "", "", "hidden")
		if s.apps["support"].businessCount(t) != n {
			t.Fatal("unauthorized call through all reached Support")
		}
	}
	s.supportPages(t, samSupport)
	for range 2 {
		expectTools(t, orders, "get_order", "list_orders")
		expectTools(t, support, "get_order", "get_ticket", "list_tickets")
		expectTools(t, samOrders)
		expectTools(t, samSupport, "get_ticket", "list_tickets")
	}
	before := s.apps["order"].businessCount(t)
	call(t, support, "list_orders", "", "", "hidden")
	call(t, samSupport, "get_order", "orderID", "42", "hidden")
	call(t, samSupport, "secret-marker", "", "", "hidden")
	s.checkHiddenCalls(t)
	if before != s.apps["order"].businessCount(t) {
		t.Fatal("hidden call reached Orders")
	}

	for _, row := range []struct {
		token, collection, name, key, mine, other, login string
		session                                          *mcp.ClientSession
	}{
		{s.alex, "orders", "order", "orderID", "42", "77", "alex", orders},
		{s.alex, "tickets", "ticket", "ticketID", "T8", "T9", "alex", support},
		{s.sam, "tickets", "ticket", "ticketID", "T9", "T8", "sam", samSupport},
	} {
		path := "/" + row.collection
		_, list := s.get(t, row.token, path, 200)
		toolList := call(t, row.session, "list_"+row.collection, "", "", "success")
		var restRows, mcpRows []map[string]any
		testkit.Check(t, json.Unmarshal(list, &restRows))
		testkit.Check(t, json.Unmarshal(toolList, &mcpRows))
		if len(restRows) != 1 || restRows[0][row.key] != row.mine || len(mcpRows) != 1 || mcpRows[0][row.key] != row.login+"-"+row.mine {
			t.Fatalf("wrong list owner for %s", row.collection)
		}
		trace, data := s.get(t, row.token, path+"/"+row.mine, 200)
		tool := call(t, row.session, "get_"+row.name, row.key, row.mine, "success")
		if "["+string(data)+"]" != string(list) || "["+string(tool)+"]" != string(toolList) {
			t.Fatalf("wrong record for %s", row.name)
		}
		// Ensure REST and MCP carry identical rich business attributes apart from the MCP login-prefixed ID.
		var restObj, mcpObj map[string]any
		testkit.Check(t, json.Unmarshal(data, &restObj))
		testkit.Check(t, json.Unmarshal(tool, &mcpObj))
		mcpObj[row.key] = row.mine
		if !reflect.DeepEqual(restObj, mcpObj) || len(restObj) < 15 {
			t.Fatalf("rich %s attributes diverged or incomplete: %v", row.name, restObj)
		}
		deny, _ := s.get(t, row.token, path+"/"+row.other, 403)
		call(t, row.session, "get_"+row.name, row.key, row.other, "failure")
		if row.collection == "orders" {
			s.checkTrace(t, trace, "42", "allow")
			s.checkTrace(t, deny, "77", "deny")
		}
	}
	// The support group shares a tool whose owning service is Orders.
	before = s.apps["order"].businessCount(t)
	var sharedOrder records.Order
	testkit.Check(t, json.Unmarshal(call(t, support, "get_order", "orderID", "alex-42", "success"), &sharedOrder))
	if sharedOrder.OrderID != "alex-42" || sharedOrder.OrderNumber != "ORD-2026-0042" || len(sharedOrder.Items) != 3 || s.apps["order"].businessCount(t) != before+1 {
		t.Fatal("shared tool did not make exactly one scoped call")
	}
	s.get(t, s.sam, "/orders/42", 403)
	s.get(t, "", "/orders/42", 401)
	call(t, support, "get_ticket", "ticketID", "T404", "failure")
	s.get(t, s.alex, "/orders/secret-marker", 404)
	s.get(t, s.alex, "/tickets/secret-marker", 404)
	for _, p := range s.apps {
		for _, bad := range []string{s.alex, s.sam, "secret-marker", "spoof", "groups-secret", "passwordHash", "Authorization", "Bearer "} {
			if strings.Contains(p.logs(t), bad) {
				t.Fatal("sensitive value in audit")
			}
		}
	}
	s.profiles(t)
	s.metrics(t, orders, samSupport)
	s.outage(t, orders, support)
	if s.mode == "local" {
		s.reloadLocal(t, orders, support)
	} else {
		s.reloadEntra(t, orders, support)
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
		if audit.Group != "support" {
			continue
		}
		if audit.Code == 0 || audit.Decision != "deny" {
			t.Fatal("expected protocol error and denial")
		}
		if audit.Operation == "get_order" && audit.Permission != "order.read" {
			t.Fatal("missing permission for hidden order")
		}
		seen[audit.Operation]++
	}
	for _, name := range []string{"get_order", "list_orders", "unmatched"} {
		if seen[name] != 1 {
			t.Errorf("expected one denial for %s, got %d", name, seen[name])
		}
	}
}

func (p *process) businessCount(t *testing.T) int {
	b := p.logs(t)
	total := 0
	for _, op := range []string{"GET /orders", "GET /orders/{orderID}", "get_order", "list_orders", "GET /tickets", "GET /tickets/{ticketID}", "get_ticket", "list_tickets"} {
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
	for _, name := range []string{"gateway", "order"} {
		count := 0
		for _, line := range strings.Split(s.apps[name].logs(t), "\n") {
			if !strings.Contains(line, trace) {
				continue
			}
			count++
			var log map[string]any
			testkit.Check(t, json.Unmarshal([]byte(line), &log))
			want := "allow"
			if name == "order" {
				want = decision
			}
			if log["log_type"] != "access" || log["service"] != name || log["tenant_id"] != tenant || log["user_id"] != subject || log["trace_id"] != trace || log["decision"] != want || log["resource_id"] != id || log["policy_version"] != "v1" {
				t.Fatalf("wrong identity, scope or decision on %s for %s", name, decision)
			}
		}
		if count != 1 {
			t.Fatalf("%d audit records for %s", count, name)
		}
	}
}
