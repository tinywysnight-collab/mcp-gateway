package integration

import (
	"maps"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/sdk/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *stack) metrics(t *testing.T, orders, samSupport *mcp.ClientSession) {
	urls := map[string]string{"gateway": "https://" + s.ports.GatewayMetrics, "order": "https://" + s.ports.OrderMetrics, "support": "https://" + s.ports.SupportMetrics}
	clients := map[string]*http.Client{}
	read := func(name string) testkit.Samples {
		return testkit.Scrape(t, clients[name], urls[name], "secret-marker", "u-17", "u-23", "entra-alex", "/orders/42", "/tickets/T8", testkit.Tenant, "Order Readers", "trace_id", "tool_group", "user_id", s.alex, s.sam)
	}
	before := map[string]testkit.Samples{}
	for name, root := range urls {
		clients[name] = testkit.Client(t, s.dir, "client", demokit.DNS(name))
		testkit.Request(t, clients[name], "GET", root+"/orders/42", "", nil, 404)
		before[name] = read(name)
		if !maps.Equal(read(name), before[name]) {
			t.Fatal("scrape counted as business traffic")
		}
		anon := testkit.Client(t, s.dir, "", demokit.DNS(name))
		req, err := http.NewRequestWithContext(t.Context(), "GET", root+"/metrics", nil)
		testkit.Check(t, err)
		req.Header.Set("Authorization", "Bearer "+s.alex)
		if resp, err := anon.Do(req); err == nil {
			resp.Body.Close()
			t.Fatal("user token admitted to monitoring listener")
		}
	}
	// Only the first and third calls reach the receiver.
	call(t, orders, "get_order", "orderID", "42", "success")
	call(t, samSupport, "get_order", "orderID", "42", "hidden")
	call(t, orders, "get_order", "orderID", "404", "failure")
	gw, ord := read("gateway"), read("order")
	ok := testkit.Series{Protocol: "MCP", Operation: "get_order", Target: "order", Decision: "allow", Outcome: "success"}
	failed := ok
	failed.Outcome = "error"
	denied := testkit.Series{Protocol: "MCP", Operation: "get_order", Target: "order", Decision: "deny", Outcome: "denied"}
	for _, k := range []testkit.Series{ok, denied, failed} {
		gw.Delta(t, before["gateway"], k, 1)
	}
	ok.Target, failed.Target = "none", "none"
	for _, k := range []testkit.Series{ok, failed} {
		ord.Delta(t, before["order"], k, 1)
	}
	if !maps.Equal(before["support"], read("support")) {
		t.Fatal("cross-target metric leak")
	}
	for name, after := range map[string]testkit.Samples{"gateway": gw, "order": ord} {
		var n uint64
		for k, v := range after {
			if k.Decision != "" {
				n += v - before[name][k]
			} else if name != "gateway" {
				t.Fatal("service exported retries")
			}
		}
		if name == "gateway" && n != 3 || name == "order" && n != 2 {
			t.Fatal("extra request or missing measurement", name, n)
		}
	}
	call(t, samSupport, "get_ticket", "ticketID", "T9", "success")
	call(t, samSupport, "get_ticket", "ticketID", "T8", "failure")
	call(t, samSupport, "get_ticket", "ticketID", "T404", "failure")
	tickets := read("support")
	for _, pair := range [][2]string{{"allow", "success"}, {"deny", "denied"}, {"allow", "error"}} {
		tickets.Delta(t, before["support"], testkit.Series{Protocol: "MCP", Operation: "get_ticket", Target: "none", Decision: pair[0], Outcome: pair[1]}, 1)
	}
	// Revoke the peer on one receiver at a time. A reused connection must
	// lose its grant immediately after the matching reload event.
	for _, name := range []string{"support", "gateway", "order"} {
		p := s.apps[name]
		file := filepath.Join(p.dir, "permissions.yaml")
		old := testkit.Read(t, file)
		newPolicy := strings.ReplaceAll(string(old), "action: metrics.read", "action: scrape.revoked")
		testkit.Write(t, file, replace(t, []byte(newPolicy), "version: v1", "version: revoked"))
		p.waitFor(t, `"policy_version":"revoked"`)
		_, body := testkit.Request(t, clients[name], "GET", urls[name]+"/metrics", "", nil, 403)
		if strings.Contains(string(body), "gateway_") {
			t.Fatal("data after grant revocation")
		}
		for other := range urls {
			if other != name {
				read(other)
			}
		}
		s.get(t, s.alex, "/orders/42", 200)
		testkit.Write(t, file, replace(t, old, "version: v1", "version: restored"))
		p.waitFor(t, `"policy_version":"restored"`)
		read(name)
	}
}
