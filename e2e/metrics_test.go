package e2e

import (
	"maps"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *stack) metrics(t *testing.T, notes, samWorkspace *mcp.ClientSession) {
	url := "https://" + s.ports.GatewayMetrics
	client := testkit.Client(t, s.dir, "client", demokit.DNS("gateway"))
	read := func() testkit.Samples {
		return testkit.Scrape(t, client, url, "secret-marker", "u-17", "u-23", "entra-alex", "N-101", "RPT-101", testkit.Tenant, "trace_id", "tool_group", "user_id", s.alex, s.sam)
	}
	testkit.Request(t, client, "GET", url+"/reports", "", nil, 404)
	before := read()
	if !maps.Equal(read(), before) {
		t.Fatal("scrape counted as business traffic")
	}
	anon := testkit.Client(t, s.dir, "", demokit.DNS("gateway"))
	req, err := http.NewRequestWithContext(t.Context(), "GET", url+"/metrics", nil)
	testkit.Check(t, err)
	req.Header.Set("Authorization", "Bearer "+s.alex)
	if resp, err := anon.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("user token admitted to monitoring listener")
	}

	call(t, notes, "get_note", "noteID", "N-101", "success")
	call(t, samWorkspace, "get_note", "noteID", "N-101", "hidden")
	call(t, notes, "get_note", "noteID", "N-404", "failure")
	gw := read()
	ok := testkit.Series{Protocol: "MCP", Operation: "get_note", Target: "mcp-notes", Decision: "allow", Outcome: "success"}
	failed := ok
	failed.Outcome = "error"
	denied := testkit.Series{Protocol: "MCP", Operation: "get_note", Target: "mcp-notes", Decision: "deny", Outcome: "denied"}
	for _, k := range []testkit.Series{ok, denied, failed} {
		gw.Delta(t, before, k, 1)
	}
	var total uint64
	for k, v := range gw {
		if k.Decision != "" {
			total += v - before[k]
		}
	}
	if total != 3 {
		t.Fatalf("extra request or missing measurement: total=%d", total)
	}

	// Revoke metrics.read on Gateway; the reused monitoring connection must lose access immediately.
	p := s.apps["gateway"]
	file := filepath.Join(p.dir, "permissions.yaml")
	old := testkit.Read(t, file)
	newPolicy := strings.ReplaceAll(string(old), "action: metrics.read", "action: scrape.revoked")
	testkit.Write(t, file, replace(t, []byte(newPolicy), "version: v1", "version: revoked"))
	p.waitFor(t, `"policy_version":"revoked"`)
	_, body := testkit.Request(t, client, "GET", url+"/metrics", "", nil, 403)
	if strings.Contains(string(body), "gateway_") {
		t.Fatal("data returned after metrics.read revocation")
	}
	s.get(t, s.alex, "/profile", 200)
	testkit.Write(t, file, replace(t, old, "version: v1", "version: restored"))
	p.waitFor(t, `"policy_version":"restored"`)
	read()
}
