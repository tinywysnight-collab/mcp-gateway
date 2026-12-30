package e2e

import (
	"bytes"
	"crypto/tls"
	"io"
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

func (s *stack) readerEvidence(t *testing.T, name string) map[string]testkit.Reader {
	t.Helper()
	addr := s.ports.ReceiverMetrics[name]
	if name == "gateway" {
		addr = s.ports.GatewayMetrics
	}
	client := testkit.Client(t, s.dir, "client", demokit.DNS(name))
	defer client.CloseIdleConnections()
	header, raw := testkit.Request(t, client, "GET", "https://"+addr+"/metrics", "", nil, 200)
	if header.Get("X-Trace-Id") != "" || !strings.HasPrefix(header.Get("Content-Type"), "text/plain") {
		t.Fatal("invalid private exposition", name)
	}
	for _, marker := range []string{"secret-marker", "u-17", "u-23", "entra-alex", "trace_id", "internal-1", "local-1", "PRIVATE KEY", "$argon2", s.alex, s.sam} {
		if marker != "" && bytes.Contains(raw, []byte(marker)) {
			t.Fatal("private marker disclosed", name)
		}
	}
	if name != "gateway" && bytes.Contains(raw, []byte("gateway_requests_")) {
		t.Fatal("receiver exported Gateway traffic")
	}
	return testkit.Readers(t, raw)
}

func (s *stack) receiverBoundaries(t *testing.T, foreign tls.Certificate) {
	t.Helper()
	addresses := map[string]string{"mcp-notes": s.ports.MCPNotes, "mcp-projects": s.ports.MCPProjects, "rest-profile": s.ports.RESTProfile, "rest-reports": s.ports.RESTReports}
	for name, addr := range s.ports.ReceiverMetrics {
		url := "https://" + addr
		monitor := testkit.Client(t, s.dir, "client", demokit.DNS(name))
		h, _ := testkit.Request(t, monitor, "POST", url+"/metrics", "", nil, 405)
		if h.Get("Allow") != "GET" {
			t.Fatal("missing method restriction")
		}
		for _, path := range []string{"/healthz", "/readyz", "/openapi.json", "/mcp", "/metrics/"} {
			testkit.Request(t, monitor, "GET", url+path, "", nil, 404)
		}
		for _, kind := range []string{"missing", "token-only", "untrusted"} {
			bad := testkit.Client(t, s.dir, "", demokit.DNS(name))
			req, err := http.NewRequestWithContext(t.Context(), "GET", url+"/metrics", nil)
			testkit.Check(t, err)
			if kind == "token-only" {
				req.Header.Set("Authorization", "Bearer "+s.alex)
			}
			if kind == "untrusted" {
				bad.Transport.(*http.Transport).TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &foreign, nil }
			}
			if res, err := bad.Do(req); err == nil {
				res.Body.Close()
				t.Fatal("unverified scrape accepted", name, kind)
			}
		}
		// Make a separate, catalog-only peer without granting any business method.
		app := s.apps[name]
		policy := testkit.Read(t, filepath.Join(app.dir, "permissions.yaml"))
		catalogRule := "    " + name + ":\n"
		changed := replace(t, policy, catalogRule, catalogRule+"        - caller: "+demokit.DNS("rest-profile")+"\n          action: catalog.read\n")
		app.update(t, "permissions", "catalog-peer", changed)
		catalog := testkit.Client(t, s.dir, "rest-profile", demokit.DNS(name))
		_, body := testkit.Request(t, catalog, "GET", url+"/metrics", s.alex, nil, 403)
		if len(body) != 0 {
			t.Fatal("catalog-only caller received data")
		}
		business := "https://" + addresses[name]
		req, err := http.NewRequestWithContext(t.Context(), "GET", business+"/metrics", nil)
		testkit.Check(t, err)
		res, err := monitor.Do(req)
		testkit.Check(t, err)
		body, err = io.ReadAll(res.Body)
		res.Body.Close()
		testkit.Check(t, err)
		if res.StatusCode < 400 || bytes.Contains(body, []byte("config_active_info")) {
			t.Fatal("public metrics exposure", name)
		}
		if strings.HasPrefix(name, "rest-") {
			testkit.Request(t, monitor, "GET", business+"/openapi.json", "", nil, 403)
		}
		testkit.Request(t, monitor, "GET", url+"/metrics", "", nil, 200)
		app.update(t, "permissions", "monitor-withdrawn", bytes.ReplaceAll(policy, []byte("action: metrics.read"), []byte("action: scrape.revoked")))
		_, body = testkit.Request(t, monitor, "GET", url+"/metrics", "", nil, 403)
		if len(body) != 0 {
			t.Fatal("data after monitoring revocation")
		}
		app.update(t, "permissions", "monitor-restored", policy)
		if got := s.readerEvidence(t, name)["policy"]; got.Revision != "monitor-restored" || !got.OK {
			t.Fatal(got)
		}
	}
}
