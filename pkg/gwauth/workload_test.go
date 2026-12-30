package gwauth

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestCallerModesFailClosed(t *testing.T) {
	for _, bad := range []string{"", "null", "[]", "system", "WORKLOAD", "false", "' user'"} {
		raw := "version: v1\nservices:\n  api:\n    - {caller: job.test, action: read, mode: " + bad + "}\n"
		if _, err := ResolvePermissions([]byte(raw), "api", ""); err == nil {
			t.Errorf("accepted mode %q", bad)
		}
	}
	raw := "version: v1\nservices:\n  api:\n    - {caller: job.test, action: read, mode: workload}\n    - {caller: JOB.test, action: write}\n"
	if _, err := ResolvePermissions([]byte(raw), "other", ""); err == nil {
		t.Fatal("accepted mixed caller modes")
	}
	for _, modes := range [][]string{{}, {"user", "user"}, {"invalid"}, {"workload", ""}} {
		assertPanics(t, "invalid registration", func() { checkedModes(modes) })
	}
}

func TestWorkloadAuthorization(t *testing.T) {
	const policy = `version: v1
roles: {readers: [report.read]}
services:
  reports:
    - {caller: gateway.test, roles: [readers]}
    - {caller: job.test, roles: [readers], mode: workload}
`
	file := filepath.Join(t.TempDir(), "permissions.yaml")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(policy)
	priv, pub := makeECKeyPEM(t)
	var logs bytes.Buffer
	g, err := New(t.Context(), Options{ServiceName: "reports", PermissionsFile: file, JWTPublicKeyData: pub, JWTKeyID: "k1", Issuer: "gw", Audience: "shared", Logger: NewJSONLogger("reports", &logs)})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close(context.Background())
	peer := func(names ...string) *tls.ConnectionState {
		return &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: names}}}}
	}
	gateway, job := peer("gateway.test"), peer("job.test")
	good := "Bearer " + signInternalJWT(t, priv, "k1", "gw", "shared", []string{"report.read"})
	wrong := "Bearer " + signInternalJWT(t, priv, "k1", "gw", "other", []string{"report.read"})
	both := []string{ModeWorkload, ModeUser}
	rest := g.NewRESTRegistry("1")
	tools := g.NewMCPRegistry()
	server := mcp.NewServer(&mcp.Implementation{Name: "reports", Version: "1"}, nil)
	var invoked Identity
	record := func(ctx context.Context) {
		id, ok := IdentityFromContext(ctx)
		_, hasUser := UserFromContext(ctx)
		if !ok || hasUser != (id.Mode == ModeUser) || InjectForwardAuth(ctx, http.Header{}) != hasUser {
			t.Error("inconsistent principal")
		}
		invoked = id
	}
	handle := func(w http.ResponseWriter, r *http.Request) {
		record(r.Context())
		WriteOK(w, TraceIDFromContext(r.Context()), true)
	}
	call := func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		record(ctx)
		return &mcp.CallToolResult{Content: []mcp.Content{}}, nil
	}
	for name, modes := range map[string][]string{"dual": both, "personal": nil, "batch": {ModeWorkload}} {
		rest.Handle(RESTRoute{ID: name, Method: "GET", Path: "/" + name, Permission: "report.read", AuthModes: modes}, handle)
		tools.AddToolWithOptions(server, &mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}}, "report.read", "", ToolOptions{AuthModes: modes}, call)
	}
	assertPanics(t, "exposed batch REST", func() {
		rest.Handle(RESTRoute{ID: "unsafe", Path: "/unsafe", Method: "GET", Permission: "report.read", Expose: true, AuthModes: []string{ModeWorkload}}, handle)
	})
	assertPanics(t, "exposed batch tool", func() {
		tools.AddToolWithOptions(server, &mcp.Tool{Name: "unsafe", InputSchema: map[string]any{"type": "object"}}, "report.read", "", ToolOptions{Groups: []string{"a"}, AuthModes: []string{ModeWorkload}}, call)
	})
	both[1] = "wrong"
	rest.Routes()[0].AuthModes[0] = "wrong"
	tools.Tools()[0].AuthModes[0] = "wrong"
	rh, mh := rest.Handler(), tools.HTTPHandler(server, "/mcp")
	if _, _, ok := g.CheckCaller(job, CatalogReadAction); ok {
		t.Fatal("business permission granted catalog access")
	}
	test := func(name string, p *tls.ConnectionState, header, mode string) {
		t.Helper()
		for _, proto := range []string{"REST", "MCP"} {
			logs.Reset()
			invoked = Identity{}
			req := httptest.NewRequest("GET", "https://reports/"+name, nil)
			h := rh
			if proto == "MCP" {
				h = mh
				req = httptest.NewRequest("POST", "https://reports/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":{}}}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				req.Header.Set("MCP-Protocol-Version", "2025-11-25")
			}
			req.TLS = p
			if header != "none" {
				req.Header.Set("Authorization", header)
			}
			req.Header.Set("X-Auth-Mode", "workload")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			denied := rec.Code != 200 || strings.Contains(rec.Body.String(), `"error"`)
			if denied != (mode == "") || invoked.Mode != mode {
				t.Fatalf("%s %s want mode %q got %q status %d", proto, name, mode, invoked.Mode, rec.Code)
			}
			access := parseGWAuthLogs(t, logs.String(), "access")
			if len(access) != 1 || (access[0]["decision"] == "allow") != (mode != "") {
				t.Fatalf("wrong access decision for %s %s", proto, name)
			}
			if mode != "" && (access[0]["auth_mode"] != mode || access[0]["caller"] != invoked.Caller) {
				t.Fatal("missing caller or mode")
			}
			if mode == ModeWorkload && (access[0]["user_id"] != "" || access[0]["tenant_id"] != "" || access[0]["username"] != "" || invoked.Caller != "job.test") {
				t.Fatal("wrong workload identity")
			}
		}
	}
	test("dual", job, "none", ModeWorkload)
	test("dual", gateway, good, ModeUser)
	test("personal", gateway, good, ModeUser)
	test("batch", job, "none", ModeWorkload)
	test("personal", job, "none", "")
	test("batch", gateway, good, "")
	for _, hdr := range []string{"", good, "malformed"} {
		test("dual", job, hdr, "")
	}
	for _, hdr := range []string{"none", wrong, "malformed"} {
		test("dual", gateway, hdr, "")
	}
	test("dual", peer("unknown.test"), "none", "")
	test("dual", peer("job.test", "gateway.test"), "none", "")
	write(strings.ReplaceAll(policy, "mode: workload", "mode: unknown"))
	if _, _, err := g.ReloadPermissions(); err == nil {
		t.Error("invalid reload accepted")
	}
	test("dual", job, "none", ModeWorkload)
	write(strings.ReplaceAll(policy, "caller: job.test", "caller: other.test"))
	if _, changed, err := g.ReloadPermissions(); err != nil || !changed {
		t.Fatalf("revoke: %v", err)
	}
	test("dual", job, "none", "")
	test("dual", gateway, good, ModeUser)

	// A separate catalog grant permits discovery, never use of a bearer
	// identity by the workload. Verify both protocols and audit decisions.
	write(policy + "    - {caller: job.test, action: catalog.read, mode: workload}\n")
	if _, changed, err := g.ReloadPermissions(); err != nil || !changed {
		t.Fatalf("catalog grant: %v", err)
	}
	for _, proto := range []string{"REST", "MCP"} {
		for _, header := range []string{"none", "", good} {
			logs.Reset()
			h := rh
			req := httptest.NewRequest("GET", "https://reports/openapi.json", nil)
			if proto == "MCP" {
				h = mh
				req = httptest.NewRequest("POST", "https://reports/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				req.Header.Set("MCP-Protocol-Version", "2025-11-25")
			}
			req.TLS = job
			if header != "none" {
				req.Header.Set("Authorization", header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			permitted := header == "none"
			if (rec.Code == 200 && !strings.Contains(rec.Body.String(), `"error"`)) != permitted {
				t.Fatalf("unexpected %s catalog decision", proto)
			}
			access := parseGWAuthLogs(t, logs.String(), "access")
			if len(access) != 1 || access[0]["auth_mode"] != ModeWorkload || access[0]["caller"] != "job.test" ||
				(access[0]["decision"] == "allow") != permitted || access[0]["user_id"] != "" {
				t.Fatalf("incorrect %s workload catalog audit", proto)
			}
		}
	}
}
