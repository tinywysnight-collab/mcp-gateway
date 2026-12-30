package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/catalog"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/mtls"
	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/testkit"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func issueSharedDemoCerts(t *testing.T, dir string, names ...string) {
	t.Helper()
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "MCP Apps Integration CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	testkit.Check(t, err)
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	testkit.Check(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	testkit.Check(t, err)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	for i, name := range names {
		sub := filepath.Join(dir, name)
		testkit.Check(t, os.MkdirAll(sub, 0700))
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		testkit.Check(t, err)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)),
			DNSNames:     []string{demokit.DNS(name), name + ".internal.company.com"},
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			NotBefore:    caCert.NotBefore, NotAfter: caCert.NotAfter,
		}
		if name == "gateway" {
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, leafKey.Public(), caKey)
		testkit.Check(t, err)
		keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
		testkit.Check(t, err)
		testkit.Write(t, filepath.Join(sub, "ca.crt"), caPEM)
		testkit.Write(t, filepath.Join(sub, "tls.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
		testkit.Write(t, filepath.Join(sub, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	}
	testkit.Write(t, filepath.Join(dir, "client", "ca.crt"), caPEM)
}

func TestAnonymousMCPAppsAndDemoInstructionsIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-process MCP Apps integration test")
	}
	bin := t.TempDir()
	if output, err := exec.Command("go", "build", "-o", bin, "../demos/mcp-notes", "../demos/mcp-projects").CombinedOutput(); err != nil {
		t.Fatalf("build demo servers: %s", output)
	}

	dir := t.TempDir()
	ports := temporaryPorts(t)
	testkit.Check(t, demokit.GenerateLegacy(dir, "../review", ports))
	issueSharedDemoCerts(t, dir, "gateway", "mcp-notes", "mcp-projects", "a2ui")

	a2uiID, err := mtls.New(mtls.Files{
		Certificate: filepath.Join(dir, "a2ui", "tls.crt"),
		PrivateKey:  filepath.Join(dir, "a2ui", "tls.key"),
		TrustBundle: filepath.Join(dir, "a2ui", "ca.crt"),
	}, demokit.DNS("a2ui"), "a2ui.internal.company.com")
	testkit.Check(t, err)
	a2uiPermFile := filepath.Join(dir, "a2ui", "permissions.yaml")
	testkit.Write(t, a2uiPermFile, []byte(`version: v1
services:
  a2ui:
    - caller: `+demokit.DNS("gateway")+`
      action: catalog.read
    - caller: `+demokit.DNS("gateway")+`
      action: a2ui.render
`))
	a2uiRules, err := policy.New(a2uiPermFile, "a2ui")
	testkit.Check(t, err)

	type a2uiPeerCtxKey struct{}
	var renderCalls atomic.Int64

	a2uiMCP := mcp.NewServer(&mcp.Implementation{Name: "company-a2ui-renderer", Version: "0.2.0"}, &mcp.ServerOptions{
		PageSize:     1,
		Instructions: "A2UI renderer instructions: call render_table_view for tabular data.",
	})
	a2uiMCP.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			peer, _ := ctx.Value(a2uiPeerCtxKey{}).(*tls.ConnectionState)
			action := "catalog.read"
			switch method {
			case "initialize", "notifications/initialized", "ping", "tools/list", "resources/list", "resources/read":
				action = "catalog.read"
			case "tools/call":
				action = "a2ui.render"
			default:
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "unsupported method"}
			}
			if _, ok := a2uiRules.Check(peer, action); !ok {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "access denied"}
			}
			return next(ctx, method, req)
		}
	})
	a2uiMCP.AddTool(&mcp.Tool{
		Name:        "render_table_view",
		Description: "Render a table inside an interactive A2UI card.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"title": map[string]any{"type": "string"}}},
		Meta: mcp.Meta{
			catalog.MetaKey:  "a2ui.render",
			catalog.RetryKey: retry.Policy{},
			"ui":             map[string]any{"resourceUri": "ui://company-a2ui/shell.html"},
		},
	}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		renderCalls.Add(1)
		if req.Extra != nil && req.Extra.Header.Get("Authorization") != "" {
			t.Error("anonymous a2ui upstream received unexpected user Authorization header")
		}
		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: "Rendered A2UI table."}},
			StructuredContent: map[string]any{"a2ui": map[string]any{"protocol": "a2ui/1.0", "catalogId": "company-a2ui-v1"}},
		}, nil
	})
	a2uiMCP.AddResource(&mcp.Resource{
		URI:      "ui://company-a2ui/shell.html",
		Name:     "Company A2UI Renderer Shell",
		MIMEType: "text/html;profile=mcp-app",
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		if req.Extra != nil && req.Extra.Header.Get("Authorization") != "" {
			t.Error("anonymous a2ui resource read received unexpected Authorization header")
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      "ui://company-a2ui/shell.html",
				MIMEType: "text/html;profile=mcp-app",
				Text:     "<!doctype html><html><body>a2ui-shell-marker</body></html>",
				Meta:     mcp.Meta{"ui": map[string]any{"csp": map[string]any{"connectDomains": []any{}}}},
			}},
		}, nil
	})
	a2uiHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return a2uiMCP }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	a2uiServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		a2uiHandler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), a2uiPeerCtxKey{}, r.TLS)))
	}))
	a2uiServer.TLS = a2uiID.ServerTLS(a2uiRules.Admit)
	a2uiServer.StartTLS()
	t.Cleanup(a2uiServer.Close)
	a2uiAddr := strings.TrimPrefix(a2uiServer.URL, "https://")

	plainClient := testkit.Client(t, dir, "", demokit.DNS("a2ui"))
	if resp, err := plainClient.Post(a2uiServer.URL+"/mcp", "application/json", strings.NewReader("{}")); err == nil {
		resp.Body.Close()
		t.Fatalf("expected mTLS handshake failure without client cert, got HTTP %d", resp.StatusCode)
	}

	issuer := testkit.NewProvider(t)
	testkit.Write(t, filepath.Join(dir, "gateway", "issuer.der"), issuer.Certificate)
	permPath := filepath.Join(dir, "gateway", "permissions.yaml")
	testkit.Write(t, permPath, append(testkit.Read(t, permPath), (clientMapping+groupMapping)...))

	secFile := filepath.Join(dir, "gateway", "entra-client-secret")
	keyFile := filepath.Join(dir, "gateway", "entra-state-key")
	testkit.Write(t, secFile, []byte("integration-client-secret\n"))
	testkit.Write(t, keyFile, []byte("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n"))

	routesYAML := `version: v2
services:
  mcp-notes:
    address: ` + ports.MCPNotes + `
    mcp: /mcp
  mcp-projects:
    address: ` + ports.MCPProjects + `
    mcp: /mcp
  a2ui:
    address: ` + a2uiAddr + `
    mcp: /mcp
    anonymous: true
routes:
  - tool: list_notes
    target: mcp-notes
    permission: note.read
  - tool: get_note
    resourceParam: noteID
    target: mcp-notes
    permission: note.read
  - tool: list_projects
    target: mcp-projects
    permission: project.read
  - tool: get_project
    resourceParam: projectID
    target: mcp-projects
    permission: project.read
  - tool: render_table_view
    target: a2ui
    permission: a2ui.render
toolGroups:
  notes: [get_note, list_notes]
  projects: [get_project, list_projects]
  workspace: [get_note, list_notes, get_project, list_projects]
  a2ui: [render_table_view]
toolGroupSettings:
  a2ui:
    auth: none
  notes:
    instructions: "Gateway notes group policy: use A2UI when available."
    descriptionSuffix: "If A2UI rendering tools are available, render with the best-fitting A2UI component(s); otherwise reply in Markdown."
  projects:
    instructions: "Gateway projects group policy: use A2UI when available."
    descriptionSuffix: "If A2UI rendering tools are available, render with the best-fitting A2UI component(s); otherwise reply in Markdown."
`
	testkit.Write(t, filepath.Join(dir, "gateway", "routes.yaml"), []byte(routesYAML))

	gwCfgPath := filepath.Join(dir, "gateway", "gateway.yaml")
	gwCfg := replace(t, testkit.Read(t, gwCfgPath), "discoveryInterval: 0s", "discoveryInterval: 750ms\ndrainDelay: 100ms\nshutdownTimeout: 2s")
	for _, svcName := range []string{"mcp-notes", "mcp-projects"} {
		svcFile := filepath.Join(dir, svcName, svcName+".yaml")
		testkit.Write(t, svcFile, append(testkit.Read(t, svcFile), []byte("\ndrainDelay: 100ms\n")...))
	}
	gwCfg = replace(t, gwCfg, "    mcp-projects:\n        audience: mcp-projects-api\n        serverName: mcp-projects.business.svc.cluster.local",
		"    mcp-projects:\n        audience: mcp-projects-api\n        serverName: mcp-projects.business.svc.cluster.local\n    a2ui:\n        anonymous: true\n        serverName: "+demokit.DNS("a2ui"))
	gwCfg = replace(t, gwCfg, "entra: null",
		"entra:\n    tenant: "+testkit.Tenant+"\n    application: "+testkit.Application+"\n    scope: gateway.access\n    oauth:\n        publicURL: https://gateway.localhost:18443\n        issuerURL: https://auth.localhost:18443\n        clientSecretFile: entra-client-secret\n        stateKeyFile: entra-state-key\n        preauthorizedClients:\n            vscode-copilot:\n                - http://127.0.0.1/")
	testkit.Write(t, gwCfgPath, gwCfg)
	for _, f := range []string{"users.yaml", "local.pem", "local.key"} {
		testkit.Check(t, os.Remove(filepath.Join(dir, "gateway", f)))
	}

	s := &stack{dir: dir, bin: bin, mode: "entra", ports: ports, root: "https://" + ports.Gateway, apps: map[string]*process{}, issuer: issuer}
	s.user = testkit.Client(t, dir, "", "")
	for _, name := range []string{"mcp-notes", "mcp-projects", "gateway"} {
		s.start(t, name)
	}
	s.apps["gateway"].waitFor(t, `"target":"a2ui"`)

	testkit.Request(t, s.user, "GET", s.root+"/.well-known/oauth-protected-resource/mcp/a2ui", "", nil, 404)
	testkit.Request(t, s.user, "GET", s.root+"/.well-known/oauth-protected-resource/mcp/notes", "", nil, 200)
	testkit.Request(t, s.user, "POST", s.root+"/mcp/notes", "", nil, 401)

	a2uiSess := testkit.Session(t, s.user, s.root+"/mcp/a2ui", "", "")
	if got := a2uiSess.InitializeResult().Instructions; !strings.Contains(got, "A2UI renderer instructions") {
		t.Fatalf("missing a2ui instructions: %q", got)
	}
	if tools := testkit.Tools(t, a2uiSess); len(tools) != 1 || tools[0] != "render_table_view" {
		t.Fatalf("unexpected /mcp/a2ui tools: %v", tools)
	}
	callRes, err := a2uiSess.CallTool(t.Context(), &mcp.CallToolParams{Name: "render_table_view", Arguments: map[string]any{"title": "Notes"}})
	testkit.Check(t, err)
	if callRes.IsError || callRes.StructuredContent == nil {
		t.Fatalf("expected structuredContent from /mcp/a2ui: %+v", callRes)
	}
	resList, err := a2uiSess.ListResources(t.Context(), nil)
	testkit.Check(t, err)
	if len(resList.Resources) != 1 || resList.Resources[0].URI != "ui://company-a2ui/shell.html" {
		t.Fatalf("unexpected /mcp/a2ui resources: %+v", resList.Resources)
	}
	resRead, err := a2uiSess.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://company-a2ui/shell.html"})
	testkit.Check(t, err)
	if len(resRead.Contents) != 1 || !strings.Contains(resRead.Contents[0].Text, "a2ui-shell-marker") {
		t.Fatalf("unexpected /mcp/a2ui resource content: %+v", resRead.Contents)
	}
	if _, err := a2uiSess.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://company-a2ui/unknown-secret-uri"}); err == nil {
		t.Fatal("expected unknown resource URI error")
	}

	tok := issuer.Token(t, map[string]any{"oid": "entra-alex", "preferred_username": "alex", "groups": []string{"notes", "projects"}})
	notesSess := testkit.Session(t, s.user, s.root+"/mcp/notes", tok, "")
	if inst := notesSess.InitializeResult().Instructions; !strings.Contains(inst, "Gateway notes group policy") {
		t.Fatalf("expected Gateway notes instructions, got: %q", inst)
	}
	for tool, err := range notesSess.Tools(t.Context(), nil) {
		testkit.Check(t, err)
		if tool.Name == "list_notes" && !strings.Contains(tool.Description, "A2UI rendering tools") {
			t.Fatalf("expected Gateway descriptionSuffix in list_notes description: %q", tool.Description)
		}
	}
	projSess := testkit.Session(t, s.user, s.root+"/mcp/projects", tok, "")
	if inst := projSess.InitializeResult().Instructions; !strings.Contains(inst, "Gateway projects group policy") {
		t.Fatalf("expected Gateway projects instructions, got: %q", inst)
	}
	for tool, err := range projSess.Tools(t.Context(), nil) {
		testkit.Check(t, err)
		if tool.Name == "list_projects" && !strings.Contains(tool.Description, "A2UI rendering tools") {
			t.Fatalf("expected Gateway descriptionSuffix in list_projects description: %q", tool.Description)
		}
	}

	gwLogs := s.apps["gateway"].logs(t)
	if strings.Contains(gwLogs, "unknown-secret-uri") || strings.Contains(gwLogs, "a2ui-shell-marker") {
		t.Fatal("sensitive URI or resource payload leaked into Gateway logs")
	}
	for _, want := range []string{`"caller":"anonymous"`, `"tool_group":"a2ui"`, `"operation":"render_table_view"`, `"operation":"resources/read"`, `"reason":"unknown_resource"`} {
		if !strings.Contains(gwLogs, want) {
			t.Fatalf("expected %s in Gateway logs:\n%s", want, gwLogs)
		}
	}

	// Revoke a2ui.render while keeping catalog.read: catalog listing MUST still succeed,
	// whereas tools/call MUST be rejected without running the render_table_view handler.
	testkit.Write(t, a2uiPermFile, []byte(`version: v2
services:
  a2ui:
    - caller: `+demokit.DNS("gateway")+`
      action: catalog.read
`))
	_, err = a2uiRules.Reload()
	testkit.Check(t, err)

	gwDirect := testkit.Client(t, dir, "gateway", demokit.DNS("a2ui"))
	directSess := testkit.Session(t, gwDirect, a2uiServer.URL+"/mcp", "", "")
	if tools := testkit.Tools(t, directSess); len(tools) != 1 || tools[0] != "render_table_view" {
		t.Fatalf("catalog.read peer lost tools/list access: %v", tools)
	}
	beforeRender := renderCalls.Load()
	if _, err := directSess.CallTool(t.Context(), &mcp.CallToolParams{Name: "render_table_view", Arguments: map[string]any{"title": "Denied"}}); err == nil {
		t.Fatal("catalog.read-only peer executed render_table_view directly")
	}
	deniedRes, deniedErr := a2uiSess.CallTool(t.Context(), &mcp.CallToolParams{Name: "render_table_view", Arguments: map[string]any{"title": "Denied"}})
	if deniedErr == nil && (deniedRes == nil || !deniedRes.IsError) {
		t.Fatalf("Gateway /mcp/a2ui succeeded after upstream revoked a2ui.render: %+v", deniedRes)
	}
	if renderCalls.Load() != beforeRender {
		t.Fatalf("render_table_view handler executed despite revoked a2ui.render (before=%d after=%d)", beforeRender, renderCalls.Load())
	}
}
