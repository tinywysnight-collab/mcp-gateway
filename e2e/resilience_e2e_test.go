package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/catalog"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/testkit"
	"example.com/mcp-gateway/pkg/gwauth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestCircuitBreakerQuarantineAndMultiHopE2E(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")

	bin := t.TempDir()
	if output, err := exec.Command("go", "build", "-o", bin, "../demos/mcp-notes", "../demos/mcp-projects", "../demos/rest-profile", "../demos/rest-reports").CombinedOutput(); err != nil {
		t.Fatalf("build demo servers: %s", output)
	}

	t.Run("circuit_breaker_and_recovery", func(t *testing.T) {
		s := &stack{dir: t.TempDir(), bin: bin, mode: "local", ports: temporaryPorts(t), apps: map[string]*process{}}
		testkit.Check(t, demokit.Generate(s.dir, "../review", s.ports))
		s.root = "https://" + s.ports.Gateway
		s.user = testkit.Client(t, s.dir, "", "")

		gwFile := filepath.Join(s.dir, "gateway/gateway.yaml")
		gwCfg := replace(t, testkit.Read(t, gwFile), "discoveryInterval: 0s",
			"discoveryInterval: 500ms\ncatalogMaxStale: 5s\ndrainDelay: 100ms\nshutdownTimeout: 2s\nresilience:\n  circuit:\n    consecutiveFailures: 2\n    openDuration: 400ms\n    halfOpenProbes: 1")
		testkit.Write(t, gwFile, gwCfg)
		for _, svcName := range []string{"mcp-notes", "mcp-projects", "rest-profile", "rest-reports"} {
			svcFile := filepath.Join(s.dir, svcName, svcName+".yaml")
			testkit.Write(t, svcFile, append(testkit.Read(t, svcFile), []byte("\ndrainDelay: 50ms\n")...))
			s.start(t, svcName)
		}
		s.start(t, "gateway")
		s.alex = testkit.Login(t, s.user, s.root, s.dir, "alex")

		// Wait for readiness probe to report 200.
		waitFor(t, "gateway /readyz 200", func() bool {
			res, err := s.user.Get(s.root + "/readyz")
			if err != nil {
				return false
			}
			res.Body.Close()
			return res.StatusCode == http.StatusOK
		})
		testkit.Request(t, s.user, "GET", s.root+"/profile", s.alex, nil, http.StatusOK)

		// Stop rest-profile mid-run: dial failures trip the circuit breaker (threshold=2).
		s.apps["rest-profile"].stop(t)
		// First call (with 3 pre-send retries on opted-in GET) already produces >=2 failures and opens the circuit.
		testkit.Request(t, s.user, "GET", s.root+"/profile", s.alex, nil, http.StatusBadGateway)
		// Subsequent call fails fast with 503 UPSTREAM_UNAVAILABLE and Retry-After.
		h, body := testkit.Request(t, s.user, "GET", s.root+"/profile", s.alex, nil, http.StatusServiceUnavailable)
		if h.Get("Retry-After") == "" || !strings.Contains(string(body), `"code":"UPSTREAM_UNAVAILABLE"`) {
			t.Fatalf("expected fast-fail 503 UPSTREAM_UNAVAILABLE, got h=%v body=%s", h, string(body))
		}
		if !strings.Contains(s.apps["gateway"].logs(t), `"event":"circuit_opened"`) {
			t.Fatalf("expected circuit_opened event in gateway logs")
		}

		// Restart rest-profile and wait past openDuration: circuit probes and closes.
		s.start(t, "rest-profile")
		time.Sleep(500 * time.Millisecond)
		testkit.Request(t, s.user, "GET", s.root+"/profile", s.alex, nil, http.StatusOK)
		if !strings.Contains(s.apps["gateway"].logs(t), `"event":"circuit_closed"`) {
			t.Fatalf("expected circuit_closed event in gateway logs")
		}
	})

	t.Run("quarantine_and_multihop_mcp_to_rest", func(t *testing.T) {
		dir := t.TempDir()
		ports := temporaryPorts(t)
		testkit.Check(t, demokit.GenerateLegacy(dir, "../review", ports))

		// Shared audience domain between custom MCP server (mcp-notes slot) and REST server (rest-reports slot).
		const sharedAud = "business-internal-api"

		// Load generated PKI and internal public key so our custom MCP + REST servers speak real mTLS + internal JWT.
		loadTLS := func(svc string) *tls.Config {
			cfg, err := gwauth.LoadMTLS(
				filepath.Join(dir, svc, "tls.crt"),
				filepath.Join(dir, svc, "tls.key"),
				filepath.Join(dir, svc, "ca.crt"),
			)
			testkit.Check(t, err)
			return cfg
		}
		loadClientTLS := func(svc, serverName string) *http.Client {
			pair, err := tls.LoadX509KeyPair(filepath.Join(dir, svc, "tls.crt"), filepath.Join(dir, svc, "tls.key"))
			testkit.Check(t, err)
			caPEM := testkit.Read(t, filepath.Join(dir, svc, "ca.crt"))
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(caPEM)
			return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{pair},
				RootCAs:      roots,
				ServerName:   serverName,
			}}}
		}

		// Update permissions.yaml so rest-reports admits mcp-notes on report.read.
		for _, pFile := range []string{
			filepath.Join(dir, "gateway/permissions.yaml"),
			filepath.Join(dir, "mcp-notes/permissions.yaml"),
			filepath.Join(dir, "rest-reports/permissions.yaml"),
		} {
			raw := string(testkit.Read(t, pFile))
			if strings.Contains(raw, "\n    rest-reports:\n") {
				raw = strings.Replace(raw, "\n    rest-reports:\n", "\n    rest-reports:\n        - caller: "+demokit.DNS("mcp-notes")+"\n          action: report.read\n", 1)
			} else {
				raw = strings.Replace(raw, "\n  rest-reports:\n", "\n  rest-reports:\n    - caller: "+demokit.DNS("mcp-notes")+"\n      action: report.read\n", 1)
			}
			testkit.Write(t, pFile, []byte(raw))
		}

		// 1) Downstream REST server (shared audience) using pkg/gwauth.
		var restLogs bytes.Buffer
		guardREST, err := gwauth.New(t.Context(), gwauth.Options{
			ServiceName:      "rest-reports",
			PermissionsFile:  filepath.Join(dir, "rest-reports/permissions.yaml"),
			JWTPublicKeyFile: filepath.Join(dir, "rest-reports/internal.pem"),
			JWTKeyID:         "internal-1",
			Issuer:           demokit.InternalIssuer,
			Audience:         sharedAud,
			Logger:           gwauth.NewJSONLogger("rest-reports", &restLogs),
		})
		testkit.Check(t, err)
		defer guardREST.Close(context.Background())

		regREST := guardREST.NewRESTRegistry("1.0")
		regREST.Handle(gwauth.RESTRoute{Method: "GET", Path: "/reports", ID: "list_reports", Permission: "report.read", Retry: gwauth.NoRetry()}, func(w http.ResponseWriter, r *http.Request) {
			u, _ := gwauth.UserFromContext(r.Context())
			gwauth.WriteOK(w, gwauth.TraceIDFromContext(r.Context()), map[string]string{
				"user": u.ID, "username": u.Username, "trace": gwauth.TraceIDFromContext(r.Context()),
			})
		})
		restSrv := httptest.NewUnstartedServer(regREST.Handler())
		restSrv.TLS = loadTLS("rest-reports")
		restSrv.StartTLS()
		defer restSrv.Close()

		// 2) Upstream MCP server (shared audience) with:
		//    - valid tool `list_notes` that calls downstream rest-reports via gwauth.InjectForwardAuth
		//    - malformed tool `get_note` missing permission metadata (must be quarantined without breaking list_notes!)
		var brokenGetNote atomic.Bool
		brokenGetNote.Store(true)
		mcpToREST := loadClientTLS("mcp-notes", demokit.DNS("rest-reports"))

		guardMCP, err := gwauth.New(t.Context(), gwauth.Options{
			ServiceName:      "mcp-notes",
			PermissionsFile:  filepath.Join(dir, "mcp-notes/permissions.yaml"),
			JWTPublicKeyFile: filepath.Join(dir, "mcp-notes/internal.pem"),
			JWTKeyID:         "internal-1",
			Issuer:           demokit.InternalIssuer,
			Audience:         sharedAud,
			Logger:           gwauth.NewJSONLogger("mcp-notes", io.Discard),
		})
		testkit.Check(t, err)
		defer guardMCP.Close(context.Background())

		buildMCP := func() http.Handler {
			srv := mcp.NewServer(&mcp.Implementation{Name: "mcp-notes", Version: "1.0"}, &mcp.ServerOptions{Logger: slog.New(slog.DiscardHandler)})
			reg := guardMCP.NewMCPRegistry()
			reg.AddTool(srv, &mcp.Tool{Name: "list_notes", InputSchema: map[string]any{"type": "object"}}, "note.read", "", func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, restSrv.URL+"/reports", nil)
				if err != nil {
					return nil, err
				}
				gwauth.InjectForwardAuth(ctx, req.Header)
				res, err := mcpToREST.Do(req)
				if err != nil {
					return nil, err
				}
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				if res.StatusCode != http.StatusOK {
					return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: http.StatusText(res.StatusCode)}}}, nil
				}
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(body)}}}, nil
			})
			if brokenGetNote.Load() {
				// Intentionally register get_note without permission metadata to test per-operation quarantine.
				srv.AddTool(&mcp.Tool{
					Name:        "get_note",
					InputSchema: map[string]any{"type": "object"},
					Meta:        mcp.Meta{catalog.RetryKey: retry.Policy{}},
				}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					return &mcp.CallToolResult{}, nil
				})
			}
			return reg.HTTPHandler(srv, "/mcp")
		}
		mcpSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			buildMCP().ServeHTTP(w, r)
		}))
		mcpSrv.TLS = loadTLS("mcp-notes")
		mcpSrv.StartTLS()
		defer mcpSrv.Close()

		// Configure Gateway routes & targets pointing to our in-process MCP + REST servers in sharedAud.
		routesYAML := "version: v1\nservices:\n  mcp-notes:\n    address: " + strings.TrimPrefix(mcpSrv.URL, "https://") + "\n    mcp: /mcp\n  rest-reports:\n    address: " + strings.TrimPrefix(restSrv.URL, "https://") + "\n    openapi: /openapi.json\nroutes:\n  - tool: list_notes\n    target: mcp-notes\n    permission: note.read\n  - tool: get_note\n    resourceParam: noteID\n    target: mcp-notes\n    permission: note.read\n  - method: GET\n    path: /reports\n    target: rest-reports\n    permission: report.read\ntoolGroups:\n  notes: [get_note, list_notes]\n"
		testkit.Write(t, filepath.Join(dir, "gateway/routes.yaml"), []byte(routesYAML))

		// Update gateway.yaml: sharedAud for both targets, fast discovery + drain, and give sam NotesReader (without ReportsReader).
		gwFile := filepath.Join(dir, "gateway/gateway.yaml")
		gwRaw := string(testkit.Read(t, gwFile))
		gwRaw = strings.Replace(gwRaw, "audience: mcp-notes-api", "audience: "+sharedAud, 1)
		gwRaw = strings.Replace(gwRaw, "audience: rest-reports-api", "audience: "+sharedAud, 1)
		gwRaw = strings.Replace(gwRaw, "discoveryInterval: 0s", "discoveryInterval: 500ms\ndrainDelay: 100ms\nshutdownTimeout: 2s", 1)
		testkit.Write(t, gwFile, []byte(gwRaw))

		// Give sam NotesReader only (no ReportsReader) so we verify MCP admits note.read while downstream REST denies report.read.
		usersFile := filepath.Join(dir, "gateway/users.yaml")
		usersRaw := string(testkit.Read(t, usersFile))
		usersRaw = strings.Replace(usersRaw, "        roles:\n            - ProjectsReader\n            - ProfileReader\n            - ReportsReader", "        roles:\n            - NotesReader", 1)
		testkit.Write(t, usersFile, []byte(usersRaw))

		s := &stack{dir: dir, bin: bin, mode: "local", ports: ports, apps: map[string]*process{}, root: "https://" + ports.Gateway, user: testkit.Client(t, dir, "", "")}
		s.start(t, "gateway")
		waitFor(t, "gateway ready", func() bool {
			res, err := s.user.Get(s.root + "/readyz")
			if err != nil {
				return false
			}
			res.Body.Close()
			return res.StatusCode == http.StatusOK
		})
		alex := testkit.Login(t, s.user, s.root, dir, "alex")
		sam := testkit.Login(t, s.user, s.root, dir, "sam")

		connect := func(tok string) *mcp.ClientSession {
			hc := &http.Client{Transport: testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
				clone := r.Clone(r.Context())
				clone.Header.Set("Authorization", "Bearer "+tok)
				return s.user.Transport.RoundTrip(clone)
			})}
			c := mcp.NewClient(&mcp.Implementation{Name: "e2e-client", Version: "1"}, &mcp.ClientOptions{Logger: slog.New(slog.DiscardHandler)})
			sess, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: s.root + "/mcp/notes", HTTPClient: hc, DisableStandaloneSSE: true}, nil)
			testkit.Check(t, err)
			t.Cleanup(func() { _ = sess.Close() })
			return sess
		}

		alexSess := connect(alex)
		// 1) Quarantine check: get_note is hidden, list_notes stays visible and callable.
		var visible []string
		for tool, err := range alexSess.Tools(t.Context(), nil) {
			testkit.Check(t, err)
			visible = append(visible, tool.Name)
		}
		if len(visible) != 1 || visible[0] != "list_notes" {
			t.Fatalf("expected only list_notes visible while get_note is quarantined, got %v", visible)
		}
		if !strings.Contains(s.apps["gateway"].logs(t), `"event":"operation_quarantined"`) {
			t.Fatalf("missing operation_quarantined event:\n%s", s.apps["gateway"].logs(t))
		}

		// 2) Multi-hop allowed: Alex has note.read + report.read -> Gateway -> mcp-notes -> rest-reports succeeds!
		res, err := alexSess.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_notes", Arguments: map[string]any{}})
		testkit.Check(t, err)
		if res.IsError {
			t.Fatalf("expected multi-hop success for alex, got error: %+v", res)
		}
		txt := res.Content[0].(*mcp.TextContent).Text
		if !strings.Contains(txt, `"username":"alex"`) {
			t.Fatalf("expected rest-reports payload with username alex, got %s", txt)
		}
		// Verify trace ID propagated across Gateway -> mcp-notes -> rest-reports.
		var env struct {
			Data struct{ Trace string } `json:"data"`
		}
		testkit.Check(t, json.Unmarshal([]byte(txt), &env))
		if env.Data.Trace == "" || !strings.Contains(s.apps["gateway"].logs(t), env.Data.Trace) || !strings.Contains(restLogs.String(), env.Data.Trace) {
			t.Fatalf("trace %q not correlated across gateway and downstream rest-reports", env.Data.Trace)
		}

		// 3) Multi-hop denied: Sam has note.read but lacks report.read -> rest-reports denies with 403!
		samSess := connect(sam)
		samRes, err := samSess.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_notes", Arguments: map[string]any{}})
		testkit.Check(t, err)
		if !samRes.IsError {
			t.Fatalf("expected downstream denial for sam without report.read, got %+v", samRes)
		}
	})
}
