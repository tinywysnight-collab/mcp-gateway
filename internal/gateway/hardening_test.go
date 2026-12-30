package gateway

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/resilience"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/internal/telemetry"
	"example.com/mcp-gateway/internal/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func parseAccessLogs(t *testing.T, raw string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err == nil && entry["log_type"] == "access" {
			out = append(out, entry)
		}
	}
	return out
}

func setupLocalWithAnonymousGroup(t *testing.T) (*fixture, string) {
	t.Helper()
	f := setup(t, "local")
	orderAddr := f.g.routes.Services()["order"].Address
	cfgFile := filepath.Join(f.dir, "gateway/gateway.yaml")
	cfgRaw := testkit.Read(t, cfgFile)
	cfgRaw = bytes.Replace(cfgRaw,
		[]byte("    support:\n        audience: support-api\n        serverName: "+demokit.DNS("mcp-notes")),
		[]byte("    support:\n        audience: support-api\n        serverName: "+demokit.DNS("mcp-notes")+"\n    a2ui:\n        anonymous: true\n        serverName: "+demokit.DNS("mcp-notes")),
		1,
	)
	testkit.Write(t, cfgFile, cfgRaw)

	routesYAML := testOrderRoutes(orderAddr) + `  a2ui: [not_configured]
toolGroupSettings:
  a2ui:
    auth: none
`
	routesYAML = strings.Replace(routesYAML,
		"  support:\n    address: "+orderAddr+"\n    openapi: /openapi.json\n    mcp: /mcp\n",
		"  support:\n    address: "+orderAddr+"\n    openapi: /openapi.json\n    mcp: /mcp\n  a2ui:\n    address: "+orderAddr+"\n    mcp: /mcp\n    anonymous: true\n",
		1,
	)
	routesYAML = strings.Replace(routesYAML,
		"routes:\n",
		"routes:\n  - tool: not_configured\n    target: a2ui\n    permission: order.read\n",
		1,
	)
	testkit.Write(t, filepath.Join(f.dir, "gateway/routes.yaml"), []byte(routesYAML))

	f.g.Close()
	f.out.b.Reset()
	cfg, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + cfgFile})
	testkit.Check(t, err)
	g, err := New(t.Context(), cfg, f.out, nil)
	testkit.Check(t, err)
	t.Cleanup(g.Close)
	f.g = g
	services := f.g.routes.Services()
	f.g.directory.Refresh(t.Context(), map[string]routes.Service{
		"order": services["order"],
		"a2ui":  services["a2ui"],
	}, f.g.client, f.g.Monitor.Events())

	entry := httptest.NewUnstartedServer(f.g.Handler())
	entry.TLS = f.g.TLS.EntryTLS()
	entry.StartTLS()
	t.Cleanup(entry.Close)
	f.url = entry.URL
	tok := f.token(t)
	return f, tok
}

func doRawMCP(t *testing.T, c *http.Client, method, endpoint, token, protoVer string, body io.Reader) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, endpoint, body)
	testkit.Check(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if protoVer != "" {
		req.Header.Set("MCP-Protocol-Version", protoVer)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	res, err := c.Do(req)
	testkit.Check(t, err)
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	testkit.Check(t, err)
	return res, raw
}

func TestMCPBatchRejected(t *testing.T) {
	f, tok := setupLocalWithAnonymousGroup(t)

	var calls []string
	for i := 1; i <= 6; i++ {
		calls = append(calls, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"get_order","arguments":{"orderID":"o%d"}}}`, i, i))
	}
	calls = append(calls, `{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"get_ticket","arguments":{"ticketID":"t1"}}}`)
	batchBody := " \t\r\n[" + strings.Join(calls, ",") + "]"

	cases := []struct {
		name     string
		endpoint string
		token    string
		protoVer string
		caller   string
		group    string
	}{
		{"auth_no_version", f.url + "/mcp/orders", tok, "", "", "orders"},
		{"auth_2025_06_18", f.url + "/mcp/orders", tok, "2025-06-18", "", "orders"},
		{"auth_2025_11_25", f.url + "/mcp/orders", tok, "2025-11-25", "", "orders"},
		{"anon_no_version", f.url + "/mcp/a2ui", "", "", "anonymous", "a2ui"},
		{"anon_2025_11_25", f.url + "/mcp/a2ui", "", "2025-11-25", "anonymous", "a2ui"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeCalls := f.upstream.calls.Load()
			beforeLogs := len(parseAccessLogs(t, f.out.Text()))

			res, _ := doRawMCP(t, f.c, http.MethodPost, tc.endpoint, tc.token, tc.protoVer, strings.NewReader(batchBody))
			if res.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", res.StatusCode)
			}
			if got := f.upstream.calls.Load(); got != beforeCalls {
				t.Fatalf("upstream calls = %d, want %d (zero calls executed)", got, beforeCalls)
			}
			logs := parseAccessLogs(t, f.out.Text())[beforeLogs:]
			if len(logs) != 1 {
				t.Fatalf("access log count = %d, want 1", len(logs))
			}
			entry := logs[0]
			if entry["decision"] != "deny" || entry["outcome"] != "denied" || entry["reason"] != "batch_not_supported" || entry["tool_group"] != tc.group {
				t.Fatalf("unexpected batch denial log: %+v", entry)
			}
			if tc.caller != "" && entry["caller"] != tc.caller {
				t.Fatalf("caller = %v, want %q", entry["caller"], tc.caller)
			}
		})
	}
}

func TestMCPProtocolVersionsAndBodyLimit(t *testing.T) {
	f, tok := setupLocalWithAnonymousGroup(t)
	beforeCalls := f.upstream.calls.Load()

	// 1. >4 MiB leading whitespace on both authenticated and anonymous groups returns 413.
	oversizeSpaces := io.MultiReader(
		bytes.NewReader(bytes.Repeat([]byte(" "), int(mcp.DefaultMaxRequestBodyBytes)+1024)),
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`),
	)
	res, _ := doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/orders", tok, "", oversizeSpaces)
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize leading-whitespace auth POST status = %d, want 413", res.StatusCode)
	}
	anonOversize := io.MultiReader(
		bytes.NewReader(bytes.Repeat([]byte("\t\n "), int(mcp.DefaultMaxRequestBodyBytes)/3+1024)),
		strings.NewReader(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`),
	)
	res, _ = doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/a2ui", "", "", anonOversize)
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize leading-whitespace anonymous POST status = %d, want 413", res.StatusCode)
	}
	if f.upstream.calls.Load() != beforeCalls {
		t.Fatal("oversize POST reached upstream")
	}

	// 2. initialize proposing 2025-03-26 answers with 2025-11-25 so legacy-only clients disconnect.
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"old-client","version":"1.0"}}}`
	res, raw := doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/orders", tok, "", strings.NewReader(initBody))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("initialize 2025-03-26 status = %d, want 200: %s", res.StatusCode, raw)
	}
	var initResp struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	testkit.Check(t, json.Unmarshal(raw, &initResp))
	if initResp.Result.ProtocolVersion != "2025-11-25" {
		t.Fatalf("negotiated protocolVersion = %q, want 2025-11-25", initResp.Result.ProtocolVersion)
	}

	// 3. Requests explicitly carrying MCP-Protocol-Version: 2025-03-26 or 2024-11-05 return 400.
	pingBody := `{"jsonrpc":"2.0","id":2,"method":"ping"}`
	for _, oldVer := range []string{"2025-03-26", "2024-11-05"} {
		res, _ = doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/orders", tok, oldVer, strings.NewReader(pingBody))
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("MCP-Protocol-Version %s status = %d, want 400", oldVer, res.StatusCode)
		}
	}

	// 4. Non-POST requests return 405 with Allow: POST.
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		res, _ = doRawMCP(t, f.c, method, f.url+"/mcp/orders", tok, "", nil)
		if res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != http.MethodPost {
			t.Fatalf("%s /mcp/orders status=%d Allow=%q, want 405 Allow=POST", method, res.StatusCode, res.Header.Get("Allow"))
		}
	}

	// 5. Single requests on 2025-06-18, 2025-11-25, and 2026-07-28 all succeed.
	for _, ver := range []string{"2025-06-18", "2025-11-25", "2026-07-28"} {
		sess := testkit.Session(t, f.c, f.url+"/mcp/orders", tok, ver)
		if got := testkit.Tools(t, sess); !slices.Equal(got, []string{"get_order", "list_orders"}) {
			t.Fatalf("version %s listed tools %v, want [get_order list_orders]", ver, got)
		}
		callRes, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{"orderID": "42"}})
		testkit.Check(t, err)
		if callRes.IsError {
			t.Fatalf("version %s CallTool returned error", ver)
		}
	}
}

func TestEntraGroupIssuePreservesSpecificReason(t *testing.T) {
	f := setup(t, "entra")
	// Mint a valid Entra token omitting the groups claim -> u.GroupIssue == "groups_missing".
	grouplessTok := f.provider.Token(t, map[string]any{"groups": nil})

	assertLastReason := func(wantDecision, wantOutcome, wantReason string) {
		t.Helper()
		logs := parseAccessLogs(t, f.out.Text())
		if len(logs) == 0 {
			t.Fatal("expected at least one access log entry")
		}
		last := logs[len(logs)-1]
		if last["decision"] != wantDecision || last["outcome"] != wantOutcome || last["reason"] != wantReason {
			t.Fatalf("got decision=%v outcome=%v reason=%v, want %s/%s/%s (full=%+v)",
				last["decision"], last["outcome"], last["reason"], wantDecision, wantOutcome, wantReason, last)
		}
	}

	// 1. JSON-RPC batch must preserve batch_not_supported instead of groups_missing.
	res, _ := doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/orders", grouplessTok, "", strings.NewReader(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`))
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("batch status = %d, want 400", res.StatusCode)
	}
	assertLastReason("deny", "denied", "batch_not_supported")

	// 2. Unknown MCP group must preserve not_found.
	res, _ = doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/no-such-group", grouplessTok, "", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown group status = %d, want 404", res.StatusCode)
	}
	assertLastReason("deny", "denied", "not_found")

	// 3. Unmatched REST route must preserve route_not_found (and tool_not_in_group on MCP must preserve tool_not_in_group).
	testkit.Request(t, f.c, http.MethodGet, f.url+"/no-such-route", grouplessTok, nil, http.StatusNotFound)
	assertLastReason("deny", "denied", "route_not_found")

	res, _ = doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/orders", grouplessTok, "2025-11-25",
		strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_ticket","arguments":{"ticketID":"1"}}}`))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("tool_not_in_group status = %d, want 200 JSON-RPC error", res.StatusCode)
	}
	assertLastReason("deny", "denied", "tool_not_in_group")

	// 4. Global overload shedding must preserve overloaded.
	origSem := f.g.globalSem
	f.g.globalSem = resilience.NewSemaphore(1)
	rel, _ := f.g.globalSem.TryAcquire()
	testkit.Request(t, f.c, http.MethodGet, f.url+"/orders/42", grouplessTok, nil, http.StatusServiceUnavailable)
	rel()
	f.g.globalSem = origSem
	assertLastReason("deny", "denied", "overloaded")

	// 5. Actual permission denials (REST 403 and MCP configured-tool permission denial) STILL record groups_missing.
	testkit.Request(t, f.c, http.MethodGet, f.url+"/orders/42", grouplessTok, nil, http.StatusForbidden)
	assertLastReason("deny", "denied", "groups_missing")

	res, _ = doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/orders", grouplessTok, "2025-11-25",
		strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_order","arguments":{"orderID":"42"}}}`))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("permission-denied tool call status = %d, want 200 JSON-RPC error", res.StatusCode)
	}
	assertLastReason("deny", "denied", "groups_missing")

	// 6. Cross-origin 403, >4 MiB 413, unsupported MCP-Protocol-Version 400, malformed tools/call params:42 (-32602),
	// and ping must never be misclassified as allow/success or overwritten with groups_missing.
	crossReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.url+"/mcp/orders", strings.NewReader(`[]`))
	testkit.Check(t, err)
	crossReq.Header.Set("Authorization", "Bearer "+grouplessTok)
	crossReq.Header.Set("Origin", "https://evil.example")
	crossReq.Header.Set("Sec-Fetch-Site", "cross-site")
	crossRes, err := f.c.Do(crossReq)
	testkit.Check(t, err)
	_ = crossRes.Body.Close()
	if crossRes.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site status = %d, want 403", crossRes.StatusCode)
	}
	assertLastReason("deny", "denied", "cross_origin")

	res, _ = doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/orders", grouplessTok, "",
		strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"ping"}`+strings.Repeat(" ", int(mcp.DefaultMaxRequestBodyBytes))))
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize JSON status = %d, want 413", res.StatusCode)
	}
	assertLastReason("deny", "denied", "body_too_large")

	res, _ = doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/orders", grouplessTok, "2025-03-26",
		strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"ping"}`))
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsupported MCP-Protocol-Version status = %d, want 400", res.StatusCode)
	}
	assertLastReason("deny", "denied", "invalid_request")

	res, _ = doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/orders", grouplessTok, "2025-11-25",
		strings.NewReader(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":42}`))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("invalid params status = %d, want 200 JSON-RPC error", res.StatusCode)
	}
	assertLastReason("deny", "denied", "invalid_params")
	last := parseAccessLogs(t, f.out.Text())
	if gotCode, _ := last[len(last)-1]["mcp_error"].(float64); int(gotCode) != -32602 {
		t.Fatalf("params:42 mcp_error = %v, want -32602", last[len(last)-1]["mcp_error"])
	}

	res, _ = doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/orders", grouplessTok, "2025-11-25",
		strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"ping"}`))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("ping status = %d, want 200", res.StatusCode)
	}
	assertLastReason("allow", "success", "")

	// 7. >4 KiB JSON-RPC error responses (e.g. 5,000-char id on invalid params) and notifications/initialized (HTTP 202)
	// preserve exact mcp_error / operation without truncation or async session-close races.
	bigIDBody := `{"jsonrpc":"2.0","id":"` + strings.Repeat("x", 5000) + `","method":"tools/call","params":42}`
	res, _ = doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/orders", grouplessTok, "2025-11-25", strings.NewReader(bigIDBody))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("large-id invalid params status = %d, want 200", res.StatusCode)
	}
	assertLastReason("deny", "denied", "invalid_params")
	logsAfterBig := parseAccessLogs(t, f.out.Text())
	if gotCode, _ := logsAfterBig[len(logsAfterBig)-1]["mcp_error"].(float64); int(gotCode) != -32602 {
		t.Fatalf("large-id params:42 mcp_error = %v, want -32602", logsAfterBig[len(logsAfterBig)-1]["mcp_error"])
	}

	for range 16 {
		res, _ = doRawMCP(t, f.c, http.MethodPost, f.url+"/mcp/orders", grouplessTok, "2025-11-25",
			strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`))
		if res.StatusCode != http.StatusAccepted {
			t.Fatalf("notifications/initialized status = %d, want 202", res.StatusCode)
		}
		logsN := parseAccessLogs(t, f.out.Text())
		lastN := logsN[len(logsN)-1]
		if lastN["operation"] != "notifications/initialized" || lastN["decision"] != "allow" || lastN["outcome"] != "success" {
			t.Fatalf("unexpected notification access record: %+v", lastN)
		}
	}
}

func TestMCPHandlerCacheCoalescesMisses(t *testing.T) {
	f := setup(t, "local")
	var builds atomic.Int32
	hook := func() {
		builds.Add(1)
		time.Sleep(35 * time.Millisecond)
	}
	f.g.mcpCache.onBuild.Store(&hook)
	defer f.g.mcpCache.onBuild.Store(nil)

	grants := f.g.Rules.Grants([]string{"OrderReader"}, nil)
	view1 := f.g.routes.For(grants)
	initial := f.g.mcpHandler("orders", view1)
	if initial == nil || builds.Load() != 1 {
		t.Fatalf("initial build count = %d, want 1", builds.Load())
	}

	// Bump route generation so the next wave misses the cache on a new mcpCacheKey.
	rawRoutes := testkit.Read(t, f.g.cfg.Routes)
	updatedRoutes := append(rawRoutes, []byte("\ntoolGroupSettings:\n  orders:\n    instructions: \"Updated\"\n")...)
	testkit.Write(t, f.g.cfg.Routes, updatedRoutes)
	changed, err := f.g.routes.Reload()
	if err != nil || !changed {
		t.Fatalf("routes reload failed: changed=%v err=%v", changed, err)
	}
	view2 := f.g.routes.For(grants)

	const workers = 24
	handlers := make([]http.Handler, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			<-start
			handlers[idx] = f.g.mcpHandler("orders", view2)
		}(i)
	}
	close(start)
	wg.Wait()

	if got := builds.Load(); got != 2 {
		t.Fatalf("concurrent cache misses triggered %d builds, want 2 (1 initial + 1 coalesced)", got)
	}
	wantPtr := reflect.ValueOf(handlers[0]).Pointer()
	for i, h := range handlers {
		if h == nil || reflect.ValueOf(h).Pointer() != wantPtr {
			t.Fatalf("worker %d received distinct or nil handler", i)
		}
	}
}

func TestInternalTokenSigningErrorVsClientExpiry(t *testing.T) {
	f := setup(t, "local")
	beforeCalls := f.upstream.rest.Load()
	grants := f.g.Rules.Grants([]string{"OrderReader"}, nil)
	view := f.g.routes.For(grants)

	// 1. Mid-request client token expiry (exp <= now) must return HTTP 401 UNAUTHENTICATED.
	expiredUser := auth.User{
		Tenant:  "local",
		ID:      "u-17",
		Name:    "alex",
		Roles:   []string{"OrderReader"},
		Expires: time.Now().Add(-2 * time.Second),
	}
	reqExp := httptest.NewRequest(http.MethodGet, "https://gateway/orders/42", http.NoBody)
	recExp := httptest.NewRecorder()
	f.g.Monitor.HTTP(false, func(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
		f.g.rest(w, r, a, expiredUser, view)
	}).ServeHTTP(recExp, reqExp)
	if recExp.Code != http.StatusUnauthorized || !strings.Contains(recExp.Body.String(), `"code":"UNAUTHENTICATED"`) {
		t.Fatalf("expired client token status=%d body=%s, want 401 UNAUTHENTICATED", recExp.Code, recExp.Body.String())
	}

	// 2. Internal signing failure after route authorization (e.g. missing target audience) must return
	// HTTP 500 INTERNAL while keeping decision="allow", outcome="error", reason="token_issue_failed".
	origTarget := f.g.cfg.Targets["order"]
	f.g.cfg.Targets["order"] = config.Target{Audience: "", ServerName: origTarget.ServerName}
	defer func() { f.g.cfg.Targets["order"] = origTarget }()

	validUser := auth.User{
		Tenant:  "local",
		ID:      "u-17",
		Name:    "alex",
		Roles:   []string{"OrderReader"},
		Expires: time.Now().Add(5 * time.Minute),
	}
	beforeLogs := len(parseAccessLogs(t, f.out.Text()))
	reqErr := httptest.NewRequest(http.MethodGet, "https://gateway/orders/42", http.NoBody)
	recErr := httptest.NewRecorder()
	f.g.Monitor.HTTP(false, func(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
		f.g.rest(w, r, a, validUser, view)
	}).ServeHTTP(recErr, reqErr)
	if recErr.Code != http.StatusInternalServerError || !strings.Contains(recErr.Body.String(), `"code":"INTERNAL"`) {
		t.Fatalf("internal signing error status=%d body=%s, want 500 INTERNAL", recErr.Code, recErr.Body.String())
	}
	if f.upstream.rest.Load() != beforeCalls {
		t.Fatal("failed internal token signing still reached upstream")
	}
	logs := parseAccessLogs(t, f.out.Text())[beforeLogs:]
	if len(logs) != 1 || logs[0]["decision"] != "allow" || logs[0]["outcome"] != "error" || logs[0]["reason"] != "token_issue_failed" {
		t.Fatalf("unexpected access log for internal signing error: %+v", logs)
	}
}

func TestHealthArbitraryMethodsBoundedMetrics(t *testing.T) {
	f := setup(t, "local")
	f.g.ready.Store(true)

	var methods []string
	for i := range 50 {
		m := fmt.Sprintf("PROBE%02d", i)
		methods = append(methods, m)
		for _, p := range []string{"/healthz", "/readyz"} {
			req, err := http.NewRequestWithContext(t.Context(), m, f.url+p, http.NoBody)
			testkit.Check(t, err)
			res, err := f.c.Do(req)
			testkit.Check(t, err)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != http.MethodGet {
				t.Fatalf("%s %s status=%d Allow=%q, want 405 Allow=GET", m, p, res.StatusCode, res.Header.Get("Allow"))
			}
		}
	}

	rawLogs := f.out.Text()
	for _, m := range methods {
		if strings.Contains(rawLogs, m) {
			t.Fatalf("raw HTTP method %q leaked into access logs", m)
		}
	}
	logs := parseAccessLogs(t, rawLogs)
	var healthDenied int
	for _, entry := range logs {
		if entry["operation"] == "health" && entry["reason"] == "method_not_allowed" && entry["decision"] == "deny" {
			healthDenied++
		}
	}
	if healthDenied != 100 {
		t.Fatalf("health method_not_allowed log count = %d, want 100", healthDenied)
	}

	metricsSrv := httptest.NewUnstartedServer(f.g.Monitor.Metrics(f.g.Rules))
	metricsSrv.TLS = f.g.TLS.ServerTLS(f.g.Rules.Admit)
	metricsSrv.StartTLS()
	defer metricsSrv.Close()
	monClient := testkit.Client(t, f.dir, "client", demokit.DNS("gateway"))
	_, metricsBody := testkit.Request(t, monClient, http.MethodGet, metricsSrv.URL+"/metrics", "", nil, http.StatusOK)
	metricsText := string(metricsBody)
	for _, m := range methods {
		if strings.Contains(metricsText, m) {
			t.Fatalf("raw HTTP method %q leaked into Prometheus metric labels", m)
		}
	}
	if !strings.Contains(metricsText, `gateway_requests_total{decision="deny",operation="health",outcome="denied",protocol="REST",target="none"} 100`) {
		t.Fatalf("expected single bounded operation=\"health\" counter at 100, got:\n%s", metricsText)
	}
}

func TestRESTMidBodyTruncationBreakerAndClientCancel(t *testing.T) {
	f := setup(t, "local")
	f.g.cfg.RESTTimeout = 120 * time.Millisecond
	breaker := resilience.NewBreaker(resilience.BreakerConfig{
		ConsecutiveFailures: 2,
		OpenDuration:        60 * time.Millisecond,
		HalfOpenProbes:      1,
	})
	f.g.mu.Lock()
	f.g.breakers["order"] = breaker
	f.g.mu.Unlock()

	var mode atomic.Value // "truncate", "stall", "ok"
	mode.Store("truncate")
	startedStall := make(chan struct{}, 8)
	baseUpstream := f.upstream.handler(t)

	badUpstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/orders" {
			baseUpstream.ServeHTTP(w, r)
			return
		}
		m, _ := mode.Load().(string)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{"partial":`))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		switch m {
		case "truncate":
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("ResponseWriter does not support Hijacker")
				return
			}
			conn, _, err := hj.Hijack()
			if err == nil {
				_ = conn.Close()
			}
		case "stall":
			startedStall <- struct{}{}
			<-r.Context().Done()
		default:
			_, _ = w.Write([]byte(`true},"meta":{"traceId":"ok"}}`))
		}
	}))
	svcCfg, err := config.ServiceArgs("mcp-notes", []string{"--config=" + filepath.Join(f.dir, "mcp-notes/mcp-notes.yaml")})
	testkit.Check(t, err)
	svcTLS, err := svcCfg.Server.Identity()
	testkit.Check(t, err)
	badUpstream.TLS = svcTLS.ServerTLS(func(*x509.Certificate) bool { return true })
	badUpstream.StartTLS()
	defer badUpstream.Close()

	// Point routes.yaml order to badUpstream and refresh catalog.
	routesPath := filepath.Join(f.dir, "gateway/routes.yaml")
	rawRoutes, err := os.ReadFile(routesPath)
	testkit.Check(t, err)
	oldSvc := f.g.routes.Services()["order"]
	newAddr := strings.TrimPrefix(badUpstream.URL, "https://")
	updatedRoutes := strings.Replace(string(rawRoutes), "  order:\n    address: "+oldSvc.Address, "  order:\n    address: "+newAddr, 1)
	testkit.Check(t, os.WriteFile(routesPath, []byte(updatedRoutes), 0600))
	_, err = f.g.routes.Reload()
	testkit.Check(t, err)
	f.g.directory.Refresh(t.Context(), map[string]routes.Service{"order": f.g.routes.Services()["order"]}, f.g.client, f.g.Monitor.Events())

	alex := f.token(t)

	// 1) Downstream client cancellation after HTTP 200 headers MUST NOT count as breaker failure.
	mode.Store("stall")
	for range 2 {
		reqCtx, cancelCaller := context.WithCancel(t.Context())
		reqCancel, rerr := http.NewRequestWithContext(reqCtx, http.MethodGet, f.url+"/orders", http.NoBody)
		testkit.Check(t, rerr)
		reqCancel.Header.Set("Authorization", "Bearer "+alex)
		doneCancel := make(chan struct{})
		go func() {
			defer close(doneCancel)
			res, derr := f.c.Do(reqCancel)
			if derr == nil {
				_, _ = io.ReadAll(res.Body)
				_ = res.Body.Close()
			}
		}()
		<-startedStall
		cancelCaller()
		<-doneCancel
	}
	time.Sleep(25 * time.Millisecond)
	if breaker.State() != resilience.StateClosed {
		t.Fatalf("client cancel opened breaker prematurely: state=%v", breaker.State())
	}

	expectStreamFailure := func(m, wantReason string) {
		t.Helper()
		mode.Store(m)
		before := len(parseAccessLogs(t, f.out.Text()))
		req, rerr := http.NewRequestWithContext(t.Context(), http.MethodGet, f.url+"/orders", http.NoBody)
		testkit.Check(t, rerr)
		req.Header.Set("Authorization", "Bearer "+alex)
		res, derr := f.c.Do(req)
		var readErr error
		if derr == nil {
			_, readErr = io.ReadAll(res.Body)
			_ = res.Body.Close()
		} else {
			readErr = derr
		}
		if readErr == nil {
			t.Fatalf("mode %s: broken chunked 200 stream finished cleanly without error", m)
		}
		var matched map[string]any
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			for _, entry := range parseAccessLogs(t, f.out.Text())[before:] {
				if entry["operation"] == "GET /orders" {
					matched = entry
				}
			}
			if matched != nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if matched == nil || matched["decision"] != "allow" || matched["outcome"] != "error" || matched["reason"] != wantReason {
			t.Fatalf("mode %s: access log = %+v, want allow/error/%s", m, matched, wantReason)
		}
		if matched["http_status"] != float64(200) || matched["upstream_error"] != map[string]string{"truncate": "unexpected_eof", "stall": "timeout"}[m] {
			t.Fatalf("mode %s: missing upstream transfer diagnosis: %+v", m, matched)
		}
	}

	// 2) Upstream mid-body truncation + mid-body timeout MUST record allow/error and open breaker.
	expectStreamFailure("truncate", "upstream_stream_error")
	expectStreamFailure("stall", "upstream_timeout")
	if breaker.State() != resilience.StateOpen {
		t.Fatalf("breaker state after truncation + timeout = %v, want open", breaker.State())
	}

	// 3) Half-open probe that truncates mid-body MUST reopen the breaker immediately.
	time.Sleep(80 * time.Millisecond)
	expectStreamFailure("truncate", "upstream_stream_error")
	if breaker.State() != resilience.StateOpen {
		t.Fatalf("breaker state after failed half-open stream probe = %v, want open", breaker.State())
	}

	// 4) Half-open probe with complete body MUST close the breaker.
	time.Sleep(80 * time.Millisecond)
	mode.Store("ok")
	reqOK, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.url+"/orders", http.NoBody)
	testkit.Check(t, err)
	reqOK.Header.Set("Authorization", "Bearer "+alex)
	resOK, err := f.c.Do(reqOK)
	testkit.Check(t, err)
	bodyOK, err := io.ReadAll(resOK.Body)
	_ = resOK.Body.Close()
	testkit.Check(t, err)
	if resOK.StatusCode != http.StatusOK || !strings.Contains(string(bodyOK), `"partial":true`) {
		t.Fatalf("expected healthy half-open recovery response, got status=%d body=%s", resOK.StatusCode, bodyOK)
	}
	if breaker.State() != resilience.StateClosed {
		t.Fatalf("breaker state after healthy half-open stream probe = %v, want closed", breaker.State())
	}
}

func TestMCPHandshakeHTTP403DoesNotOpenBreakerAndRoutePrune(t *testing.T) {
	f := setup(t, "local")
	breaker := resilience.NewBreaker(resilience.BreakerConfig{
		ConsecutiveFailures: 2,
		OpenDuration:        30 * time.Second,
	})
	f.g.mu.Lock()
	f.g.breakers["order"] = breaker
	f.g.mu.Unlock()

	alex := f.token(t)
	// Establish one pooled stateless MCP session to order first.
	sess := testkit.Session(t, f.c, f.url+"/mcp/orders", alex, "")
	res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_orders"})
	testkit.Check(t, err)
	if res.IsError {
		t.Fatal("initial list_orders failed")
	}
	_ = sess.Close()

	f.g.mcpMu.Lock()
	initialSessions := len(f.g.mcpSessions)
	f.g.mcpMu.Unlock()
	if initialSessions == 0 {
		t.Fatal("expected cached stateless upstream MCP session for order")
	}

	// Spin up an mTLS server whose /mcp handshake returns HTTP 403 or HTTP 307.
	var hsStatus atomic.Int32
	hsStatus.Store(http.StatusForbidden)
	notesCfg, err := config.ServiceArgs("mcp-notes", []string{"--config=" + filepath.Join(f.dir, "mcp-notes/mcp-notes.yaml")})
	testkit.Check(t, err)
	notesTLS, err := notesCfg.Server.Identity()
	testkit.Check(t, err)
	forbiddenSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		code := int(hsStatus.Load())
		if code == http.StatusTemporaryRedirect {
			w.Header().Set("Location", "/redirected")
		}
		http.Error(w, "rejected handshake", code)
	}))
	forbiddenSrv.TLS = notesTLS.ServerTLS(func(*x509.Certificate) bool { return true })
	forbiddenSrv.StartTLS()
	defer forbiddenSrv.Close()

	oldOrderSvc := f.g.routes.Services()["order"]
	newOrderAddr := strings.TrimPrefix(forbiddenSrv.URL, "https://")
	routesPath := filepath.Join(f.dir, "gateway/routes.yaml")
	rawRoutes, err := os.ReadFile(routesPath)
	testkit.Check(t, err)
	updatedRoutes := strings.Replace(string(rawRoutes), "  order:\n    address: "+oldOrderSvc.Address, "  order:\n    address: "+newOrderAddr, 1)
	testkit.Check(t, os.WriteFile(routesPath, []byte(updatedRoutes), 0600))
	_, err = f.g.routes.Reload()
	testkit.Check(t, err)
	f.g.pruneEndpoints(f.g.routes.Services())

	f.g.mcpMu.Lock()
	afterPruneSessions := len(f.g.mcpSessions)
	f.g.mcpMu.Unlock()
	if afterPruneSessions != 0 {
		t.Fatalf("pruneEndpoints did not evict retired mcpSessions: count=%d", afterPruneSessions)
	}
	f.g.mu.Lock()
	_, stillHasOldClient := f.g.clients["order "+oldOrderSvc.Address]
	f.g.mu.Unlock()
	if stillHasOldClient {
		t.Fatal("pruneEndpoints did not evict retired HTTP client")
	}

	// Late requests holding the stale pre-reload Service snapshot MUST NOT re-insert
	// retired HTTP clients back into g.clients or g.forwardClients!
	_, cleanupOld := f.g.acquireForwardClient("order", oldOrderSvc)
	cleanupOld()
	_ = f.g.forwardClient("order", oldOrderSvc)
	_ = f.g.client("order", oldOrderSvc)
	f.g.mu.Lock()
	_, reinsertedBase := f.g.clients["order "+oldOrderSvc.Address]
	_, reinsertedFwd := f.g.forwardClients["order "+oldOrderSvc.Address]
	f.g.mu.Unlock()
	if reinsertedBase || reinsertedFwd {
		t.Fatalf("stale request re-inserted retired HTTP client into cache: base=%v forward=%v", reinsertedBase, reinsertedFwd)
	}

	newOrderSvc := f.g.routes.Services()["order"]
	for _, code := range []int32{http.StatusForbidden, http.StatusTemporaryRedirect} {
		hsStatus.Store(code)
		for range 3 {
			var a telemetry.Access
			_, ferr := forwardMCP(f.g, t.Context(), t.Context(), &a, "order", newOrderSvc, "tok", func(callCtx context.Context, s *mcp.ClientSession) (*mcp.CallToolResult, error) {
				return s.CallTool(callCtx, &mcp.CallToolParams{Name: "list_orders"})
			})
			if ferr == nil {
				t.Fatalf("expected handshake HTTP %d error", code)
			}
		}
		if breaker.State() != resilience.StateClosed {
			t.Fatalf("MCP handshake HTTP %d opened target circuit breaker: state=%v", code, breaker.State())
		}
	}
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	testkit.Check(t, err)
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestGatewayRunServesProbesDuringSlowInitialDiscovery(t *testing.T) {
	t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)
	dir := filepath.Join(t.TempDir(), "demo")
	ports := demokit.DefaultPorts()
	ports.Gateway = freeLoopbackAddr(t)
	ports.GatewayMetrics = freeLoopbackAddr(t)
	testkit.Check(t, demokit.GenerateLegacy(dir, "../../review", ports))

	// Configure routes.yaml with a single slow TLS service holding initial discovery open.
	enteredDiscovery := make(chan struct{}, 1)
	releaseDiscovery := make(chan struct{})
	profCfg, err := config.ServiceArgs("rest-profile", []string{"--config=" + filepath.Join(dir, "rest-profile/rest-profile.yaml")})
	testkit.Check(t, err)
	profTLS, err := profCfg.Server.Identity()
	testkit.Check(t, err)
	slowSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case enteredDiscovery <- struct{}{}:
		default:
		}
		select {
		case <-releaseDiscovery:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"openapi":"3.1.0","info":{"title":"rest-profile","version":"1.0.0"},"paths":{"/profile":{"get":{"operationId":"get_profile","x-permission":"profile.read","x-retry":{"allowed":true,"maxRetries":3},"responses":{"200":{"description":"ok"}}}}}}`))
		case <-r.Context().Done():
		}
	}))
	slowSrv.TLS = profTLS.ServerTLS(func(*x509.Certificate) bool { return true })
	slowSrv.StartTLS()
	defer slowSrv.Close()

	routesPath := filepath.Join(dir, "gateway/routes.yaml")
	singleRouteYAML := "version: v1\nservices:\n  rest-profile:\n    address: " + strings.TrimPrefix(slowSrv.URL, "https://") + "\n    openapi: /openapi.json\nroutes:\n  - method: GET\n    path: /profile\n    target: rest-profile\n    permission: profile.read\n"
	testkit.Check(t, os.WriteFile(routesPath, []byte(singleRouteYAML), 0600))

	gwConfigPath := filepath.Join(dir, "gateway/gateway.yaml")
	gwBytes, err := os.ReadFile(gwConfigPath)
	testkit.Check(t, err)
	testkit.Check(t, os.WriteFile(gwConfigPath, append(gwBytes, []byte("\ndrainDelay: 20ms\nshutdownTimeout: 1s\n")...), 0600))

	runCtx, stopRun := context.WithCancel(t.Context())
	runErr := make(chan error, 1)
	go func() {
		runErr <- Run(runCtx, []string{"--auth-mode=local", "--config=" + gwConfigPath})
	}()

	<-enteredDiscovery
	probeClient := testkit.Client(t, dir, "", "")
	gwURL := "https://" + ports.Gateway

	// While initial discovery is still blocked, /healthz MUST return 200 and /readyz MUST return 503!
	testkit.Request(t, probeClient, http.MethodGet, gwURL+"/healthz", "", nil, http.StatusOK)
	testkit.Request(t, probeClient, http.MethodGet, gwURL+"/readyz", "", nil, http.StatusServiceUnavailable)

	close(releaseDiscovery)
	deadline := time.Now().Add(5 * time.Second)
	readyOK := false
	for time.Now().Before(deadline) {
		res, err := probeClient.Get(gwURL + "/readyz")
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				readyOK = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !readyOK {
		stopRun()
		<-runErr
		t.Fatal("/readyz never transitioned to 200 after initial discovery completed")
	}

	stopRun()
	if err := <-runErr; err != nil {
		t.Fatalf("gateway.Run returned unexpected error: %v", err)
	}
}
