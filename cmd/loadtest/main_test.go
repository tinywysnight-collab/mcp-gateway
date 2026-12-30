package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateMCPResponse(t *testing.T) {
	if got, _ := validateMCPResponse(rpcRequest{Method: "tools/list", ID: json.RawMessage("1")}, 200, "application/json", []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)); got != "" {
		t.Fatalf("unexpected error for valid JSON: %s", got)
	}
	sse := "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\n\n"
	if got, _ := validateMCPResponse(rpcRequest{Method: "tools/call", ID: json.RawMessage("1")}, 200, "text/event-stream", []byte(sse)); got != "" {
		t.Fatalf("unexpected error for valid SSE: %s", got)
	}
	if got, _ := validateMCPResponse(rpcRequest{Method: "tools/call", ID: json.RawMessage("1")}, 200, "application/json", []byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad"}}`)); got != "jsonrpc_-32602" {
		t.Fatalf("got %q, want jsonrpc_-32602", got)
	}
	if got, _ := validateMCPResponse(rpcRequest{Method: "tools/call", ID: json.RawMessage("1")}, 200, "application/json", []byte(`{"jsonrpc":"2.0","id":1,"result":{"isError":true}}`)); got != "mcp_tool_error" {
		t.Fatalf("got %q, want mcp_tool_error", got)
	}
	if got, _ := validateMCPResponse(rpcRequest{Method: "ping", ID: json.RawMessage("1")}, 502, "application/problem+json", []byte(`{}`)); got != "http_502" {
		t.Fatalf("got %q, want http_502", got)
	}
	for _, bad := range []struct {
		method string
		result string
	}{
		{"tools/call", `{"content":[null]}`},
		{"tools/call", `{"content":[42]}`},
		{"tools/call", `{"content":[{}]}`},
		{"tools/call", `{"content":[{"type":""}]}`},
		{"tools/list", `{"tools":[null]}`},
		{"tools/list", `{"tools":["list_notes"]}`},
		{"tools/list", `{"tools":[{}]}`},
		{"tools/list", `{"tools":[{"name":""}]}`},
	} {
		jsonPayload := `{"jsonrpc":"2.0","id":1,"result":` + bad.result + `}`
		if got, _ := validateMCPResponse(rpcRequest{Method: bad.method, ID: json.RawMessage("1")}, 200, "application/json", []byte(jsonPayload)); got != "invalid_mcp_result" {
			t.Fatalf("JSON %s %s: got %q, want invalid_mcp_result", bad.method, bad.result, got)
		}
		ssePayload := "event: message\ndata: " + jsonPayload + "\n\n"
		if got, _ := validateMCPResponse(rpcRequest{Method: bad.method, ID: json.RawMessage("1")}, 200, "text/event-stream", []byte(ssePayload)); got != "invalid_mcp_result" {
			t.Fatalf("SSE %s %s: got %q, want invalid_mcp_result", bad.method, bad.result, got)
		}
	}
}

func TestComputeLatencyStats(t *testing.T) {
	stats := computeLatencyStats([]float64{10, 1, 5, 2, 8, 9, 3, 4, 6, 7})
	if stats.Min != 1 || stats.Max != 10 || stats.P50 != 5 || stats.P90 != 9 || stats.P99 != 10 || stats.Mean != 5.5 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestRunEndToEndWithTLSAndLogin(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"accessToken":"tok-123"},"meta":{"traceId":"t1"}}`))
	})
	mux.HandleFunc("GET /profile", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"username":"alex"},"meta":{"traceId":"t2"}}`))
	})
	mux.HandleFunc("POST /mcp/notes", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	loginPath := filepath.Join(dir, "alex.json")
	if err := os.WriteFile(loginPath, []byte(`{"username":"alex","password":"demo"}`), 0600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "report.json")

	var stdout, stderr bytes.Buffer
	err := run(context.Background(), []string{
		"--gateway-url=" + srv.URL,
		"--ca-file=" + caPath,
		"--login-file=" + loginPath,
		"--scenarios=rest_get_profile,mcp_ping",
		"--concurrencies=2",
		"--warmup=50ms",
		"--duration=150ms",
		"--json-out=" + outPath,
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("run failed: %v (stderr=%s)", err, stderr.String())
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read json report: %v", err)
	}
	var rep runReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if len(rep.Stages) != 2 {
		t.Fatalf("got %d stages, want 2", len(rep.Stages))
	}
	for _, st := range rep.Stages {
		if st.TotalRequests == 0 || st.ErrorCount != 0 {
			t.Fatalf("stage %s failed: %+v", st.Scenario, st)
		}
	}
	if !strings.Contains(stdout.String(), "rest_get_profile") || !strings.Contains(stdout.String(), "mcp_ping") {
		t.Fatalf("unexpected stdout: %s", stdout.String())
	}
}

func TestOverloadAndRolloutScenarios(t *testing.T) {
	var hits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("GET /profile", func(w http.ResponseWriter, _ *http.Request) {
		n := hits.Add(1)
		if n%3 == 0 {
			w.Header().Set("Retry-After", "1")
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"code":"OVERLOADED"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"username":"alex"},"meta":{"traceId":"t1"}}`))
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "overload.json")
	var stdout, stderr bytes.Buffer
	err := run(context.Background(), []string{
		"--gateway-url=" + srv.URL,
		"--ca-file=" + caPath,
		"--token=tok-123",
		"--scenarios=overload",
		"--concurrencies=4",
		"--open-loop-rps=200",
		"--warmup=20ms",
		"--duration=150ms",
		"--json-out=" + outPath,
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("overload run failed: %v (stderr=%s)", err, stderr.String())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep runReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Stages) != 1 || rep.Stages[0].Shed503Count == 0 || rep.Stages[0].Unexpected5xx != 0 || rep.Stages[0].ErrorCount != 0 {
		t.Fatalf("unexpected overload report: %+v", rep.Stages)
	}
}

func TestReportsAndOverloadClassification(t *testing.T) {
	req, err := buildCatalog(nil)["rest_list_reports"].Build(config{gatewayURL: "https://example.test"}, 0)
	if err != nil || req.URL != "https://example.test/reports" {
		t.Fatalf("wrong report route: %q, %v", req.URL, err)
	}
	res := &http.Response{StatusCode: 503, Header: http.Header{"Content-Type": {"application/problem+json"}}}
	body := []byte(`{"code":"OVERLOADED"}`)
	if isShed(res, body) {
		t.Fatal("missing retry hint accepted")
	}
	res.Header.Set("Retry-After", "1")
	if !isShed(res, body) || isShed(res, []byte(`{"code":"UPSTREAM_UNAVAILABLE"}`)) {
		t.Fatal("expected only explicit overload to count as shed")
	}
	st := summarizeStage(scenarioSpec{}, 3, time.Second, [][]sample{{
		{status: "503", errKey: "shed_503"}, {status: "503", errKey: "http_503"}, {status: "200", durMs: 300},
	}})
	if st.SuccessRPS != 1 || st.SuccessLatencyMs.P50 != 300 || st.Unexpected5xx != 1 || st.Shed503Count != 1 {
		t.Fatalf("unexpected summary: %+v", st)
	}
}

func TestDrainOpenLoop(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer srv.Close()
	cfg := config{gatewayURL: srv.URL, duration: 50 * time.Millisecond, openLoopRPS: 100}
	st := runStage(t.Context(), srv.Client(), cfg, buildCatalog(nil)["rest_get_profile"], "", 1)
	if st.TotalRequests != 1 || st.SuccessCount != 1 || st.MissedStarts != 4 || st.LatencyMs.Min < 95 {
		t.Fatalf("slow call lost or queued: %+v", st)
	}
}

func TestMatchingToolErrors(t *testing.T) {
	rs, _ := buildCatalog(nil)["mixed"].Build(config{}, 18)
	var req rpcRequest
	if json.Unmarshal(rs.Body, &req) != nil || req.Method != "tools/call" {
		t.Fatal("wrong mixed request")
	}
	req.ID = json.RawMessage(`"call-7"`)
	const prefix = `{"jsonrpc":"2.0","id":"call-7","result":{"content":[],"isError":true`
	const key = `,"_meta":{"com.example.gateway/errorCode":`
	const note = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\n"
	for _, code := range []string{"OVERLOADED", "CIRCUIT_OPEN", "UPSTREAM_TIMEOUT", "UPSTREAM_FAILURE"} {
		payload := prefix + key + `"` + code + `"}}}`
		sse := note + "data: {\"jsonrpc\":\"2.0\",\"id\":8,\"result\":{}}\r\n\r\ndata: " + strings.Replace(payload, `,"result"`, ",\r\ndata: \"result\"", 1) + "\r\n\r\n" + note
		for ct, body := range map[string]string{"application/json": payload, "text/event-stream": sse} {
			why, got := validateMCPResponse(req, 200, ct, []byte(body))
			if why != "mcp_tool_error" || got != code {
				t.Fatalf("%s: %s %s", ct, why, got)
			}
		}
	}
	for _, suffix := range []string{`}}`, `,"_meta":42}}`, key + `"private-value"}}}`, key + `[]}}}`, key + `null}}}`} {
		why, detail := validateMCPResponse(req, 200, "application/json", []byte(prefix+suffix))
		if why != "mcp_tool_error" || detail != "" {
			t.Fatalf("untrusted code escaped: %s %q", why, detail)
		}
	}
	for _, body := range []string{`{}`, `{"jsonrpc":"2.0","id":"call-7","result":{}}`, `{"jsonrpc":"2.0","id":7,"result":{"content":[]}}`, `{"jsonrpc":"2.0","id":"call-7","error":null,"result":{"content":[]}}`, `{"jsonrpc":"2.0","id":"call-7","result":{"content":[],"isError":null}}`, `{"jsonrpc":"2.0","id":"call-7","result":null}`, `{`} {
		if why, code := validateMCPResponse(req, 200, "application/json", []byte(body)); why == "" || code != "" {
			t.Fatalf("accepted %s", body)
		}
	}
	if why, code := validateMCPResponse(req, 503, "", nil); why != "http_503" || code != "" {
		t.Fatal("empty 503 misclassified")
	}
	if why, _ := validateMCPResponse(req, 200, "text/event-stream", []byte(note)); why == "" {
		t.Fatal("notification treated as reply")
	}
	req.Method = "ping"
	if why, code := validateMCPResponse(req, 200, "application/json", []byte(prefix+key+`"OVERLOADED"}}}`)); why != "invalid_mcp_result" || code != "" {
		t.Fatal("wrong method")
	}
}

func TestUnsuccessfulAttempts(t *testing.T) {
	fixture := []sample{{}, {}, {errKey: "shed_503"}, {errKey: "mcp_tool_error", toolCode: "OVERLOADED"}, {errKey: "jsonrpc_-32602"}, {errKey: "invalid_mcp_result"}}
	st := summarizeStage(scenarioSpec{}, 1, time.Second, [][]sample{fixture})
	raw, _ := json.Marshal(st)
	var got stageReport
	if json.Unmarshal(raw, &got) != nil || got.TotalRequests != 6 || got.SuccessCount != 2 || got.ErrorCount != 3 || got.ErrorRatePct != 50 || got.UnsuccessfulCount != 4 || got.UnsuccessfulRatePct != 66.67 || got.MCPToolErrorCodes["OVERLOADED"] != 1 || got.Shed503Count != 1 || got.SuccessCount+got.Shed503Count+got.ErrorCount != got.TotalRequests {
		t.Fatal(string(raw))
	}
	if empty := summarizeStage(scenarioSpec{}, 1, 0, nil); empty.UnsuccessfulRatePct != 0 || empty.SuccessRPS != 0 {
		t.Fatal(empty)
	}
	for _, coded := range []bool{false, true} {
		calls := make([]sample, 6000)
		req := rpcRequest{Method: "tools/call", ID: json.RawMessage("1")}
		for i := range calls {
			result := `{"content":[]}`
			if i >= 3840 {
				result = `{"content":[],"isError":true}`
				if coded {
					result = `{"content":[],"isError":true,"_meta":{"com.example.gateway/errorCode":"OVERLOADED"}}`
				}
			}
			why, detail := validateMCPResponse(req, 200, "application/json", []byte(`{"jsonrpc":"2.0","id":1,"result":`+result+`}`))
			calls[i] = sample{errKey: why, toolCode: detail, status: "200"}
		}
		st := summarizeStage(scenarioSpec{}, 256, 15*time.Second, [][]sample{calls})
		want := 0
		if coded {
			want = 2160
		}
		if st.TotalRequests != 6000 || st.SuccessCount != 3840 || st.UnsuccessfulCount != 2160 || st.UnsuccessfulRatePct != 36 || st.ErrorReasons["mcp_tool_error"] != 2160 || st.MCPToolErrorCodes["OVERLOADED"] != want || st.Shed503Count != 0 || st.SuccessRPS != 256 || st.RPS != 400 {
			t.Fatalf("coded=%v: %+v", coded, st)
		}
	}
}
