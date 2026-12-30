// Command loadtest runs stepped-concurrency REST and MCP load tests against an
// MCP Gateway deployment (either directly via HTTPS or through an in-cluster
// Ingress Service using --dial-addr while preserving SNI and Host headers).
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const mcpProtocolVersion = "2025-11-25"

type config struct {
	gatewayURL       string
	authURL          string
	dialAddr         string
	caFile           string
	token            string
	loginFile        string
	workspaceID      string
	reportID         string
	noteID           string
	mcpNotesGroup    string
	mcpProjectsGroup string
	mcpA2UIGroup     string
	scenarios        []string
	concurrencies    []int
	openLoopRPS      int
	duration         time.Duration
	warmup           time.Duration
	timeout          time.Duration
	disableHTTP2     bool
	jsonOut          string
}

type scenarioSpec struct {
	Name        string
	Description string
	NeedsAuth   bool
	Build       func(cfg config, seq uint64) (reqSpec, error)
}

type reqSpec struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    []byte
	UseAuth bool
}

type stageReport struct {
	StartedAt           string         `json:"startedAt"`
	FinishedAt          string         `json:"finishedAt"`
	TargetRPS           int            `json:"targetRps,omitempty"`
	MissedStarts        int            `json:"missedStarts,omitempty"`
	SuccessRPS          float64        `json:"successRps"`
	SuccessLatencyMs    latencyStats   `json:"successLatencyMs"`
	Scenario            string         `json:"scenario"`
	Description         string         `json:"description"`
	Concurrency         int            `json:"concurrency"`
	DurationSec         float64        `json:"durationSec"`
	TotalRequests       int            `json:"totalRequests"`
	SuccessCount        int            `json:"successCount"`
	Shed503Count        int            `json:"shed503Count,omitempty"`
	Unexpected5xx       int            `json:"unexpected5xx,omitempty"`
	ErrorCount          int            `json:"errorCount"`
	MCPToolErrorCodes   map[string]int `json:"mcpToolErrorCodes"`
	UnsuccessfulCount   int            `json:"unsuccessfulCount"`
	UnsuccessfulRatePct float64        `json:"unsuccessfulRatePct"`
	ErrorRatePct        float64        `json:"errorRatePct"`
	RPS                 float64        `json:"rps"`
	BytesRead           int64          `json:"bytesRead"`
	ThroughputMBs       float64        `json:"throughputMBs"`
	LatencyMs           latencyStats   `json:"latencyMs"`
	Protocols           map[string]int `json:"protocols"`
	StatusCounts        map[string]int `json:"statusCounts"`
	ErrorReasons        map[string]int `json:"errorReasons,omitempty"`
}

type latencyStats struct {
	Min  float64 `json:"min"`
	Mean float64 `json:"mean"`
	P50  float64 `json:"p50"`
	P90  float64 `json:"p90"`
	P95  float64 `json:"p95"`
	P99  float64 `json:"p99"`
	Max  float64 `json:"max"`
}

type runReport struct {
	StartedAt     string        `json:"startedAt"`
	FinishedAt    string        `json:"finishedAt"`
	GatewayURL    string        `json:"gatewayURL"`
	AuthURL       string        `json:"authURL,omitempty"`
	DialAddr      string        `json:"dialAddr,omitempty"`
	HTTP2Enabled  bool          `json:"http2Enabled"`
	WarmupSec     float64       `json:"warmupSec"`
	StageDurSec   float64       `json:"stageDurationSec"`
	Concurrencies []int         `json:"concurrencies"`
	Stages        []stageReport `json:"stages"`
}

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "loadtest error: %v\n", err)
		os.Exit(1)
	}
}

func parseFlags(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("loadtest", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var cfg config
	var scenariosCSV, concCSV string

	fs.StringVar(&cfg.gatewayURL, "gateway-url", "https://gateway.localhost:18443", "Gateway HTTPS base URL (sets SNI and Host header)")
	fs.StringVar(&cfg.authURL, "auth-url", "", "Auth HTTPS base URL for /auth/login (defaults to --gateway-url)")
	fs.StringVar(&cfg.dialAddr, "dial-addr", "", "Optional host:port dial override (e.g. mcp-traefik.mcp-edge.svc.cluster.local:443)")
	fs.StringVar(&cfg.caFile, "ca-file", "", "Path to root CA PEM file")
	fs.StringVar(&cfg.token, "token", os.Getenv("LOADTEST_TOKEN"), "Pre-fetched Bearer token (or set LOADTEST_TOKEN)")
	fs.StringVar(&cfg.loginFile, "login-file", "", "Path to JSON credentials file for POST /auth/login")
	fs.StringVar(&cfg.workspaceID, "workspace-id", "ws-eng", "Workspace ID for rest-reports endpoints")
	fs.StringVar(&cfg.reportID, "report-id", "RPT-101", "Report ID owned by the authenticated user")
	fs.StringVar(&cfg.noteID, "note-id", "N-101", "Note ID owned by the authenticated user")
	fs.StringVar(&cfg.mcpNotesGroup, "mcp-notes-group", "notes", "MCP notes tool group name")
	fs.StringVar(&cfg.mcpProjectsGroup, "mcp-projects-group", "projects", "MCP projects tool group name")
	fs.StringVar(&cfg.mcpA2UIGroup, "mcp-a2ui-group", "a2ui", "Anonymous MCP a2ui tool group name")
	fs.StringVar(&scenariosCSV, "scenarios", "rest_get_profile,rest_list_reports,rest_get_report,mcp_ping,mcp_list_notes,mcp_call_get_note,mcp_call_list_projects,mixed", "Comma-separated scenarios or 'all'")
	fs.StringVar(&concCSV, "concurrencies", "1,4,16,32,64", "Comma-separated concurrency levels")
	fs.IntVar(&cfg.openLoopRPS, "open-loop-rps", 0, "Optional open-loop target RPS (0 = closed-loop concurrency workers)")
	fs.DurationVar(&cfg.duration, "duration", 10*time.Second, "Measurement duration per scenario/concurrency stage")
	fs.DurationVar(&cfg.warmup, "warmup", 2*time.Second, "Warmup duration before each stage")
	fs.DurationVar(&cfg.timeout, "timeout", 10*time.Second, "Per-request HTTP timeout")
	fs.BoolVar(&cfg.disableHTTP2, "http1", false, "Force HTTP/1.1 between load generator and ingress/gateway")
	fs.StringVar(&cfg.jsonOut, "json-out", "", "Optional path to write full JSON results")

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}

	cfg.gatewayURL = strings.TrimRight(cfg.gatewayURL, "/")
	if cfg.authURL == "" {
		cfg.authURL = cfg.gatewayURL
	} else {
		cfg.authURL = strings.TrimRight(cfg.authURL, "/")
	}
	if cfg.gatewayURL == "" {
		return cfg, errors.New("--gateway-url is required")
	}
	if cfg.openLoopRPS < 0 || cfg.openLoopRPS > 1_000_000 || cfg.timeout <= 0 {
		return cfg, errors.New("expected 0..1000000 open-loop RPS and a positive timeout")
	}
	if cfg.duration <= 0 {
		return cfg, errors.New("--duration must be positive")
	}
	if cfg.warmup < 0 {
		return cfg, errors.New("--warmup cannot be negative")
	}

	concs, err := parseInts(concCSV)
	if err != nil {
		return cfg, fmt.Errorf("invalid --concurrencies: %w", err)
	}
	cfg.concurrencies = concs

	catalog := buildCatalog(nil)
	if strings.TrimSpace(scenariosCSV) == "all" {
		cfg.scenarios = defaultAllScenarios()
	} else {
		for _, part := range strings.Split(scenariosCSV, ",") {
			name := strings.TrimSpace(part)
			if name == "" {
				continue
			}
			if _, ok := catalog[name]; !ok {
				return cfg, fmt.Errorf("unknown scenario %q (available: %s)", name, strings.Join(availableScenarioNames(catalog), ", "))
			}
			cfg.scenarios = append(cfg.scenarios, name)
		}
	}
	if len(cfg.scenarios) == 0 {
		return cfg, errors.New("no scenarios selected")
	}
	return cfg, nil
}

func defaultAllScenarios() []string {
	return []string{
		"rest_get_profile",
		"rest_list_reports",
		"rest_get_report",
		"mcp_ping",
		"mcp_list_notes",
		"mcp_call_get_note",
		"mcp_call_list_projects",
		"mcp_a2ui_list",
		"mixed",
	}
}

func availableScenarioNames(m map[string]scenarioSpec) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func parseInts(csv string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		v, err := strconv.Atoi(part)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("expected positive integer, got %q", part)
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil, errors.New("at least one concurrency value is required")
	}
	return out, nil
}

func newHTTPClient(cfg config, maxConns int) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.caFile != "" {
		pemBytes, err := os.ReadFile(cfg.caFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse CA file %s: no valid PEM certificates", cfg.caFile)
		}
		tlsCfg.RootCAs = pool
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     tlsCfg,
		ForceAttemptHTTP2:   !cfg.disableHTTP2,
		MaxIdleConns:        max(maxConns*2, 128),
		MaxIdleConnsPerHost: max(maxConns*2, 128),
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if cfg.disableHTTP2 {
		tr.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
	}
	if cfg.dialAddr != "" {
		target := cfg.dialAddr
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, target)
		}
	} else {
		tr.DialContext = dialer.DialContext
	}
	return &http.Client{
		Transport: tr,
		Timeout:   cfg.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func loginToken(ctx context.Context, client *http.Client, authURL string, loginBody []byte) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL+"/auth/login", bytes.NewReader(loginBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("POST %s/auth/login returned HTTP %d", authURL, res.StatusCode)
	}
	var payload struct {
		Data struct {
			AccessToken string `json:"accessToken"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Data.AccessToken == "" {
		return "", errors.New("login response did not include data.accessToken")
	}
	return payload.Data.AccessToken, nil
}

func mcpHeaders() map[string]string {
	return map[string]string{
		"Content-Type":         "application/json",
		"Accept":               "application/json, text/event-stream",
		"MCP-Protocol-Version": mcpProtocolVersion,
	}
}

func buildCatalog(loginBody []byte) map[string]scenarioSpec {
	m := map[string]scenarioSpec{
		"rest_get_profile": {
			Name:        "rest_get_profile",
			Description: "REST GET /profile -> rest-profile service",
			NeedsAuth:   true,
			Build: func(cfg config, _ uint64) (reqSpec, error) {
				return reqSpec{Method: http.MethodGet, URL: cfg.gatewayURL + "/profile", UseAuth: true}, nil
			},
		},
		"rest_list_reports": {
			Name:        "rest_list_reports",
			Description: "REST GET /reports -> rest-reports service",
			NeedsAuth:   true,
			Build: func(cfg config, _ uint64) (reqSpec, error) {
				return reqSpec{Method: http.MethodGet, URL: cfg.gatewayURL + "/reports", UseAuth: true}, nil
			},
		},
		"rest_get_report": {
			Name:        "rest_get_report",
			Description: "REST GET /workspaces/{workspaceID}/reports/{reportID} -> rest-reports service",
			NeedsAuth:   true,
			Build: func(cfg config, _ uint64) (reqSpec, error) {
				return reqSpec{Method: http.MethodGet, URL: cfg.gatewayURL + "/workspaces/" + cfg.workspaceID + "/reports/" + cfg.reportID, UseAuth: true}, nil
			},
		},
		"rest_auth_login": {
			Name:        "rest_auth_login",
			Description: "REST POST /auth/login (Argon2id + local JWT sign)",
			NeedsAuth:   false,
			Build: func(cfg config, _ uint64) (reqSpec, error) {
				if len(loginBody) == 0 {
					return reqSpec{}, errors.New("rest_auth_login requires --login-file")
				}
				return reqSpec{
					Method:  http.MethodPost,
					URL:     cfg.authURL + "/auth/login",
					Headers: map[string]string{"Content-Type": "application/json"},
					Body:    loginBody,
				}, nil
			},
		},
		"mcp_ping": {
			Name:        "mcp_ping",
			Description: "MCP POST /mcp/{notes} ping (gateway fast-path)",
			NeedsAuth:   true,
			Build: func(cfg config, _ uint64) (reqSpec, error) {
				return reqSpec{
					Method:  http.MethodPost,
					URL:     cfg.gatewayURL + "/mcp/" + cfg.mcpNotesGroup,
					Headers: mcpHeaders(),
					Body:    []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`),
					UseAuth: true,
				}, nil
			},
		},
		"mcp_list_notes": {
			Name:        "mcp_list_notes",
			Description: "MCP POST /mcp/{notes} tools/list",
			NeedsAuth:   true,
			Build: func(cfg config, _ uint64) (reqSpec, error) {
				return reqSpec{
					Method:  http.MethodPost,
					URL:     cfg.gatewayURL + "/mcp/" + cfg.mcpNotesGroup,
					Headers: mcpHeaders(),
					Body:    []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`),
					UseAuth: true,
				}, nil
			},
		},
		"mcp_call_get_note": {
			Name:        "mcp_call_get_note",
			Description: "MCP POST /mcp/{notes} tools/call get_note",
			NeedsAuth:   true,
			Build: func(cfg config, _ uint64) (reqSpec, error) {
				body, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      1,
					"method":  "tools/call",
					"params": map[string]any{
						"name":      "get_note",
						"arguments": map[string]string{"noteID": cfg.noteID},
					},
				})
				return reqSpec{
					Method:  http.MethodPost,
					URL:     cfg.gatewayURL + "/mcp/" + cfg.mcpNotesGroup,
					Headers: mcpHeaders(),
					Body:    body,
					UseAuth: true,
				}, nil
			},
		},
		"mcp_call_list_projects": {
			Name:        "mcp_call_list_projects",
			Description: "MCP POST /mcp/{projects} tools/call list_projects",
			NeedsAuth:   true,
			Build: func(cfg config, _ uint64) (reqSpec, error) {
				return reqSpec{
					Method:  http.MethodPost,
					URL:     cfg.gatewayURL + "/mcp/" + cfg.mcpProjectsGroup,
					Headers: mcpHeaders(),
					Body:    []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_projects","arguments":{}}}`),
					UseAuth: true,
				}, nil
			},
		},
		"mcp_a2ui_list": {
			Name:        "mcp_a2ui_list",
			Description: "MCP POST /mcp/{a2ui} tools/list (anonymous group)",
			NeedsAuth:   false,
			Build: func(cfg config, _ uint64) (reqSpec, error) {
				return reqSpec{
					Method:  http.MethodPost,
					URL:     cfg.gatewayURL + "/mcp/" + cfg.mcpA2UIGroup,
					Headers: mcpHeaders(),
					Body:    []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`),
					UseAuth: false,
				}, nil
			},
		},
	}

	// Weighted mixed workload: 25% rest_get_profile, 15% rest_list_reports,
	// 15% rest_get_report, 15% mcp_ping, 15% mcp_list_notes, 15% mcp_call_get_note.
	m["mixed"] = scenarioSpec{
		Name:        "mixed",
		Description: "Weighted REST (55%) + MCP (45%) mixed workload",
		NeedsAuth:   true,
		Build: func(cfg config, seq uint64) (reqSpec, error) {
			slot := seq % 20
			switch {
			case slot < 5:
				return m["rest_get_profile"].Build(cfg, seq)
			case slot < 8:
				return m["rest_list_reports"].Build(cfg, seq)
			case slot < 11:
				return m["rest_get_report"].Build(cfg, seq)
			case slot < 14:
				return m["mcp_ping"].Build(cfg, seq)
			case slot < 17:
				return m["mcp_list_notes"].Build(cfg, seq)
			default:
				return m["mcp_call_get_note"].Build(cfg, seq)
			}
		},
	}
	m["overload"] = scenarioSpec{
		Name:        "overload",
		Description: "Overload shedding check (GET /profile accepting 200 or intentional 503 with Retry-After)",
		NeedsAuth:   true,
		Build: func(cfg config, _ uint64) (reqSpec, error) {
			return reqSpec{
				Method:  http.MethodGet,
				URL:     cfg.gatewayURL + "/profile",
				Headers: map[string]string{"Accept": "application/json"},
				UseAuth: true,
			}, nil
		},
	}
	m["rollout"] = scenarioSpec{
		Name:        "rollout",
		Description: "Rolling restart continuity check (opted-in idempotent GET /profile)",
		NeedsAuth:   true,
		Build: func(cfg config, _ uint64) (reqSpec, error) {
			return reqSpec{
				Method:  http.MethodGet,
				URL:     cfg.gatewayURL + "/profile",
				Headers: map[string]string{"Accept": "application/json"},
				UseAuth: true,
			}, nil
		},
	}
	return m
}

func validateRESTJSON(status int, _ string, body []byte) string {
	if status != http.StatusOK {
		return fmt.Sprintf("http_%d", status)
	}
	if len(body) == 0 {
		return "empty_body"
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return "invalid_json"
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return "missing_data"
	}
	return ""
}

type rpcRequest struct {
	Method string
	ID     json.RawMessage
}

type rpcEnvelope struct {
	JSONRPC           string
	ID, Result, Error json.RawMessage
	Method            string
}

// Select the reply for the issued request. A notification after the reply
// must not replace it. Each SSE event may span several data lines.
func matchingReply(ct string, body, id []byte) (rpcEnvelope, string) {
	var match rpcEnvelope
	found := false
	consume := func(data []byte) string {
		var env rpcEnvelope
		if json.Unmarshal(data, &env) != nil {
			return "invalid_mcp_json"
		}
		if env.JSONRPC != "2.0" {
			return "invalid_mcp_result"
		}
		if env.Method != "" && env.ID == nil && env.Result == nil && env.Error == nil {
			return ""
		}
		if env.Method != "" || len(env.ID) == 0 || (env.Result == nil) == (env.Error == nil) {
			return "invalid_mcp_result"
		}
		if !bytes.Equal(id, env.ID) {
			return ""
		}
		if found {
			return "invalid_mcp_result"
		}
		match, found = env, true
		return ""
	}
	if strings.Contains(ct, "text/event-stream") {
		body = bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
		body = bytes.ReplaceAll(body, []byte("\r"), []byte("\n"))
		for event := range bytes.SplitSeq(body, []byte("\n\n")) {
			var lines [][]byte
			for line := range bytes.SplitSeq(event, []byte("\n")) {
				if data, ok := bytes.CutPrefix(line, []byte("data:")); ok {
					lines = append(lines, bytes.TrimPrefix(data, []byte(" ")))
				}
			}
			if data := bytes.Join(lines, []byte("\n")); len(bytes.TrimSpace(data)) > 0 {
				if why := consume(data); why != "" {
					return match, why
				}
			}
		}
	} else if why := consume(body); why != "" {
		return match, why
	}
	if !found {
		return match, "invalid_mcp_result"
	}
	return match, ""
}

func toolCode(meta json.RawMessage) string {
	var obj map[string]json.RawMessage
	var value string
	if json.Unmarshal(meta, &obj) == nil && json.Unmarshal(obj["com.example.gateway/errorCode"], &value) == nil {
		switch value {
		case "OVERLOADED", "CIRCUIT_OPEN", "UPSTREAM_TIMEOUT", "UPSTREAM_FAILURE":
			return value
		}
	}
	return ""
}

func validateMCPResponse(req rpcRequest, status int, ct string, body []byte) (string, string) {
	if status != http.StatusOK {
		return fmt.Sprintf("http_%d", status), ""
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return "empty_mcp_payload", ""
	}
	reply, reason := matchingReply(ct, body, req.ID)
	if reason != "" {
		return reason, ""
	}
	if reply.Error != nil {
		var rpc struct {
			Code    *int
			Message *string
		}
		if json.Unmarshal(reply.Error, &rpc) != nil || rpc.Code == nil || rpc.Message == nil {
			return "invalid_mcp_result", ""
		}
		return fmt.Sprintf("jsonrpc_%d", *rpc.Code), ""
	}
	var result struct {
		IsError        json.RawMessage
		Meta           json.RawMessage `json:"_meta"`
		Content, Tools []json.RawMessage
	}
	if bytes.Equal(reply.Result, []byte("null")) || json.Unmarshal(reply.Result, &result) != nil {
		return "invalid_mcp_result", ""
	}
	switch req.Method {
	case "tools/call":
		switch string(result.IsError) {
		case "true":
			return "mcp_tool_error", toolCode(result.Meta)
		case "false", "":
			if result.Content == nil || !validJSONObjectsWithStringField(result.Content, "type") {
				return "invalid_mcp_result", ""
			}
		default:
			return "invalid_mcp_result", ""
		}
	case "tools/list":
		if result.Tools == nil || result.IsError != nil || !validJSONObjectsWithStringField(result.Tools, "name") {
			return "invalid_mcp_result", ""
		}
	case "ping":
		if result.IsError != nil || result.Content != nil || result.Tools != nil {
			return "invalid_mcp_result", ""
		}
	default:
		return "invalid_mcp_result", ""
	}
	return "", ""
}

func validJSONObjectsWithStringField(items []json.RawMessage, requiredField string) bool {
	for _, item := range items {
		trimmed := bytes.TrimSpace(item)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return false
		}
		var obj map[string]json.RawMessage
		if json.Unmarshal(trimmed, &obj) != nil || len(obj) == 0 {
			return false
		}
		rawVal, ok := obj[requiredField]
		if !ok {
			return false
		}
		var s string
		if json.Unmarshal(rawVal, &s) != nil || strings.TrimSpace(s) == "" {
			return false
		}
	}
	return true
}

type sample struct {
	durMs    float64
	bytes    int64
	status   string
	proto    string
	errKey   string
	toolCode string
}

// Count only a documented overload response as shedding. For example, a
// circuit rejection or an unavailable catalog is also a 503, but is an error.
func isShed(res *http.Response, body []byte) bool {
	if res.StatusCode != http.StatusServiceUnavailable || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/problem+json") {
		return false
	}
	seconds, err := strconv.Atoi(res.Header.Get("Retry-After"))
	var p struct{ Code string }
	return err == nil && seconds > 0 && json.Unmarshal(body, &p) == nil && p.Code == "OVERLOADED"
}

func runStage(ctx context.Context, client *http.Client, cfg config, spec scenarioSpec, token string, concurrency int) stageReport {
	var seq atomic.Uint64

	doOne := func(reqCtx context.Context) sample {
		s := seq.Add(1)
		rs, err := spec.Build(cfg, s)
		if err != nil {
			return sample{errKey: "build_err"}
		}
		// Use the actual issued method and ID even when the scenario mixes protocols.
		var rpc rpcRequest
		if rs.Headers["MCP-Protocol-Version"] != "" && (json.Unmarshal(rs.Body, &rpc) != nil || rpc.Method == "" || len(rpc.ID) == 0) {
			return sample{errKey: "build_err"}
		}
		var bodyReader io.Reader
		if len(rs.Body) > 0 {
			bodyReader = bytes.NewReader(rs.Body)
		}
		req, err := http.NewRequestWithContext(reqCtx, rs.Method, rs.URL, bodyReader)
		if err != nil {
			return sample{errKey: "req_err"}
		}
		for k, v := range rs.Headers {
			req.Header.Set(k, v)
		}
		if rs.UseAuth && token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		start := time.Now()
		res, err := client.Do(req)
		if err != nil {
			return sample{
				durMs:  float64(time.Since(start).Microseconds()) / 1000.0,
				errKey: classifyNetError(err),
			}
		}
		body, readErr := io.ReadAll(res.Body)
		_ = res.Body.Close()
		elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
		if readErr != nil {
			errKey := "read_err"
			if errors.Is(readErr, context.Canceled) {
				errKey = "canceled"
			}
			return sample{
				durMs:  elapsedMs,
				bytes:  int64(len(body)),
				status: strconv.Itoa(res.StatusCode),
				proto:  res.Proto,
				errKey: errKey,
			}
		}
		var errKey, code string
		if rpc.Method != "" {
			errKey, code = validateMCPResponse(rpc, res.StatusCode, res.Header.Get("Content-Type"), body)
		} else if isShed(res, body) {
			errKey = "shed_503"
		} else {
			errKey = validateRESTJSON(res.StatusCode, res.Header.Get("Content-Type"), body)
		}
		return sample{
			toolCode: code,
			durMs:    elapsedMs,
			bytes:    int64(len(body)),
			status:   strconv.Itoa(res.StatusCode),
			proto:    res.Proto,
			errKey:   errKey,
		}
	}

	// Stop starting requests at the boundary, but let every in-flight call
	// finish under its normal client timeout. A slow tail must not disappear.
	phase := func(duration time.Duration, measure bool) stageReport {
		results := make([][]sample, concurrency)
		var wg sync.WaitGroup
		var slots chan struct{}
		if cfg.openLoopRPS > 0 {
			slots = make(chan struct{})
		}
		start := time.Now()
		end := start.Add(duration)
		for i := range concurrency {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var local []sample
				for ctx.Err() == nil {
					if slots != nil {
						if _, more := <-slots; !more {
							break
						}
					} else if !time.Now().Before(end) {
						break
					}
					s := doOne(ctx)
					if measure {
						local = append(local, s)
					}
				}
				results[i] = local
			}()
		}
		missed := 0
		if slots != nil {
			// Pace both phases. Never queue work behind a busy generator.
			rate := int64(cfg.openLoopRPS)
			planned := int64(math.Ceil(duration.Seconds() * float64(rate)))
			for n := int64(0); n < planned && ctx.Err() == nil; n++ {
				when := start.Add(time.Duration(n * int64(time.Second) / rate))
				if wait := time.Until(when); wait > 0 {
					time.Sleep(wait)
				}
				if !time.Now().Before(end) {
					missed += int(planned - n)
					break
				}
				if n == 0 {
					// At startup the new workers might not yet be scheduled.
					select {
					case slots <- struct{}{}:
					case <-ctx.Done():
					}
					continue
				}
				select {
				case slots <- struct{}{}:
				default:
					missed++
				}
			}
			close(slots)
			if ctx.Err() == nil {
				time.Sleep(time.Until(end))
			}
		}
		wg.Wait()
		finish := time.Now()
		if !measure {
			return stageReport{}
		}
		st := summarizeStage(spec, concurrency, finish.Sub(start), results)
		st.StartedAt = start.UTC().Format(time.RFC3339Nano)
		st.FinishedAt = finish.UTC().Format(time.RFC3339Nano)
		st.TargetRPS, st.MissedStarts = cfg.openLoopRPS, missed
		return st
	}
	if cfg.warmup > 0 {
		phase(cfg.warmup, false)
	}
	return phase(cfg.duration, true)
}

func classifyNetError(err error) string {
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "eof"):
		return "eof"
	case strings.Contains(msg, "connection reset"):
		return "conn_reset"
	case strings.Contains(msg, "connection refused"):
		return "conn_refused"
	case strings.Contains(msg, "tls") || strings.Contains(msg, "x509"):
		return "tls_err"
	default:
		return "net_err"
	}
}

func summarizeStage(spec scenarioSpec, concurrency int, dur time.Duration, buckets [][]sample) stageReport {
	total := 0
	for _, b := range buckets {
		total += len(b)
	}
	latencies := make([]float64, 0, total)
	success := make([]float64, 0, total)
	statusCounts := make(map[string]int)
	protoCounts := make(map[string]int)
	errReasons := make(map[string]int)
	codes := make(map[string]int)
	var bytesRead int64
	var okCount, errCount, shedCount, unexpected5xx int

	for _, b := range buckets {
		for _, s := range b {
			latencies = append(latencies, s.durMs)
			bytesRead += s.bytes
			if s.status != "" {
				statusCounts[s.status]++
			}
			if s.proto != "" {
				protoCounts[s.proto]++
			}
			if s.errKey == "" {
				okCount++
				success = append(success, s.durMs)
			} else if s.errKey == "shed_503" {
				shedCount++
			} else {
				errCount++
				errReasons[s.errKey]++
				if s.errKey == "mcp_tool_error" && s.toolCode != "" {
					codes[s.toolCode]++
				}
				if len(s.status) == 3 && s.status[0] == '5' {
					unexpected5xx++
				}
			}
		}
	}

	durSec := dur.Seconds()
	if durSec <= 0 {
		durSec = 1e-6
	}
	errPct, unsuccessfulPct := 0.0, 0.0
	if total > 0 {
		unsuccessfulPct = float64(errCount+shedCount) * 100 / float64(total)
		errPct = float64(errCount) * 100.0 / float64(total)
	}
	return stageReport{
		Scenario:          spec.Name,
		Description:       spec.Description,
		Concurrency:       concurrency,
		DurationSec:       round2(durSec),
		TotalRequests:     total,
		SuccessCount:      okCount,
		Shed503Count:      shedCount,
		Unexpected5xx:     unexpected5xx,
		ErrorCount:        errCount,
		ErrorRatePct:      round2(errPct),
		MCPToolErrorCodes: codes, UnsuccessfulCount: errCount + shedCount, UnsuccessfulRatePct: round2(unsuccessfulPct),
		RPS:              round2(float64(total) / durSec),
		BytesRead:        bytesRead,
		ThroughputMBs:    round2(float64(bytesRead) / (1024.0 * 1024.0) / durSec),
		LatencyMs:        computeLatencyStats(latencies),
		SuccessRPS:       round2(float64(okCount) / durSec),
		SuccessLatencyMs: computeLatencyStats(success),
		Protocols:        protoCounts,
		StatusCounts:     statusCounts,
		ErrorReasons:     errReasons,
	}
}

func computeLatencyStats(vals []float64) latencyStats {
	if len(vals) == 0 {
		return latencyStats{}
	}
	slices.Sort(vals)
	var sum float64
	for _, v := range vals {
		sum += v
	}
	return latencyStats{
		Min:  round2(vals[0]),
		Mean: round2(sum / float64(len(vals))),
		P50:  round2(percentile(vals, 0.50)),
		P90:  round2(percentile(vals, 0.90)),
		P95:  round2(percentile(vals, 0.95)),
		P99:  round2(percentile(vals, 0.99)),
		Max:  round2(vals[len(vals)-1]),
	}
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	cfg, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}

	var loginBody []byte
	if cfg.loginFile != "" {
		if cfg.loginFile == "-" {
			loginBody, err = io.ReadAll(os.Stdin)
		} else {
			loginBody, err = os.ReadFile(cfg.loginFile)
		}
		if err != nil {
			return fmt.Errorf("read --login-file: %w", err)
		}
	}

	catalog := buildCatalog(loginBody)
	maxConc := 1
	needsAuth := false
	for _, c := range cfg.concurrencies {
		if c > maxConc {
			maxConc = c
		}
	}
	for _, name := range cfg.scenarios {
		if name == "rest_auth_login" && len(loginBody) == 0 {
			return errors.New("rest_auth_login requires --login-file")
		}
		if catalog[name].NeedsAuth {
			needsAuth = true
		}
	}

	client, err := newHTTPClient(cfg, maxConc)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()

	token := cfg.token
	if needsAuth && token == "" {
		if len(loginBody) == 0 {
			return errors.New("selected scenarios require auth: pass --token (or LOADTEST_TOKEN) or --login-file")
		}
		token, err = loginToken(ctx, client, cfg.authURL, loginBody)
		if err != nil {
			return fmt.Errorf("fetch access token: %w", err)
		}
	}

	report := runReport{
		StartedAt:     time.Now().UTC().Format(time.RFC3339),
		GatewayURL:    cfg.gatewayURL,
		AuthURL:       cfg.authURL,
		DialAddr:      cfg.dialAddr,
		HTTP2Enabled:  !cfg.disableHTTP2,
		WarmupSec:     cfg.warmup.Seconds(),
		StageDurSec:   cfg.duration.Seconds(),
		Concurrencies: cfg.concurrencies,
	}

	fmt.Fprintf(stdout, "Target: %s", cfg.gatewayURL)
	if cfg.dialAddr != "" {
		fmt.Fprintf(stdout, " (dial %s)", cfg.dialAddr)
	}
	fmt.Fprintf(stdout, " | HTTP/2=%v | warmup=%s | duration=%s\n\n", !cfg.disableHTTP2, cfg.warmup, cfg.duration)
	fmt.Fprintf(stdout, "%-22s %4s %8s %7s %8s %8s %8s %8s %7s\n",
		"SCENARIO", "CONC", "RPS", "REQS", "P50(ms)", "P95(ms)", "P99(ms)", "MAX(ms)", "ERR(%)")
	fmt.Fprintln(stdout, strings.Repeat("-", 92))

	for _, name := range cfg.scenarios {
		spec := catalog[name]
		for _, conc := range cfg.concurrencies {
			st := runStage(ctx, client, cfg, spec, token, conc)
			report.Stages = append(report.Stages, st)
			fmt.Fprintf(stdout, "%-22s %4d %8.1f %7d %8.2f %8.2f %8.2f %8.2f %6.2f%%\n",
				st.Scenario, st.Concurrency, st.RPS, st.TotalRequests,
				st.LatencyMs.P50, st.LatencyMs.P95, st.LatencyMs.P99, st.LatencyMs.Max, st.ErrorRatePct)
			fmt.Fprintf(stdout, "  successful RPS=%.2f unsuccessful=%d (%.2f%%) shed=%d missed=%d\n", st.SuccessRPS, st.UnsuccessfulCount, st.UnsuccessfulRatePct, st.Shed503Count, st.MissedStarts)
			if len(st.MCPToolErrorCodes) > 0 {
				fmt.Fprintf(stdout, "  tool codes=%v\n", st.MCPToolErrorCodes)
			}
			if len(st.ErrorReasons) > 0 {
				fmt.Fprintf(stdout, "  errors: %v\n", st.ErrorReasons)
			}
		}
	}
	report.FinishedAt = time.Now().UTC().Format(time.RFC3339)

	if cfg.jsonOut != "" {
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal report: %w", err)
		}
		if err := os.WriteFile(cfg.jsonOut, raw, 0644); err != nil {
			return fmt.Errorf("write --json-out: %w", err)
		}
		fmt.Fprintf(stdout, "\nJSON report written to %s\n", cfg.jsonOut)
	}
	return nil
}
