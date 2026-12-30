package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace"
	coltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestEndToEndAudit(t *testing.T) {
	var mu sync.Mutex

	spans := 0
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		payload, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		switch r.URL.Path {
		case "/v1/traces":
			var req coltrace.ExportTraceServiceRequest
			if err := proto.Unmarshal(payload, &req); err != nil {
				t.Error(err)
			}
			for _, resource := range req.ResourceSpans {
				for _, scope := range resource.ScopeSpans {
					spans += len(scope.Spans)
				}
			}
		case "/v1/metrics":
			t.Error("unexpected OTLP metric push")
		default:
			t.Errorf("unexpected export path %s", r.URL.Path)
		}
		for _, s := range []string{"private-user-9", "secret-order-42", "test-token-xyz", "PRIVATE KEY"} {
			if bytes.Contains(payload, []byte(s)) {
				t.Errorf("sensitive field exported outside access log")
			}
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(200)
	}))
	defer receiver.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", receiver.URL)
	t.Setenv("OTEL_TRACES_SAMPLER", "always_on")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var out bytes.Buffer
	gw, err := New(ctx, "gateway", &out)
	if err != nil {
		t.Fatal(err)
	}
	order, err := New(ctx, "order", &out)
	if err != nil {
		t.Fatal(err)
	}
	gw.Events().Info("policy loaded", "event", "policy_loaded", "component", "policy", "policy_version", "v9")
	root, finish := gw.Begin(ctx, nil)
	header := make(http.Header)
	Inject(root, header)
	header.Set("Authorization", "Bearer test-token-xyz")
	header.Set("X-Debug", "-----BEGIN PRIVATE KEY-----")
	child, end := order.Begin(ctx, header)
	if trace.SpanContextFromContext(root).TraceID() != trace.SpanContextFromContext(child).TraceID() {
		t.Fatal("trace lost across services")
	}
	a := Access{TenantID: "tenant-A", UserID: "private-user-9", Username: "demo-user", ClientID: "web-app",
		Caller: "gateway", Target: "order", Protocol: "REST", Operation: "GET /orders/{orderID}", Permission: "order.read",
		ResourceType: "order", ResourceID: "secret-order-42", PolicyVersion: "v9", Decision: "allow", Outcome: "success", HTTPStatus: 200}
	a.RetryCount = 2
	end(a)
	a.RetryCount = 0
	a.Caller = "web-app"
	a.Protocol = "MCP"
	a.Operation = "get_order"
	finish(a)
	_, deny := gw.Begin(ctx, nil)
	a.Decision = "deny"
	a.Reason = "permission_missing"
	a.Outcome = "denied"
	a.MCPError = -32001
	deny(a)
	if err := gw.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := order.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if spans != 3 {
		t.Fatalf("unexpected OTLP span count %d", spans)
	}
	if strings.Contains(out.String(), "test-token-xyz") || strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatal("headers leaked into logs")
	}
	var logs []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var item map[string]any
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"time", "level", "service", "log_type", "event", "msg"} {
			if s, ok := item[key].(string); !ok || s == "" {
				t.Fatalf("missing common field %s", key)
			}
		}
		if !strings.HasSuffix(item["time"].(string), "Z") {
			t.Fatal("expected UTC timestamp")
		}
		logs = append(logs, item)
	}
	if len(logs) != 4 || logs[0]["log_type"] != "event" {
		t.Fatal("unexpected events")
	}
	first, entry, rejected := logs[1], logs[2], logs[3]
	if first["retry_count"] != float64(2) || entry["retry_count"] != float64(0) || first["trace_id"] != entry["trace_id"] || first["span_id"] == entry["span_id"] || first["caller"] != "gateway" {
		t.Fatal("missing caller or trace correlation")
	}
	if entry["event"] != "request_completed" || entry["log_type"] != "access" || entry["user_id"] != "private-user-9" || entry["resource_id"] != "secret-order-42" || entry["operation"] != "get_order" || entry["decision"] != "allow" {
		t.Fatal("incomplete audit record")
	}
	if rejected["decision"] != "deny" || rejected["trace_id"] == entry["trace_id"] || rejected["outcome"] != "denied" || rejected["http_status"] != float64(200) || rejected["mcp_error"] != float64(-32001) {
		t.Fatal("did not log RPC denial")
	}
}

func TestMCPResourceTelemetryAndRedaction(t *testing.T) {
	var out bytes.Buffer
	mon, err := New(t.Context(), "gateway", &out)
	if err != nil {
		t.Fatal(err)
	}
	defer mon.Shutdown(context.Background())

	srv := mcp.NewServer(&mcp.Implementation{Name: "gateway", Version: "1"}, nil)
	srv.AddResource(&mcp.Resource{URI: "ui://a2ui/shell.html", Name: "Shell", MIMEType: "text/html"}, func(ctx context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		a := Current(ctx)
		a.Operation = "resources/read"
		a.Decision = "allow"
		a.Target = "a2ui.internal:8443"
		a.TargetService = "a2ui"
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "ui://a2ui/shell.html", MIMEType: "text/html", Text: "<html>secret-html-body</html>"}}}, nil
	})
	handler := mon.HTTP(false, func(w http.ResponseWriter, r *http.Request, a *Access) {
		a.Caller = "anonymous"
		a.ToolGroup = "a2ui"
		a.Decision = "allow"
		MCPHandler(srv).ServeHTTP(w, r)
	})
	ts := httptest.NewServer(handler)
	defer ts.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "client", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp/a2ui", HTTPClient: ts.Client(), DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	if _, err := session.ListResources(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := session.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://a2ui/shell.html"}); err != nil {
		t.Fatal(err)
	}
	if _, err := session.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://a2ui/private-secret-uri"}); err == nil {
		t.Fatal("expected unknown resource URI error")
	}

	raw := out.String()
	if strings.Contains(raw, "private-secret-uri") || strings.Contains(raw, "secret-html-body") {
		t.Fatalf("sensitive URI or HTML leaked into telemetry logs: %s", raw)
	}
	var sawList, sawRead, sawUnknown bool
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		if entry["log_type"] != "access" {
			continue
		}
		switch entry["operation"] {
		case "resources/list":
			sawList = entry["decision"] == "allow" && entry["outcome"] == "success" && entry["caller"] == "anonymous"
		case "resources/read":
			sawRead = entry["decision"] == "allow" && entry["outcome"] == "success" && entry["target"] == "a2ui.internal:8443" && entry["caller"] == "anonymous"
		case "unmatched":
			if entry["reason"] == "unknown_resource" && entry["decision"] == "deny" && entry["outcome"] == "denied" {
				sawUnknown = true
			}
		}
	}
	if !sawList || !sawRead || !sawUnknown {
		t.Fatalf("missing resource telemetry records (list=%v read=%v unknown=%v):\n%s", sawList, sawRead, sawUnknown, raw)
	}
}

func TestClientIPAndResilienceMetrics(t *testing.T) {
	var out bytes.Buffer
	mon, err := New(t.Context(), "gateway", &out)
	if err != nil {
		t.Fatal(err)
	}
	defer mon.Shutdown(context.Background())

	mon.SetCircuitState("rest-reports", 2)
	mon.IncCircuitRejection("rest-reports", "REST")
	mon.IncRequestShed("global", "none")
	mon.IncRequestShed("target", "rest-reports")
	mon.IncRetrySuppressed("rest-reports")
	mon.SetCatalogQuarantined("mcp-notes", 1)
	mon.SetMCPUpstreamStateful("mcp-projects", true)
	mon.SetEntraKeysAge(120)

	// 1) trustedProxyHops = 0 ignores spoofed X-Forwarded-For and uses peer address.
	h := mon.HTTP(false, func(w http.ResponseWriter, r *http.Request, a *Access) {
		a.Operation = "GET /reports"
		a.Decision = "allow"
		w.WriteHeader(http.StatusOK)
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/reports", nil)
	req.RemoteAddr = "192.0.2.55:44321"
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	h.ServeHTTP(rec, req)

	// 2) trustedProxyHops = 1 picks rightmost entry.
	mon.SetTrustedProxyHops(1)
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/reports", nil)
	req2.RemoteAddr = "10.1.0.9:51234"
	req2.Header.Set("X-Forwarded-For", "198.51.100.7, 203.0.113.9")
	h.ServeHTTP(rec2, req2)

	// 3) Malformed header falls back to peer address.
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "/reports", nil)
	req3.RemoteAddr = "10.1.0.10:51235"
	req3.Header.Set("X-Forwarded-For", "not-an-ip")
	h.ServeHTTP(rec3, req3)

	var ips []string
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		if entry["log_type"] == "access" {
			ips = append(ips, entry["client_ip"].(string))
		}
	}
	wantIPs := []string{"192.0.2.55", "203.0.113.9", "10.1.0.10"}
	if len(ips) != len(wantIPs) {
		t.Fatalf("got client_ips %v, want %v", ips, wantIPs)
	}
	for i := range wantIPs {
		if ips[i] != wantIPs[i] {
			t.Fatalf("client_ip[%d]=%q, want %q", i, ips[i], wantIPs[i])
		}
	}

	// Verify resilience metrics are exposed with only bounded labels and no client IPs.
	mfs, err := mon.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, mf := range mfs {
		seen[mf.GetName()] = true
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetValue() == "203.0.113.9" || lp.GetValue() == "192.0.2.55" {
					t.Fatalf("client IP leaked into metric label %s=%s", lp.GetName(), lp.GetValue())
				}
			}
		}
	}
	for _, name := range []string{
		"gateway_upstream_circuit_state",
		"gateway_upstream_circuit_rejections_total",
		"gateway_requests_shed_total",
		"gateway_retries_suppressed_total",
		"gateway_catalog_quarantined_operations",
		"gateway_mcp_upstream_stateful",
		"gateway_entra_keys_age_seconds",
	} {
		if !seen[name] {
			t.Fatalf("missing expected Prometheus metric %q", name)
		}
	}
}
