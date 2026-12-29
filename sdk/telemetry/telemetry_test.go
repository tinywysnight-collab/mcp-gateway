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
