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

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestToolAuditAndCoverage(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	var logs bytes.Buffer
	m, err := New(t.Context(), "gateway", &logs)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown(context.Background())
	service, err := New(t.Context(), "order", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Shutdown(context.Background())
	service.InitToolTarget("order")
	if service.toolCalls != nil {
		t.Fatal("service registered gateway counter")
	}
	recorder := tracetest.NewSpanRecorder()
	m.traces.RegisterSpanProcessor(recorder)
	m.InitToolTarget("order")
	var wg sync.WaitGroup
	for _, result := range []ToolResult{ToolSuccess, ToolError, ToolOverloaded, ToolCircuitOpen, ToolTimeout, ToolUpstreamFailure, ToolGatewayError, ToolInvalidParams, ToolCanceled} {
		wg.Go(func() {
			_, finish := m.Begin(t.Context(), nil)
			a := Access{TargetService: "order", Protocol: "MCP", Operation: "example", Decision: "allow", HTTPStatus: 200}
			a.SetToolResult(result)
			finish(a)
		})
	}
	wg.Wait()
	traces := map[string]codes.Code{}
	for _, s := range recorder.Ended() {
		traces[s.SpanContext().TraceID().String()] = s.Status().Code
	}
	if len(traces) != 9 {
		t.Fatal("lost traces")
	}
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var a map[string]any
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			t.Fatal(err)
		}
		status, ok := traces[a["trace_id"].(string)]
		if !ok || (status == codes.Error) != (a["outcome"] == "error") || a["retry_count"] != float64(0) {
			t.Fatal(line)
		}
		delete(traces, a["trace_id"].(string))
	}
	if len(traces) != 0 {
		t.Fatal("missing audit")
	}
	for _, op := range []string{"ping", "initialize", "tools/list", "resources/read", "unmatched", "GET /orders", "server/discover"} {
		_, finish := m.Begin(t.Context(), nil)
		finish(Access{Protocol: "MCP", TargetService: "order", Decision: "allow", Operation: op})
	}
	m.InitToolTarget("order")
	all, err := m.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range all {
		if mf.GetName() == "gateway_mcp_tool_calls_total" {
			if len(mf.Metric) != 9 {
				t.Fatal("unexpected series")
			}
			for _, v := range mf.Metric {
				if len(v.Label) != 2 || v.Counter.GetValue() != 1 {
					t.Fatal(v)
				}
			}
		}
	}
	for _, status := range []int{0, 200, 202} {
		logs.Reset()
		h := m.HTTP(false, func(w http.ResponseWriter, r *http.Request, a *Access) {
			a.Decision = "allow"
			a.TargetService = "order"
			a.Operation = "example"
			if status != 0 {
				w.WriteHeader(status)
			}
			a.SetToolResult(ToolCanceled)
		})
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/mcp/orders", nil))
		var event map[string]any
		if err := json.Unmarshal(logs.Bytes(), &event); err != nil || event["http_status"] != float64(status) || event["mcp_error"] != float64(0) {
			t.Fatal(logs.String())
		}
	}
}
