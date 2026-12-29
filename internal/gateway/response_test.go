package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"example.com/mcp-gateway/sdk/telemetry"
	"example.com/mcp-gateway/sdk/testkit"
	"go.opentelemetry.io/otel/trace"
)

func TestForwardEnvelope(t *testing.T) {
	m, err := telemetry.New(t.Context(), "gateway", io.Discard)
	testkit.Check(t, err)
	defer m.Shutdown(t.Context())
	ctx, finish := m.Begin(t.Context(), nil)
	defer finish(telemetry.Access{Protocol: "REST", Decision: "allow", Outcome: "success"})
	id := trace.SpanContextFromContext(ctx).TraceID().String()
	valid := `{"data":[],"meta":{"traceId":"` + id + `","nextCursor":"second"}}`
	for _, tc := range []struct {
		status         int
		body, location string
		want           int
	}{
		{200, valid, "", 200}, {201, valid, "/orders/42", 201}, {204, "unsafe", "", 204},
		{201, valid, "https://internal.local/orders/42", 502}, {200, `{"data":"unsafe"}`, "", 502},
		{403, "unsafe", "", 403}, {404, `{"code":"ORDER_NOT_FOUND","detail":"unsafe"}`, "", 404}, {503, "unsafe", "", 503},
	} {
		w := httptest.NewRecorder()
		res := &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body))}
		res.Header.Set("Location", tc.location)
		res.Header.Set("Content-Type", "application/json")
		if tc.status >= 400 {
			res.Header.Set("Content-Type", "application/problem+json")
		}
		forward(ctx, w, res)
		if w.Code != tc.want || w.Header().Get("X-Trace-Id") != id || strings.Contains(w.Body.String(), "unsafe") {
			t.Fatal("unsafe response", tc.status)
		}
		if tc.want == 204 && w.Body.Len() != 0 {
			t.Fatal("204 body")
		}
		if tc.want == 201 && w.Header().Get("Location") != tc.location {
			t.Fatal("missing location")
		}
		if (tc.want == 200 || tc.want == 201) && w.Body.String() != valid {
			t.Fatal("changed envelope")
		}
		if tc.want >= 400 {
			var problem struct{ Code, TraceID string }
			testkit.Check(t, json.Unmarshal(w.Body.Bytes(), &problem))
			if problem.TraceID != id || problem.Code == "" || tc.status == 404 && problem.Code != "ORDER_NOT_FOUND" {
				t.Fatal(problem)
			}
		}
	}
}
