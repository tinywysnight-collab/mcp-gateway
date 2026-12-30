package restresponse

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/trace"
)

const id = "4bf92f3577b34da6a3ce929d0e0e4736"

func TestResponseContract(t *testing.T) {
	tid, _ := trace.TraceIDFromHex(id)
	ctx := trace.ContextWithSpanContext(t.Context(), trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid, SpanID: trace.SpanID{1}}))
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	w := httptest.NewRecorder()
	check(OK(ctx, w, map[string]string{"orderId": "42"}))
	if w.Code != 200 || w.Header().Get("X-Trace-Id") != id || w.Body.String() != `{"data":{"orderId":"42"},"meta":{"traceId":"`+id+`"}}` {
		t.Fatal(w.Body.String())
	}
	w = httptest.NewRecorder()
	check(Page[string](ctx, w, nil, ""))
	if !strings.Contains(w.Body.String(), `"data":[]`) || strings.Contains(w.Body.String(), "nextCursor") {
		t.Fatal(w.Body.String())
	}
	w = httptest.NewRecorder()
	check(Page(ctx, w, []int{42}, "abc"))
	if !strings.Contains(w.Body.String(), `"nextCursor":"abc"`) {
		t.Fatal(w.Body.String())
	}
	w = httptest.NewRecorder()
	check(Created(ctx, w, "/orders/42", map[string]string{"orderId": "42"}))
	if w.Code != 201 || w.Header().Get("Location") != "/orders/42" {
		t.Fatal("missing Location")
	}
	w = httptest.NewRecorder()
	check(NoContent(ctx, w))
	if w.Code != 204 || w.Body.Len() != 0 || w.Header().Get("X-Trace-Id") != id {
		t.Fatal("204 must not have a body")
	}
	for _, code := range []int{401, 403, 422, 500} {
		w = httptest.NewRecorder()
		check(Fail(ctx, w, code, "REQUEST_FAILED", "The request failed."))
		var e Problem
		check(json.Unmarshal(w.Body.Bytes(), &e))
		if e.Status != w.Code || e.Status != code || e.TraceID != id || w.Header().Get("X-Trace-Id") != id || e.Type != "urn:mcp-gateway:problem:request-failed" || w.Header().Get("Content-Type") != "application/problem+json" {
			t.Fatal("problem mismatch")
		}
		if code == 401 && w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatal("no challenge")
		}
	}
	w = httptest.NewRecorder()
	check(Fail(ctx, w, 422, "VALIDATION_FAILED", "Check the fields.", Field{"quantity", "MIN_VALUE", "Must be positive."}))
	if !strings.Contains(w.Body.String(), `"errors":[{"field":"quantity"`) {
		t.Fatal("missing field errors")
	}
}
