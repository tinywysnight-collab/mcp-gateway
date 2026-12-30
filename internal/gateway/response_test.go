package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"example.com/mcp-gateway/internal/telemetry"
	"example.com/mcp-gateway/internal/testkit"
	"go.opentelemetry.io/otel/trace"
)

func TestForwardPassthroughAndHeaderSanitization(t *testing.T) {
	m, err := telemetry.New(t.Context(), "gateway", io.Discard)
	testkit.Check(t, err)
	defer m.Shutdown(t.Context())
	ctx, finish := m.Begin(t.Context(), nil)
	defer finish(telemetry.Access{Protocol: "REST", Decision: "allow", Outcome: "success"})
	id := trace.SpanContextFromContext(ctx).TraceID().String()

	envelope := `{"data":[],"meta":{"traceId":"` + id + `","nextCursor":"second"}}`
	plainJSON := `{"hello":"world"}`
	report404 := `{"type":"urn:mcp-gateway:problem:report-not-found","title":"Not Found","status":404,"code":"REPORT_NOT_FOUND","detail":"Report R99 does not exist.","traceId":"` + id + `"}`
	conflict409 := `{"type":"urn:mcp-gateway:problem:inventory-conflict","title":"Conflict","status":409,"code":"INVENTORY_CONFLICT","detail":"Stock reserved by another request.","traceId":"` + id + `"}`
	validation422 := `{"type":"urn:mcp-gateway:problem:validation-failed","title":"Unprocessable Entity","status":422,"code":"VALIDATION_FAILED","detail":"Fix quantity.","errors":[{"field":"quantity","code":"MIN_VALUE","message":"At least 1."}],"traceId":"` + id + `"}`

	for _, tc := range []struct {
		name        string
		status      int
		contentType string
		body        string
		location    string
		wantStatus  int
		wantBody    string
	}{
		{"envelope 200", 200, "application/json", envelope, "", 200, envelope},
		{"non-envelope JSON 200", 200, "application/json", plainJSON, "", 200, plainJSON},
		{"plain text 200", 200, "text/plain; charset=utf-8", "raw-payload", "", 200, "raw-payload"},
		{"created with relative location", 201, "application/json", envelope, "/orders/42", 201, envelope},
		{"204 no content drops body", 204, "application/json", "ignored", "", 204, ""},
		{"304 not modified drops body", 304, "application/json", "ignored", "", 304, ""},
		{"201 absolute internal location rejected", 201, "application/json", envelope, "https://internal.local/orders/42", 502, ""},
		{"201 protocol-relative location rejected", 201, "application/json", envelope, "//evil.example/x", 502, ""},
		{"302 redirect rejected", 302, "text/plain", "redirect", "/next", 502, ""},
		{"404 domain code and detail preserved", 404, "application/problem+json", report404, "", 404, report404},
		{"409 conflict not rewritten to ORDER_CONFLICT", 409, "application/problem+json", conflict409, "", 409, conflict409},
		{"422 validation errors preserved", 422, "application/problem+json", validation422, "", 422, validation422},
		{"503 upstream body preserved", 503, "application/problem+json", `{"code":"DOWNSTREAM_BUSY","detail":"Try later."}`, "", 503, `{"code":"DOWNSTREAM_BUSY","detail":"Try later."}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			res := &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body))}
			if tc.contentType != "" {
				res.Header.Set("Content-Type", tc.contentType)
			}
			if tc.location != "" {
				res.Header.Set("Location", tc.location)
			}
			// Safe headers that must survive passthrough.
			res.Header.Set("ETag", `"v1"`)
			res.Header.Set("Retry-After", "12")
			res.Header.Set("X-Total-Count", "42")
			// Hop-by-hop and security-sensitive headers that must be stripped.
			res.Header.Set("Connection", "X-Hop-Secret")
			res.Header.Set("X-Hop-Secret", "drop-me")
			res.Header.Set("Keep-Alive", "timeout=5")
			res.Header.Set("Set-Cookie", "sid=secret")
			res.Header.Set("WWW-Authenticate", "Basic realm=internal")
			res.Header.Set("Server", "internal-srv/1.0")
			res.Header.Set("X-Powered-By", "internal")
			res.Header.Set("Access-Control-Allow-Origin", "*")
			res.Header.Set("Strict-Transport-Security", "max-age=60")
			res.Header.Set("X-Trace-Id", "00000000000000000000000000000000")

			forward(ctx, w, res)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", w.Code, tc.wantStatus, w.Body.String())
			}
			if w.Header().Get("X-Trace-Id") != id {
				t.Fatalf("X-Trace-Id = %q, want %q", w.Header().Get("X-Trace-Id"), id)
			}
			for _, forbidden := range []string{"Connection", "X-Hop-Secret", "Keep-Alive", "Set-Cookie", "WWW-Authenticate", "Server", "X-Powered-By", "Access-Control-Allow-Origin", "Strict-Transport-Security"} {
				if v := w.Header().Get(forbidden); v != "" {
					t.Fatalf("sensitive/hop-by-hop header %s leaked: %q", forbidden, v)
				}
			}
			if tc.wantStatus == 502 {
				var p struct {
					Code, TraceID string
					Status        int
				}
				testkit.Check(t, json.Unmarshal(w.Body.Bytes(), &p))
				if p.Code != "BAD_GATEWAY" || p.Status != 502 || p.TraceID != id {
					t.Fatalf("unexpected gateway 502 problem: %+v", p)
				}
				return
			}
			if w.Body.String() != tc.wantBody {
				t.Fatalf("body = %q, want %q", w.Body.String(), tc.wantBody)
			}
			if w.Header().Get("ETag") != `"v1"` || w.Header().Get("Retry-After") != "12" || w.Header().Get("X-Total-Count") != "42" {
				t.Fatalf("safe headers not preserved: %v", w.Header())
			}
			if tc.wantStatus == 201 && w.Header().Get("Location") != tc.location {
				t.Fatalf("Location = %q, want %q", w.Header().Get("Location"), tc.location)
			}
			if tc.wantStatus == 409 && strings.Contains(w.Body.String(), "ORDER_CONFLICT") {
				t.Fatal("409 response was rewritten to ORDER_CONFLICT")
			}
		})
	}
}
