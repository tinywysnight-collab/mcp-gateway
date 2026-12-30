package mtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/telemetry"
)

func TestPrivatePrometheusScrape(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	ctx := t.Context()
	m, err := telemetry.New(ctx, "gateway", io.Discard)
	check(t, err)
	defer m.Shutdown(context.Background())
	order, err := telemetry.New(ctx, "order", io.Discard)
	check(t, err)
	defer order.Shutdown(context.Background())
	_, end := m.Begin(ctx, nil)
	end(telemetry.Access{UserID: "private-user", TenantID: "private-tenant", ResourceID: "private-order", ToolGroup: "private-group", Target: "host.invalid:8443", TargetService: "order", Operation: "GET /orders/{orderID}", Protocol: "REST", Decision: "allow", Outcome: "error", RetryCount: 3})
	_, end = m.Begin(ctx, nil)
	end(telemetry.Access{Protocol: "MCP", Decision: "deny", Outcome: "denied", HTTPStatus: 401})
	_, end = order.Begin(ctx, nil)
	end(telemetry.Access{Protocol: "REST", Operation: "order_only", Decision: "allow", Outcome: "success"})
	file := filepath.Join(t.TempDir(), "permissions.yaml")
	write(t, file, []byte("version: v1\nservices:\n  gateway:\n    - {caller: monitor, action: metrics.read}\n    - {caller: catalog, action: catalog.read}\n"))
	p, err := policy.New(file, "gateway")
	check(t, err)
	ca := makeCA(t, 1)
	_, server := setup(t, ca.issue(t, "gateway", 2, true), "gateway")
	_, monitor := setup(t, ca.issue(t, "monitor", 3, true), "monitor")
	_, catalog := setup(t, ca.issue(t, "catalog", 4, true), "catalog")
	svc := httptest.NewUnstartedServer(m.Metrics(p))
	svc.TLS = server.ServerTLS(p.Admit)
	svc.Config.ErrorLog = log.New(io.Discard, "", 0)
	svc.StartTLS()
	defer svc.Close()
	u, err := url.Parse(svc.URL)
	check(t, err)
	c := &http.Client{Transport: monitor.Transport(u.Host), Timeout: 3 * time.Second}
	denied := &http.Client{Transport: catalog.Transport(u.Host), Timeout: 3 * time.Second}
	defer c.CloseIdleConnections()
	defer denied.CloseIdleConnections()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.raw)
	anonymous := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}, Timeout: 3 * time.Second}
	if r, err := anonymous.Get(svc.URL + "/metrics"); err == nil {
		r.Body.Close()
		t.Fatal("anonymous scrape")
	}
	var conn net.Conn
	scrape := func(client *http.Client, path string, want int) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", svc.URL+path, nil)
		check(t, err)
		var actual net.Conn
		req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { actual = info.Conn }}))
		res, err := client.Do(req)
		check(t, err)
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		check(t, err)
		if res.StatusCode != want {
			t.Fatalf("status %d want %d", res.StatusCode, want)
		}
		if client == c {
			if actual == nil || conn != nil && conn != actual {
				t.Fatal("expected same TLS connection")
			}
			conn = actual
		}
		if want != 200 && strings.Contains(string(b), "gateway_") {
			t.Fatal("metrics leaked")
		}
		return string(b)
	}
	scrape(denied, "/metrics", 403)
	scrape(c, "/orders", 404)
	for range 2 {
		data := scrape(c, "/metrics", 200)
		for _, s := range []string{
			`gateway_requests_total{decision="allow",operation="GET /orders/{orderID}",outcome="error",protocol="REST",target="order"} 1`,
			`gateway_requests_total{decision="deny",operation="unmatched",outcome="denied",protocol="MCP",target="none"} 1`,
			`gateway_request_duration_seconds_count{decision="allow",operation="GET /orders/{orderID}",outcome="error",protocol="REST",target="order"} 1`,
			`gateway_retries_total{operation="GET /orders/{orderID}",protocol="REST",target="order"} 3`,
			"go_goroutines",
		} {
			if !strings.Contains(data, s) {
				t.Errorf("missing %s", s)
			}
		}
		for _, s := range []string{"private-", "trace_id", "host.invalid", "order_only"} {
			if strings.Contains(data, s) {
				t.Fatal("unexpected label", s)
			}
		}
	}
	write(t, file, []byte("version: v2\nservices: {gateway: []}\n"))
	_, err = p.Reload()
	check(t, err)
	scrape(c, "/metrics", 403)
}
