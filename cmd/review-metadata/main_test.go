package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"example.com/mcp-gateway/internal/catalog"
	"example.com/mcp-gateway/internal/mtls"
	"example.com/mcp-gateway/internal/testkit"
)

func TestReviewReadOnly(t *testing.T) {
	dir := t.TempDir()
	creds := testkit.NewTLS(t, dir, "orders", "gateway")
	tls, err := mtls.New(mtls.Files{Certificate: creds.Cert, PrivateKey: creds.Key, TrustBundle: creds.CA}, creds.DNS)
	testkit.Check(t, err)
	var route atomic.Value
	route.Store("/orders")
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/openapi.json" || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		fmt.Fprintf(w, `{"openapi":"3.1.0","paths":{%q:{"get":{"operationId":"list","x-permission":"order.read","x-gateway-expose":true,"x-retry":{"allowed":false,"maxRetries":0}}}}}`, route.Load())
	}))
	server.TLS = tls.ServerTLS(func(cert *x509.Certificate) bool { return cert.VerifyHostname("gateway.test") == nil })
	server.StartTLS()
	defer server.Close()
	file := filepath.Join(dir, "gateway.yaml")
	cfg := []byte(fmt.Sprintf(`listen: :8000
metrics: :8001
permissions: permissions.yaml
tls: {cert: gateway/tls.crt, key: gateway/tls.key, ca: client/ca.crt, dns: gateway.test, companyDNS: gateway.example.com}
targets:
  orders: {protocols: [rest], serverName: orders.test, address: %s}
internal: {issuer: gateway, signingKey: unused.key, kid: k1}
entra: {tenant: tenant, application: api, scope: gateway.access}
`, server.Listener.Addr()))
	testkit.Write(t, file, cfg)
	var out bytes.Buffer
	args := []string{"--auth-mode=entra", "--config=" + file, "--service=orders"}
	testkit.Check(t, run(t.Context(), args, &out))
	var data []catalog.Review
	testkit.Check(t, json.Unmarshal(out.Bytes(), &data))
	if len(data) != 1 || data[0].Contract.Service != "orders" || len(data[0].Contract.Operations) != 1 || !data[0].Contract.Operations[0].Expose || !strings.HasPrefix(data[0].ApprovedDigest, "sha256:") {
		t.Fatalf("unexpected output %s", out.String())
	}
	if !bytes.Equal(cfg, testkit.Read(t, file)) {
		t.Fatal("review edited settings")
	}
	for _, path := range []string{"/healthz", "/openapi.json", "/orders/{id}/lines/{lineID}"} {
		route.Store(path)
		out.Reset()
		if run(t.Context(), args, &out) == nil || out.Len() != 0 {
			t.Fatalf("candidate returned for invalid route %s", path)
		}
	}
	route.Store("/orders")
	// Two complete, individually valid contracts cannot own the same GET path.
	secondService := fmt.Sprintf("  another: {protocols: [rest], serverName: orders.test, address: %s}\n", server.Listener.Addr())
	testkit.Write(t, file, bytes.Replace(cfg, []byte("targets:\n"), []byte("targets:\n"+secondService), 1))
	out.Reset()
	if run(t.Context(), args[:2], &out) == nil || out.Len() != 0 {
		t.Fatal("conflicting services returned a candidate")
	}
	out.Reset()
	testkit.Check(t, run(t.Context(), args, &out))
	for _, bad := range []string{"--service=other", "--auth-mode=invalid"} {
		out.Reset()
		if run(t.Context(), append(args, bad), &out) == nil || out.Len() != 0 {
			t.Fatal("invalid invocation returned a digest")
		}
	}
}
