package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"example.com/mcp-gateway/pkg/gwauth"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearerRT struct {
	base  http.RoundTripper
	token string
}

func (b bearerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	if b.token != "" {
		req.Header.Set("Authorization", "Bearer "+b.token)
	}
	return b.base.RoundTrip(req)
}

func testPKI(t *testing.T) (serverTLS *tls.Config, readerClient, gatewayClient, intruderClient, noCertClient *http.Client) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	issue := func(serial int64, dns string, server bool) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: dns},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			DNSNames: []string{dns}, KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if server {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}

	srvCert := issue(2, serviceName+".test", true)
	serverTLS = &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{srvCert},
		ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert,
	}
	makeClient := func(serial int64, dns string) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{issue(serial, dns, false)},
			RootCAs: pool, ServerName: serviceName + ".test",
		}}}
	}
	plain := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: serviceName + ".test",
	}}}
	return serverTLS, makeClient(3, "reader.test"), makeClient(4, "gateway.test"), makeClient(5, "intruder.test"), plain
}

func startTestServer(t *testing.T, cfg settings) (string, *gwauth.Guard, *gwauth.MCPRegistry, *http.Client, *http.Client, *http.Client, *http.Client, func(tenant, sub, username string, perms []string) string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := gwauth.New(t.Context(), gwauth.Options{
		ServiceName: serviceName,
		StaticRules: []gwauth.CallerRule{
			{Caller: "reader.test", Action: gwauth.CatalogReadAction},
			{Caller: "gateway.test", Action: gwauth.CatalogReadAction},
			{Caller: "gateway.test", Action: "note.read"},
		},
		JWTPublicKeyData: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
		JWTKeyID:         "k1",
		Issuer:           "gateway",
		Audience:         "mcp-notes-api",
		Logger:           gwauth.NewJSONLogger(serviceName, io.Discard),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = guard.Close(context.Background()) })

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: priv, KeyID: "k1"}}, new(jose.SignerOptions).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, reader, gw, intruder, noCert := testPKI(t)
	handler, reg := buildServer(guard, cfg)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = tlsCfg
	srv.StartTLS()
	t.Cleanup(srv.Close)

	sign := func(tenant, sub, username string, perms []string) string {
		now := time.Now()
		raw, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": "gateway", "aud": "mcp-notes-api", "sub": sub, "tid": tenant,
			"preferred_username": username, "permissions": perms,
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	return srv.URL, guard, reg, reader, gw, intruder, noCert, sign
}

func connectMCP(t *testing.T, base *http.Client, endpoint, token string) *mcp.ClientSession {
	t.Helper()
	hc := &http.Client{Transport: bearerRT{base: base.Transport, token: token}}
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	s, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: hc, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

type publishedTool struct {
	ResourceParam string
	Groups, Modes []string
	Permission    string
	Retry         gwauth.RetryPolicy
}

func parsePublishedRetry(raw any) (gwauth.RetryPolicy, error) {
	m, ok := raw.(map[string]any)
	if !ok || len(m) != 2 {
		return gwauth.RetryPolicy{}, fmt.Errorf("expected retry object with exact keys allowed and maxRetries, got %#v", raw)
	}
	allowed, okA := m["allowed"].(bool)
	maxF, okM := m["maxRetries"].(float64)
	if !okA || !okM || float64(int(maxF)) != maxF {
		return gwauth.RetryPolicy{}, fmt.Errorf("invalid retry types in %#v", raw)
	}
	return gwauth.RetryPolicy{Allowed: allowed, MaxRetries: int(maxF)}, nil
}

func checkPublishedTools(published map[string]publishedTool, expected []gwauth.RegisteredTool) error {
	want := make(map[string]publishedTool, len(expected))
	for _, spec := range expected {
		if _, dup := want[spec.Name]; dup {
			return fmt.Errorf("duplicate registered tool %s", spec.Name)
		}
		want[spec.Name] = publishedTool{Permission: spec.Permission, Retry: spec.Retry, ResourceParam: spec.ResourceParam, Groups: spec.ToolGroups, Modes: spec.AuthModes}
	}
	for name, exp := range want {
		got, ok := published[name]
		if !ok {
			return fmt.Errorf("missing tool %s", name)
		}
		if got.Permission == "" || !reflect.DeepEqual(got, exp) {
			return fmt.Errorf("tool %s got=%+v want %+v", name, got, exp)
		}
	}
	for name := range published {
		if _, ok := want[name]; !ok {
			return fmt.Errorf("unexpected extra tool %s", name)
		}
	}
	return nil
}

func checkPublishedResources(published map[string]string, expected []gwauth.RegisteredResource) error {
	want := make(map[string]string, len(expected))
	for _, spec := range expected {
		if _, dup := want[spec.URI]; dup {
			return fmt.Errorf("duplicate registered resource %s", spec.URI)
		}
		want[spec.URI] = spec.Permission
	}
	for uri, perm := range want {
		got, ok := published[uri]
		if !ok {
			return fmt.Errorf("missing resource %s", uri)
		}
		if got == "" || got != perm {
			return fmt.Errorf("resource %s permission=%q want %q", uri, got, perm)
		}
	}
	for uri := range published {
		if _, ok := want[uri]; !ok {
			return fmt.Errorf("unexpected extra resource %s", uri)
		}
	}
	return nil
}

func TestPermissionMetadata(t *testing.T) {
	url, guard, reg, reader, gw, intruder, noCert, sign := startTestServer(t, settings{})
	expected := reg.Tools()
	sess := connectMCP(t, reader, url+"/mcp", "")
	published := map[string]publishedTool{}
	for tool, err := range sess.Tools(t.Context(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := published[tool.Name]; dup {
			t.Fatalf("duplicate tool %s across tools/list pages", tool.Name)
		}
		perm, _ := tool.Meta[guard.PermissionMetaKey()].(string)
		rp, err := parsePublishedRetry(tool.Meta[guard.RetryMetaKey()])
		if err != nil {
			t.Fatalf("tool %s: %v", tool.Name, err)
		}
		var meta struct {
			ResourceParam string   `json:"com.example/resourceParam"`
			Groups        []string `json:"com.example/toolGroups"`
			Modes         []string `json:"com.example/authModes"`
		}
		raw, err := json.Marshal(tool.Meta)
		if err != nil || json.Unmarshal(raw, &meta) != nil || meta.Groups == nil || len(meta.Modes) == 0 {
			t.Fatalf("invalid publication metadata for %s", tool.Name)
		}
		published[tool.Name] = publishedTool{Permission: perm, Retry: rp, ResourceParam: meta.ResourceParam, Groups: meta.Groups, Modes: meta.Modes}
	}
	if err := checkPublishedTools(published, expected); err != nil {
		t.Fatal(err)
	}

	// Bidirectional resources/list check against reg.Resources().
	publishedRes := map[string]string{}
	if sess.InitializeResult().Capabilities.Resources != nil || len(reg.Resources()) > 0 {
		for res, err := range sess.Resources(t.Context(), nil) {
			if err != nil {
				t.Fatal(err)
			}
			if _, dup := publishedRes[res.URI]; dup {
				t.Fatalf("duplicate resource %s across resources/list pages", res.URI)
			}
			perm, _ := res.Meta[guard.PermissionMetaKey()].(string)
			publishedRes[res.URI] = perm
		}
	}
	if err := checkPublishedResources(publishedRes, reg.Resources()); err != nil {
		t.Fatal(err)
	}
	if checkPublishedResources(map[string]string{"ui://extra": "note.read"}, reg.Resources()) == nil {
		t.Fatal("extra published resource was not caught")
	}

	// Negative cases required by independent metadata testing.
	delete(published, "get_note")
	if checkPublishedTools(published, expected) == nil {
		t.Fatal("missing tool in published catalog was not caught")
	}
	published["get_note"] = publishedTool{Permission: "", Retry: gwauth.NoRetry()}
	if checkPublishedTools(published, expected) == nil {
		t.Fatal("blank permission was not caught")
	}
	published["get_note"] = publishedTool{Permission: "note.write", Retry: gwauth.NoRetry()}
	if checkPublishedTools(published, expected) == nil {
		t.Fatal("mismatched permission was not caught")
	}
	published["get_note"] = publishedTool{Permission: "note.read", Retry: gwauth.IdempotentGETRetry(1)}
	if checkPublishedTools(published, expected) == nil {
		t.Fatal("mismatched retry metadata was not caught")
	}
	if _, err := parsePublishedRetry(map[string]any{"Allowed": false, "MaxRetries": float64(0)}); err == nil {
		t.Fatal("case-mismatched retry metadata keys were accepted")
	}

	// Missing client certificate and unauthorized mTLS SAN MUST be rejected.
	if resp, err := noCert.Post(url+"/mcp", "application/json", strings.NewReader(`{}`)); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("request without client certificate succeeded with HTTP %d", resp.StatusCode)
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "intruder", Version: "1"}, nil)
	if badSess, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: url + "/mcp", HTTPClient: intruder, DisableStandaloneSSE: true}, nil); err == nil {
		_ = badSess.Close()
		t.Fatal("unauthorized mTLS client SAN connected to MCP endpoint")
	}

	// catalog.read-only peer cannot execute business tools even with a valid user JWT.
	readerCall := connectMCP(t, reader, url+"/mcp", sign("local", "u-17", "alex", []string{"note.read"}))
	if _, err := readerCall.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_notes", Arguments: map[string]any{}}); err == nil {
		t.Fatal("catalog.read-only peer executed list_notes")
	}
	resp, err := gw.Get(url + "/notes")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on non-MCP path, got %d", resp.StatusCode)
	}
}

func TestAuthorizationAndOwnership(t *testing.T) {
	url, _, _, _, gw, _, _, sign := startTestServer(t, settings{})
	tok := sign("local", "u-17", "alex", []string{"note.read", "project.read"})
	sess := connectMCP(t, gw, url+"/mcp", tok)

	res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_notes", Arguments: map[string]any{}})
	if err != nil || res.IsError || len(res.Content) != 1 {
		t.Fatalf("list_notes failed: res=%+v err=%v", res, err)
	}
	var notes []note
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &notes); err != nil {
		t.Fatal(err)
	}
	if len(notes) != 1 || notes[0].NoteID != "N-101" || notes[0].OwnerUsername != "alex" {
		t.Fatalf("unexpected notes: %+v", notes)
	}

	res, err = sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_note", Arguments: map[string]any{"noteID": "N-101"}})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, `"noteID":"N-101"`) {
		t.Fatalf("get_note failed: res=%+v err=%v", res, err)
	}
	res, err = sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_note", Arguments: map[string]any{"noteID": "N-202"}})
	if err != nil || !res.IsError || strings.Contains(res.Content[0].(*mcp.TextContent).Text, "Runbook") {
		t.Fatalf("foreign note leaked: res=%+v err=%v", res, err)
	}

	badSess := connectMCP(t, gw, url+"/mcp", sign("local", "u-17", "alex", []string{"project.read"}))
	if _, err := badSess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_note", Arguments: map[string]any{"noteID": "N-101"}}); err == nil {
		t.Fatal("token without note.read was accepted")
	}
}

func TestPTDelay(t *testing.T) {
	const delay = 25 * time.Millisecond
	url, _, _, _, gw, _, _, sign := startTestServer(t, settings{ptDelay: delay})
	sess := connectMCP(t, gw, url+"/mcp", sign("local", "u-17", "alex", []string{"note.read"}))
	start := time.Now()
	res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_note", Arguments: map[string]any{"noteID": "N-101"}})
	if err != nil || res.IsError || time.Since(start) < delay {
		t.Fatalf("expected delayed note, got %+v, %v", res, err)
	}
}

func TestLoadSettingsValidation(t *testing.T) {
	const validYAML = `listen: "127.0.0.1:8443"
healthListen: "127.0.0.1:8081"
permissions: permissions.yaml
issuer: https://gateway.example.com/internal
audience: mcp-notes-api
tls:
  cert: tls.crt
  key: tls.key
  ca: ca.crt
  dns: mcp-notes.business.svc.cluster.local
  companyDNS: mcp-notes.internal.company.com
verify:
  publicKey: internal.pem
  kid: internal-1
`
	dir := t.TempDir()
	file := filepath.Join(dir, "mcp-notes.yaml")
	if err := os.WriteFile(file, []byte(validYAML), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadSettings([]string{"--config=" + file})
	if err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}
	if dns := expectedServerDNS(cfg); len(dns) != 2 {
		t.Fatalf("expected 2 server DNS SANs, got %v", dns)
	}
	if _, err := loadSettings([]string{"--config=" + file, "extra"}); err == nil {
		t.Fatal("trailing positional argument accepted")
	}
	if cfg.MetricsListen != "" {
		t.Fatal("metrics enabled by default")
	}
	if err := os.WriteFile(file, []byte(validYAML+"metricsListen: ':9090'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if enabled, err := loadSettings([]string{"--config=" + file}); err != nil || enabled.MetricsListen != ":9090" {
		t.Fatal("metricsListen rejected", err)
	}
	for _, bad := range []string{
		validYAML + "metricsListen: invalid\n",
		validYAML + "metricsListen: ':0'\n",
		validYAML + "metricsListen: ':65536'\n",
		validYAML + "metricsListen: ':8081'\n",
		validYAML + "metricsListen: '" + cfg.Listen + "'\n",
		validYAML + "metrics: \":9090\"\n",
		validYAML + "---\nlisten: \"127.0.0.1:8444\"\n",
		strings.Replace(validYAML, `listen: "127.0.0.1:8443"`, `listen: ""`, 1),
		strings.Replace(validYAML, `healthListen: "127.0.0.1:8081"`, `healthListen: "127.0.0.1:8443"`, 1),
		strings.Replace(validYAML, "permissions: permissions.yaml", "permissions: \"\"", 1),
		strings.Replace(validYAML, "publicKey: internal.pem", "publicKey: \"\"", 1),
	} {
		if err := os.WriteFile(file, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadSettings([]string{"--config=" + file}); err == nil {
			t.Fatalf("invalid settings accepted:\n%s", bad)
		}
	}
}
