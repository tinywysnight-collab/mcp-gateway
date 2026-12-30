package gwauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func testPKI(t *testing.T, svc string) (*tls.Config, *http.Client, *http.Client) {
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

	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{issue(2, svc+".test", true)},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	client := func(serial int64, dns string) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{issue(serial, dns, false)},
			RootCAs:      pool,
			ServerName:   svc + ".test",
		}}}
	}
	return serverTLS, client(3, "reader.test"), client(4, "gateway.test")
}

func TestVerifyTokenAlgorithmsStrictExpAndKeyReload(t *testing.T) {
	dir := t.TempDir()
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPubDER, err := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "keys.pem")
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecPubDER}), 0600); err != nil {
		t.Fatal(err)
	}

	guard, err := New(t.Context(), Options{
		ServiceName:      "orders",
		StaticRules:      []CallerRule{{Caller: "gateway.test", Action: "item.read"}},
		JWTPublicKeyFile: pubPath,
		JWTKeyID:         "k1",
		Issuer:           "https://gw.test/internal",
		Audience:         "items-api",
		Logger:           NewJSONLogger("orders", io.Discard),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	ecSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: ecPriv, KeyID: "k1"}}, new(jose.SignerOptions).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(s jose.Signer, iat, exp time.Time, perms []string) http.Header {
		raw, err := jwt.Signed(s).Claims(map[string]any{
			"iss": "https://gw.test/internal", "aud": "items-api", "sub": "u-1", "tid": "local",
			"preferred_username": "alex", "permissions": perms,
			"iat": iat.Unix(), "exp": exp.Unix(),
		}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		h := http.Header{}
		h.Set("Authorization", "Bearer "+raw)
		return h
	}

	now := time.Now()
	user, err := guard.VerifyToken(sign(ecSigner, now, now.Add(time.Minute), []string{"item.read", "other.read"}), "item.read")
	if err != nil || user.Tenant != "local" || user.ID != "u-1" || user.Username != "alex" {
		t.Fatalf("valid ES256 token rejected: user=%+v err=%v", user, err)
	}
	// Strict exp: token expired 1 second ago MUST fail (zero leeway on exp).
	if _, err := guard.VerifyToken(sign(ecSigner, now.Add(-time.Minute), now.Add(-time.Second), []string{"item.read"}), "item.read"); err == nil {
		t.Fatal("expired token was accepted")
	}
	// Clock skew <= 30s allowed on future iat; > 30s rejected.
	if _, err := guard.VerifyToken(sign(ecSigner, now.Add(15*time.Second), now.Add(time.Minute), []string{"item.read"}), "item.read"); err != nil {
		t.Fatalf("slightly future iat rejected: %v", err)
	}
	if _, err := guard.VerifyToken(sign(ecSigner, now.Add(45*time.Second), now.Add(2*time.Minute), []string{"item.read"}), "item.read"); err == nil {
		t.Fatal("excessively future iat accepted")
	}
	// Missing required permission rejected.
	if _, err := guard.VerifyToken(sign(ecSigner, now, now.Add(time.Minute), []string{"other.read"}), "item.read"); err == nil {
		t.Fatal("token without required permission accepted")
	}

	// Rotate to EdDSA JWKS via ReloadKeys and confirm seamless swap.
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksBytes, err := json.Marshal(jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{Key: edPub, KeyID: "ed-2", Algorithm: string(jose.EdDSA)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, jwksBytes, 0600); err != nil {
		t.Fatal(err)
	}
	changed, err := guard.ReloadKeys()
	if err != nil || !changed {
		t.Fatalf("ReloadKeys failed: changed=%v err=%v", changed, err)
	}
	edSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: jose.JSONWebKey{Key: edPriv, KeyID: "ed-2"}}, new(jose.SignerOptions).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guard.VerifyToken(sign(edSigner, now, now.Add(time.Minute), []string{"item.read"}), "item.read"); err != nil {
		t.Fatalf("EdDSA token rejected after JWKS reload: %v", err)
	}
	if _, err := guard.VerifyToken(sign(ecSigner, now, now.Add(time.Minute), []string{"item.read"}), "item.read"); err == nil {
		t.Fatal("retired ES256 key still accepted after reload")
	}
}

func TestRESTRegistryAndChildSpanPropagation(t *testing.T) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	guard, err := New(t.Context(), Options{
		ServiceName: "rest-demo",
		StaticRules: []CallerRule{
			{Caller: "reader.test", Action: CatalogReadAction},
			{Caller: "gateway.test", Action: CatalogReadAction},
			{Caller: "gateway.test", Action: "item.read"},
		},
		JWTPublicKeyData: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
		JWTKeyID:         "k1",
		Issuer:           "gw",
		Audience:         "rest-demo-api",
		Logger:           NewJSONLogger("rest-demo", &logBuf),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	reg := guard.NewRESTRegistry("1.0.0")
	reg.Handle(RESTRoute{
		Method:        http.MethodGet,
		Path:          "/items/{itemID}",
		ID:            "get_item",
		Permission:    "item.read",
		ResourceParam: "itemID",
		Retry:         IdempotentGETRetry(3),
	}, func(w http.ResponseWriter, r *http.Request) {
		user, _ := UserFromContext(r.Context())
		outHdr := http.Header{}
		InjectTrace(r.Context(), outHdr)
		WriteOK(w, TraceIDFromContext(r.Context()), map[string]string{
			"itemId":       ResourceIDFromContext(r.Context()),
			"username":     user.Username,
			"spanId":       SpanIDFromContext(r.Context()),
			"nextTraceHdr": outHdr.Get("Traceparent"),
		})
	})

	tlsCfg, reader, gw := testPKI(t, "rest-demo")
	srv := httptest.NewUnstartedServer(reg.Handler())
	srv.TLS = tlsCfg
	srv.StartTLS()
	defer srv.Close()

	// Discovery allowed for catalog.read peer.
	res, err := reader.Get(srv.URL + "/openapi.json")
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("GET /openapi.json failed: res=%v err=%v", res, err)
	}
	_ = res.Body.Close()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: ecPriv, KeyID: "k1"}}, new(jose.SignerOptions).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tok, err := jwt.Signed(signer).Claims(map[string]any{
		"iss": "gw", "aud": "rest-demo-api", "sub": "u-7", "tid": "local",
		"preferred_username": "alex", "permissions": []string{"item.read"},
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}

	parentTrace := "4bf92f3577b34da6a3ce929d0e0e4736"
	parentSpan := "00f067aa0ba902b7"
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/items/I-9", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("traceparent", "00-"+parentTrace+"-"+parentSpan+"-01")
	resp, err := gw.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Trace-Id") != parentTrace {
		t.Fatalf("unexpected response status=%d trace=%q", resp.StatusCode, resp.Header.Get("X-Trace-Id"))
	}
	var env struct {
		Data map[string]string `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	if env.Data["itemId"] != "I-9" || env.Data["username"] != "alex" {
		t.Fatalf("unexpected payload: %+v", env.Data)
	}
	if env.Data["spanId"] == "" || env.Data["spanId"] == parentSpan {
		t.Fatalf("expected distinct child spanId, got %q (parent %q)", env.Data["spanId"], parentSpan)
	}
	if !strings.HasPrefix(env.Data["nextTraceHdr"], "00-"+parentTrace+"-"+env.Data["spanId"]+"-") {
		t.Fatalf("InjectTrace produced wrong traceparent: %q", env.Data["nextTraceHdr"])
	}
	if !strings.Contains(logBuf.String(), `"trace_id":"`+parentTrace+`"`) || !strings.Contains(logBuf.String(), `"span_id":"`+env.Data["spanId"]+`"`) {
		t.Fatalf("access log missing correlated trace_id/span_id: %s", logBuf.String())
	}
}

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

func TestMCPRegistryToolAndResourcePermissions(t *testing.T) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := New(t.Context(), Options{
		ServiceName: "mcp-demo",
		StaticRules: []CallerRule{
			{Caller: "reader.test", Action: CatalogReadAction},
			{Caller: "gateway.test", Action: CatalogReadAction},
			{Caller: "gateway.test", Action: "demo.read"},
			{Caller: "gateway.test", Action: "demo.ui"},
		},
		JWTPublicKeyData: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
		JWTKeyID:         "k1",
		Issuer:           "gw",
		Audience:         "mcp-demo-api",
		Logger:           NewJSONLogger("mcp-demo", io.Discard),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	mcpSrv := mcp.NewServer(&mcp.Implementation{Name: "mcp-demo", Version: "1"}, nil)
	reg := guard.NewMCPRegistry()
	mcpSrv.AddReceivingMiddleware(reg.Middleware())

	reg.AddTool(mcpSrv, &mcp.Tool{
		Name: "get_demo",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"demoID": map[string]any{"type": "string"}},
			"required":   []string{"demoID"},
		},
	}, "demo.read", "demoID", func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		u, _ := UserFromContext(ctx)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: u.Username + ":" + ResourceIDFromContext(ctx)}}}, nil
	})

	reg.AddResource(mcpSrv, &mcp.Resource{URI: "ui://demo/card.html", Name: "card", MIMEType: "text/html"}, "demo.ui",
		func(ctx context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			u, _ := UserFromContext(ctx)
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "ui://demo/card.html", Text: "hi " + u.Username}}}, nil
		})

	tlsCfg, reader, gw := testPKI(t, "mcp-demo")
	srv := httptest.NewUnstartedServer(reg.HTTPHandler(mcpSrv, "/mcp"))
	srv.TLS = tlsCfg
	srv.StartTLS()
	defer srv.Close()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: ecPriv, KeyID: "k1"}}, new(jose.SignerOptions).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	makeTok := func(perms []string) string {
		now := time.Now()
		raw, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": "gw", "aud": "mcp-demo-api", "sub": "u-1", "tid": "local",
			"preferred_username": "alex", "permissions": perms,
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	connect := func(base *http.Client, tok string) *mcp.ClientSession {
		hc := &http.Client{Transport: bearerRT{base: base.Transport, token: tok}}
		c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
		s, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", HTTPClient: hc, DisableStandaloneSSE: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}

	// Verify metadata emitted matches live registry.
	readerSess := connect(reader, "")
	if len(reg.Tools()) != 1 || len(reg.Resources()) != 1 {
		t.Fatalf("unexpected registry counts: tools=%d resources=%d", len(reg.Tools()), len(reg.Resources()))
	}
	for tool, err := range readerSess.Tools(t.Context(), nil) {
		if err != nil || tool.Meta[guard.PermissionMetaKey()] != "demo.read" {
			t.Fatalf("unexpected tool meta: tool=%+v err=%v", tool, err)
		}
	}
	for res, err := range readerSess.Resources(t.Context(), nil) {
		if err != nil || res.Meta[guard.PermissionMetaKey()] != "demo.ui" {
			t.Fatalf("unexpected resource meta: res=%+v err=%v", res, err)
		}
	}

	// Tool call succeeds with demo.read; resource read fails without demo.ui.
	readOnlySess := connect(gw, makeTok([]string{"demo.read"}))
	out, err := readOnlySess.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_demo", Arguments: map[string]any{"demoID": "D-42"}})
	if err != nil || out.Content[0].(*mcp.TextContent).Text != "alex:D-42" {
		t.Fatalf("get_demo failed: out=%+v err=%v", out, err)
	}
	if _, err := readOnlySess.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://demo/card.html"}); err == nil {
		t.Fatal("resource read succeeded without demo.ui permission")
	}

	// Resource read succeeds with demo.ui.
	uiSess := connect(gw, makeTok([]string{"demo.ui"}))
	rOut, err := uiSess.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "ui://demo/card.html"})
	if err != nil || len(rOut.Contents) != 1 || rOut.Contents[0].Text != "hi alex" {
		t.Fatalf("resource read failed: out=%+v err=%v", rOut, err)
	}
}

func TestInjectForwardAuthMultiHop(t *testing.T) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: ecPriv, KeyID: "k1"}}, new(jose.SignerOptions).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	const sharedAud = "business-internal-api"

	// Service B (downstream REST API) admits "gateway.test" (from testPKI client cert) on report.read.
	tlsB, _, clientAToB := testPKI(t, "svc-b")
	guardB, err := New(t.Context(), Options{
		ServiceName:      "svc-b",
		StaticRules:      []CallerRule{{Caller: "gateway.test", Action: "report.read"}},
		JWTPublicKeyData: pubPEM,
		JWTKeyID:         "k1",
		Issuer:           "https://gw.test/internal",
		Audience:         sharedAud,
		Logger:           NewJSONLogger("svc-b", io.Discard),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer guardB.Close(context.Background())

	regB := guardB.NewRESTRegistry("1.0")
	regB.Handle(RESTRoute{Method: "GET", Path: "/reports", ID: "list_reports", Permission: "report.read", Retry: NoRetry()}, func(w http.ResponseWriter, r *http.Request) {
		u, _ := UserFromContext(r.Context())
		WriteOK(w, TraceIDFromContext(r.Context()), map[string]string{"user": u.ID, "username": u.Username})
	})
	srvB := httptest.NewUnstartedServer(regB.Handler())
	srvB.TLS = tlsB
	srvB.StartTLS()
	defer srvB.Close()

	// Service C (wrong audience domain) must reject forwarded token.
	tlsC, _, clientAToC := testPKI(t, "svc-c")
	guardC, err := New(t.Context(), Options{
		ServiceName:      "svc-c",
		StaticRules:      []CallerRule{{Caller: "gateway.test", Action: "report.read"}},
		JWTPublicKeyData: pubPEM,
		JWTKeyID:         "k1",
		Issuer:           "https://gw.test/internal",
		Audience:         "other-audience-api",
		Logger:           NewJSONLogger("svc-c", io.Discard),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer guardC.Close(context.Background())
	regC := guardC.NewRESTRegistry("1.0")
	regC.Handle(RESTRoute{Method: "GET", Path: "/reports", ID: "list_reports", Permission: "report.read", Retry: NoRetry()}, func(w http.ResponseWriter, r *http.Request) {
		WriteOK(w, TraceIDFromContext(r.Context()), map[string]string{"ok": "yes"})
	})
	srvC := httptest.NewUnstartedServer(regC.Handler())
	srvC.TLS = tlsC
	srvC.StartTLS()
	defer srvC.Close()

	// Service A (MCP server requiring note.read) forwards verified internal JWT + trace to Service B or C.
	guardA, err := New(t.Context(), Options{
		ServiceName:      "svc-a",
		StaticRules:      []CallerRule{{Caller: "gateway.test", Action: CatalogReadAction}, {Caller: "gateway.test", Action: "note.read"}},
		JWTPublicKeyData: pubPEM,
		JWTKeyID:         "k1",
		Issuer:           "https://gw.test/internal",
		Audience:         sharedAud,
		Logger:           NewJSONLogger("svc-a", io.Discard),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer guardA.Close(context.Background())

	mcpSrv := mcp.NewServer(&mcp.Implementation{Name: "svc-a", Version: "1.0"}, nil)
	regA := guardA.NewMCPRegistry()
	mcpSrv.AddReceivingMiddleware(regA.Middleware())
	regA.AddTool(mcpSrv, &mcp.Tool{Name: "fetch_report", InputSchema: map[string]any{"type": "object"}}, "note.read", "", func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var in struct{ Target string }
		_ = json.Unmarshal(req.Params.Arguments, &in)
		dstURL, hc := srvB.URL+"/reports", clientAToB
		if in.Target == "wrong-aud" {
			dstURL, hc = srvC.URL+"/reports", clientAToC
		}
		outReq, err := http.NewRequestWithContext(ctx, http.MethodGet, dstURL, nil)
		if err != nil {
			return nil, err
		}
		if !InjectForwardAuth(ctx, outReq.Header) {
			return nil, errors.New("missing forward auth token")
		}
		res, err := hc.Do(outReq)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusOK {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: http.StatusText(res.StatusCode)}}}, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(body)}}}, nil
	})
	tlsA, _, gwClient := testPKI(t, "svc-a")
	srvA := httptest.NewUnstartedServer(regA.HTTPHandler(mcpSrv, "/mcp"))
	srvA.TLS = tlsA
	srvA.StartTLS()
	defer srvA.Close()

	call := func(perms []string, target string) *mcp.CallToolResult {
		t.Helper()
		tok, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": "https://gw.test/internal", "aud": sharedAud, "tid": "local", "sub": "u-17",
			"preferred_username": "alex", "permissions": perms,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		hc := &http.Client{Transport: bearerRT{base: gwClient.Transport, token: tok}}
		c := mcp.NewClient(&mcp.Implementation{Name: "gw", Version: "1"}, nil)
		sess, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: srvA.URL + "/mcp", HTTPClient: hc, DisableStandaloneSSE: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()
		res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "fetch_report", Arguments: map[string]any{"target": target}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// 1) Allowed permission in shared audience succeeds.
	okRes := call([]string{"note.read", "report.read"}, "ok")
	if okRes.IsError || !strings.Contains(okRes.Content[0].(*mcp.TextContent).Text, `"user":"u-17"`) {
		t.Fatalf("expected multi-hop success, got %+v", okRes)
	}
	// 2) Missing downstream permission is denied by Service B.
	denyRes := call([]string{"note.read"}, "ok")
	if !denyRes.IsError {
		t.Fatalf("expected downstream denial without report.read, got %+v", denyRes)
	}
	// 3) Wrong audience domain is denied by Service C.
	wrongAudRes := call([]string{"note.read", "report.read"}, "wrong-aud")
	if !wrongAudRes.IsError {
		t.Fatalf("expected downstream denial on wrong audience, got %+v", wrongAudRes)
	}
}

func TestServeWithDrain(t *testing.T) {
	tlsCfg, _, client := testPKI(t, "drain-demo")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ServeWithDrain(ctx, ln, tlsCfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Inspect the live listener without delaying the suite for five minutes.
			server := r.Context().Value(http.ServerContextKey).(*http.Server)
			if server.WriteTimeout <= 5*time.Minute {
				t.Errorf("service write timeout %s cuts into the supported forwarding deadline", server.WriteTimeout)
			}
			w.WriteHeader(http.StatusOK)
		}), 200*time.Millisecond, 2*time.Second, NewJSONLogger("drain-demo", &logs))
	}()

	base := "https://" + ln.Addr().String()
	for deadline := time.Now().Add(2 * time.Second); ; {
		res, err := client.Get(base + "/readyz")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("server did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	time.Sleep(40 * time.Millisecond)
	resReady, err := client.Get(base + "/readyz")
	if err != nil || resReady.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 during drain, got res=%v err=%v", resReady, err)
	}
	resReady.Body.Close()

	resWork, err := client.Get(base + "/work")
	if err != nil || resWork.StatusCode != http.StatusOK {
		t.Fatalf("expected request during drain delay to succeed, got res=%v err=%v", resWork, err)
	}
	resWork.Body.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeWithDrain returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeWithDrain did not stop")
	}
	if !strings.Contains(logs.String(), `"event":"draining"`) || !strings.Contains(logs.String(), `"event":"stopped"`) {
		t.Fatalf("missing draining/stopped events: %s", logs.String())
	}
}
