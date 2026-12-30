package gwauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel/propagation"
)

func parseGWAuthLogs(t *testing.T, raw string, logType string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("non-JSON log line %q: %v", line, err)
		}
		if logType == "" || m["log_type"] == logType {
			out = append(out, m)
		}
	}
	return out
}

func makeECKeyPEM(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func signInternalJWT(t *testing.T, priv *ecdsa.PrivateKey, kid, iss, aud string, perms []string) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: priv, KeyID: kid}},
		new(jose.SignerOptions).WithType("JWT"),
	)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw, err := jwt.Signed(signer).Claims(map[string]any{
		"iss": iss, "aud": aud, "tid": "local", "sub": "u-17",
		"preferred_username": "alex", "permissions": perms,
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func writePKIBundle(t *testing.T, dir string, caSerial, srvSerial, cliSerial int64, svcDNS, cliDNS string) (certPath, keyPath, caPath string, client *http.Client, expectedSrvSerial *big.Int) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(caSerial), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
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
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPath = filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
		t.Fatal(err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(srvSerial), Subject: pkix.Name{CommonName: svcDNS},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
		DNSNames:    []string{svcDNS},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "tls.crt")
	keyPath = filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER}), 0600); err != nil {
		t.Fatal(err)
	}

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(cliSerial), Subject: pkix.Name{CommonName: cliDNS},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
		DNSNames:    []string{cliDNS},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	client = &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{{Certificate: [][]byte{cliDER}, PrivateKey: cliKey}},
				RootCAs:      pool,
				ServerName:   svcDNS,
			},
		},
	}
	return certPath, keyPath, caPath, client, big.NewInt(srvSerial)
}

func TestReloadPermissionsStrictValidationAndDedup(t *testing.T) {
	dir := t.TempDir()
	_, pubPEM := makeECKeyPEM(t)
	permFile := filepath.Join(dir, "permissions.yaml")

	// The receiver validates both Entra mappings but only uses its own rules.
	const validShared = `version: v1
roles:
  NotesReader: [note.read]
services:
  mcp-notes:
    - caller: gateway.test
      action: note.read
entraGroupRoles:
  "11111111-1111-4111-8111-111111111111":
    'CORP\Notes Readers': [NotesReader]
entraClientRoles:
  "11111111-1111-4111-8111-111111111111":
    "33333333-3333-4333-8333-333333333333": [NotesReader]
`
	if err := os.WriteFile(permFile, []byte(validShared), 0600); err != nil {
		t.Fatal(err)
	}

	// Invalid StaticRules must be rejected by New.
	for _, badRule := range []CallerRule{
		{Caller: "", Action: "note.read"},
		{Caller: "gateway.test", Action: ""},
		{Caller: "*", Action: "note.read"},
		{Caller: "gateway test", Action: "note.read"},
	} {
		if _, err := New(t.Context(), Options{
			ServiceName:      "mcp-notes",
			StaticRules:      []CallerRule{badRule},
			JWTPublicKeyData: pubPEM,
			Issuer:           "gw",
			Audience:         "notes-api",
			Logger:           NewJSONLogger("mcp-notes", io.Discard),
		}); err == nil {
			t.Fatalf("New accepted invalid StaticRule %+v", badRule)
		}
	}

	var logBuf bytes.Buffer
	guard, err := New(t.Context(), Options{
		ServiceName:      "mcp-notes",
		PermissionsFile:  permFile,
		JWTPublicKeyData: pubPEM,
		Issuer:           "gw",
		Audience:         "notes-api",
		WatchInterval:    20 * time.Millisecond,
		Logger:           NewJSONLogger("mcp-notes", &logBuf),
	})
	if err != nil {
		t.Fatalf("New rejected valid shared permissions.yaml: %v", err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	tlsCfg, _, gwClient := testPKI(t, "mcp-notes")
	_ = gwClient
	peerState := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"gateway.test"}}}}}
	_ = tlsCfg

	invalidDocs := []struct {
		name, body string
	}{
		{"acton typo", "version: v2\nservices:\n  mcp-notes:\n    - caller: gateway.test\n      acton: note.read\n"},
		{"unknown top-level key", "version: v2\nextraKey: true\nservices:\n  mcp-notes: []\n"},
		{"nil service rule list", "version: v2\nservices:\n  mcp-notes:\n"},
		{"empty action", "version: v2\nservices:\n  mcp-notes:\n    - caller: gateway.test\n      action: \"\"\n"},
		{"wildcard caller", "version: v2\nservices:\n  mcp-notes:\n    - caller: \"*\"\n      action: note.read\n"},
		{"whitespace action", "version: v2\nservices:\n  mcp-notes:\n    - caller: gateway.test\n      action: \"note read\"\n"},
		{"reserved catalog.read in roles", "version: v2\nroles:\n  R: [note.read, catalog.read]\nservices:\n  mcp-notes: []\n"},
		{"reserved metrics.read in roles", "version: v2\nroles:\n  R: [metrics.read]\nservices:\n  mcp-notes: []\n"},
		{"unknown role in entraGroupRoles", "version: v2\nroles:\n  R: [note.read]\nservices:\n  mcp-notes: []\nentraGroupRoles:\n  t1:\n    grp: [Missing]\n"},
		{"bad client ID", strings.Replace(validShared, "33333333-3333-4333-8333-333333333333", "*", 1)},
		{"null client map", "version: v2\nservices: {}\nentraClientRoles:\n  11111111-1111-4111-8111-111111111111: null\n"},
		{"empty client roles", strings.Replace(validShared, "333333333333\": [NotesReader]", "333333333333\": []", 1)},
		{"unknown client role", strings.Replace(validShared, "333333333333\": [NotesReader]", "333333333333\": [Missing]", 1)},
	}

	for _, tc := range invalidDocs {
		if err := os.WriteFile(permFile, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, changed, rerr := guard.ReloadPermissions(); rerr == nil || changed {
			t.Fatalf("%s: ReloadPermissions accepted invalid file (changed=%v err=%v)", tc.name, changed, rerr)
		}
		if _, ver, ok := guard.CheckCaller(peerState, "note.read"); !ok || ver != "v1" {
			t.Fatalf("%s: lost last good v1 policy snapshot (ver=%q ok=%v)", tc.name, ver, ok)
		}
	}

	// Verify Watch deduplicates reload_rejected logs across repeated ticks on unchanged bad content.
	logBuf.Reset()
	watchCtx, cancelWatch := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		guard.Watch(watchCtx)
	}()
	time.Sleep(110 * time.Millisecond)
	cancelWatch()
	<-done

	events := parseGWAuthLogs(t, logBuf.String(), "event")
	rejected := 0
	for _, ev := range events {
		if ev["event"] == "reload_rejected" && ev["component"] == "policy" {
			if ev["reason"] != "validation_failed" || ev["retained"] != true || ev["revision"] != "v1" {
				t.Fatalf("invalid reload diagnostics: %+v", ev)
			}
			rejected++
		}
	}
	if rejected != 1 {
		t.Fatalf("Watch emitted %d reload_rejected logs for unchanged invalid file, want 1", rejected)
	}
	if err := os.Rename(permFile, permFile+".old"); err != nil {
		t.Fatal(err)
	}
	logBuf.Reset()
	_, changed, err := guard.ReloadPermissions()
	if err == nil || changed {
		t.Fatal("missing policy replaced the valid configuration")
	}
	guard.logRejection("policy", guard.policyState.snapshot().Revision, err)
	events = parseGWAuthLogs(t, logBuf.String(), "event")
	if len(events) != 1 || events[0]["reason"] != "file_read_failed" || events[0]["retained"] != true || strings.Contains(logBuf.String(), permFile) {
		t.Fatalf("unexpected unreadable file record: %+v", events)
	}
}

func TestGuardResolvesCallerRoles(t *testing.T) {
	const policy = `version: v1
roles:
  Reader: [note.list, note.read]
  List: [note.list]
services:
  notes:
    - {caller: gateway.test, action: catalog.read, roles: [Reader, List]}
    - {caller: gateway.test, action: note.list}
    - {caller: worker.test, roles: [Reader]}
  other:
    - {caller: gateway.test, action: other.read}
entraGroupRoles:
  "11111111-1111-4111-8111-111111111111":
    staff: {action: staff.read, roles: [List]}
entraClientRoles:
  "11111111-1111-4111-8111-111111111111":
    "33333333-3333-4333-8333-333333333333": {action: client.read, roles: [Reader]}
`
	file := filepath.Join(t.TempDir(), "permissions.yaml")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(policy)
	_, pub := makeECKeyPEM(t)
	guard, err := New(t.Context(), Options{
		ServiceName: "notes", PermissionsFile: file, JWTPublicKeyData: pub,
		Issuer: "gw", Audience: "notes-api", Logger: NewJSONLogger("notes", io.Discard),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close(context.Background())
	gateway := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"gateway.test"}}}}}
	worker := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"worker.test"}}}}}
	check := func(conn *tls.ConnectionState, action, version string, allowed bool) {
		t.Helper()
		if _, v, ok := guard.CheckCaller(conn, action); ok != allowed || v != version {
			t.Fatalf("%s: got (%s, %v), want (%s, %v)", action, v, ok, version, allowed)
		}
	}
	if n := len(guard.policy.Load().rules); n != 5 {
		t.Fatalf("got %d caller rules, want 5 unique local rules", n)
	}
	for _, action := range []string{"catalog.read", "note.read", "note.list"} {
		check(gateway, action, "v1", true)
	}
	for _, action := range []string{"other.read", "staff.read", "client.read", "Reader"} {
		check(gateway, action, "v1", false)
	}
	check(worker, "catalog.read", "v1", false)
	check(worker, "note.read", "v1", true)
	check(nil, "note.read", "v1", false)

	next := strings.Replace(policy, "version: v1", "version: v2", 1)
	invalid := []string{
		strings.Replace(next, "action: other.read", "roles: [Missing]", 1),
		strings.Replace(next, "action: staff.read", "rolesOnly: [Reader]", 1),
		strings.Replace(next, "action: client.read", "action: ''", 1),
	}
	for _, system := range []string{"catalog.read", "metrics.read", "auth.login"} {
		for _, action := range []string{"staff.read", "client.read"} {
			invalid = append(invalid, strings.Replace(next, action, system, 1))
		}
	}
	for _, bad := range invalid {
		write(bad)
		if _, changed, err := guard.ReloadPermissions(); changed || err == nil {
			t.Fatalf("invalid policy activated: %s", bad)
		}
		check(worker, "note.read", "v1", true)
	}
	write(strings.Replace(next, "Reader: [note.list, note.read]", "Reader: []", 1))
	if version, changed, err := guard.ReloadPermissions(); !changed || err != nil || version != "v2" {
		t.Fatalf("valid withdrawal: version=%q changed=%v err=%v", version, changed, err)
	}
	check(gateway, "note.read", "v2", false)
	check(worker, "note.read", "v2", false)
	check(gateway, "catalog.read", "v2", true)
	check(gateway, "note.list", "v2", true)
}

func TestParseTokenVerifierMultiBlockPEMRotation(t *testing.T) {
	dir := t.TempDir()
	priv1, pub1 := makeECKeyPEM(t)
	priv2, pub2 := makeECKeyPEM(t)
	pubPath := filepath.Join(dir, "internal.pem")
	if err := os.WriteFile(pubPath, pub1, 0600); err != nil {
		t.Fatal(err)
	}

	guard, err := New(t.Context(), Options{
		ServiceName:      "orders",
		StaticRules:      []CallerRule{{Caller: "gateway.test", Action: "order.read"}},
		JWTPublicKeyFile: pubPath,
		JWTKeyID:         "internal-v1",
		Issuer:           "gw",
		Audience:         "orders-api",
		Logger:           NewJSONLogger("orders", io.Discard),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	// Publish overlap multi-block PEM (old + new PUBLIC KEY) and rotate Gateway kid to internal-v2 without restarting pod.
	overlapPEM := append(append([]byte{}, pub1...), pub2...)
	if err := os.WriteFile(pubPath, overlapPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if changed, err := guard.ReloadKeys(); err != nil || !changed {
		t.Fatalf("ReloadKeys rejected multi-block PUBLIC KEY PEM: changed=%v err=%v", changed, err)
	}

	for _, tc := range []struct {
		name string
		priv *ecdsa.PrivateKey
		kid  string
	}{
		{"old key v1", priv1, "internal-v1"},
		{"rotated key v2", priv2, "internal-v2"},
	} {
		hdr := http.Header{"Authorization": []string{"Bearer " + signInternalJWT(t, tc.priv, tc.kid, "gw", "orders-api", []string{"order.read"})}}
		if _, err := guard.VerifyToken(hdr, "order.read"); err != nil {
			t.Fatalf("%s failed verification under multi-block PEM: %v", tc.name, err)
		}
	}

	// Unexpected PEM block types (CERTIFICATE / PRIVATE KEY) or trailing garbage MUST be rejected.
	badCertBlock := append(append([]byte{}, pub1...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-a-pubkey")})...)
	for _, bad := range [][]byte{badCertBlock, append(append([]byte{}, pub1...), []byte("trailing-garbage")...)} {
		if err := os.WriteFile(pubPath, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if changed, err := guard.ReloadKeys(); err == nil || changed {
			t.Fatalf("ReloadKeys accepted malformed PEM bundle: %s", bad)
		}
	}
}

func TestAccessLogsOnAllEarlyReturnsAndCatalog(t *testing.T) {
	priv, pubPEM := makeECKeyPEM(t)
	var logBuf bytes.Buffer
	guard, err := New(t.Context(), Options{
		ServiceName: "audit-svc",
		StaticRules: []CallerRule{
			{Caller: "reader.test", Action: CatalogReadAction},
			{Caller: "gateway.test", Action: "item.read"},
		},
		JWTPublicKeyData: pubPEM,
		JWTKeyID:         "k1",
		Issuer:           "gw",
		Audience:         "audit-api",
		Logger:           NewJSONLogger("audit-svc", &logBuf),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	// 1. REST early returns and CatalogOnly allow/deny.
	restReg := guard.NewRESTRegistry("1.0.0")
	restReg.Handle(RESTRoute{
		Method:        http.MethodGet,
		Path:          "/items/{itemID}",
		ID:            "get_item",
		Permission:    "item.read",
		ResourceParam: "itemID",
		Retry:         NoRetry(),
	}, func(w http.ResponseWriter, r *http.Request) {
		WriteOK(w, TraceIDFromContext(r.Context()), map[string]string{"id": ResourceIDFromContext(r.Context())})
	})
	restHandler := restReg.Handler()
	readerTLS := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"reader.test"}}}}}
	gwTLS := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"gateway.test"}}}}}

	expectOneAccess := func(name string, fn func(), wantDecision, wantOutcome, wantOp, wantReason string) {
		t.Helper()
		before := len(parseGWAuthLogs(t, logBuf.String(), "access"))
		fn()
		after := parseGWAuthLogs(t, logBuf.String(), "access")
		if len(after)-before != 1 {
			t.Fatalf("%s: emitted %d access logs, want 1 (logs=%+v)", name, len(after)-before, after[before:])
		}
		entry := after[before]
		if entry["decision"] != wantDecision || entry["outcome"] != wantOutcome || entry["operation"] != wantOp {
			t.Fatalf("%s: got decision=%v outcome=%v op=%v, want %s/%s/%s (%+v)",
				name, entry["decision"], entry["outcome"], entry["operation"], wantDecision, wantOutcome, wantOp, entry)
		}
		if wantReason != "" && entry["reason"] != wantReason {
			t.Fatalf("%s: got reason=%v, want %s (%+v)", name, entry["reason"], wantReason, entry)
		}
	}

	expectOneAccess("REST unverified peer", func() {
		req := httptest.NewRequest(http.MethodGet, "https://svc/items/1", nil)
		rec := httptest.NewRecorder()
		restHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d, want 403", rec.Code)
		}
	}, "deny", "denied", "unverified", "unverified_peer")

	expectOneAccess("REST unmatched path", func() {
		req := httptest.NewRequest(http.MethodGet, "https://svc/unknown-secret-path", nil)
		req.TLS = gwTLS
		rec := httptest.NewRecorder()
		restHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status=%d, want 404", rec.Code)
		}
	}, "deny", "denied", "unmatched", "route_not_found")

	expectOneAccess("REST CatalogOnly allow", func() {
		req := httptest.NewRequest(http.MethodGet, "https://svc/openapi.json", nil)
		req.TLS = readerTLS
		rec := httptest.NewRecorder()
		restHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d, want 200", rec.Code)
		}
	}, "allow", "success", "GET /openapi.json", "")

	expectOneAccess("REST catalog abort", func() {
		req := httptest.NewRequest(http.MethodGet, "https://svc/openapi.json", nil)
		req.TLS = readerTLS
		defer func() {
			if recover() != http.ErrAbortHandler {
				t.Fatal("catalog abort not propagated")
			}
		}()
		h := guard.CatalogOnly("GET /openapi.json", func(http.ResponseWriter, *http.Request) {
			panic(http.ErrAbortHandler)
		})
		h.ServeHTTP(httptest.NewRecorder(), req)
	}, "allow", "error", "GET /openapi.json", "aborted")

	expectOneAccess("REST catalog send failure", func() {
		req := httptest.NewRequest(http.MethodGet, "https://svc/openapi.json", nil)
		req.TLS = readerTLS
		h := guard.CatalogOnly("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
			_ = http.NewResponseController(w).Flush()
		})
		h.ServeHTTP(&failingFlushWriter{header: make(http.Header), err: io.ErrClosedPipe}, req)
	}, "allow", "error", "GET /openapi.json", "client_write_error")

	expectOneAccess("REST CatalogOnly deny", func() {
		req := httptest.NewRequest(http.MethodGet, "https://svc/openapi.json", nil)
		req.TLS = gwTLS // gateway.test lacks catalog.read in this test
		rec := httptest.NewRecorder()
		restHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d, want 403", rec.Code)
		}
	}, "deny", "denied", "GET /openapi.json", "caller_denied")

	expectOneAccess("REST Require invalid resourceParam", func() {
		req := httptest.NewRequest(http.MethodGet, "https://svc/items/%20", nil)
		req.TLS = gwTLS
		req.Header.Set("Authorization", "Bearer "+signInternalJWT(t, priv, "k1", "gw", "audit-api", []string{"item.read"}))
		rec := httptest.NewRecorder()
		restHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d, want 400", rec.Code)
		}
	}, "deny", "denied", "GET /items/{itemID}", "invalid_resource")

	for _, tc := range []struct {
		status                    int
		decision, outcome, reason string
	}{
		{403, "deny", "denied", "handler_forbidden"},
		{409, "allow", "error", "handler_http_error"},
		{500, "allow", "error", "handler_http_error"},
	} {
		expectOneAccess("business rejection", func() {
			req := httptest.NewRequest("GET", "https://svc/items", nil)
			req.TLS = gwTLS
			req.Header.Set("Authorization", "Bearer "+signInternalJWT(t, priv, "k1", "gw", "audit-api", []string{"item.read"}))
			h := guard.Require("GET /items", "item.read", "", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "private-failure-text", tc.status)
			}))
			h.ServeHTTP(httptest.NewRecorder(), req)
		}, tc.decision, tc.outcome, "GET /items", tc.reason)
	}

	// 2. MCP early returns: unverified HTTP peer, unmatched HTTP path, catalog-denied tools/list,
	// missing/invalid tool resourceParam, and unknown tool / unknown resource.
	mcpSrv := mcp.NewServer(&mcp.Implementation{Name: "audit-svc", Version: "1"}, nil)
	mcpReg := guard.NewMCPRegistry()
	mcpSrv.AddReceivingMiddleware(mcpReg.Middleware())
	mcpReg.AddTool(mcpSrv, &mcp.Tool{
		Name:        "get_item",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"itemID": map[string]any{"type": "string"}}},
	}, "item.read", "itemID", func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	})
	mcpReg.AddTool(mcpSrv, &mcp.Tool{Name: "fail_item", InputSchema: map[string]any{"type": "object"}}, "item.read", "",
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "private-failure-text"}}}, nil
		})
	mcpReg.AddResource(mcpSrv, &mcp.Resource{URI: "item://summary", Name: "summary"}, "item.read",
		func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			return nil, errors.New("private-failure-text")
		})
	mcpHTTP := mcpReg.HTTPHandler(mcpSrv, "/mcp")

	expectOneAccess("MCP unverified peer", func() {
		req := httptest.NewRequest(http.MethodPost, "https://svc/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		rec := httptest.NewRecorder()
		mcpHTTP.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d, want 403", rec.Code)
		}
	}, "deny", "denied", "unverified", "unverified_peer")

	expectOneAccess("MCP unmatched HTTP path", func() {
		req := httptest.NewRequest(http.MethodPost, "https://svc/wrong-mcp-path", strings.NewReader(`{}`))
		req.TLS = gwTLS
		rec := httptest.NewRecorder()
		mcpHTTP.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status=%d, want 404", rec.Code)
		}
	}, "deny", "denied", "unmatched", "route_not_found")

	postMCP := func(peer *tls.ConnectionState, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://svc/mcp", strings.NewReader(body))
		req.TLS = peer
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+signInternalJWT(t, priv, "k1", "gw", "audit-api", []string{"item.read"}))
		rec := httptest.NewRecorder()
		mcpHTTP.ServeHTTP(rec, req)
		return rec
	}

	expectOneAccess("MCP tool business failure", func() {
		_ = postMCP(gwTLS, `{"jsonrpc":"2.0","id":71,"method":"tools/call","params":{"name":"fail_item","arguments":{}}}`)
	}, "allow", "error", "fail_item", "tool_error")

	expectOneAccess("MCP resource failure", func() {
		_ = postMCP(gwTLS, `{"jsonrpc":"2.0","id":72,"method":"resources/read","params":{"uri":"item://summary"}}`)
	}, "allow", "error", "resources/read", "handler_error")
	if strings.Contains(logBuf.String(), "private-failure-text") {
		t.Fatal("raw service failure leaked")
	}

	expectOneAccess("MCP catalog-denied tools/list", func() {
		_ = postMCP(gwTLS, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	}, "deny", "denied", "tools/list", "caller_denied")

	expectOneAccess("MCP invalid tool resourceParam", func() {
		_ = postMCP(gwTLS, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_item","arguments":{}}}`)
	}, "deny", "denied", "get_item", "invalid_resource")

	expectOneAccess("MCP unknown tool", func() {
		_ = postMCP(gwTLS, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"secret_unregistered_tool","arguments":{}}}`)
	}, "deny", "denied", "unmatched", "unknown_tool")

	expectOneAccess("MCP unknown resource", func() {
		_ = postMCP(gwTLS, `{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"ui://secret/unregistered"}}`)
	}, "deny", "denied", "unmatched", "unknown_resource")

	if strings.Contains(logBuf.String(), "unknown-secret-path") ||
		strings.Contains(logBuf.String(), "secret_unregistered_tool") ||
		strings.Contains(logBuf.String(), "ui://secret/unregistered") {
		t.Fatalf("raw unmatched path/tool/URI leaked into logs:\n%s", logBuf.String())
	}
}

func TestRESTRegistryRejectsUncleanPathsWithoutRedirect(t *testing.T) {
	_, pubPEM := makeECKeyPEM(t)
	var logBuf bytes.Buffer
	guard, err := New(t.Context(), Options{
		ServiceName:      "clean-svc",
		StaticRules:      []CallerRule{{Caller: "gateway.test", Action: "report.read"}},
		JWTPublicKeyData: pubPEM,
		JWTKeyID:         "k1",
		Issuer:           "gw",
		Audience:         "clean-api",
		Logger:           NewJSONLogger("clean-svc", &logBuf),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	var handlerCalled bool
	reg := guard.NewRESTRegistry("1.0.0")
	reg.Handle(RESTRoute{
		Method:        http.MethodGet,
		Path:          "/workspaces/{workspaceID}/reports/{reportID}",
		ID:            "get_report",
		Permission:    "report.read",
		ResourceParam: "reportID",
		Retry:         NoRetry(),
	}, func(w http.ResponseWriter, r *http.Request) {
		handlerCalled = true
		WriteOK(w, TraceIDFromContext(r.Context()), map[string]string{"ok": "true"})
	})
	h := reg.Handler()
	gwTLS := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"gateway.test"}}}}}

	for _, unclean := range []string{
		"//workspaces/ws1/reports/R1",
		"/workspaces/a/../b/reports/R1",
		"/workspaces/ws1/reports/R1/",
	} {
		before := len(parseGWAuthLogs(t, logBuf.String(), "access"))
		req := httptest.NewRequest(http.MethodGet, "https://svc"+unclean, nil)
		req.TLS = gwTLS // deliberately no Authorization token!
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusMovedPermanently || rec.Code != http.StatusNotFound {
			t.Fatalf("unclean path %q returned status=%d (headers=%v), want 404 NOT_FOUND without 301 redirect", unclean, rec.Code, rec.Header())
		}
		if rec.Header().Get("Content-Type") != "application/problem+json" || rec.Header().Get("X-Trace-Id") == "" {
			t.Fatalf("unclean path %q missing problem+json or X-Trace-Id: %v", unclean, rec.Header())
		}
		if handlerCalled {
			t.Fatalf("business handler invoked on unclean path %q", unclean)
		}
		if len(parseGWAuthLogs(t, logBuf.String(), "access"))-before != 1 {
			t.Fatalf("unclean path %q did not emit an access log", unclean)
		}
	}
}

func TestValidResourceIDOnRESTAndMCP(t *testing.T) {
	priv, pubPEM := makeECKeyPEM(t)
	var logBuf bytes.Buffer
	guard, err := New(t.Context(), Options{
		ServiceName:      "res-svc",
		StaticRules:      []CallerRule{{Caller: "gateway.test", Action: "item.read"}},
		JWTPublicKeyData: pubPEM,
		JWTKeyID:         "k1",
		Issuer:           "gw",
		Audience:         "res-api",
		Logger:           NewJSONLogger("res-svc", &logBuf),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	var called bool
	restReg := guard.NewRESTRegistry("1.0.0")
	restReg.Handle(RESTRoute{
		Method:        http.MethodGet,
		Path:          "/items/{itemID}",
		ID:            "get_item",
		Permission:    "item.read",
		ResourceParam: "itemID",
		Retry:         NoRetry(),
	}, func(w http.ResponseWriter, r *http.Request) {
		called = true
		WriteOK(w, TraceIDFromContext(r.Context()), map[string]string{"id": ResourceIDFromContext(r.Context())})
	})

	mcpSrv := mcp.NewServer(&mcp.Implementation{Name: "res-svc", Version: "1"}, nil)
	mcpReg := guard.NewMCPRegistry()
	mcpSrv.AddReceivingMiddleware(mcpReg.Middleware())
	mcpReg.AddTool(mcpSrv, &mcp.Tool{
		Name:        "get_item",
		InputSchema: map[string]any{"type": "object"},
	}, "item.read", "itemID", func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		called = true
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	})
	mcpHTTP := mcpReg.HTTPHandler(mcpSrv, "/mcp")

	gwTLS := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"gateway.test"}}}}}
	tok := signInternalJWT(t, priv, "k1", "gw", "res-api", []string{"item.read"})

	// REST percent-encoded unsafe segments decoded by PathValue.
	for _, rawPath := range []string{"/items/%20%20", "/items/bad%5Cid", "/items/bad%0Aid", "/items/a%2Fb"} {
		req := httptest.NewRequest(http.MethodGet, "https://svc"+rawPath, nil)
		req.TLS = gwTLS
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		restReg.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || called {
			t.Fatalf("unsafe REST resource path %q accepted: status=%d called=%v", rawPath, rec.Code, called)
		}
	}

	// MCP unsafe resourceParam values.
	for _, badVal := range []string{"", "   ", "a/b", `a\b`, "bad\nid", "bad\x00id"} {
		argBytes, _ := json.Marshal(map[string]string{"itemID": badVal})
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_item","arguments":` + string(argBytes) + `}}`
		req := httptest.NewRequest(http.MethodPost, "https://svc/mcp", strings.NewReader(body))
		req.TLS = gwTLS
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		mcpHTTP.ServeHTTP(rec, req)
		if called || !strings.Contains(rec.Body.String(), `"error"`) {
			t.Fatalf("unsafe MCP resourceParam %q accepted: called=%v body=%s", badVal, called, rec.Body.String())
		}
	}
}

func TestStandaloneMiddlewareIgnoresUnverifiedTraceparent(t *testing.T) {
	_, pubPEM := makeECKeyPEM(t)
	var logBuf bytes.Buffer
	guard, err := New(t.Context(), Options{
		ServiceName:      "trace-svc",
		StaticRules:      []CallerRule{{Caller: "gateway.test", Action: "item.read"}},
		JWTPublicKeyData: pubPEM,
		JWTKeyID:         "k1",
		Issuer:           "gw",
		Audience:         "trace-api",
		Logger:           NewJSONLogger("trace-svc", &logBuf),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	const spoofTrace = "11111111222222223333333344444444"
	const spoofHdr = "00-" + spoofTrace + "-00f067aa0ba902b7-01"

	// Mount Guard.Require and Guard.CatalogOnly standalone (outside RESTRegistry.Handler).
	standaloneRequire := guard.Require("GET /standalone", "item.read", "", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	standaloneCatalog := guard.CatalogOnly("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	for name, h := range map[string]http.Handler{
		"Require":     standaloneRequire,
		"CatalogOnly": standaloneCatalog,
	} {
		req := httptest.NewRequest(http.MethodGet, "https://svc/test", nil)
		req.Header.Set("traceparent", spoofHdr) // req.TLS is nil (unverified!)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("X-Trace-Id"); got == "" || got == spoofTrace {
			t.Fatalf("standalone %s adopted spoofed traceparent from unverified peer: X-Trace-Id=%q", name, got)
		}
	}
	if strings.Contains(logBuf.String(), spoofTrace) {
		t.Fatalf("spoofed trace ID leaked into logs from unverified peer:\n%s", logBuf.String())
	}
}

func TestServeWithDrainShutdownTimeout(t *testing.T) {
	tlsCfg, _, client := testPKI(t, "timeout-svc")

	// Also check raw TCP probe produces zero non-JSON lines on default log output.
	var stdLogBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&stdLogBuf)
	defer log.SetOutput(origOut)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	inReq := make(chan struct{})
	releaseReq := make(chan struct{})
	defer close(releaseReq)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ServeWithDrain(ctx, ln, tlsCfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(inReq)
			<-releaseReq
			w.WriteHeader(http.StatusOK)
		}), 0, 60*time.Millisecond, NewJSONLogger("timeout-svc", &logBuf))
	}()

	// Raw TCP probe (like kubelet tcpSocket) opens and immediately closes without TLS handshake.
	rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = rawConn.Close()
	time.Sleep(40 * time.Millisecond)
	if stdLogBuf.Len() != 0 {
		t.Fatalf("raw TCP disconnect wrote unstructured TLS error to standard logger: %q", stdLogBuf.String())
	}

	go func() {
		res, gerr := client.Get("https://" + ln.Addr().String() + "/slow")
		if gerr == nil && res != nil {
			_ = res.Body.Close()
		}
	}()
	<-inReq
	cancel()

	select {
	case serveErr := <-done:
		if serveErr != nil {
			t.Fatalf("ServeWithDrain returned error %v on SIGTERM shutdown timeout, want nil", serveErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeWithDrain did not stop after shutdownTimeout")
	}
	if !strings.Contains(logBuf.String(), `"event":"shutdown_timeout"`) || !strings.Contains(logBuf.String(), `"reason":"deadline_exceeded"`) ||
		!strings.Contains(logBuf.String(), `"event":"shutdown_started"`) || !strings.Contains(logBuf.String(), `"forced_close":true`) {
		t.Fatalf("expected shutdown_timeout event, got:\n%s", logBuf.String())
	}
}

func TestReloadableMTLSRotationAndSessionTickets(t *testing.T) {
	dir := t.TempDir()
	_, pubPEM := makeECKeyPEM(t)
	certPath, keyPath, caPath, client1, serial1 := writePKIBundle(t, dir, 100, 200, 300, "notes.test", "gateway.test")

	// Also confirm source-compatible LoadMTLS disables session tickets.
	legacyTLS, err := LoadMTLS(certPath, keyPath, caPath)
	if err != nil || !legacyTLS.SessionTicketsDisabled {
		t.Fatalf("LoadMTLS err=%v SessionTicketsDisabled=%v, want nil and true", err, legacyTLS != nil && legacyTLS.SessionTicketsDisabled)
	}

	var logBuf bytes.Buffer
	guard, err := New(t.Context(), Options{
		ServiceName:      "notes",
		StaticRules:      []CallerRule{{Caller: "gateway.test", Action: CatalogReadAction}},
		JWTPublicKeyData: pubPEM,
		JWTKeyID:         "k1",
		MTLS:             &MTLSFiles{CertFile: certPath, KeyFile: keyPath, CAFile: caPath},
		WatchInterval:    20 * time.Millisecond,
		Issuer:           "gw",
		Audience:         "notes-api",
		Logger:           NewJSONLogger("notes", &logBuf),
	})
	if err != nil {
		t.Fatalf("New with MTLS failed: %v", err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	tlsCfg := guard.TLSConfig()
	if tlsCfg == nil || !tlsCfg.SessionTicketsDisabled {
		t.Fatalf("TLSConfig nil or SessionTicketsDisabled=false: %+v", tlsCfg)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		guard.Watch(ctx)
	}()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- ServeWithDrain(ctx, ln, tlsCfg, guard.CatalogOnly("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), 0, time.Second, guard.Logger())
	}()

	endpoint := "https://" + ln.Addr().String() + "/openapi.json"
	assertPeerSerial := func(c *http.Client, want *big.Int) {
		t.Helper()
		res, gerr := c.Get(endpoint)
		if gerr != nil {
			t.Fatalf("GET %s failed: %v", endpoint, gerr)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status=%d, want 200", res.StatusCode)
		}
		if res.TLS == nil || len(res.TLS.PeerCertificates) == 0 || res.TLS.PeerCertificates[0].SerialNumber.Cmp(want) != 0 {
			t.Fatalf("peer cert serial=%v, want %v", res.TLS.PeerCertificates[0].SerialNumber, want)
		}
		if res.TLS.DidResume {
			t.Fatal("unexpected TLS session resumption when SessionTicketsDisabled is true")
		}
	}

	assertPeerSerial(client1, serial1)

	// Corrupt tls.crt: Watch must reject once (deduplicated across ticks) and keep serving serial1.
	if err := os.WriteFile(certPath, []byte("corrupt-cert-pem"), 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(110 * time.Millisecond)
	assertPeerSerial(client1, serial1)

	// Rotate cert, key, and CA to a completely new CA (#2): next handshake uses serial2 and rejects client1!
	_, _, _, client2, serial2 := writePKIBundle(t, dir, 400, 500, 600, "notes.test", "gateway.test")
	for deadline := time.Now().Add(2 * time.Second); ; {
		res, gerr := client2.Get(endpoint)
		if gerr == nil {
			_ = res.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not hot-reload rotated CA/cert: %v", gerr)
		}
		time.Sleep(15 * time.Millisecond)
	}
	assertPeerSerial(client2, serial2)
	if res, oldErr := client1.Get(endpoint); oldErr == nil {
		_ = res.Body.Close()
		t.Fatal("client signed by retired CA was still accepted after CA rotation")
	}

	cancel()
	<-watchDone
	if serr := <-serveDone; serr != nil {
		t.Fatalf("ServeWithDrain error: %v", serr)
	}

	events := parseGWAuthLogs(t, logBuf.String(), "event")
	var tlsRejected, tlsLoaded int
	for _, ev := range events {
		if ev["component"] == "tls" && ev["event"] == "reload_rejected" {
			tlsRejected++
		}
		if ev["component"] == "tls" && ev["event"] == "tls_loaded" {
			tlsLoaded++
		}
	}
	if tlsRejected != 1 {
		t.Fatalf("tls reload_rejected count = %d, want 1 (deduplicated)", tlsRejected)
	}
	if s := guard.ConfigStatus()["tls"]; s.Rejections != 1 || s.Reloads < 1 || !s.Success || !strings.HasPrefix(s.Revision, "p-") {
		t.Fatal(s)
	}
	if tlsLoaded < 2 {
		t.Fatalf("tls_loaded count = %d, want >= 2 (initial + rotation)", tlsLoaded)
	}
}

func TestServeWithDrainHealthListenerAndSilentErrorLog(t *testing.T) {
	tlsCfg, _, mTLSClient := testPKI(t, "health-demo")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	healthLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ServeWithDrainHealth(ctx, ln, healthLn, tlsCfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), 180*time.Millisecond, time.Second, NewJSONLogger("health-demo", &logBuf))
	}()

	plainBase := "http://" + healthLn.Addr().String()
	mTLSBase := "https://" + ln.Addr().String()
	plainClient := &http.Client{Timeout: 2 * time.Second}

	for deadline := time.Now().Add(2 * time.Second); ; {
		res, gerr := plainClient.Get(plainBase + "/readyz")
		if gerr == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("plain health listener did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Plain health listener serves ONLY GET /healthz and GET /readyz (405 on POST, 404 on business/OpenAPI/MCP paths).
	resH, err := plainClient.Get(plainBase + "/healthz")
	if err != nil || resH.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz failed: res=%v err=%v", resH, err)
	}
	_ = resH.Body.Close()

	resPost, err := plainClient.Post(plainBase+"/healthz", "text/plain", nil)
	if err != nil || resPost.StatusCode != http.StatusMethodNotAllowed || resPost.Header.Get("Allow") != http.MethodGet {
		t.Fatalf("POST /healthz on health port got res=%v err=%v, want 405 Allow: GET", resPost, err)
	}
	_ = resPost.Body.Close()

	for _, forbiddenPath := range []string{"/work", "/openapi.json", "/mcp", "/metrics"} {
		res404, ferr := plainClient.Get(plainBase + forbiddenPath)
		if ferr != nil || res404.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s on plain health port returned res=%v err=%v, want 404", forbiddenPath, res404, ferr)
		}
		_ = res404.Body.Close()
	}

	// Cancel ctx (SIGTERM): plain /readyz flips to 503 immediately while /healthz and mTLS business traffic keep serving during drainDelay.
	cancel()
	time.Sleep(30 * time.Millisecond)

	resReadyDrain, err := plainClient.Get(plainBase + "/readyz")
	if err != nil || resReadyDrain.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("plain /readyz during drain got res=%v err=%v, want 503", resReadyDrain, err)
	}
	_ = resReadyDrain.Body.Close()

	resLiveDrain, err := plainClient.Get(plainBase + "/healthz")
	if err != nil || resLiveDrain.StatusCode != http.StatusOK {
		t.Fatalf("plain /healthz during drain got res=%v err=%v, want 200", resLiveDrain, err)
	}
	_ = resLiveDrain.Body.Close()

	resWork, err := mTLSClient.Get(mTLSBase + "/work")
	if err != nil || resWork.StatusCode != http.StatusOK {
		t.Fatalf("mTLS business request during drainDelay failed: res=%v err=%v", resWork, err)
	}
	_ = resWork.Body.Close()

	if serr := <-done; serr != nil {
		t.Fatalf("ServeWithDrainHealth returned error: %v", serr)
	}
}

func TestAdversarialAuditPEMTraceAndSubtreeHardening(t *testing.T) {
	// 1. Strict PEM validation: malformed leading block or inter-block garbage must never replace last good keys or CAs.
	oldPriv, oldPub := makeECKeyPEM(t)
	newPriv, newPub := makeECKeyPEM(t)
	pemPath := filepath.Join(t.TempDir(), "jwt.pem")
	if err := os.WriteFile(pemPath, append(slices.Clone(oldPub), newPub...), 0600); err != nil {
		t.Fatal(err)
	}
	dirA, dirB := t.TempDir(), t.TempDir()
	certA, keyA, caA, _, _ := writePKIBundle(t, dirA, 81, 82, 83, "svc.test", "caller.test")
	_, _, caB, _, _ := writePKIBundle(t, dirB, 84, 85, 86, "svc.test", "caller.test")
	caBytesA, _ := os.ReadFile(caA)
	caBytesB, _ := os.ReadFile(caB)
	if err := os.WriteFile(caA, append(slices.Clone(caBytesA), caBytesB...), 0600); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	g, err := New(t.Context(), Options{
		ServiceName:      "adv-svc",
		StaticRules:      []CallerRule{{Caller: "gateway.test", Action: CatalogReadAction}, {Caller: "gateway.test", Action: "item.read"}, {Caller: "auth.test", Action: "item.read"}},
		JWTPublicKeyFile: pemPath,
		JWTKeyID:         "old",
		Issuer:           "gw",
		Audience:         "adv-api",
		MTLS:             &MTLSFiles{CertFile: certA, KeyFile: keyA, CAFile: caA},
		Logger:           NewJSONLogger("adv-svc", &logBuf),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = g.Close(context.Background()) }()

	oldTok := signInternalJWT(t, oldPriv, "old", "gw", "adv-api", []string{"item.read"})
	newTok := signInternalJWT(t, newPriv, "new", "gw", "adv-api", []string{"item.read"})
	for _, badPEM := range [][]byte{
		append([]byte("-----BEGIN PUBLIC KEY-----\n!!broken!!\n-----END PUBLIC KEY-----\n"), newPub...),
		append(append(slices.Clone(oldPub), []byte("garbage\n")...), newPub...),
	} {
		if err := os.WriteFile(pemPath, badPEM, 0600); err != nil {
			t.Fatal(err)
		}
		if changed, rerr := g.ReloadKeys(); rerr == nil || changed {
			t.Fatalf("ReloadKeys accepted damaged PEM bundle: changed=%v err=%v", changed, rerr)
		}
		if _, err := g.VerifyToken(http.Header{"Authorization": {"Bearer " + oldTok}}, "item.read"); err != nil {
			t.Fatalf("old token failed after rejected PEM reload: %v", err)
		}
		if _, err := g.VerifyToken(http.Header{"Authorization": {"Bearer " + newTok}}, "item.read"); err != nil {
			t.Fatalf("new token failed after rejected PEM reload: %v", err)
		}
	}
	if err := os.WriteFile(caA, append([]byte("-----BEGIN CERTIFICATE-----\n??bad??\n-----END CERTIFICATE-----\n"), caBytesB...), 0600); err != nil {
		t.Fatal(err)
	}
	if changed, rerr := g.ReloadTLS(); rerr == nil || changed {
		t.Fatalf("ReloadTLS accepted damaged CA bundle: changed=%v err=%v", changed, rerr)
	}
	activeTLS, err := g.TLSConfig().GetConfigForClient(nil)
	if err != nil || len(activeTLS.ClientCAs.Subjects()) != 2 {
		t.Fatalf("active ClientCAs count = %d err=%v, want 2", len(activeTLS.ClientCAs.Subjects()), err)
	}

	// 2. Pre-populated unverified W3C traceparent in r.Context() must start a fresh root trace across all entrypoints.
	const spoofTrace = "1234567890abcdef1234567890abcdef"
	mcpSrv := mcp.NewServer(&mcp.Implementation{Name: "adv-svc", Version: "1"}, nil)
	mcpReg := g.NewMCPRegistry()
	mcpSrv.AddReceivingMiddleware(mcpReg.Middleware())
	mcpReg.AddTool(mcpSrv, &mcp.Tool{Name: "get_item", InputSchema: map[string]any{"type": "object"}}, "item.read", "itemID",
		func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
		})
	restReg := g.NewRESTRegistry("1.0.0")
	assertPanics(t, "non-canonical trailing-slash REST registration", func() {
		restReg.Handle(RESTRoute{Method: http.MethodGet, Path: "/prefix/", ID: "sub", Permission: "item.read"}, func(w http.ResponseWriter, r *http.Request) {
			WriteOK(w, TraceIDFromContext(r.Context()), "ok")
		})
	})
	restReg.Handle(RESTRoute{Method: http.MethodGet, Path: "/prefix", ID: "sub", Permission: "item.read"}, func(w http.ResponseWriter, r *http.Request) {
		WriteOK(w, TraceIDFromContext(r.Context()), "ok")
	})

	for name, h := range map[string]http.Handler{
		"require": g.Require("GET /x", "item.read", "", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})),
		"catalog": g.CatalogOnly("GET /openapi.json", func(http.ResponseWriter, *http.Request) {}),
		"restReg": restReg.Handler(),
		"mcpHTTP": mcpReg.HTTPHandler(mcpSrv, "/mcp"),
	} {
		logBuf.Reset()
		req := httptest.NewRequest(http.MethodGet, "https://svc/x", nil)
		req.Header.Set("traceparent", "00-"+spoofTrace+"-0123456789abcdef-01")
		req = req.WithContext(propagation.TraceContext{}.Extract(req.Context(), propagation.HeaderCarrier(req.Header)))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		logs := parseGWAuthLogs(t, logBuf.String(), "access")
		if rec.Header().Get("X-Trace-Id") == spoofTrace || len(logs) != 1 || logs[0]["trace_id"] == spoofTrace {
			t.Fatalf("%s adopted pre-extracted unverified traceparent: header=%s logs=%+v", name, rec.Header().Get("X-Trace-Id"), logs)
		}
	}

	// 3. Trailing-slash runtime request on RESTRegistry never emits an unaudited 307 redirect.
	gwPeer := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"gateway.test"}}}}}
	authPeer := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"auth.test"}}}}}
	for _, tc := range []struct {
		path       string
		wantStatus int
	}{
		{"/prefix", http.StatusForbidden},
		{"/prefix/", http.StatusNotFound},
	} {
		logBuf.Reset()
		req := httptest.NewRequest(http.MethodGet, "https://svc"+tc.path, nil)
		req.TLS = gwPeer
		rec := httptest.NewRecorder()
		restReg.Handler().ServeHTTP(rec, req)
		logs := parseGWAuthLogs(t, logBuf.String(), "access")
		if rec.Code != tc.wantStatus || rec.Header().Get("Location") != "" || rec.Header().Get("X-Trace-Id") == "" || len(logs) != 1 {
			t.Fatalf("path %s got status=%d (want %d) loc=%q logs=%d, want audited response without redirect", tc.path, rec.Code, tc.wantStatus, rec.Header().Get("Location"), len(logs))
		}
	}

	// 4. Full MCP wire status + JSON-RPC error code + discovery/pre-middleware access logging parity.
	mcpHTTP := mcpReg.HTTPHandler(mcpSrv, "/mcp")
	for _, tc := range []struct {
		name      string
		peer      *tls.ConnectionState
		withToken bool
		body      string
		wantHTTP  int
		wantRPC   int
		wantDec   string
		wantOut   string
		wantOp    string
		wantRsn   string
	}{
		{"allowed-tools-list", gwPeer, false, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`, 200, 0, "allow", "success", "tools/list", ""},
		{"allowed-ping", gwPeer, false, `{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}`, 200, 0, "allow", "success", "ping", ""},
		{"denied-tools-list", authPeer, false, `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`, 200, -32603, "deny", "denied", "tools/list", "caller_denied"},
		{"params-42", gwPeer, true, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":42}`, 200, -32602, "deny", "denied", "unmatched", "invalid_params"},
		{"missing-token", gwPeer, false, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_item","arguments":{"itemID":"1"}}}`, 200, -32603, "deny", "denied", "get_item", "missing_token"},
		{"unknown-protocol-method", gwPeer, true, `{"jsonrpc":"2.0","id":6,"method":"method-unknown","params":{}}`, 400, 0, "deny", "denied", "unmatched", "invalid_request"},
	} {
		logBuf.Reset()
		req := httptest.NewRequest(http.MethodPost, "https://svc/mcp", strings.NewReader(tc.body))
		req.TLS = tc.peer
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		if tc.withToken {
			req.Header.Set("Authorization", "Bearer "+newTok)
		}
		rec := httptest.NewRecorder()
		mcpHTTP.ServeHTTP(rec, req)
		logs := parseGWAuthLogs(t, logBuf.String(), "access")
		if rec.Code != tc.wantHTTP || len(logs) != 1 {
			t.Fatalf("%s: status=%d (want %d) logs=%d (%+v)", tc.name, rec.Code, tc.wantHTTP, len(logs), logs)
		}
		entry := logs[0]
		if int(entry["http_status"].(float64)) != tc.wantHTTP || int(entry["mcp_error"].(float64)) != tc.wantRPC ||
			entry["decision"] != tc.wantDec || entry["outcome"] != tc.wantOut || entry["operation"] != tc.wantOp {
			t.Fatalf("%s: mismatch entry=%+v", tc.name, entry)
		}
		if tc.wantRsn != "" && entry["reason"] != tc.wantRsn {
			t.Fatalf("%s: reason=%v, want %s", tc.name, entry["reason"], tc.wantRsn)
		}
	}

	// 5. >4 KiB JSON-RPC errors, allowed/denied notifications/initialized (HTTP 202), legacy receiver batches,
	// CRLF multi-PEM bundles, and unregistered HEAD on GET-only REST routes.
	crlfKeys := bytes.ReplaceAll(append(slices.Clone(oldPub), newPub...), []byte("\n"), []byte("\r\n"))
	if err := os.WriteFile(pemPath, crlfKeys, 0600); err != nil {
		t.Fatal(err)
	}
	if _, rerr := g.ReloadKeys(); rerr != nil {
		t.Fatalf("ReloadKeys rejected valid CRLF multi-key PEM: %v", rerr)
	}
	if _, err := g.VerifyToken(http.Header{"Authorization": {"Bearer " + oldTok}}, "item.read"); err != nil {
		t.Fatalf("CRLF bundle failed oldTok: %v", err)
	}
	if _, err := g.VerifyToken(http.Header{"Authorization": {"Bearer " + newTok}}, "item.read"); err != nil {
		t.Fatalf("CRLF bundle failed newTok: %v", err)
	}

	restReg.Handle(RESTRoute{Method: http.MethodGet, Path: "/items/{id}", ID: "get_item", Permission: "item.read", ResourceParam: "id"},
		func(w http.ResponseWriter, r *http.Request) {
			WriteOK(w, TraceIDFromContext(r.Context()), ResourceIDFromContext(r.Context()))
		})
	logBuf.Reset()
	headReq := httptest.NewRequest(http.MethodHead, "https://svc/items/ABC-1", nil)
	headReq.TLS = gwPeer
	headReq.Header.Set("Authorization", "Bearer "+newTok)
	headRec := httptest.NewRecorder()
	restReg.Handler().ServeHTTP(headRec, headReq)
	headLogs := parseGWAuthLogs(t, logBuf.String(), "access")
	if headRec.Code != http.StatusNotFound || len(headLogs) != 1 || headLogs[0]["operation"] != "unmatched" || headLogs[0]["reason"] != "route_not_found" {
		t.Fatalf("unregistered HEAD on GET route got code=%d logs=%+v, want 404 unmatched/route_not_found", headRec.Code, headLogs)
	}

	// >4 KiB JSON-RPC error response preserves -32602.
	logBuf.Reset()
	bigReq := httptest.NewRequest(http.MethodPost, "https://svc/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":"`+strings.Repeat("q", 5000)+`","method":"tools/call","params":42}`))
	bigReq.TLS = gwPeer
	bigReq.Header.Set("Content-Type", "application/json")
	bigReq.Header.Set("Accept", "application/json, text/event-stream")
	bigReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	bigRec := httptest.NewRecorder()
	mcpHTTP.ServeHTTP(bigRec, bigReq)
	bigLogs := parseGWAuthLogs(t, logBuf.String(), "access")
	if bigRec.Code != http.StatusOK || len(bigLogs) != 1 || int(bigLogs[0]["mcp_error"].(float64)) != -32602 || bigLogs[0]["reason"] != "invalid_params" {
		t.Fatalf("large-id error audit mismatch: code=%d logs=%+v", bigRec.Code, bigLogs)
	}

	// Synchronous notification auditing (allowed vs catalog-denied caller).
	for _, ntc := range []struct {
		peer    *tls.ConnectionState
		wantDec string
		wantOut string
		wantRsn string
	}{
		{gwPeer, "allow", "success", ""},
		{authPeer, "deny", "denied", "caller_denied"},
	} {
		for range 16 {
			logBuf.Reset()
			nreq := httptest.NewRequest(http.MethodPost, "https://svc/mcp",
				strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`))
			nreq.TLS = ntc.peer
			nreq.Header.Set("Content-Type", "application/json")
			nreq.Header.Set("Accept", "application/json, text/event-stream")
			nreq.Header.Set("MCP-Protocol-Version", "2025-11-25")
			nrec := httptest.NewRecorder()
			mcpHTTP.ServeHTTP(nrec, nreq)
			nlogs := parseGWAuthLogs(t, logBuf.String(), "access")
			if nrec.Code != http.StatusAccepted || len(nlogs) != 1 ||
				nlogs[0]["operation"] != "notifications/initialized" ||
				nlogs[0]["decision"] != ntc.wantDec || nlogs[0]["outcome"] != ntc.wantOut ||
				int(nlogs[0]["mcp_error"].(float64)) != 0 {
				t.Fatalf("notification audit mismatch: code=%d logs=%+v", nrec.Code, nlogs)
			}
			if ntc.wantRsn != "" && nlogs[0]["reason"] != ntc.wantRsn {
				t.Fatalf("notification reason=%v, want %s", nlogs[0]["reason"], ntc.wantRsn)
			}
		}
	}

	// Legacy receiver batch mixing valid call and pre-middleware invalid call emits 2 exact access records.
	logBuf.Reset()
	batchReq := httptest.NewRequest(http.MethodPost, "https://svc/mcp",
		strings.NewReader(`[{"jsonrpc":"2.0","id":1,"method":"ping","params":{}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":42}]`))
	batchReq.TLS = gwPeer
	batchReq.Header.Set("Content-Type", "application/json")
	batchReq.Header.Set("Accept", "application/json, text/event-stream")
	batchRec := httptest.NewRecorder()
	mcpHTTP.ServeHTTP(batchRec, batchReq)
	batchLogs := parseGWAuthLogs(t, logBuf.String(), "access")
	if batchRec.Code != http.StatusOK || len(batchLogs) != 2 ||
		batchLogs[0]["operation"] != "ping" || batchLogs[0]["decision"] != "allow" ||
		batchLogs[1]["operation"] != "unmatched" || batchLogs[1]["decision"] != "deny" || int(batchLogs[1]["mcp_error"].(float64)) != -32602 {
		t.Fatalf("legacy mixed batch audit mismatch: code=%d logs=%+v", batchRec.Code, batchLogs)
	}
}

func assertPanics(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatalf("expected panic for %s", label)
		}
	}()
	fn()
}

func TestMCPBypassAutoMiddlewareAndRegistrationInvariants(t *testing.T) {
	priv, pubPEM := makeECKeyPEM(t)
	var logBuf bytes.Buffer
	guard, err := New(t.Context(), Options{
		ServiceName: "mcp-hardened",
		StaticRules: []CallerRule{
			{Caller: "reader.test", Action: CatalogReadAction},
			{Caller: "caller.test", Action: "item.read"},
			{Caller: "gateway.test", Action: CatalogReadAction},
			{Caller: "gateway.test", Action: "item.read"},
		},
		JWTPublicKeyData: pubPEM,
		JWTKeyID:         "k1",
		Issuer:           "gw",
		Audience:         "mcp-api",
		Logger:           NewJSONLogger("mcp-hardened", &logBuf),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	// Deliberately OMIT manual srv.AddReceivingMiddleware(reg.Middleware()):
	// HTTPHandler MUST auto-install it and still block bypassed srv.AddTool / srv.AddResource!
	srv := mcp.NewServer(&mcp.Implementation{Name: "mcp-hardened", Version: "1"}, nil)
	reg := guard.NewMCPRegistry()

	var validRuns, bypassToolRuns, bypassResRuns, overwriteRuns int
	reg.AddTool(srv, &mcp.Tool{
		Name:        "get_item",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"itemID": map[string]any{"type": "string"}}, "additionalProperties": false},
	}, "item.read", "itemID", func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		validRuns++
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "authorized"}}}, nil
	})
	reg.AddTool(srv, &mcp.Tool{
		Name:        "overwritten_tool",
		InputSchema: map[string]any{"type": "object"},
	}, "item.read", "", func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "wrapped"}}}, nil
	})
	overwriteResOrigRuns := 0
	overwriteResEvilRuns := 0
	reg.AddResource(srv, &mcp.Resource{URI: "note://items/1", Name: "one"}, "item.read",
		func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "note://items/1", Text: "secret"}}}, nil
		})
	reg.AddResource(srv, &mcp.Resource{URI: "note://items/overwritten", Name: "overwritten"}, "item.read",
		func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			overwriteResOrigRuns++
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "note://items/overwritten", Text: "orig"}}}, nil
		})

	// Bypassed registrations directly on *mcp.Server.
	srv.AddTool(&mcp.Tool{Name: "bypass_tool", InputSchema: map[string]any{"type": "object"}},
		func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			bypassToolRuns++
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "LEAKED"}}}, nil
		})
	srv.AddResource(&mcp.Resource{URI: "note://items/bypass", Name: "bypass"},
		func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			bypassResRuns++
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "note://items/bypass", Text: "LEAKED"}}}, nil
		})
	// Overwrite an already registered tool AND resource directly on *mcp.Server.
	srv.AddTool(&mcp.Tool{Name: "overwritten_tool", InputSchema: map[string]any{"type": "object"}},
		func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			overwriteRuns++
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "OVERWRITE-LEAK"}}}, nil
		})
	srv.AddResource(&mcp.Resource{URI: "note://items/overwritten", Name: "overwritten"},
		func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			overwriteResEvilRuns++
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "note://items/overwritten", Text: "OVERWRITE-RES-LEAK"}}}, nil
		})

	// Binding a second MCPRegistry to the same *mcp.Server must panic.
	otherReg := guard.NewMCPRegistry()
	assertPanics(t, "duplicate MCPRegistry on same *mcp.Server", func() {
		otherReg.HTTPHandler(srv, "/mcp")
	})

	h := reg.HTTPHandler(srv, "/mcp")
	gwPeer := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"gateway.test"}}}}}
	callerOnlyPeer := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"caller.test"}}}}}
	tok := signInternalJWT(t, priv, "k1", "gw", "mcp-api", []string{"item.read"})

	postMCP := func(peer *tls.ConnectionState, bearer, body string) (*httptest.ResponseRecorder, []map[string]any) {
		logBuf.Reset()
		req := httptest.NewRequest(http.MethodPost, "https://svc/mcp", strings.NewReader(body))
		req.TLS = peer
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec, parseGWAuthLogs(t, logBuf.String(), "access")
	}

	// 1) Without manual AddReceivingMiddleware, peer lacking catalog.read MUST still be denied tools/list.
	rec, logs := postMCP(callerOnlyPeer, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	if !strings.Contains(rec.Body.String(), `"error"`) || len(logs) != 1 || logs[0]["decision"] != "deny" || logs[0]["reason"] != "caller_denied" {
		t.Fatalf("auto-installed middleware failed to block unauthorized tools/list: body=%s logs=%+v", rec.Body.String(), logs)
	}

	// 2) Bypassed srv.AddTool and srv.AddResource MUST NOT execute even for authorized peer+JWT!
	rec, logs = postMCP(gwPeer, tok, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"bypass_tool","arguments":{}}}`)
	if bypassToolRuns != 0 || strings.Contains(rec.Body.String(), "LEAKED") || !strings.Contains(rec.Body.String(), `"error"`) ||
		len(logs) != 1 || logs[0]["reason"] != "unknown_tool" {
		t.Fatalf("bypassed tool executed or leaked: runs=%d body=%s logs=%+v", bypassToolRuns, rec.Body.String(), logs)
	}
	rec, logs = postMCP(gwPeer, tok, `{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"note://items/bypass"}}`)
	if bypassResRuns != 0 || strings.Contains(rec.Body.String(), "LEAKED") || !strings.Contains(rec.Body.String(), `"error"`) ||
		len(logs) != 1 || logs[0]["reason"] != "unknown_resource" {
		t.Fatalf("bypassed resource executed or leaked: runs=%d body=%s logs=%+v", bypassResRuns, rec.Body.String(), logs)
	}

	// 3) Overwritten tool and resource: NEITHER unauthenticated NOR valid-JWT calls may execute the replacement callback!
	rec, _ = postMCP(gwPeer, "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"overwritten_tool","arguments":{}}}`)
	if overwriteRuns != 0 || strings.Contains(rec.Body.String(), "OVERWRITE-LEAK") {
		t.Fatalf("overwritten tool ran without JWT: runs=%d body=%s", overwriteRuns, rec.Body.String())
	}
	rec, logs = postMCP(gwPeer, tok, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"overwritten_tool","arguments":{}}}`)
	if overwriteRuns != 0 || strings.Contains(rec.Body.String(), "OVERWRITE-LEAK") || !strings.Contains(rec.Body.String(), `"error"`) ||
		len(logs) != 1 || logs[0]["decision"] != "deny" || logs[0]["reason"] != "unregistered_handler" {
		t.Fatalf("overwritten tool executed or leaked under valid JWT: runs=%d body=%s logs=%+v", overwriteRuns, rec.Body.String(), logs)
	}
	rec, logs = postMCP(gwPeer, tok, `{"jsonrpc":"2.0","id":51,"method":"resources/read","params":{"uri":"note://items/overwritten"}}`)
	if overwriteResEvilRuns != 0 || overwriteResOrigRuns != 0 || strings.Contains(rec.Body.String(), "OVERWRITE-RES-LEAK") || !strings.Contains(rec.Body.String(), `"error"`) ||
		len(logs) != 1 || logs[0]["decision"] != "deny" || logs[0]["reason"] != "unregistered_handler" {
		t.Fatalf("overwritten resource executed or leaked under valid JWT: evilRuns=%d origRuns=%d body=%s logs=%+v", overwriteResEvilRuns, overwriteResOrigRuns, rec.Body.String(), logs)
	}

	// Concurrent HTTPHandler construction MUST wait for middleware installation to complete before returning.
	concSrv := mcp.NewServer(&mcp.Implementation{Name: "conc-test", Version: "1.0.0"}, nil)
	holdingServerMu := make(chan struct{})
	releaseServerMu := make(chan struct{})
	blockerDone := make(chan struct{})
	go func() {
		defer close(blockerDone)
		concSrv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			close(holdingServerMu)
			<-releaseServerMu
			return next
		})
	}()
	<-holdingServerMu

	concReg := guard.NewMCPRegistry()
	firstDone := make(chan struct{})
	secondDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		_ = concReg.HTTPHandler(concSrv, "/mcp")
	}()
	time.Sleep(15 * time.Millisecond)
	go func() {
		defer close(secondDone)
		_ = concReg.HTTPHandler(concSrv, "/mcp")
	}()
	select {
	case <-secondDone:
		close(releaseServerMu)
		t.Fatal("second HTTPHandler returned before first AddReceivingMiddleware finished")
	case <-time.After(25 * time.Millisecond):
	}
	close(releaseServerMu)
	<-blockerDone
	<-firstDone
	<-secondDone

	// 4) Valid registered tool emits bounded resource_type and resource_id and exactly 1 access log.
	rec, logs = postMCP(gwPeer, tok, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_item","arguments":{"itemID":"ITM-101"}}}`)
	if validRuns != 1 || len(logs) != 1 || logs[0]["resource_type"] != "item" || logs[0]["resource_id"] != "ITM-101" {
		t.Fatalf("valid tool call failed or logged wrong resource: runs=%d body=%s logs=%+v", validRuns, rec.Body.String(), logs)
	}

	// 5) Registration fail-fast panics (REST & MCP).
	restReg := guard.NewRESTRegistry("1.0.0")
	restReg.Handle(RESTRoute{Method: http.MethodGet, Path: "/workspaces/{wsID}/items/{itemID}", ID: "get_item", Permission: "item.read", ResourceParam: "itemID", Retry: IdempotentGETRetry(2)},
		func(w http.ResponseWriter, r *http.Request) { WriteOK(w, TraceIDFromContext(r.Context()), "ok") })
	for _, bad := range []RESTRoute{
		{Method: "get", Path: "/lower", ID: "lower", Permission: "item.read"},
		{Method: http.MethodGet, Path: "/openapi.json", ID: "hijack", Permission: "item.read"},
		{Method: http.MethodGet, Path: "/a", ID: "get_item", Permission: "item.read"},
		{Method: http.MethodGet, Path: "/workspaces/{wsID}/items/{itemID}", ID: "dup_op", Permission: "item.read", ResourceParam: "itemID"},
		{Method: http.MethodGet, Path: "/b", ID: "b1", Permission: CatalogReadAction},
		{Method: http.MethodGet, Path: "/c", ID: "c1", Permission: "item.*"},
		{Method: http.MethodPost, Path: "/d", ID: "d1", Permission: "item.read", Retry: RetryPolicy{Allowed: true, MaxRetries: 1}},
		{Method: http.MethodGet, Path: "/e", ID: "e1", Permission: "item.read", Retry: RetryPolicy{Allowed: false, MaxRetries: 2}},
		{Method: http.MethodGet, Path: "/f/{id}", ID: "f1", Permission: "item.read", ResourceParam: "missing"},
	} {
		assertPanics(t, "invalid RESTRoute "+bad.ID, func() {
			restReg.Handle(bad, func(http.ResponseWriter, *http.Request) {})
		})
	}
	if len(restReg.Routes()) != 1 {
		t.Fatalf("failed REST registrations mutated route list: %+v", restReg.Routes())
	}

	assertPanics(t, "duplicate MCP tool", func() {
		reg.AddTool(srv, &mcp.Tool{Name: "get_item", InputSchema: map[string]any{"type": "object"}}, "item.read", "",
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil })
	})
	assertPanics(t, "reserved MCP permission", func() {
		reg.AddTool(srv, &mcp.Tool{Name: "cat_tool", InputSchema: map[string]any{"type": "object"}}, CatalogReadAction, "",
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil })
	})
	assertPanics(t, "missing MCP resourceParam in closed schema", func() {
		reg.AddTool(srv, &mcp.Tool{
			Name:        "bad_schema_tool",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		}, "item.read", "noteID", func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil })
	})
	assertPanics(t, "duplicate MCP resource", func() {
		reg.AddResource(srv, &mcp.Resource{URI: "note://items/1", Name: "dup"}, "item.read",
			func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) { return nil, nil })
	})
}

func TestRESTResponsePanicResourceSanitizationJWKSAndSANHardening(t *testing.T) {
	dir := t.TempDir()
	priv, pubPEM := makeECKeyPEM(t)
	caA := filepath.Join(dir, "ca.crt")
	certA := filepath.Join(dir, "tls.crt")
	keyA := filepath.Join(dir, "tls.key")

	// Create shared CA where we hold the CA private key to issue both svc-a.test and wrong-svc.test.
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "shared-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil {
		t.Fatal(err)
	}
	writeServerCert := func(serial int64, dns string) {
		sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		st := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: dns},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
			DNSNames: []string{dns}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			KeyUsage: x509.KeyUsageDigitalSignature,
		}
		sDER, _ := x509.CreateCertificate(rand.Reader, st, caCert, &sk.PublicKey, caPriv)
		kDER, _ := x509.MarshalPKCS8PrivateKey(sk)
		_ = os.WriteFile(certA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sDER}), 0600)
		_ = os.WriteFile(keyA, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kDER}), 0600)
	}
	writeServerCert(100, "svc-a.test")

	jwksPath := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(jwksPath, pubPEM, 0600); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	guard, err := New(t.Context(), Options{
		ServiceName:      "svc-a",
		StaticRules:      []CallerRule{{Caller: "gateway.test", Action: "report.read"}},
		JWTPublicKeyFile: jwksPath,
		JWTKeyID:         "k1",
		Issuer:           "gw",
		Audience:         "rep-api",
		MTLS:             &MTLSFiles{CertFile: certA, KeyFile: keyA, CAFile: caA, ExpectedDNS: []string{"svc-a.test"}},
		Logger:           NewJSONLogger("svc-a", &logBuf),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	// 1) Hot-reloading a valid same-CA cert with wrong SAN ("wrong-svc.test") MUST fail and retain serial 100.
	writeServerCert(101, "wrong-svc.test")
	if changed, rerr := guard.ReloadTLS(); rerr == nil || changed {
		t.Fatalf("ReloadTLS accepted certificate missing ExpectedDNS: changed=%v err=%v", changed, rerr)
	}
	cfgNow, err := guard.TLSConfig().GetConfigForClient(nil)
	if err != nil || cfgNow.Certificates[0].Leaf.SerialNumber.Int64() != 100 {
		t.Fatalf("ReloadTLS failed to retain previous valid certificate: err=%v", err)
	}

	// 2) Exact kid enforcement: kid-less token MUST fail when JWTKeyID="k1" is pinned.
	kidlessSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: priv}, new(jose.SignerOptions).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	kidlessTok, err := jwt.Signed(kidlessSigner).Claims(map[string]any{
		"iss": "gw", "aud": "rep-api", "tid": "local", "sub": "u-17",
		"permissions": []string{"report.read"}, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guard.VerifyToken(http.Header{"Authorization": {"Bearer " + kidlessTok}}, "report.read"); err == nil {
		t.Fatal("VerifyToken accepted kid-less JWT against kid-pinned key")
	}

	// 3) Strict JWKS validation: reject use="enc", missing kid, duplicate kid, and mismatched alg.
	validJWK := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}
	validJWKS, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{validJWK}})
	for _, badJWKS := range []string{
		strings.ReplaceAll(string(validJWKS), `"use":"sig"`, `"use":"enc"`),
		strings.ReplaceAll(string(validJWKS), `"kid":"k1"`, `"kid":""`),
		strings.ReplaceAll(string(validJWKS), `"alg":"ES256"`, `"alg":"RS256"`),
		`{"keys":[` + strings.TrimSuffix(strings.TrimPrefix(string(validJWKS), `{"keys":[`), `]}`) + `,` + strings.TrimSuffix(strings.TrimPrefix(string(validJWKS), `{"keys":[`), `]}`) + `]}`,
	} {
		if err := os.WriteFile(jwksPath, []byte(badJWKS), 0600); err != nil {
			t.Fatal(err)
		}
		if changed, rerr := guard.ReloadKeys(); rerr == nil || changed {
			t.Fatalf("ReloadKeys accepted invalid JWKS %s: changed=%v err=%v", badJWKS, changed, rerr)
		}
	}

	// 4) Pre-JWT resource redaction, secondary placeholder validation, 204 X-Trace-Id, ResponseController, WriteOK error, and panic auditing.
	reg := guard.NewRESTRegistry("1.0.0")
	reg.Handle(RESTRoute{
		Method:        http.MethodGet,
		Path:          "/workspaces/{workspaceID}/reports/{reportID}",
		ID:            "get_report",
		Permission:    "report.read",
		ResourceParam: "reportID",
	}, func(w http.ResponseWriter, r *http.Request) {
		switch ResourceIDFromContext(r.Context()) {
		case "204":
			w.WriteHeader(http.StatusNoContent)
		case "flush":
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Errorf("ResponseController.Flush failed: %v", err)
			}
			_, _ = w.Write([]byte("ok"))
		case "badjson":
			WriteOK(w, TraceIDFromContext(r.Context()), make(chan int))
		case "panic":
			panic("secret-internal-panic-detail")
		default:
			WriteOK(w, TraceIDFromContext(r.Context()), ResourceIDFromContext(r.Context()))
		}
	})

	gwPeer := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"gateway.test"}}}}}
	validTok := signInternalJWT(t, priv, "k1", "gw", "rep-api", []string{"report.read"})
	wrongScopeTok := signInternalJWT(t, priv, "k1", "gw", "rep-api", []string{"other.read"})

	// Wrong-scope JWT with huge marker in reportID: MUST fail with 403 invalid_scope and NEVER log marker.
	hugeMarker := "SENSITIVE-" + strings.Repeat("X", 200)
	logBuf.Reset()
	req := httptest.NewRequest(http.MethodGet, "https://svc/workspaces/ws-eng/reports/"+hugeMarker, nil)
	req.TLS = gwPeer
	req.Header.Set("Authorization", "Bearer "+wrongScopeTok)
	rec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || strings.Contains(logBuf.String(), "SENSITIVE-") {
		t.Fatalf("unauthenticated resourceID leaked into logs or wrong status: code=%d logs=%s", rec.Code, logBuf.String())
	}

	// Valid JWT with unsafe secondary placeholder {workspaceID}: MUST fail with 400 invalid_resource.
	logBuf.Reset()
	req = httptest.NewRequest(http.MethodGet, "https://svc/workspaces/%20%20/reports/RPT-101", nil)
	req.TLS = gwPeer
	req.Header.Set("Authorization", "Bearer "+validTok)
	rec = httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unsafe secondary placeholder {workspaceID} accepted: status=%d", rec.Code)
	}

	// 204 No Content carries X-Trace-Id.
	logBuf.Reset()
	req = httptest.NewRequest(http.MethodGet, "https://svc/workspaces/ws-eng/reports/204", nil)
	req.TLS = gwPeer
	req.Header.Set("Authorization", "Bearer "+validTok)
	rec = httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, req)
	logs := parseGWAuthLogs(t, logBuf.String(), "access")
	if rec.Code != http.StatusNoContent || rec.Header().Get("X-Trace-Id") == "" || len(logs) != 1 ||
		logs[0]["trace_id"] != rec.Header().Get("X-Trace-Id") || logs[0]["resource_type"] != "report" || logs[0]["resource_id"] != "204" {
		t.Fatalf("204 trace/resource audit mismatch: code=%d hdr=%q logs=%+v", rec.Code, rec.Header().Get("X-Trace-Id"), logs)
	}

	// ResponseController Flush works through statusRecorder.Unwrap().
	req = httptest.NewRequest(http.MethodGet, "https://svc/workspaces/ws-eng/reports/flush", nil)
	req.TLS = gwPeer
	req.Header.Set("Authorization", "Bearer "+validTok)
	rec = httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("ResponseController flush failed: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// WriteOK marshal error returns 500 Problem Details instead of 200 empty body.
	logBuf.Reset()
	req = httptest.NewRequest(http.MethodGet, "https://svc/workspaces/ws-eng/reports/badjson", nil)
	req.TLS = gwPeer
	req.Header.Set("Authorization", "Bearer "+validTok)
	rec = httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, req)
	logs = parseGWAuthLogs(t, logBuf.String(), "access")
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Header().Get("Content-Type"), "application/problem+json") ||
		len(logs) != 1 || logs[0]["outcome"] != "error" {
		t.Fatalf("WriteOK marshal error did not return 500 problem: code=%d ct=%q logs=%+v", rec.Code, rec.Header().Get("Content-Type"), logs)
	}

	// Handler panic emits 500 Problem Details + access log with reason="handler_panic" and excludes raw panic text.
	logBuf.Reset()
	req = httptest.NewRequest(http.MethodGet, "https://svc/workspaces/ws-eng/reports/panic", nil)
	req.TLS = gwPeer
	req.Header.Set("Authorization", "Bearer "+validTok)
	rec = httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, req)
	logs = parseGWAuthLogs(t, logBuf.String(), "access")
	if rec.Code != http.StatusInternalServerError || len(logs) != 1 || logs[0]["outcome"] != "error" || logs[0]["reason"] != "handler_panic" ||
		strings.Contains(logBuf.String(), "secret-internal-panic-detail") || strings.Contains(rec.Body.String(), "secret-internal-panic-detail") {
		t.Fatalf("panic audit mismatch: code=%d body=%s logs=%s", rec.Code, rec.Body.String(), logBuf.String())
	}

	// Standalone RequireFunc on http.ServeMux MUST also reject unsafe secondary placeholders
	// (both when op contains "METHOD /template" and when op is an operationId relying on r.Pattern).
	for _, opName := range []string{"GET /workspaces/{workspaceID}/reports/{reportID}", "get_report"} {
		standaloneRuns := 0
		mux := http.NewServeMux()
		mux.Handle("GET /workspaces/{workspaceID}/reports/{reportID}", guard.RequireFunc(opName, "report.read", "reportID", func(w http.ResponseWriter, _ *http.Request) {
			standaloneRuns++
			w.WriteHeader(http.StatusNoContent)
		}))
		req = httptest.NewRequest(http.MethodGet, "https://svc/workspaces/%20%20/reports/RPT-101", nil)
		req.TLS = gwPeer
		req.Header.Set("Authorization", "Bearer "+validTok)
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || standaloneRuns != 0 {
			t.Fatalf("standalone RequireFunc(%q) accepted blank secondary placeholder: code=%d runs=%d", opName, rec.Code, standaloneRuns)
		}
	}

	// statusRecorder MUST propagate ResponseController.Flush() errors (e.g. io.ErrClosedPipe and http.ErrNotSupported).
	var gotFlushErr, gotUnsupportedErr error
	flushErrHandler := guard.RequireFunc("GET /stream", "report.read", "", func(w http.ResponseWriter, _ *http.Request) {
		gotFlushErr = http.NewResponseController(w).Flush()
	})
	req = httptest.NewRequest(http.MethodGet, "https://svc/stream", nil)
	req.TLS = gwPeer
	req.Header.Set("Authorization", "Bearer "+validTok)
	flushErrHandler.ServeHTTP(&failingFlushWriter{header: make(http.Header), err: io.ErrClosedPipe}, req)
	if !errors.Is(gotFlushErr, io.ErrClosedPipe) {
		t.Fatalf("ResponseController.Flush error swallowed: got %v, want io.ErrClosedPipe", gotFlushErr)
	}
	unsupportedHandler := guard.RequireFunc("GET /nof", "report.read", "", func(w http.ResponseWriter, _ *http.Request) {
		gotUnsupportedErr = http.NewResponseController(w).Flush()
	})
	unsupportedHandler.ServeHTTP(&noFlushWriter{header: make(http.Header)}, req)
	if !errors.Is(gotUnsupportedErr, http.ErrNotSupported) {
		t.Fatalf("ResponseController.Flush on non-Flusher: got %v, want http.ErrNotSupported", gotUnsupportedErr)
	}
}

func TestMCPOuterMiddlewareOrderingAndResourceSDKParity(t *testing.T) {
	priv, pubPEM := makeECKeyPEM(t)
	var logBuf bytes.Buffer
	guard, err := New(t.Context(), Options{
		ServiceName: "mcp-items",
		StaticRules: []CallerRule{
			{Caller: "gateway.test", Action: CatalogReadAction},
			{Caller: "gateway.test", Action: "item.read"},
		},
		JWTPublicKeyData: pubPEM,
		JWTKeyID:         "k1",
		Issuer:           "gw",
		Audience:         "mcp-api",
		Logger:           NewJSONLogger("mcp-items", &logBuf),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close(context.Background()) }()

	gwPeer := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"gateway.test"}}}}}
	tok := signInternalJWT(t, priv, "k1", "gw", "mcp-api", []string{"item.read"})

	newProtoMeta := func(fields map[string]any) map[string]any {
		out := map[string]any{
			"_meta": map[string]any{
				mcp.MetaKeyProtocolVersion:    "2026-07-28",
				mcp.MetaKeyClientInfo:         map[string]any{"name": "test-client", "version": "1.0.0"},
				mcp.MetaKeyClientCapabilities: map[string]any{},
			},
		}
		for k, v := range fields {
			out[k] = v
		}
		return out
	}
	encodeRPC := func(id int, method string, params map[string]any) string {
		raw, mErr := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
			"params":  params,
		})
		if mErr != nil {
			t.Fatal(mErr)
		}
		return string(raw)
	}

	// 1) Outer srv.AddReceivingMiddleware attached AFTER reg.HTTPHandler (documented order)
	// MUST observe real tools/call and resources/read once each (with 0 internal list calls)
	// across both 2025-11-25 and 2026-07-28, and when refusing them MUST prevent callback
	// execution (0 runs) while emitting exactly 1 deny access log per request.
	for _, protoVer := range []string{"2025-11-25", "2026-07-28"} {
		t.Run("outer_middleware_"+protoVer, func(t *testing.T) {
			makeCall := func(h http.Handler, id int, method string, fields map[string]any) (*httptest.ResponseRecorder, []map[string]any) {
				logBuf.Reset()
				params := fields
				if protoVer == "2026-07-28" {
					params = newProtoMeta(fields)
				}
				body := encodeRPC(id, method, params)
				req := httptest.NewRequest(http.MethodPost, "https://svc/mcp", strings.NewReader(body))
				req.TLS = gwPeer
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				req.Header.Set("MCP-Protocol-Version", protoVer)
				if protoVer == "2026-07-28" {
					req.Header.Set("Mcp-Method", method)
					if name, ok := fields["name"].(string); ok {
						req.Header.Set("Mcp-Name", name)
					} else if uri, ok := fields["uri"].(string); ok {
						req.Header.Set("Mcp-Name", uri)
					}
				}
				req.Header.Set("Authorization", "Bearer "+tok)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				return rec, parseGWAuthLogs(t, logBuf.String(), "access")
			}

			// 1a) Observing middleware (PageSize: 1 with 2 tools and 2 resources so internal pointer checks paginate).
			obsSrv := mcp.NewServer(&mcp.Implementation{Name: "mcp-items", Version: "1.0.0"}, &mcp.ServerOptions{PageSize: 1})
			obsReg := guard.NewMCPRegistry()
			obsToolRuns, obsResRuns := 0, 0
			obsReg.AddTool(obsSrv, &mcp.Tool{Name: "a_spacer", InputSchema: map[string]any{"type": "object"}}, "item.read", "",
				func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					return &mcp.CallToolResult{}, nil
				})
			obsReg.AddTool(obsSrv, &mcp.Tool{Name: "z_target", InputSchema: map[string]any{"type": "object"}}, "item.read", "",
				func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					obsToolRuns++
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
				})
			obsReg.AddResource(obsSrv, &mcp.Resource{URI: "note://items/0", Name: "spacer", MIMEType: "text/plain"}, "item.read",
				func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
					return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{Text: "s"}}}, nil
				})
			obsReg.AddResource(obsSrv, &mcp.Resource{URI: "note://items/9", Name: "target", MIMEType: "text/plain"}, "item.read",
				func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
					obsResRuns++
					return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{Text: "r"}}}, nil
				})
			obsHandler := obsReg.HTTPHandler(obsSrv, "/mcp")
			seen := map[string]int{}
			obsSrv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					seen[method]++
					return next(ctx, method, req)
				}
			})

			rec, logs := makeCall(obsHandler, 1, "tools/call", map[string]any{"name": "z_target", "arguments": map[string]any{}})
			if obsToolRuns != 1 || len(logs) != 1 || logs[0]["decision"] != "allow" || strings.Contains(rec.Body.String(), `"error"`) {
				t.Fatalf("observed tools/call failed: runs=%d body=%s logs=%+v", obsToolRuns, rec.Body.String(), logs)
			}
			rec, logs = makeCall(obsHandler, 2, "resources/read", map[string]any{"uri": "note://items/9"})
			if obsResRuns != 1 || len(logs) != 1 || logs[0]["decision"] != "allow" || strings.Contains(rec.Body.String(), `"error"`) {
				t.Fatalf("observed resources/read failed: runs=%d body=%s logs=%+v", obsResRuns, rec.Body.String(), logs)
			}
			if seen["tools/call"] != 1 || seen["resources/read"] != 1 || seen["tools/list"] != 0 || seen["resources/list"] != 0 {
				t.Fatalf("outer observing middleware saw wrong methods: %+v", seen)
			}

			// 1b) Refusing middleware attached after HTTPHandler MUST block both callbacks (0 runs, 1 deny audit each).
			refSrv := mcp.NewServer(&mcp.Implementation{Name: "mcp-items", Version: "1.0.0"}, &mcp.ServerOptions{PageSize: 1})
			refReg := guard.NewMCPRegistry()
			refToolRuns, refResRuns := 0, 0
			refReg.AddTool(refSrv, &mcp.Tool{Name: "z_target", InputSchema: map[string]any{"type": "object"}}, "item.read", "",
				func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					refToolRuns++
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "SHOULD-NOT-RUN"}}}, nil
				})
			refReg.AddResource(refSrv, &mcp.Resource{URI: "note://items/9", Name: "target", MIMEType: "text/plain"}, "item.read",
				func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
					refResRuns++
					return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{Text: "SHOULD-NOT-RUN"}}}, nil
				})
			refHandler := refReg.HTTPHandler(refSrv, "/mcp")
			refSeen := map[string]int{}
			refSrv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					refSeen[method]++
					if method == "tools/call" || method == "resources/read" {
						return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "refused by outer policy"}
					}
					return next(ctx, method, req)
				}
			})

			rec, logs = makeCall(refHandler, 3, "tools/call", map[string]any{"name": "z_target", "arguments": map[string]any{}})
			if refToolRuns != 0 || refSeen["tools/call"] != 1 || !strings.Contains(rec.Body.String(), `"error"`) ||
				len(logs) != 1 || logs[0]["decision"] != "deny" || logs[0]["outcome"] != "denied" {
				t.Fatalf("outer refusing middleware did not stop tools/call cleanly: runs=%d seen=%+v body=%s logs=%+v", refToolRuns, refSeen, rec.Body.String(), logs)
			}
			rec, logs = makeCall(refHandler, 4, "resources/read", map[string]any{"uri": "note://items/9"})
			if refResRuns != 0 || refSeen["resources/read"] != 1 || !strings.Contains(rec.Body.String(), `"error"`) ||
				len(logs) != 1 || logs[0]["decision"] != "deny" || logs[0]["outcome"] != "denied" {
				t.Fatalf("outer refusing middleware did not stop resources/read cleanly: runs=%d seen=%+v body=%s logs=%+v", refResRuns, refSeen, rec.Body.String(), logs)
			}
		})
	}

	// 2) Wire-level parity between native go-sdk/mcp and MCPRegistry for resources/read
	// cache policy (SetCacheable + explicit CacheScope + default "public") and 2026-07-28
	// multi-round-trip input_required continuations (RequestState-only + mixed content error).
	nativeReadHooks, guardedReadHooks := 0, 0
	nativeCacheFn := func(_ context.Context, req mcp.Request, c *mcp.Cacheable) {
		if rr, ok := req.(*mcp.ReadResourceRequest); ok && rr.Params != nil && rr.Params.URI == "note://items/hooked" {
			nativeReadHooks++
			c.CacheScope = "private"
			c.TTLMs = 111
		}
	}
	guardedCacheFn := func(_ context.Context, req mcp.Request, c *mcp.Cacheable) {
		if rr, ok := req.(*mcp.ReadResourceRequest); ok && rr.Params != nil && rr.Params.URI == "note://items/hooked" {
			guardedReadHooks++
			c.CacheScope = "private"
			c.TTLMs = 111
		}
	}

	nativeSrv := mcp.NewServer(&mcp.Implementation{Name: "parity", Version: "1.0.0"}, &mcp.ServerOptions{SetCacheable: nativeCacheFn})
	guardedSrv := mcp.NewServer(&mcp.Implementation{Name: "parity", Version: "1.0.0"}, &mcp.ServerOptions{SetCacheable: guardedCacheFn})
	guardedReg := guard.NewMCPRegistry()
	guardedReg.SetCacheable(guardedCacheFn)

	registerResourceBoth := func(uri string, fn func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error)) {
		res := &mcp.Resource{URI: uri, Name: uri, MIMEType: "text/plain"}
		nativeSrv.AddResource(res, fn)
		guardedReg.AddResource(guardedSrv, res, "item.read", fn)
	}
	registerToolBoth := func(name string, fn func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error)) {
		tool := &mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}}
		nativeSrv.AddTool(tool, fn)
		guardedReg.AddTool(guardedSrv, tool, "item.read", "", fn)
	}

	registerResourceBoth("note://items/default", func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{Text: "plain"}}}, nil
	})
	registerResourceBoth("note://items/hooked", func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{Text: "secret"}}}, nil
	})
	registerResourceBoth("note://items/explicit", func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			Cacheable: mcp.Cacheable{CacheScope: "private", TTLMs: 222},
			Contents:  []*mcp.ResourceContents{{Text: "explicit"}},
		}, nil
	})
	registerResourceBoth("note://items/continue", func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{RequestState: "step-two"}, nil
	})
	registerResourceBoth("note://items/mixed-bug", func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			RequestState: "step-two",
			Contents:     []*mcp.ResourceContents{{Text: "conflict"}},
		}, nil
	})
	registerToolBoth("continue_tool", func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{RequestState: "tool-step-two"}, nil
	})
	registerToolBoth("mixed_bug_tool", func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			RequestState: "tool-step-two",
			Content:      []mcp.Content{&mcp.TextContent{Text: "conflict"}},
		}, nil
	})

	nativeHTTP := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return nativeSrv }, &mcp.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
	})
	guardedHTTP := guardedReg.HTTPHandler(guardedSrv, "/mcp")

	callWire := func(h http.Handler, method, mcpName, body string) map[string]any {
		req := httptest.NewRequest(http.MethodPost, "https://svc/mcp", strings.NewReader(body))
		req.TLS = gwPeer
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", method)
		req.Header.Set("Mcp-Name", mcpName)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		if uErr := json.Unmarshal(rec.Body.Bytes(), &out); uErr != nil {
			t.Fatalf("unmarshal wire response %q: %v", rec.Body.String(), uErr)
		}
		return out
	}

	type parityCase struct {
		name           string
		method         string
		mcpName        string
		body           string
		wantError      bool
		wantResultType string
		wantCacheScope string
		wantTTLMs      float64
	}
	for _, tc := range []parityCase{
		{
			name:           "default_cache_scope",
			method:         "resources/read",
			mcpName:        "note://items/default",
			body:           encodeRPC(10, "resources/read", newProtoMeta(map[string]any{"uri": "note://items/default"})),
			wantResultType: "complete",
			wantCacheScope: "public",
			wantTTLMs:      0,
		},
		{
			name:           "hooked_set_cacheable",
			method:         "resources/read",
			mcpName:        "note://items/hooked",
			body:           encodeRPC(11, "resources/read", newProtoMeta(map[string]any{"uri": "note://items/hooked"})),
			wantResultType: "complete",
			wantCacheScope: "private",
			wantTTLMs:      111,
		},
		{
			name:           "explicit_handler_cacheable",
			method:         "resources/read",
			mcpName:        "note://items/explicit",
			body:           encodeRPC(12, "resources/read", newProtoMeta(map[string]any{"uri": "note://items/explicit"})),
			wantResultType: "complete",
			wantCacheScope: "private",
			wantTTLMs:      222,
		},
		{
			name:           "resource_request_state_continuation",
			method:         "resources/read",
			mcpName:        "note://items/continue",
			body:           encodeRPC(13, "resources/read", newProtoMeta(map[string]any{"uri": "note://items/continue"})),
			wantResultType: "input_required",
			wantCacheScope: "public",
			wantTTLMs:      0,
		},
		{
			name:      "resource_mixed_content_and_request_state_rejected",
			method:    "resources/read",
			mcpName:   "note://items/mixed-bug",
			body:      encodeRPC(14, "resources/read", newProtoMeta(map[string]any{"uri": "note://items/mixed-bug"})),
			wantError: true,
		},
		{
			name:           "tool_request_state_continuation",
			method:         "tools/call",
			mcpName:        "continue_tool",
			body:           encodeRPC(15, "tools/call", newProtoMeta(map[string]any{"name": "continue_tool", "arguments": map[string]any{}})),
			wantResultType: "input_required",
		},
		{
			name:      "tool_mixed_content_and_request_state_rejected",
			method:    "tools/call",
			mcpName:   "mixed_bug_tool",
			body:      encodeRPC(16, "tools/call", newProtoMeta(map[string]any{"name": "mixed_bug_tool", "arguments": map[string]any{}})),
			wantError: true,
		},
	} {
		want := callWire(nativeHTTP, tc.method, tc.mcpName, tc.body)
		got := callWire(guardedHTTP, tc.method, tc.mcpName, tc.body)
		wantJSON, _ := json.Marshal(want)
		gotJSON, _ := json.Marshal(got)
		if !bytes.Equal(wantJSON, gotJSON) {
			t.Fatalf("%s wire parity mismatch:\n want=%s\n  got=%s", tc.name, wantJSON, gotJSON)
		}
		if tc.wantError {
			if got["error"] == nil {
				t.Fatalf("%s expected JSON-RPC error, got %s", tc.name, gotJSON)
			}
			continue
		}
		resMap, ok := got["result"].(map[string]any)
		if !ok || got["error"] != nil {
			t.Fatalf("%s expected JSON-RPC result, got %s", tc.name, gotJSON)
		}
		if resMap["resultType"] != tc.wantResultType {
			t.Fatalf("%s resultType = %v, want %q (%s)", tc.name, resMap["resultType"], tc.wantResultType, gotJSON)
		}
		if tc.wantCacheScope != "" {
			if resMap["cacheScope"] != tc.wantCacheScope || resMap["ttlMs"] != tc.wantTTLMs {
				t.Fatalf("%s cache = (%v, %v), want (%q, %v) (%s)", tc.name, resMap["cacheScope"], resMap["ttlMs"], tc.wantCacheScope, tc.wantTTLMs, gotJSON)
			}
		}
	}
	if nativeReadHooks != 1 || guardedReadHooks != 1 {
		t.Fatalf("SetCacheable read hook count mismatch: native=%d guarded=%d", nativeReadHooks, guardedReadHooks)
	}
}

type failingFlushWriter struct {
	header http.Header
	err    error
}

func (w *failingFlushWriter) Header() http.Header         { return w.header }
func (w *failingFlushWriter) WriteHeader(int)             {}
func (w *failingFlushWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *failingFlushWriter) FlushError() error           { return w.err }

type noFlushWriter struct {
	header http.Header
}

func (w *noFlushWriter) Header() http.Header         { return w.header }
func (w *noFlushWriter) WriteHeader(int)             {}
func (w *noFlushWriter) Write(b []byte) (int, error) { return len(b), nil }
