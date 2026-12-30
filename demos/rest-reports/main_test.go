package main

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
)

type reportClients struct {
	reader, gateway, job, intruder, noCert *http.Client
}

func testPKI(t *testing.T) (*tls.Config, reportClients) {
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
	serverTLS := &tls.Config{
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
	return serverTLS, reportClients{
		reader: makeClient(3, "reader.test"), gateway: makeClient(4, "gateway.test"),
		intruder: makeClient(5, "intruder.test"), job: makeClient(6, "report-job.test"), noCert: plain,
	}
}

func startTestServer(t *testing.T, cfg settings) (string, *gwauth.RESTRegistry, *bytes.Buffer, reportClients, func(tenant, sub, username string, perms []string) string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	guard, err := gwauth.New(t.Context(), gwauth.Options{
		ServiceName: serviceName,
		StaticRules: []gwauth.CallerRule{
			{Caller: "reader.test", Action: gwauth.CatalogReadAction},
			{Caller: "gateway.test", Action: gwauth.CatalogReadAction},
			{Caller: "gateway.test", Action: "report.read"},
			{Caller: "report-job.test", Action: "report.read", Mode: gwauth.ModeWorkload},
		},
		JWTPublicKeyData: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
		JWTKeyID:         "k1",
		Issuer:           "gateway",
		Audience:         "rest-reports-api",
		Logger:           gwauth.NewJSONLogger(serviceName, &out),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = guard.Close(context.Background()) })

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: priv, KeyID: "k1"}}, new(jose.SignerOptions).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, clients := testPKI(t)
	handler, reg := buildServer(guard, cfg)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = tlsCfg
	srv.StartTLS()
	t.Cleanup(srv.Close)

	sign := func(tenant, sub, username string, perms []string) string {
		now := time.Now()
		raw, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": "gateway", "aud": "rest-reports-api", "sub": sub, "tid": tenant,
			"preferred_username": username, "permissions": perms,
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	return srv.URL, reg, &out, clients, sign
}

func doReq(t *testing.T, c *http.Client, method, url, token string, body []byte, wantStatus int) (http.Header, []byte) {
	t.Helper()
	var rBody io.Reader
	if body != nil {
		rBody = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, rBody)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s %s status=%d want=%d body=%s", method, url, resp.StatusCode, wantStatus, data)
	}
	return resp.Header, data
}

type publishedOp struct {
	ResourceParam string
	Expose        bool
	Modes         []string
	ID            string
	Permission    string
	Retry         gwauth.RetryPolicy
}

func checkNoDuplicateJSONKeys(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok || seen[key] {
				return fmt.Errorf("duplicate JSON key %v", kTok)
			}
			seen[key] = true
			if err := checkNoDuplicateJSONKeys(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := checkNoDuplicateJSONKeys(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}

func parseExactRetryPolicy(raw json.RawMessage) (gwauth.RetryPolicy, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return gwauth.RetryPolicy{}, errors.New("x-retry must be a JSON object")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return gwauth.RetryPolicy{}, err
	}
	rawAllowed, hasAllowed := fields["allowed"]
	rawMax, hasMax := fields["maxRetries"]
	if len(fields) != 2 || !hasAllowed || !hasMax {
		return gwauth.RetryPolicy{}, fmt.Errorf("x-retry requires exact keys allowed and maxRetries: %s", trimmed)
	}
	var allowed *bool
	if err := json.Unmarshal(rawAllowed, &allowed); err != nil || allowed == nil {
		return gwauth.RetryPolicy{}, fmt.Errorf("x-retry.allowed must be bool: %s", rawAllowed)
	}
	dec := json.NewDecoder(bytes.NewReader(rawMax))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return gwauth.RetryPolicy{}, err
	}
	nStr, ok := tok.(json.Number)
	if !ok || strings.ContainsAny(nStr.String(), ".eE") {
		return gwauth.RetryPolicy{}, fmt.Errorf("x-retry.maxRetries must be integer: %s", rawMax)
	}
	v64, err := nStr.Int64()
	if err != nil {
		return gwauth.RetryPolicy{}, err
	}
	return gwauth.RetryPolicy{Allowed: *allowed, MaxRetries: int(v64)}, nil
}

func parseOpenAPI(raw []byte) (map[string]publishedOp, error) {
	dupDec := json.NewDecoder(bytes.NewReader(raw))
	if err := checkNoDuplicateJSONKeys(dupDec); err != nil {
		return nil, err
	}
	if _, err := dupDec.Token(); err != io.EOF {
		return nil, errors.New("trailing OpenAPI tokens")
	}
	var doc struct {
		Paths map[string]map[string]struct {
			OperationID   string          `json:"operationId"`
			Permission    string          `json:"x-permission"`
			ResourceParam string          `json:"x-resource-param"`
			Expose        *bool           `json:"x-gateway-expose"`
			Modes         []string        `json:"x-auth-modes"`
			Retry         json.RawMessage `json:"x-retry"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := map[string]publishedOp{}
	seenIDs := map[string]bool{}
	for path, methods := range doc.Paths {
		for method, op := range methods {
			key := strings.ToUpper(method) + " " + path
			if _, dup := out[key]; dup {
				return nil, fmt.Errorf("duplicate operation %s", key)
			}
			if strings.TrimSpace(op.OperationID) == "" || seenIDs[op.OperationID] {
				return nil, fmt.Errorf("missing or duplicate operationId %q on %s", op.OperationID, key)
			}
			seenIDs[op.OperationID] = true
			rp, err := parseExactRetryPolicy(op.Retry)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			if key != "GET /openapi.json" && (op.Expose == nil || len(op.Modes) == 0) {
				return nil, fmt.Errorf("missing publication metadata for %s", key)
			}
			out[key] = publishedOp{ID: op.OperationID, Permission: op.Permission, Retry: rp, ResourceParam: op.ResourceParam, Modes: op.Modes, Expose: op.Expose != nil && *op.Expose}
		}
	}
	return out, nil
}

func checkPublishedRoutes(published map[string]publishedOp, specs []gwauth.RESTRoute) error {
	want := map[string]publishedOp{
		"GET /openapi.json": {ID: "read_openapi", Permission: gwauth.CatalogReadAction, Retry: gwauth.NoRetry()},
	}
	for _, s := range specs {
		key := s.Method + " " + s.Path
		if _, dup := want[key]; dup {
			return fmt.Errorf("duplicate registered route %s", key)
		}
		want[key] = publishedOp{ID: s.ID, Permission: s.Permission, Retry: s.Retry, ResourceParam: s.ResourceParam, Modes: s.AuthModes, Expose: s.Expose}
	}
	for key, exp := range want {
		got, ok := published[key]
		if !ok {
			return fmt.Errorf("missing operation %s", key)
		}
		if got.Permission == "" || !reflect.DeepEqual(got, exp) {
			return fmt.Errorf("operation %s got=%+v want=%+v", key, got, exp)
		}
	}
	for key := range published {
		if _, ok := want[key]; !ok {
			return fmt.Errorf("unexpected extra operation %s", key)
		}
	}
	return nil
}

func TestPermissionMetadata(t *testing.T) {
	url, reg, _, clients, sign := startTestServer(t, settings{})
	_, rawDoc := doReq(t, clients.reader, "GET", url+"/openapi.json", "", nil, http.StatusOK)
	published, err := parseOpenAPI(rawDoc)
	if err != nil {
		t.Fatal(err)
	}
	specs := reg.Routes()
	if err := checkPublishedRoutes(published, specs); err != nil {
		t.Fatal(err)
	}

	delete(published, "GET /workspaces/{workspaceID}/reports/{reportID}")
	if checkPublishedRoutes(published, specs) == nil {
		t.Fatal("missing nested REST route was not caught")
	}
	published["GET /workspaces/{workspaceID}/reports/{reportID}"] = publishedOp{ID: "get_report", Permission: "", Retry: gwauth.IdempotentGETRetry(3)}
	if checkPublishedRoutes(published, specs) == nil {
		t.Fatal("blank permission was not caught")
	}
	published["GET /workspaces/{workspaceID}/reports/{reportID}"] = publishedOp{ID: "get_report", Permission: "report.write", Retry: gwauth.IdempotentGETRetry(3)}
	if checkPublishedRoutes(published, specs) == nil {
		t.Fatal("mismatched permission was not caught")
	}
	published["GET /workspaces/{workspaceID}/reports/{reportID}"] = publishedOp{ID: "get_report", Permission: "report.read", Retry: gwauth.NoRetry()}
	if checkPublishedRoutes(published, specs) == nil {
		t.Fatal("mismatched retry policy was not caught")
	}
	for _, badDoc := range []string{
		`{"paths":{"/reports":{"get":{"operationId":"list_reports","x-permission":"report.read","x-retry":{}}}}}`,
		`{"paths":{"/reports":{"get":{"operationId":"list_reports","x-permission":"report.read","x-retry":{"allowed":null,"maxRetries":0}}}}}`,
		`{"paths":{"/reports":{"get":{"operationId":"list_reports","x-permission":"report.read","x-retry":{"allowed":false,"maxRetries":null}}}}}`,
		`{"paths":{"/reports":{"get":{"operationId":"list_reports","x-permission":"report.read","x-retry":{"Allowed":false,"MaxRetries":0}}}}}`,
		`{"paths":{"/reports":{"get":{"operationId":"list_reports","x-permission":"report.read","x-retry":{"allowed":false,"maxRetries":0}},"GET":{"operationId":"list_reports2","x-permission":"report.read","x-retry":{"allowed":false,"maxRetries":0}}}}}`,
		`{"paths":{"/reports":{"get":{"operationId":"dup_id","x-permission":"report.read","x-retry":{"allowed":false,"maxRetries":0}}},"/other":{"get":{"operationId":"dup_id","x-permission":"report.read","x-retry":{"allowed":false,"maxRetries":0}}}}}`,
	} {
		if _, err := parseOpenAPI([]byte(badDoc)); err == nil {
			t.Fatalf("malformed OpenAPI accepted: %s", badDoc)
		}
	}

	if resp, err := clients.noCert.Get(url + "/openapi.json"); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("request without client certificate succeeded with HTTP %d", resp.StatusCode)
	}
	doReq(t, clients.intruder, "GET", url+"/openapi.json", "", nil, http.StatusForbidden)
	doReq(t, clients.intruder, "GET", url+"/reports", sign("local", "u-17", "alex", []string{"report.read"}), nil, http.StatusForbidden)
	doReq(t, clients.reader, "GET", url+"/reports", sign("local", "u-17", "alex", []string{"report.read"}), nil, http.StatusForbidden)
	doReq(t, clients.gateway, "POST", url+"/mcp", "", []byte(`{}`), http.StatusNotFound)
}

func assertCleanReportLogs(t *testing.T, rawLogs string, wantReadEvents int, wantUsername string) {
	t.Helper()
	readEvents := 0
	sawAccessUsername := false
	for _, line := range strings.Split(strings.TrimSpace(rawLogs), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("invalid JSON log line %q: %v", line, err)
		}
		switch entry["log_type"] {
		case "event":
			for _, forbidden := range []string{"tenant_id", "user_id", "username"} {
				if _, exists := entry[forbidden]; exists {
					t.Fatalf("user identity field %q leaked into event log: %s", forbidden, line)
				}
			}
			if entry["event"] == "report_read" {
				readEvents++
			}
		case "access":
			if entry["username"] == wantUsername {
				sawAccessUsername = true
			}
		}
	}
	if readEvents != wantReadEvents || !sawAccessUsername {
		t.Fatalf("report_read events=%d (want %d) sawAccessUsername=%v logs:\n%s", readEvents, wantReadEvents, sawAccessUsername, rawLogs)
	}
}

func TestReportsResponseErrorsAndUsernameLog(t *testing.T) {
	url, _, out, clients, sign := startTestServer(t, settings{})
	tok := sign("local", "u-17", "alex", []string{"profile.read", "report.read"})

	h, body := doReq(t, clients.gateway, "GET", url+"/reports", tok, nil, http.StatusOK)
	var listEnv struct {
		Data []report `json:"data"`
		Meta struct {
			TraceID string `json:"traceId"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(body, &listEnv); err != nil {
		t.Fatal(err)
	}
	if listEnv.Meta.TraceID != h.Get("X-Trace-Id") || len(listEnv.Data) != 1 || listEnv.Data[0].ReportID != "RPT-101" || listEnv.Data[0].Username != "alex" {
		t.Fatalf("unexpected list response: %+v", listEnv)
	}

	h, body = doReq(t, clients.gateway, "GET", url+"/workspaces/ws-eng/reports/RPT-101", tok, nil, http.StatusOK)
	var itemEnv struct {
		Data report `json:"data"`
		Meta struct {
			TraceID string `json:"traceId"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(body, &itemEnv); err != nil {
		t.Fatal(err)
	}
	if itemEnv.Meta.TraceID != h.Get("X-Trace-Id") || itemEnv.Data.WorkspaceID != "ws-eng" || itemEnv.Data.ReportID != "RPT-101" || itemEnv.Data.Username != "alex" {
		t.Fatalf("unexpected report item: %+v", itemEnv)
	}

	h403, body403 := doReq(t, clients.gateway, "GET", url+"/workspaces/ws-ops/reports/RPT-202", tok, nil, http.StatusForbidden)
	var p403 struct {
		Code    string `json:"code"`
		TraceID string `json:"traceId"`
	}
	if err := json.Unmarshal(body403, &p403); err != nil {
		t.Fatal(err)
	}
	if h403.Get("Content-Type") != "application/problem+json" || p403.Code != "ACCESS_DENIED" || p403.TraceID != h403.Get("X-Trace-Id") {
		t.Fatalf("unexpected 403 problem: %+v", p403)
	}

	h404, body404 := doReq(t, clients.gateway, "GET", url+"/workspaces/ws-eng/reports/RPT-999", tok, nil, http.StatusNotFound)
	var p404 struct {
		Code    string `json:"code"`
		Detail  string `json:"detail"`
		TraceID string `json:"traceId"`
	}
	if err := json.Unmarshal(body404, &p404); err != nil {
		t.Fatal(err)
	}
	if h404.Get("Content-Type") != "application/problem+json" || p404.Code != "REPORT_NOT_FOUND" || p404.Detail != "The requested report was not found." || p404.TraceID != h404.Get("X-Trace-Id") {
		t.Fatalf("unexpected 404 problem: %+v", p404)
	}

	doReq(t, clients.gateway, "GET", url+"/reports", sign("local", "u-17", "alex", []string{"profile.read"}), nil, http.StatusForbidden)

	assertCleanReportLogs(t, out.String(), 1, "alex")
}

func TestReportJobScopeAndAudit(t *testing.T) {
	url, _, out, clients, sign := startTestServer(t, settings{})
	h, body := doReq(t, clients.job, "GET", url+"/reports?workspaceID=ws-ops", "", nil, http.StatusOK)
	var result struct {
		Data map[string]any
		Meta struct{ TraceID string }
	}
	traceID := h.Get("X-Trace-Id")
	want := map[string]any{"workspaceId": "ws-eng", "reportCount": float64(1)}
	if json.Unmarshal(body, &result) != nil || !reflect.DeepEqual(result.Data, want) || len(traceID) != 32 || traceID != result.Meta.TraceID {
		t.Fatal("workload did not receive only its fixed workspace count and trace")
	}
	token := sign("local", "u-17", "alex", []string{"report.read"})
	decisions := map[string]string{traceID: "allow"}
	for _, denied := range []struct{ path, bearer string }{
		{"/reports", token},
		{"/workspaces/ws-eng/reports/RPT-101", ""},
		{"/openapi.json", ""},
	} {
		headers, raw := doReq(t, clients.job, "GET", url+denied.path, denied.bearer, nil, http.StatusForbidden)
		var problem struct{ Code, TraceID string }
		if json.Unmarshal(raw, &problem) != nil || problem.Code != "ACCESS_DENIED" || problem.TraceID == "" ||
			problem.TraceID != headers.Get("X-Trace-Id") || headers.Get("Content-Type") != "application/problem+json" {
			t.Fatalf("unexpected denial response for %s", denied.path)
		}
		decisions[problem.TraceID] = "deny"
	}
	if len(decisions) != 4 || strings.Contains(out.String(), token) {
		t.Fatal("missing unique request trace or token in logs")
	}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		if record["event"] == "report_list" || record["event"] == "report_read" {
			t.Fatal("job reached user business logic")
		}
		if record["log_type"] != "access" {
			continue
		}
		trace, _ := record["trace_id"].(string)
		if decisions[trace] == "" || record["decision"] != decisions[trace] || record["caller"] != "report-job.test" ||
			record["tenant_id"] != "" || record["user_id"] != "" || record["username"] != "" {
			t.Fatal("missing or incorrect workload audit")
		}
		if record["auth_mode"] != "workload" {
			t.Fatal("report access did not identify the workload")
		}
		delete(decisions, trace)
	}
	if len(decisions) != 0 {
		t.Fatalf("missing %d job audit entries", len(decisions))
	}
}

func TestPTDelayAndFailure(t *testing.T) {
	const delay = 25 * time.Millisecond
	url, _, out, clients, sign := startTestServer(t, settings{ptDelay: delay, ptFailEvery: 2})
	tok := sign("local", "u-17", "alex", []string{"report.read"})
	doReq(t, clients.gateway, "GET", url+"/reports", tok, nil, http.StatusOK)
	doReq(t, clients.gateway, "GET", url+"/workspaces/ws-ops/reports/RPT-202", tok, nil, http.StatusForbidden)
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable, http.StatusOK} {
		start := time.Now()
		doReq(t, clients.gateway, "GET", url+"/workspaces/ws-eng/reports/RPT-101", tok, nil, status)
		if time.Since(start) < delay {
			t.Fatalf("missing delay for HTTP %d", status)
		}
	}
	assertCleanReportLogs(t, out.String(), 2, "alex")
}

func TestLoadSettingsValidation(t *testing.T) {
	const validYAML = `listen: "127.0.0.1:8446"
healthListen: "127.0.0.1:8081"
permissions: permissions.yaml
issuer: https://gateway.example.com/internal
audience: rest-reports-api
tls:
  cert: tls.crt
  key: tls.key
  ca: ca.crt
  dns: rest-reports.business.svc.cluster.local
  companyDNS: rest-reports.internal.company.com
verify:
  publicKey: internal.pem
  kid: internal-1
`
	dir := t.TempDir()
	file := filepath.Join(dir, "rest-reports.yaml")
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
		validYAML + "metrics: \":9096\"\n",
		validYAML + "---\nlisten: \"127.0.0.1:8447\"\n",
		strings.Replace(validYAML, `listen: "127.0.0.1:8446"`, `listen: ""`, 1),
		strings.Replace(validYAML, `healthListen: "127.0.0.1:8081"`, `healthListen: "127.0.0.1:8446"`, 1),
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
