package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/testkit"
)

type entraMock struct {
	provider      *testkit.Provider
	wantSecret    atomic.Value
	tokenCalls    atomic.Int32
	refreshCalls  atomic.Int32
	transport     http.RoundTripper
	lastTokenForm atomic.Value
}

func newEntraMock(t *testing.T, secret string) *entraMock {
	t.Helper()
	p := testkit.NewProvider(t)
	m := &entraMock{provider: p}
	m.wantSecret.Store(secret)
	tokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+testkit.Tenant+"/oauth2/v2.0/token" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.lastTokenForm.Store(r.PostForm)
		if r.PostForm.Get("client_id") != testkit.Application || r.PostForm.Get("client_secret") != m.wantSecret.Load().(string) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
			return
		}
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			if r.PostForm.Get("code") != "entra-auth-code" || r.PostForm.Get("code_verifier") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if m.tokenCalls.Add(1) > 1 {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  p.Token(t, nil),
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": "entra-refresh-1",
			})
		case "refresh_token":
			if r.PostForm.Get("refresh_token") != "entra-refresh-1" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			m.refreshCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  p.Token(t, map[string]any{"oid": "entra-alex"}),
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": "entra-refresh-2",
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(tokenSrv.Close)
	tokenAddr, _ := url.Parse(tokenSrv.URL)
	m.transport = testkit.RoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/"+testkit.Tenant+"/oauth2/v2.0/token" {
			req = req.Clone(req.Context())
			req.URL.Host = tokenAddr.Host
			return tokenSrv.Client().Transport.RoundTrip(req)
		}
		return p.Transport.RoundTrip(req)
	})
	return m
}

func makeBrokerFiles(t *testing.T, secret string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	secFile := filepath.Join(dir, "client-secret")
	keyFile := filepath.Join(dir, "state-key")
	key := make([]byte, 32)
	_, err := rand.Read(key)
	testkit.Check(t, err)
	testkit.Check(t, os.WriteFile(secFile, []byte(secret+"\n"), 0600))
	testkit.Check(t, os.WriteFile(keyFile, []byte(hex.EncodeToString(key)+"\n"), 0600))
	return secFile, keyFile
}

func TestOAuthBrokerMultiReplicaFlowAndSecurity(t *testing.T) {
	mock := newEntraMock(t, "entra-secret-v1")
	secFile, keyFile := makeBrokerFiles(t, "entra-secret-v1")
	cfg := config.Entra{
		Tenant: testkit.Tenant, Application: testkit.Application, Scope: "gateway.access",
		OAuth: &config.EntraOAuth{
			PublicURL:           "https://gateway.internal.company.com",
			IssuerURL:           "https://auth.internal.company.com",
			ClientSecretFile:    secFile,
			StateKeyFile:        keyFile,
			AllowedRedirectURIs: []string{"https://vscode.dev/redirect"},
		},
	}
	entraA, err := NewEntra(t.Context(), cfg, mock.transport)
	testkit.Check(t, err)
	entraB, err := NewEntra(t.Context(), cfg, mock.transport)
	testkit.Check(t, err)
	// Two independent replicas sharing only the mounted secret files (zero shared memory/DB).
	replicaA, err := NewOAuthBroker(entraA, *cfg.OAuth)
	testkit.Check(t, err)
	replicaB, err := NewOAuthBroker(entraB, *cfg.OAuth)
	testkit.Check(t, err)

	// 1. Metadata reflects split publicURL (resource) vs issuerURL (auth server).
	resMeta := replicaA.ResourceMetadata("/mcp/orders")
	if resMeta["resource"] != "https://gateway.internal.company.com/mcp/orders" {
		t.Fatalf("unexpected resource: %v", resMeta)
	}
	asMeta := replicaA.AuthServerMetadata()
	if asMeta["issuer"] != "https://auth.internal.company.com" || asMeta["registration_endpoint"] != "https://auth.internal.company.com/oauth/register" {
		t.Fatalf("unexpected auth server metadata: %v", asMeta)
	}

	// 2. Reject unsafe redirect URIs on DCR.
	for _, bad := range []string{"http://evil.example.com/cb", "https://evil.example.com/cb", "http://127.0.0.1:8080/cb#frag"} {
		if _, err := replicaA.Register(RegisterRequest{ClientName: "bad", RedirectURIs: []string{bad}}); err == nil {
			t.Fatalf("accepted unsafe redirect URI %q", bad)
		}
	}

	// 3. Register valid harness on Replica A (loopback + allowlisted https).
	reg, err := replicaA.Register(RegisterRequest{
		ClientName:   "claude-code",
		RedirectURIs: []string{"http://127.0.0.1:43210/callback", "https://vscode.dev/redirect"},
	})
	testkit.Check(t, err)
	if !strings.HasPrefix(reg.ClientID, dcrPrefix) || reg.TokenEndpointAuthMethod != "none" {
		t.Fatal("unexpected registration response")
	}

	prepare := func(q url.Values) (Consent, error) {
		return replicaA.Prepare(q, func(group string) bool { return group == "orders" })
	}
	const resource = "https://gateway.internal.company.com/mcp/orders"
	// 4. Reject missing or non-S256 PKCE and mismatched resource on Authorize.
	verifier := "test-pkce-verifier-with-enough-entropy-1234567890"
	challenge := pkceS256(verifier)
	if _, err := prepare(url.Values{"response_type": {"code"}, "client_id": {reg.ClientID}, "redirect_uri": {"http://127.0.0.1:43210/callback"}, "code_challenge": {challenge}, "code_challenge_method": {"plain"}}); err == nil {
		t.Fatal("accepted plain PKCE method")
	}
	if _, err := prepare(url.Values{"response_type": {"code"}, "client_id": {reg.ClientID}, "redirect_uri": {"http://127.0.0.1:43210/callback"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}, "resource": {"https://evil.example.com/mcp/orders"}}); err == nil {
		t.Fatal("accepted foreign resource target")
	}

	// 5. Authorize on Replica A -> redirects to Entra with callback pointing at IssuerURL.
	consent, err := prepare(url.Values{
		"response_type":         {"code"},
		"client_id":             {reg.ClientID},
		"redirect_uri":          {"http://127.0.0.1:43210/callback"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"harness-csrf-123"},
		"resource":              {"https://gateway.internal.company.com/mcp/orders"},
	})
	testkit.Check(t, err)
	if _, _, err := replicaB.Decide(consent.Ticket, "wrong", true); err == nil {
		t.Fatal("consent without browser nonce")
	}
	entraAuthURL, cookie, err := replicaB.Decide(consent.Ticket, consent.Nonce, true)
	testkit.Check(t, err)
	parsedAuth, err := url.Parse(entraAuthURL)
	testkit.Check(t, err)
	if parsedAuth.Host != "login.microsoftonline.com" || parsedAuth.Query().Get("redirect_uri") != "https://auth.internal.company.com/oauth/callback" {
		t.Fatal("unexpected Entra authorize URL")
	}
	upstreamState := parsedAuth.Query().Get("state")

	// 6. Entra callback lands on Replica B (different replica!).
	callback := url.Values{"state": {upstreamState}, "code": {"entra-auth-code"}}
	if _, err := replicaB.Callback(callback, "wrong"); err == nil {
		t.Fatal("accepted callback from different browser")
	}
	harnessRedirect, err := replicaB.Callback(callback, cookie)
	testkit.Check(t, err)
	if mock.tokenCalls.Load() != 0 {
		t.Fatal("callback redeemed upstream code before PKCE")
	}
	parsedHarness, err := url.Parse(harnessRedirect)
	testkit.Check(t, err)
	if parsedHarness.Host != "127.0.0.1:43210" || parsedHarness.Query().Get("state") != "harness-csrf-123" {
		t.Fatal("unexpected harness redirect")
	}
	gwCode := parsedHarness.Query().Get("code")

	// 7. Reject wrong PKCE verifier, wrong redirect_uri, or wrong client_id on Token exchange.
	if _, _, err := replicaA.Token(t.Context(), url.Values{"resource": {resource}, "grant_type": {"authorization_code"}, "code": {gwCode}, "client_id": {reg.ClientID}, "redirect_uri": {"http://127.0.0.1:43210/callback"}, "code_verifier": {strings.Repeat("a", 43)}}); err == nil {
		t.Fatal("accepted wrong PKCE verifier")
	}
	if _, _, err := replicaA.Token(t.Context(), url.Values{"resource": {resource}, "grant_type": {"authorization_code"}, "code": {gwCode}, "client_id": {reg.ClientID}, "redirect_uri": {"https://vscode.dev/redirect"}, "code_verifier": {verifier}}); err == nil {
		t.Fatal("accepted mismatched redirect_uri")
	}

	// 8. Valid Token exchange back on Replica A succeeds and returns a verified Entra token.
	form := url.Values{"resource": {resource},
		"grant_type":    {"authorization_code"},
		"code":          {gwCode},
		"client_id":     {reg.ClientID},
		"redirect_uri":  {"http://127.0.0.1:43210/callback"},
		"code_verifier": {verifier},
	}
	other, err := replicaB.Register(RegisterRequest{RedirectURIs: reg.RedirectURIs})
	testkit.Check(t, err)
	form.Set("client_id", other.ClientID)
	if _, _, err := replicaA.Token(t.Context(), form); err == nil {
		t.Fatal("wrong client exchanged code")
	}
	form.Set("client_id", reg.ClientID)
	form.Set("resource", "https://gateway.internal.company.com/mcp/support")
	if _, _, err := replicaA.Token(t.Context(), form); err == nil {
		t.Fatal("changed resource")
	}
	form.Set("resource", resource)
	tok, tokUser, err := replicaA.Token(t.Context(), form)
	testkit.Check(t, err)
	if tok.TokenType != "Bearer" || tok.AccessToken == "" || !strings.HasPrefix(tok.RefreshToken, refreshPrefix) || tokUser.ID != "entra-alex" {
		t.Fatal("unexpected token response")
	}

	if mock.tokenCalls.Load() != 1 {
		t.Fatal("unexpected upstream exchange count")
	}
	if _, _, err := replicaB.Token(t.Context(), form); err == nil {
		t.Fatal("replayed code across replicas")
	}
	if u, err := replicaB.Authenticate(t.Context(), tok.AccessToken, "/mcp/orders"); err != nil ||
		u.AuthSource != SourceBroker || u.ConfidentialClient || u.ClientID != "mcp-"+pkceS256(reg.ClientID) ||
		tokUser.AuthSource != SourceBroker || tokUser.ConfidentialClient {
		t.Fatal("wrong broker identity", err)
	}
	for _, path := range []string{"/mcp/support", "/orders"} {
		if _, err := replicaB.Authenticate(t.Context(), tok.AccessToken, path); err == nil {
			t.Fatal("access token escaped resource", path)
		}
	}
	if u, err := replicaB.Authenticate(t.Context(), mock.provider.Token(t, nil), "/orders"); err != nil ||
		u.AuthSource != SourceEntraDirect || !u.ConfidentialClient || u.ClientID != testkit.ClientID {
		t.Fatal("direct Entra token", err)
	}
	for _, f := range []url.Values{
		{"grant_type": {"refresh_token"}, "client_id": {other.ClientID}, "refresh_token": {tok.RefreshToken}},
		{"grant_type": {"refresh_token"}, "client_id": {reg.ClientID}, "refresh_token": {"entra-refresh-1"}},
		{"grant_type": {"refresh_token"}, "client_id": {reg.ClientID}, "refresh_token": {tok.RefreshToken}, "resource": {resource + "x"}},
	} {
		if _, _, err := replicaB.Token(t.Context(), f); err == nil {
			t.Fatal("invalid refresh accepted")
		}
	}
	// 9. Hot-rotate Entra client secret and verify refresh_token uses the rotated secret.
	mock.wantSecret.Store("entra-secret-v2")
	testkit.Check(t, os.WriteFile(secFile, []byte("entra-secret-v2\n"), 0600))
	changed, err := replicaB.Reload()
	testkit.Check(t, err)
	if !changed {
		t.Fatal("expected secret reload to report change")
	}
	refreshed, _, err := replicaB.Token(t.Context(), url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {reg.ClientID},
		"refresh_token": {tok.RefreshToken},
	})
	testkit.Check(t, err)
	if !strings.HasPrefix(refreshed.RefreshToken, refreshPrefix) || refreshed.RefreshToken == tok.RefreshToken || mock.refreshCalls.Load() != 1 {
		t.Fatal("unexpected refreshed token")
	}
	if u, err := replicaB.Authenticate(t.Context(), refreshed.AccessToken, "/mcp/orders"); err != nil ||
		u.AuthSource != SourceBroker || u.ClientID != tokUser.ClientID || u.ConfidentialClient {
		t.Fatal("refresh changed broker identity", err)
	}

	// 10. Expired state and expired code are rejected.
	originalKey := strings.TrimSpace(string(testkit.Read(t, keyFile)))
	calls := mock.tokenCalls.Load()
	replicaB.now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	if _, err := replicaB.Callback(callback, cookie); err == nil {
		t.Fatal("accepted expired state")
	}
	if _, _, err := replicaB.Token(t.Context(), url.Values{"resource": {resource}, "grant_type": {"authorization_code"}, "code": {gwCode}, "client_id": {reg.ClientID}, "redirect_uri": {"http://127.0.0.1:43210/callback"}, "code_verifier": {verifier}}); err == nil {
		t.Fatal("accepted expired code")
	}
	if mock.tokenCalls.Load() != calls {
		t.Fatal("expired code reached Entra")
	}
	testkit.Check(t, os.WriteFile(keyFile, []byte("invalid"), 0600))
	if changed, err := replicaA.Reload(); err == nil || changed {
		t.Fatal("invalid state key was published")
	}
	if _, err := replicaA.Authenticate(t.Context(), tok.AccessToken, "/mcp/orders"); err != nil {
		t.Fatal("lost last good state key")
	}
	nextKey := strings.Repeat("ac", 32)
	testkit.Check(t, os.WriteFile(keyFile, []byte(nextKey+"\n"+originalKey), 0600))
	if changed, err := replicaA.Reload(); err != nil || !changed {
		t.Fatal("failed to stage key overlap")
	}
	if _, err := replicaA.Authenticate(t.Context(), tok.AccessToken, "/mcp/orders"); err != nil {
		t.Fatal("old ticket invalid during overlap")
	}
	if _, _, err := replicaA.Token(t.Context(), url.Values{"grant_type": {"refresh_token"}, "client_id": {reg.ClientID}, "refresh_token": {tok.RefreshToken}}); err != nil {
		t.Fatal("refresh during key overlap", err)
	}
	testkit.Check(t, os.WriteFile(keyFile, []byte(nextKey), 0600))
	if changed, err := replicaA.Reload(); err != nil || !changed {
		t.Fatal("state key did not rotate")
	}
	state := replicaA.State.Snapshot()
	if !state.Success || state.Revision != "unavailable" || state.Reloads != 2 || state.Rejections != 1 {
		t.Fatal(state)
	}
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	replicaA.Watch(ctx, slog.New(slog.NewJSONHandler(&out, nil)))
	if !strings.Contains(out.String(), `"revision":"unavailable"`) || strings.Contains(out.String(), nextKey) || strings.Contains(out.String(), originalKey) || strings.Contains(out.String(), "entra-secret") {
		t.Fatal("unsafe broker events")
	}
	if _, err := replicaA.Authenticate(t.Context(), tok.AccessToken, "/mcp/orders"); err == nil {
		t.Fatal("old ticket still valid after changing state key")
	}
}

func TestPreauthorizedLoginBoundaries(t *testing.T) {
	mock := newEntraMock(t, "test-secret")
	secret, key := makeBrokerFiles(t, "test-secret")
	base := config.EntraOAuth{PublicURL: "https://gateway.example.com", IssuerURL: "https://auth.example.com", ClientSecretFile: secret, StateKeyFile: key}
	cfg := config.Entra{Tenant: testkit.Tenant, Application: testkit.Application, Scope: "gateway.access"}
	e, err := NewEntra(t.Context(), cfg, mock.transport)
	testkit.Check(t, err)
	broker := func(clients map[string][]string) *OAuthBroker {
		opts := base
		opts.PreauthorizedClients = clients
		b, err := NewOAuthBroker(e, opts)
		testkit.Check(t, err)
		return b
	}
	clients := map[string][]string{
		"vscode-copilot": {"https://vscode.dev/redirect", "http://127.0.0.1/", "http://[::1]/"},
		"minikube-check": {"http://127.0.0.1/callback"},
	}
	a, b := broker(clients), broker(clients)
	other := broker(map[string][]string{"minikube-check": clients["minikube-check"]})
	const redirect = "http://127.0.0.1:33418/"
	const verifier = "test-pkce-verifier-with-enough-entropy-1234567890"
	const id = "vscode-copilot"
	resource := base.PublicURL + "/mcp/orders"
	req := RegisterRequest{ClientName: id, RedirectURIs: []string{redirect}}
	if _, err := a.Register(req); err == nil {
		t.Fatal("DCR available")
	}
	legacy := broker(nil)
	dcr, err := legacy.Register(req)
	testkit.Check(t, err)
	group := func(g string) bool { return g == "orders" }
	q := url.Values{"client_id": {id}, "response_type": {"code"}, "redirect_uri": {redirect}, "resource": {resource},
		"state": {"test-state"}, "code_challenge_method": {"S256"}, "code_challenge": {pkceS256(verifier)}}
	if _, _, err := legacy.DirectAuthorize(q, group); err == nil {
		t.Fatal("skipped dynamic consent")
	}
	for field, values := range map[string][]string{
		"client_id":             {"", "other", dcr.ClientID, "minikube-check"},
		"redirect_uri":          {"https://vscode.dev/redirect/", "https://other.example.com/redirect", "http://127.0.0.1:33418/callback", "http://127.0.0.1:0/", "http://127.0.0.1:65536/", "http://127.0.0.1:33418/?x", "http://127.0.0.1:33418/#", "http://user@127.0.0.1:33418/", "http://localhost:33418/", "http://127.0.0.1.example.com:33418/"},
		"code_challenge_method": {"plain", ""}, "code_challenge": {"short"}, "state": {""}, "resource": {base.PublicURL, base.PublicURL + "/mcp/other"},
	} {
		old := q.Get(field)
		for _, value := range values {
			q.Set(field, value)
			if _, _, err := a.DirectAuthorize(q, group); err == nil {
				t.Fatalf("accepted invalid %s", field)
			}
		}
		q.Set(field, old)
	}
	for _, cb := range []string{"https://vscode.dev/redirect", "http://[::1]:52821/", "http://127.0.0.1:52140/"} {
		q.Set("redirect_uri", cb)
		_, _, err := a.DirectAuthorize(q, group)
		testkit.Check(t, err)
	}
	q.Set("redirect_uri", redirect)
	target, cookie, err := a.DirectAuthorize(q, group)
	testkit.Check(t, err)
	u, err := url.Parse(target)
	testkit.Check(t, err)
	cb := url.Values{"state": {u.Query().Get("state")}, "code": {"entra-auth-code"}}
	if _, err := other.Callback(cb, cookie); err == nil {
		t.Fatal("removed client received callback")
	}
	if _, err := b.Callback(cb, "wrong"); err == nil {
		t.Fatal("callback missing browser binding")
	}
	location, err := b.Callback(cb, cookie)
	testkit.Check(t, err)
	returned, err := url.Parse(location)
	testkit.Check(t, err)
	if returned.Query().Get("state") != "test-state" {
		t.Fatal("client state lost")
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "redirect_uri": {redirect}, "code": {returned.Query().Get("code")}, "code_verifier": {verifier}}
	for field, wrong := range map[string]string{"client_id": "minikube-check", "redirect_uri": "http://127.0.0.1:33419/", "code_verifier": strings.Repeat("x", 43)} {
		old := form.Get(field)
		form.Set(field, wrong)
		if _, _, err := a.Token(t.Context(), form); err == nil {
			t.Fatal("accepted wrong " + field)
		}
		form.Set(field, old)
	}
	if mock.tokenCalls.Load() != 0 {
		t.Fatal("invalid exchange sent to Entra")
	}
	tokens, _, err := a.Token(t.Context(), form)
	testkit.Check(t, err)
	if _, err := b.Authenticate(t.Context(), tokens.AccessToken, "/mcp/orders"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Authenticate(t.Context(), tokens.AccessToken, "/mcp/support"); err == nil {
		t.Fatal("cross-group token")
	}
	if _, err := other.Authenticate(t.Context(), tokens.AccessToken, "/mcp/orders"); err == nil {
		t.Fatal("retired client retained access")
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {tokens.RefreshToken}}
	if _, _, err := other.Token(t.Context(), refresh); err == nil {
		t.Fatal("retired client refreshed")
	}
	_, _, err = b.Token(t.Context(), refresh)
	testkit.Check(t, err)
}

func TestOAuthBrokerShortOuterExpiryCapsInternalJWT(t *testing.T) {
	p := testkit.NewProvider(t)
	var expiresIn atomic.Int32
	expiresIn.Store(5)
	tokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  p.Token(t, map[string]any{"oid": "entra-alex"}),
			"token_type":    "Bearer",
			"expires_in":    expiresIn.Load(),
			"refresh_token": "entra-refresh-short",
		})
	}))
	defer tokenSrv.Close()
	tokenAddr, _ := url.Parse(tokenSrv.URL)
	tr := testkit.RoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/"+testkit.Tenant+"/oauth2/v2.0/token" {
			req = req.Clone(req.Context())
			req.URL.Host = tokenAddr.Host
			return tokenSrv.Client().Transport.RoundTrip(req)
		}
		return p.Transport.RoundTrip(req)
	})

	secFile, keyFile := makeBrokerFiles(t, "secret")
	cfg := config.Entra{
		Tenant: testkit.Tenant, Application: testkit.Application, Scope: "gateway.access",
		OAuth: &config.EntraOAuth{
			PublicURL:            "https://gateway.internal.company.com",
			IssuerURL:            "https://auth.internal.company.com",
			ClientSecretFile:     secFile,
			StateKeyFile:         keyFile,
			PreauthorizedClients: map[string][]string{"vscode-copilot": {"https://vscode.dev/redirect"}},
		},
	}
	entraV, err := NewEntra(t.Context(), cfg, tr)
	testkit.Check(t, err)
	broker, err := NewOAuthBroker(entraV, *cfg.OAuth)
	testkit.Check(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	broker.now = func() time.Time { return now }

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "internal.key")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	testkit.Check(t, err)
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	testkit.Check(t, err)
	testkit.Check(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER}), 0600))
	signer, err := NewSigner(config.Signing{Issuer: "https://gw.test/internal", Kid: "k1", SigningKey: keyPath})
	testkit.Check(t, err)

	verifier := strings.Repeat("v", 43)
	q := url.Values{
		"response_type": {"code"}, "client_id": {"vscode-copilot"},
		"redirect_uri":   {"https://vscode.dev/redirect"},
		"code_challenge": {pkceS256(verifier)}, "code_challenge_method": {"S256"},
		"state": {"s1"}, "resource": {"https://gateway.internal.company.com/mcp/notes"},
	}
	target, stateCookie, err := broker.DirectAuthorize(q, func(g string) bool { return g == "notes" })
	testkit.Check(t, err)
	u, _ := url.Parse(target)
	loc, err := broker.Callback(url.Values{"state": {u.Query().Get("state")}, "code": {"c1"}}, stateCookie)
	testkit.Check(t, err)
	ret, _ := url.Parse(loc)

	// 1) Authorization code exchange with 5s outer expires_in vs 600s inner Entra JWT.
	tokRes, _, err := broker.Token(t.Context(), url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"vscode-copilot"},
		"redirect_uri": {"https://vscode.dev/redirect"}, "code": {ret.Query().Get("code")},
		"code_verifier": {verifier},
	})
	testkit.Check(t, err)
	outerDeadline := now.Add(5 * time.Second)
	authedUser, err := broker.Authenticate(t.Context(), tokRes.AccessToken, "/mcp/notes")
	testkit.Check(t, err)
	if !authedUser.Expires.Equal(outerDeadline) {
		t.Fatalf("auth-code User.Expires = %v, want %v", authedUser.Expires, outerDeadline)
	}
	internalRaw, err := signer.Internal(authedUser, "notes-api", []string{"note.read"})
	testkit.Check(t, err)
	parts := strings.Split(internalRaw, ".")
	var claims struct {
		Exp int64 `json:"exp"`
	}
	payloadBytes, err := decodeBase64URLTest(parts[1])
	testkit.Check(t, err)
	testkit.Check(t, json.Unmarshal(payloadBytes, &claims))
	if claims.Exp > outerDeadline.Unix() {
		t.Fatalf("internal JWT exp %d exceeded outer broker token exp %d", claims.Exp, outerDeadline.Unix())
	}

	// 2) Refresh token exchange with 4s outer expires_in also caps User.Expires and internal JWT exp.
	expiresIn.Store(4)
	refRes, _, err := broker.Token(t.Context(), url.Values{
		"grant_type": {"refresh_token"}, "client_id": {"vscode-copilot"},
		"refresh_token": {tokRes.RefreshToken},
	})
	testkit.Check(t, err)
	refUser, err := broker.Authenticate(t.Context(), refRes.AccessToken, "/mcp/notes")
	testkit.Check(t, err)
	if !refUser.Expires.Equal(now.Add(4 * time.Second)) {
		t.Fatalf("refresh User.Expires = %v, want %v", refUser.Expires, now.Add(4*time.Second))
	}
}

func decodeBase64URLTest(seg string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(seg)
}
