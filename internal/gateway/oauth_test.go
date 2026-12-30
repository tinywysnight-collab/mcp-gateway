package gateway

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/testkit"
)

func TestGatewayEntraOAuthBrokerEndToEnd(t *testing.T) {
	t.Run("preauthorized", func(t *testing.T) { exerciseBroker(t, true, "/mcp/notes") })
	t.Run("preauthorized-workspace", func(t *testing.T) { exerciseBroker(t, true, "/mcp/workspace") })
	t.Run("dynamic", func(t *testing.T) { exerciseBroker(t, false, "/mcp/notes") })
}

func exerciseBroker(t *testing.T, direct bool, path string) {
	dir := t.TempDir()
	testkit.Check(t, demokit.GenerateLegacy(dir, "../../review", demokit.DefaultPorts()))
	// Add Entra group mapping to permissions.yaml.
	permPath := filepath.Join(dir, "gateway", "permissions.yaml")
	permRaw := testkit.Read(t, permPath)
	permRaw = append(permRaw, []byte("\nentraGroupRoles:\n  \""+testkit.Tenant+"\":\n    notes: [NotesReader]\n    projects: [ProjectsReader]\n")...)
	testkit.Write(t, permPath, permRaw)

	// Prepare Entra OAuth secret files.
	secFile := filepath.Join(dir, "gateway", "entra-client-secret")
	keyFile := filepath.Join(dir, "gateway", "entra-state-key")
	key := make([]byte, 32)
	_, err := rand.Read(key)
	testkit.Check(t, err)
	const secretMarker = "super-sensitive-entra-client-secret-marker"
	keyMarker := hex.EncodeToString(key)
	testkit.Check(t, os.WriteFile(secFile, []byte(secretMarker+"\n"), 0600))
	testkit.Check(t, os.WriteFile(keyFile, []byte(keyMarker+"\n"), 0600))

	// Mock Entra OIDC + Token endpoint.
	p := testkit.NewProvider(t)
	var upstreamFailure atomic.Bool
	tokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+testkit.Tenant+"/oauth2/v2.0/token" {
			http.NotFound(w, r)
			return
		}
		if upstreamFailure.Load() {
			w.WriteHeader(503)
			_, _ = w.Write([]byte("sensitive-provider-reason"))
			return
		}
		_ = r.ParseForm()
		if r.PostForm.Get("client_secret") != secretMarker || r.PostForm.Get("code") != "entra-code-ok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": p.Token(t, map[string]any{"azp": testkit.Application, "groups": []string{"notes"}}),
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	t.Cleanup(tokenSrv.Close)
	tokenAddr, _ := url.Parse(tokenSrv.URL)
	transport := testkit.RoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/"+testkit.Tenant+"/oauth2/v2.0/token" {
			req = req.Clone(req.Context())
			req.URL.Host = tokenAddr.Host
			return tokenSrv.Client().Transport.RoundTrip(req)
		}
		return p.Transport.RoundTrip(req)
	})

	t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)
	cfg, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + filepath.Join(dir, "gateway", "gateway.yaml")})
	testkit.Check(t, err)
	cfg.Mode = "entra"
	cfg.Local = nil
	cfg.Entra = &config.Entra{
		Tenant: testkit.Tenant, Application: testkit.Application, Scope: "gateway.access",
		OAuth: &config.EntraOAuth{
			PublicURL: "https://gateway.internal.company.com", IssuerURL: "https://auth.internal.company.com",
			ClientSecretFile:      secFile,
			StateKeyFile:          keyFile,
			AllowedBrowserOrigins: []string{"https://vscode.dev"},
		},
	}

	if direct {
		cfg.Entra.OAuth.PreauthorizedClients = map[string][]string{"vscode-copilot": {"http://127.0.0.1/cb"}}
	}
	var logs bytes.Buffer
	gw, err := New(t.Context(), cfg, &logs, transport)
	testkit.Check(t, err)
	defer gw.Close()
	srv := httptest.NewTLSServer(gw.Handler())
	defer srv.Close()
	client := srv.Client()
	client.Jar, err = cookiejar.New(nil)
	testkit.Check(t, err)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	// 1. Each group advertises its own resource metadata.
	metaPath := "/.well-known/oauth-protected-resource" + path
	resource := cfg.Entra.OAuth.PublicURL + path
	h, _ := testkit.Request(t, client, "POST", srv.URL+path, "", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`), http.StatusUnauthorized)
	wantWWW := `Bearer resource_metadata="` + cfg.Entra.OAuth.PublicURL + metaPath + `", scope="api://` + testkit.Application + `/gateway.access"`
	if got := h.Get("WWW-Authenticate"); got != wantWWW {
		t.Fatalf("WWW-Authenticate = %q, want %q", got, wantWWW)
	}

	// 2. Protected resource & authorization server metadata work; unknown group returns 404.
	_, body := testkit.Request(t, client, "GET", srv.URL+metaPath, "", nil, http.StatusOK)
	if !strings.Contains(string(body), `"resource":"`+resource+`"`) {
		t.Fatalf("unexpected protected resource metadata: %s", body)
	}
	testkit.Request(t, client, "GET", srv.URL+"/.well-known/oauth-protected-resource/mcp/unknown", "", nil, http.StatusNotFound)
	_, asBody := testkit.Request(t, client, "GET", srv.URL+"/.well-known/oauth-authorization-server", "", nil, http.StatusOK)
	var reg struct {
		ClientID string `json:"client_id"`
	}
	if direct {
		if bytes.Contains(asBody, []byte("registration_endpoint")) {
			t.Fatal("internal mode advertised dynamic registration")
		}
		testkit.Request(t, client, "POST", srv.URL+"/oauth/register", "", nil, 404)
		h, _ := testkit.Request(t, client, "POST", srv.URL+"/oauth/authorize", "", nil, 405)
		if h.Get("Allow") != "GET" {
			t.Fatal("consent handler exposed")
		}
		reg.ClientID = "vscode-copilot"
	} else {
		if !strings.Contains(string(asBody), `"https://auth.internal.company.com/oauth/register"`) {
			t.Fatal("missing registration_endpoint in AS metadata")
		}
		_, regBody := testkit.Request(t, client, "POST", srv.URL+"/oauth/register", "", []byte(`{"client_name":"cursor","redirect_uris":["http://127.0.0.1:54321/cb"]}`), http.StatusCreated)
		testkit.Check(t, json.Unmarshal(regBody, &reg))
	}

	const verifierMarker = "pkce-verifier-secret-marker-abcdefghijklmnopqrstuvwxyz"
	sum := sha256.Sum256([]byte(verifierMarker))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authParams := url.Values{"resource": {resource},
		"response_type":         {"code"},
		"client_id":             {reg.ClientID},
		"redirect_uri":          {"http://127.0.0.1:54321/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"client-state-xyz"},
	}
	authParams.Set("scope", "openid "+gw.oauth.Scope()+" offline_access")
	for _, target := range []string{"", cfg.Entra.OAuth.PublicURL, cfg.Entra.OAuth.PublicURL + "/mcp/unknown"} {
		authParams.Set("resource", target)
		testkit.Request(t, client, "GET", srv.URL+"/oauth/authorize?"+authParams.Encode(), "", nil, 400)
	}
	authParams.Set("resource", resource)
	authURL := srv.URL + "/oauth/authorize?" + authParams.Encode()
	testkit.Request(t, client, "GET", authURL+"&resource=wrong", "", nil, 400)
	testkit.Request(t, client, "GET", strings.Replace(authURL, "offline_access", "unapproved.scope", 1), "", nil, 400)
	var authH http.Header
	if direct {
		testkit.Request(t, client, "GET", strings.Replace(authURL, "vscode-copilot", "unknown", 1), "", nil, 400)
		var body []byte
		authH, body = testkit.Request(t, client, "GET", authURL, "", nil, http.StatusFound)
		if len(body) != 0 || authH.Get("Referrer-Policy") != "no-referrer" ||
			!strings.HasPrefix(authH.Get("Set-Cookie"), stateCookiePrefix) || strings.Contains(authH.Get("Set-Cookie"), consentCookiePrefix) {
			t.Fatal("expected direct, bodyless redirect with browser-bound state")
		}
	} else {
		authH = submitDynamicConsent(t, client, authURL, cfg.Entra.OAuth.IssuerURL)
	}
	entraURL, err := url.Parse(authH.Get("Location"))
	testkit.Check(t, err)
	if entraURL.Scheme != "https" || entraURL.Host != "login.microsoftonline.com" || entraURL.Query().Get("redirect_uri") != cfg.Entra.OAuth.IssuerURL+"/oauth/callback" || entraURL.Query().Get("code_challenge_method") != "S256" {
		t.Fatal("incorrect upstream authorization or PKCE")
	}
	cbH, _ := testkit.Request(t, client, "GET", srv.URL+"/oauth/callback?state="+url.QueryEscape(entraURL.Query().Get("state"))+"&code=entra-code-ok", "", nil, http.StatusFound)
	testkit.Request(t, client, "GET", srv.URL+"/oauth/callback?state="+url.QueryEscape(entraURL.Query().Get("state"))+"&code=entra-code-ok", "", nil, 400)
	harnessURL, err := url.Parse(cbH.Get("Location"))
	testkit.Check(t, err)
	if harnessURL.Host != "127.0.0.1:54321" || harnessURL.Query().Get("state") != "client-state-xyz" {
		t.Fatal("unexpected callback redirect")
	}

	form := url.Values{"scope": {gw.oauth.Scope() + " offline_access"},
		"grant_type":    {"authorization_code"},
		"code":          {harnessURL.Query().Get("code")},
		"client_id":     {reg.ClientID},
		"redirect_uri":  {"http://127.0.0.1:54321/cb"},
		"code_verifier": {verifierMarker},
	}
	upstreamFailure.Store(true)
	failed, err := client.PostForm(srv.URL+"/oauth/token", form)
	testkit.Check(t, err)
	failed.Body.Close()
	if failed.StatusCode != 502 || !strings.Contains(logs.String(), "oauth_exchange_failed") || !strings.Contains(logs.String(), `"outcome":"error"`) {
		t.Fatal("upstream failure must be distinguishable from invalid grant")
	}
	id := failed.Header.Get("X-Trace-Id")
	if id == "" || strings.Count(logs.String(), `"trace_id":"`+id+`"`) != 2 ||
		!strings.Contains(logs.String(), `"component":"entra_oauth"`) || oauthFailureReason("upstream_private-marker") != "oauth_error" {
		t.Fatal("OAuth failure must log a safe event and access record sharing one trace")
	}
	upstreamFailure.Store(false)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/oauth/token", strings.NewReader(form.Encode()))
	testkit.Check(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := client.Do(req)
	testkit.Check(t, err)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected token status=%d cache=%q", res.StatusCode, res.Header.Get("Cache-Control"))
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	testkit.Check(t, json.NewDecoder(res.Body).Decode(&tok))
	if tok.TokenType != "Bearer" || tok.AccessToken == "" {
		t.Fatal("unexpected token payload")
	}

	// Preflight and browser MCP access must use the same explicit allowlist.
	for _, tc := range []struct {
		path, method, origin string
		status               int
	}{
		{path, "POST", "https://vscode.dev", 204},
		{"/oauth/register", "POST", "https://vscode.dev", 204},
		{"/oauth/token", "POST", "https://vscode.dev", 204},
		{serverMeta, "GET", "https://vscode.dev", 204},
		{path, "POST", "https://other.test", 403},
		{"/oauth/register", "POST", "https://other.test", 403},
	} {
		if direct && tc.path == "/oauth/register" {
			tc.status = 404
		}
		req, err := http.NewRequest("OPTIONS", srv.URL+tc.path, nil)
		testkit.Check(t, err)
		req.Header.Set("Origin", tc.origin)
		req.Header.Set("Access-Control-Request-Method", tc.method)
		response, err := client.Do(req)
		testkit.Check(t, err)
		response.Body.Close()
		if response.StatusCode != tc.status || (response.Header.Get("Access-Control-Allow-Origin") == tc.origin) != (tc.status == 204) || response.Header.Get("Access-Control-Allow-Credentials") != "" {
			t.Fatalf("browser preflight failed %s %s status %d", tc.path, tc.origin, response.StatusCode)
		}
	}
	browser := *client
	browser.Transport = testkit.RoundTrip(func(req *http.Request) (*http.Response, error) {
		req = req.Clone(req.Context())
		req.Header.Set("Origin", "https://vscode.dev")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		return client.Transport.RoundTrip(req)
	})
	challengeHeaders, _ := testkit.Request(t, &browser, "POST", srv.URL+path, "", nil, 401)
	if !strings.Contains(challengeHeaders.Get("Access-Control-Expose-Headers"), "WWW-Authenticate") {
		t.Fatal("browser cannot read authorization challenge")
	}
	// 4. Returned access_token authenticates directly against Gateway MCP endpoint via a real MCP client session.
	sess := testkit.Session(t, &browser, srv.URL+path, tok.AccessToken, "")
	if _, err := sess.ListTools(t.Context(), nil); err != nil {
		t.Fatalf("MCP session with brokered Entra token failed: %v", err)
	}
	// This policy has no direct client map. Even the broker's own Entra
	// client ID on a raw token cannot select the authenticated ticket path.
	for _, id := range []string{testkit.Application, testkit.ClientID} {
		raw := p.Token(t, map[string]any{"azp": id, "groups": []string{"notes"}})
		testkit.Request(t, client, "POST", srv.URL+path, raw, nil, http.StatusForbidden)
	}
	for _, other := range []string{"/mcp/all", "/mcp/orders", "/mcp/support"} {
		if other != path {
			testkit.Request(t, client, "POST", srv.URL+other, tok.AccessToken, nil, http.StatusUnauthorized)
		}
	}

	// 5. Verify no sensitive values leaked into structured logs.
	logged := logs.String()
	if !strings.Contains(logged, `"auth_source":"broker"`) || !strings.Contains(logged, `"auth_source":"entra_direct"`) {
		t.Fatal("audit did not distinguish broker and direct entry")
	}
	for _, secret := range []string{secretMarker, keyMarker, verifierMarker, tok.AccessToken, "entra-code-ok", "sensitive-provider-reason"} {
		if strings.Contains(logged, secret) {
			t.Fatal("sensitive value leaked into Gateway logs")
		}
	}
}

func submitDynamicConsent(t *testing.T, client *http.Client, authURL, issuer string) http.Header {
	t.Helper()
	pageHeaders, page := testkit.Request(t, client, "GET", authURL, "", nil, 200)
	if pageHeaders.Get("Referrer-Policy") != "strict-origin" || !strings.Contains(pageHeaders.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("consent must preserve the POST origin and block framing")
	}
	m := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindSubmatch(page)
	if len(m) != 2 || !bytes.Contains(page, []byte("cursor")) || !bytes.Contains(page, []byte("127.0.0.1:54321/cb")) {
		t.Fatal("missing consent form")
	}
	submit := func(origin, decision string, want int) http.Header {
		f := url.Values{"ticket": {string(m[1])}, "decision": {decision}}
		req, err := http.NewRequest("POST", strings.SplitN(authURL, "?", 2)[0], strings.NewReader(f.Encode()))
		testkit.Check(t, err)
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := client.Do(req)
		testkit.Check(t, err)
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("consent status %d, want %d", res.StatusCode, want)
		}
		return res.Header
	}
	submit("https://foreign.test", "allow", 400)
	denied := submit(issuer, "deny", 303)
	decline, err := url.Parse(denied.Get("Location"))
	testkit.Check(t, err)
	if decline.Host != "127.0.0.1:54321" || decline.Query().Get("error") != "access_denied" || decline.Query().Get("state") != "client-state-xyz" || decline.Query().Has("code") {
		t.Fatal("denial must notify original client")
	}
	_, page = testkit.Request(t, client, "GET", authURL, "", nil, 200)
	m = regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindSubmatch(page)
	return submit(issuer, "allow", 303)
}

func TestLocalModeDisablesEntraOAuthEndpoints(t *testing.T) {
	dir := t.TempDir()
	testkit.Check(t, demokit.GenerateLegacy(dir, "../../review", demokit.DefaultPorts()))
	t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)
	cfg, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + filepath.Join(dir, "gateway", "gateway.yaml")})
	testkit.Check(t, err)
	gw, err := New(t.Context(), cfg, &bytes.Buffer{}, nil)
	testkit.Check(t, err)
	defer gw.Close()
	srv := httptest.NewTLSServer(gw.Handler())
	defer srv.Close()
	for _, path := range []string{
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-authorization-server",
		"/oauth/register",
		"/oauth/authorize",
		"/oauth/callback",
		"/oauth/token",
	} {
		testkit.Request(t, srv.Client(), "GET", srv.URL+path, "", nil, http.StatusNotFound)
	}
}

func TestEntraWithoutOAuth(t *testing.T) {
	f := setup(t, "entra")
	for _, op := range oauthOperations {
		testkit.Request(t, f.c, op.Method, f.url+strings.Replace(op.Path, "{group}", "orders", 1), "", nil, 404)
	}
	h, _ := testkit.Request(t, f.c, "POST", f.url+"/mcp/orders", "", nil, 401)
	if h.Get("WWW-Authenticate") != "Bearer" {
		t.Fatal("unexpected discovery hint with broker disabled")
	}
}

func TestOAuthConcurrentBrowserFlows(t *testing.T) {
	for _, direct := range []bool{true, false} {
		mode := "dynamic"
		if direct {
			mode = "preauthorized"
		}
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			testkit.Check(t, demokit.GenerateLegacy(dir, "../../review", demokit.DefaultPorts()))
			permPath := filepath.Join(dir, "gateway", "permissions.yaml")
			permRaw := append(testkit.Read(t, permPath), []byte("\nentraGroupRoles:\n  \""+testkit.Tenant+"\":\n    notes: [NotesReader]\n    projects: [ProjectsReader]\n")...)
			testkit.Write(t, permPath, permRaw)

			secFile := filepath.Join(dir, "gateway", "entra-client-secret")
			keyFile := filepath.Join(dir, "gateway", "entra-state-key")
			key := make([]byte, 32)
			_, err := rand.Read(key)
			testkit.Check(t, err)
			testkit.Check(t, os.WriteFile(secFile, []byte("secret\n"), 0600))
			testkit.Check(t, os.WriteFile(keyFile, []byte(hex.EncodeToString(key)+"\n"), 0600))

			p := testkit.NewProvider(t)
			t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)
			cfg, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + filepath.Join(dir, "gateway", "gateway.yaml")})
			testkit.Check(t, err)
			cfg.Mode = "entra"
			cfg.Local = nil
			cfg.Entra = &config.Entra{
				Tenant: testkit.Tenant, Application: testkit.Application, Scope: "gateway.access",
				OAuth: &config.EntraOAuth{
					PublicURL:        "https://gateway.internal.company.com",
					IssuerURL:        "https://auth.internal.company.com",
					ClientSecretFile: secFile,
					StateKeyFile:     keyFile,
				},
			}
			if direct {
				cfg.Entra.OAuth.PreauthorizedClients = map[string][]string{"vscode-copilot": {"http://127.0.0.1/cb"}}
			}
			gw, err := New(t.Context(), cfg, &bytes.Buffer{}, p.Transport)
			testkit.Check(t, err)
			defer gw.Close()
			srv := httptest.NewTLSServer(gw.Handler())
			defer srv.Close()

			client := srv.Client()
			client.Jar, err = cookiejar.New(nil)
			testkit.Check(t, err)
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

			clientID := "vscode-copilot"
			if !direct {
				var reg struct {
					ClientID string `json:"client_id"`
				}
				_, regBody := testkit.Request(t, client, http.MethodPost, srv.URL+"/oauth/register", "",
					[]byte(`{"client_name":"multi-tab","redirect_uris":["http://127.0.0.1:54321/cb"]}`), http.StatusCreated)
				testkit.Check(t, json.Unmarshal(regBody, &reg))
				clientID = reg.ClientID
			}

			sum := sha256.Sum256([]byte("pkce-verifier-abcdefghijklmnopqrstuvwxyz-0123456789"))
			challenge := base64.RawURLEncoding.EncodeToString(sum[:])
			makeAuthURL := func(groupPath, clientState string) string {
				q := url.Values{
					"resource":              {cfg.Entra.OAuth.PublicURL + groupPath},
					"response_type":         {"code"},
					"client_id":             {clientID},
					"redirect_uri":          {"http://127.0.0.1:54321/cb"},
					"code_challenge":        {challenge},
					"code_challenge_method": {"S256"},
					"state":                 {clientState},
					"scope":                 {"openid " + gw.oauth.Scope() + " offline_access"},
				}
				return srv.URL + "/oauth/authorize?" + q.Encode()
			}

			var entraStateA, entraStateB string
			if direct {
				hA, _ := testkit.Request(t, client, http.MethodGet, makeAuthURL("/mcp/notes", "tab-a"), "", nil, http.StatusFound)
				hB, _ := testkit.Request(t, client, http.MethodGet, makeAuthURL("/mcp/projects", "tab-b"), "", nil, http.StatusFound)
				uA, _ := url.Parse(hA.Get("Location"))
				uB, _ := url.Parse(hB.Get("Location"))
				entraStateA, entraStateB = uA.Query().Get("state"), uB.Query().Get("state")
			} else {
				// Open BOTH consent pages before approving either one.
				_, pageA := testkit.Request(t, client, http.MethodGet, makeAuthURL("/mcp/notes", "tab-a"), "", nil, http.StatusOK)
				_, pageB := testkit.Request(t, client, http.MethodGet, makeAuthURL("/mcp/projects", "tab-b"), "", nil, http.StatusOK)
				ticketRe := regexp.MustCompile(`name="ticket" value="([^"]+)"`)
				ticketA := string(ticketRe.FindSubmatch(pageA)[1])
				ticketB := string(ticketRe.FindSubmatch(pageB)[1])

				approve := func(ticket string) string {
					f := url.Values{"ticket": {ticket}, "decision": {"allow"}}
					req, rerr := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/oauth/authorize", strings.NewReader(f.Encode()))
					testkit.Check(t, rerr)
					req.Header.Set("Origin", cfg.Entra.OAuth.IssuerURL)
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					res, rerr := client.Do(req)
					testkit.Check(t, rerr)
					_ = res.Body.Close()
					if res.StatusCode != http.StatusSeeOther {
						t.Fatalf("consent POST status = %d, want 303", res.StatusCode)
					}
					u, _ := url.Parse(res.Header.Get("Location"))
					return u.Query().Get("state")
				}
				entraStateA = approve(ticketA)
				entraStateB = approve(ticketB)
			}

			// Complete callback A first, then callback B: neither overwrote the other's cookie.
			cbA, _ := testkit.Request(t, client, http.MethodGet, srv.URL+"/oauth/callback?state="+url.QueryEscape(entraStateA)+"&code=code-a", "", nil, http.StatusFound)
			cbB, _ := testkit.Request(t, client, http.MethodGet, srv.URL+"/oauth/callback?state="+url.QueryEscape(entraStateB)+"&code=code-b", "", nil, http.StatusFound)
			locA, _ := url.Parse(cbA.Get("Location"))
			locB, _ := url.Parse(cbB.Get("Location"))
			if locA.Query().Get("state") != "tab-a" || locA.Query().Get("code") == "" {
				t.Fatalf("flow A callback failed: %s", cbA.Get("Location"))
			}
			if locB.Query().Get("state") != "tab-b" || locB.Query().Get("code") == "" {
				t.Fatalf("flow B callback failed: %s", cbB.Get("Location"))
			}
			srvURL, _ := url.Parse(srv.URL)
			if got := client.Jar.Cookies(srvURL); len(got) != 0 {
				t.Fatalf("expected all flow cookies cleared after callbacks, got %+v", got)
			}

			// Verify a failed callback (for example, after state-key rotation) also clears the matched state cookie.
			var entraStateFail string
			if direct {
				hFail, _ := testkit.Request(t, client, http.MethodGet, makeAuthURL("/mcp/notes", "tab-fail"), "", nil, http.StatusFound)
				uFail, _ := url.Parse(hFail.Get("Location"))
				entraStateFail = uFail.Query().Get("state")
			} else {
				_, pageFail := testkit.Request(t, client, http.MethodGet, makeAuthURL("/mcp/notes", "tab-fail"), "", nil, http.StatusOK)
				ticketRe := regexp.MustCompile(`name="ticket" value="([^"]+)"`)
				ticketFail := string(ticketRe.FindSubmatch(pageFail)[1])
				f := url.Values{"ticket": {ticketFail}, "decision": {"allow"}}
				req, rerr := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/oauth/authorize", strings.NewReader(f.Encode()))
				testkit.Check(t, rerr)
				req.Header.Set("Origin", cfg.Entra.OAuth.IssuerURL)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				res, rerr := client.Do(req)
				testkit.Check(t, rerr)
				_ = res.Body.Close()
				uFail, _ := url.Parse(res.Header.Get("Location"))
				entraStateFail = uFail.Query().Get("state")
			}
			newKey := make([]byte, 32)
			_, err = rand.Read(newKey)
			testkit.Check(t, err)
			testkit.Check(t, os.WriteFile(keyFile, []byte(hex.EncodeToString(newKey)+"\n"), 0600))
			_, err = gw.oauth.Reload()
			testkit.Check(t, err)
			testkit.Request(t, client, http.MethodGet, srv.URL+"/oauth/callback?state="+url.QueryEscape(entraStateFail)+"&code=code-fail", "", nil, http.StatusBadRequest)
			if got := client.Jar.Cookies(srvURL); len(got) != 0 {
				t.Fatalf("expected failed callback to clear matched flow cookie, got %+v", got)
			}
		})
	}
}
