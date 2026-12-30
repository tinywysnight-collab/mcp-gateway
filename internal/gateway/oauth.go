package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/telemetry"
)

func writeOAuthJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// Broker errors can originate in a provider exchange. Only known protocol
// codes may be used as access or event reasons.
func oauthFailureReason(code string) string {
	switch code {
	case "invalid_client", "invalid_client_metadata", "invalid_grant", "invalid_redirect_uri",
		"invalid_request", "invalid_scope", "invalid_state", "invalid_target", "server_error",
		"unsupported_response_type", "unsupported_grant_type", "upstream_invalid", "upstream_invalid_token",
		"upstream_rejected", "upstream_request", "upstream_unavailable":
		return code
	default:
		return "oauth_error"
	}
}

func writeOAuthError(w http.ResponseWriter, a *telemetry.Access, status int, errCode string) {
	a.Decision, a.Outcome, a.Reason = "deny", "denied", oauthFailureReason(errCode)
	if strings.HasPrefix(errCode, "upstream_") {
		status = http.StatusBadGateway
		errCode = "temporarily_unavailable"
		a.Outcome = "error"
	}
	if errCode == "server_error" {
		status = http.StatusInternalServerError
		a.Outcome = "error"
	}
	writeOAuthJSON(w, status, map[string]string{"error": errCode})
}

// These are protocol operations. Each handler checks the corresponding
// credential (registration, consent, state or grant). Discovery is public.
type oauthOperation struct {
	Method, Path, ID, Permission string
	Retry                        retry.Policy
	Handle                       func(*Gateway, http.ResponseWriter, *http.Request, *telemetry.Access)
}

const resourceMeta = "/.well-known/oauth-protected-resource"
const groupMeta = resourceMeta + "/mcp/{group}"
const serverMeta = "/.well-known/oauth-authorization-server"

var oauthOperations = []oauthOperation{
	{"GET", resourceMeta, "resourceMetadata", "oauth.metadata.read", retry.IdempotentGET(3), (*Gateway).metadata},
	{"GET", groupMeta, "groupMetadata", "oauth.metadata.read", retry.IdempotentGET(3), (*Gateway).metadata},
	{"GET", serverMeta, "authorizationMetadata", "oauth.metadata.read", retry.IdempotentGET(3), (*Gateway).metadata},
	{"POST", "/oauth/register", "register", "oauth.client.register", retry.Policy{}, (*Gateway).register},
	{"GET", "/oauth/authorize", "authorize", "oauth.authorize", retry.Policy{}, (*Gateway).authorize},
	{"POST", "/oauth/authorize", "consent", "oauth.consent", retry.Policy{}, (*Gateway).consent},
	{"GET", "/oauth/callback", "callback", "oauth.callback", retry.Policy{}, (*Gateway).callback},
	{"POST", "/oauth/token", "token", "oauth.token.exchange", retry.Policy{}, (*Gateway).token},
}

func (g *Gateway) handleOAuth(w http.ResponseWriter, r *http.Request, a *telemetry.Access) bool {
	path := r.URL.Path
	if strings.HasPrefix(path, resourceMeta+"/mcp/") {
		path = groupMeta
	}
	if g.oauth != nil && g.oauth.PreauthorizedOnly() {
		switch {
		case path == "/oauth/register":
			reject(w, r, a, 404, "NOT_FOUND", "No such endpoint.")
			return true
		case path == "/oauth/authorize" && r.Method != http.MethodGet:
			w.Header().Set("Allow", http.MethodGet)
			writeOAuthError(w, a, 405, "invalid_request")
			return true
		}
	}
	found := false
	for _, op := range oauthOperations {
		if path != op.Path {
			continue
		}
		found = true
		if g.oauth == nil || op.Method != r.Method {
			continue
		}
		a.TargetService, a.Caller = "none", "anonymous"
		a.Operation, a.Permission = op.Method+" "+op.Path, op.Permission
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		op.Handle(g, w, r, a)
		return true
	}
	if found && g.oauth != nil {
		var methods []string
		for _, op := range oauthOperations {
			if op.Path == path {
				methods = append(methods, op.Method)
			}
		}
		w.Header().Set("Allow", strings.Join(methods, ", "))
		writeOAuthError(w, a, 405, "invalid_request")
		return true
	}
	if found || strings.HasPrefix(path, resourceMeta+"/") || strings.HasPrefix(path, "/oauth/") {
		reject(w, r, a, 404, "NOT_FOUND", "No such endpoint.")
		return true
	}
	return false
}

func (g *Gateway) metadata(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
	var data any
	switch r.URL.Path {
	case resourceMeta:
		data = g.oauth.ResourceMetadata("")
	case serverMeta:
		data = g.oauth.AuthServerMetadata()
	default:
		group := strings.TrimPrefix(r.URL.Path, resourceMeta+"/mcp/")
		if group == "" || strings.Contains(group, "/") || !g.hasProtectedGroup(group) {
			reject(w, r, a, 404, "NOT_FOUND", "No such group.")
			return
		}
		a.ToolGroup = group
		data = g.oauth.ResourceMetadata("/mcp/" + group)
	}
	a.Decision = "allow"
	writeOAuthJSON(w, 200, data)
}

func (g *Gateway) register(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var req auth.RegisterRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	if media != "application/json" || dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
		writeOAuthError(w, a, 400, "invalid_client_metadata")
		return
	}
	res, err := g.oauth.Register(req)
	if err != nil {
		writeOAuthError(w, a, 400, err.Error())
		return
	}
	a.Decision = "allow"
	writeOAuthJSON(w, 201, res)
}

const consentCookiePrefix = "__Host-mcp-consent-"
const stateCookiePrefix = "__Host-mcp-state-"

func flowCookieName(prefix, token string) (string, bool) {
	if strings.TrimSpace(token) == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(token))
	return prefix + hex.EncodeToString(sum[:8]), true
}

func setFlowCookie(w http.ResponseWriter, name, value string) {
	age := 300
	if value == "" {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}

func params(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	var values url.Values
	if r.Method == "POST" {
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		if media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" || r.ParseForm() != nil {
			return nil, false
		}
		values = r.PostForm
	} else {
		var err error
		values, err = url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			return nil, false
		}
	}
	for _, v := range values {
		if len(v) != 1 {
			return nil, false
		}
	}
	return values, true
}

var approval = template.Must(template.New("consent").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve access · MCP Gateway</title>
<style>body{background:#f4f7f6;color:#142d2a;font:16px/1.5 system-ui;margin:0}main{max-width:32rem;margin:8vh auto;padding:2rem;background:white;border:1px solid #cad9d4;border-radius:12px}h1{font-size:1.55rem;line-height:1.2}dt{font-weight:600;margin-top:1rem}dd{margin:0;overflow-wrap:anywhere;color:#375955}button{font:inherit;background:#085e51;color:white;border:none;padding:.6rem 1rem;border-radius:6px;cursor:pointer}button+button{background:#e7efed;color:#12352e}</style></head>
<body><main>MCP Gateway<h1>Allow this app to access your tools?</h1>
<p>Only continue if you started this sign-in and recognize the return address. The app supplied its own name.</p>
<dl><dt>App</dt><dd>{{if .Name}}{{.Name}}{{else}}Unnamed app{{end}}</dd>
<dt>Resource</dt><dd>{{.Resource}}</dd><dt>Access requested</dt><dd>{{.Scope}} · openid · offline_access</dd>
<dt>Return address</dt><dd>{{.RedirectURI}}</dd></dl>
<p>The app can renew access while you are away. Your account permissions still apply.</p>
<form method="post" action="/oauth/authorize"><input type="hidden" name="ticket" value="{{.Ticket}}">
<button name="decision" value="allow">Allow and continue</button> <button name="decision" value="deny">Cancel</button></form></main></body></html>`))

func (g *Gateway) hasProtectedGroup(group string) bool {
	return g.routes.HasGroup(group) && !g.routes.IsAnonymousGroup(group)
}

func (g *Gateway) authorize(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
	q, ok := params(w, r)
	if !ok {
		writeOAuthError(w, a, 400, "invalid_request")
		return
	}
	if g.oauth.PreauthorizedOnly() {
		target, state, err := g.oauth.DirectAuthorize(q, g.hasProtectedGroup)
		if err != nil {
			writeOAuthError(w, a, 400, err.Error())
			return
		}
		cookieName, _ := flowCookieName(stateCookiePrefix, state)
		setFlowCookie(w, cookieName, state)
		a.Decision = "allow"
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusFound)
		return
	}
	c, err := g.oauth.Prepare(q, g.hasProtectedGroup)
	if err != nil {
		writeOAuthError(w, a, 400, err.Error())
		return
	}
	a.Decision = "allow"
	cookieName, _ := flowCookieName(consentCookiePrefix, c.Ticket)
	setFlowCookie(w, cookieName, c.Nonce)
	// A no-referrer policy makes browsers send Origin: null on form POST.
	// Keep the origin check without leaking the authorization query.
	w.Header().Set("Referrer-Policy", "strict-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = approval.Execute(w, c)
}

func (g *Gateway) consent(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
	form, ok := params(w, r)
	if !ok || r.Header.Get("Origin") != g.oauth.IssuerURL() {
		writeOAuthError(w, a, 400, "invalid_request")
		return
	}
	ticket := form.Get("ticket")
	cookieName, ok := flowCookieName(consentCookiePrefix, ticket)
	if !ok {
		writeOAuthError(w, a, 400, "invalid_request")
		return
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		writeOAuthError(w, a, 400, "invalid_request")
		return
	}
	setFlowCookie(w, cookieName, "")
	decision := form.Get("decision")
	if decision != "allow" && decision != "deny" {
		writeOAuthError(w, a, 400, "invalid_request")
		return
	}
	target, state, err := g.oauth.Decide(ticket, cookie.Value, decision == "allow")
	if err != nil {
		writeOAuthError(w, a, 400, err.Error())
		return
	}
	if decision == "allow" {
		stateName, _ := flowCookieName(stateCookiePrefix, state)
		setFlowCookie(w, stateName, state)
		a.Decision = "allow"
	} else {
		a.Decision, a.Reason = "deny", "access_denied"
	}
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}

func (g *Gateway) callback(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
	q, ok := params(w, r)
	if !ok {
		writeOAuthError(w, a, 400, "invalid_state")
		return
	}
	cookieName, ok := flowCookieName(stateCookiePrefix, q.Get("state"))
	if !ok {
		writeOAuthError(w, a, 400, "invalid_state")
		return
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		writeOAuthError(w, a, 400, "invalid_state")
		return
	}
	setFlowCookie(w, cookieName, "")
	target, err := g.oauth.Callback(q, cookie.Value)
	if err != nil {
		writeOAuthError(w, a, 400, err.Error())
		return
	}
	a.Decision = "allow"
	if q.Get("error") != "" || q.Get("code") == "" {
		a.Decision, a.Reason = "deny", "access_denied"
	}
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusFound)
}

func (g *Gateway) token(w http.ResponseWriter, r *http.Request, a *telemetry.Access) {
	form, ok := params(w, r)
	if !ok {
		writeOAuthError(w, a, 400, "invalid_request")
		return
	}
	tok, user, err := g.oauth.Token(r.Context(), form)
	if err != nil {
		if strings.HasPrefix(err.Error(), "upstream_") {
			g.Monitor.Events().Error("identity provider exchange failed", "event", "oauth_exchange_failed", "component", "entra_oauth", "trace_id", w.Header().Get("X-Trace-Id"), "reason", oauthFailureReason(err.Error()))
		}
		writeOAuthError(w, a, 400, err.Error())
		return
	}
	a.TenantID, a.UserID, a.Username, a.ClientID = user.Tenant, user.ID, user.Name, user.ClientID
	a.Caller, a.AuthSource = user.ClientID, user.AuthSource
	a.Decision = "allow"
	writeOAuthJSON(w, 200, tok)
}
