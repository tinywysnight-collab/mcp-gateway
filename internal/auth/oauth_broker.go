package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/refresh"
)

const (
	dcrPrefix     = "dcr1."
	statePrefix   = "st1."
	codePrefix    = "ac1."
	stateTTL      = 5 * time.Minute
	codeTTL       = 60 * time.Second
	consentPrefix = "cs1."
	accessPrefix  = "at1."
	refreshPrefix = "rt1."
)

type oauthSecrets struct {
	clientSecret string
	keys         [][32]byte
	hash         [2][32]byte
}

// OAuthBroker implements a stateless OAuth 2.1 Authorization Broker for MCP
// harnesses (RFC 9728 + RFC 8414 + RFC 7591 DCR + PKCE S256) backed by
// Microsoft Entra ID. All state is AEAD-sealed so multiple Gateway replicas
// handle authorize/callback/token without shared storage.
type OAuthBroker struct {
	State   refresh.Tracker
	entra   *Entra
	cfg     config.EntraOAuth
	scope   string
	allowed map[string]struct{}
	// Keyed by the same client ID hash used in sealed state and tokens.
	preauthorized map[string][]string
	mu            sync.Mutex
	active        atomic.Pointer[oauthSecrets]
	now           func() time.Time
}

func NewOAuthBroker(entra *Entra, c config.EntraOAuth) (*OAuthBroker, error) {
	if entra == nil {
		return nil, errors.New("entra verifier required")
	}
	if err := c.ValidateClients(); err != nil {
		return nil, err
	}
	if c.IssuerURL == "" {
		c.IssuerURL = c.PublicURL
	}
	allowed := make(map[string]struct{}, len(c.AllowedRedirectURIs))
	for _, u := range c.AllowedRedirectURIs {
		allowed[u] = struct{}{}
	}
	b := &OAuthBroker{
		entra:   entra,
		cfg:     c,
		scope:   "api://" + entra.cfg.Application + "/" + entra.cfg.Scope,
		allowed: allowed,
		now:     time.Now,
	}
	if c.PreauthorizedClients != nil {
		b.preauthorized = make(map[string][]string, len(c.PreauthorizedClients))
		for id, callbacks := range c.PreauthorizedClients {
			b.preauthorized[pkceS256(id)] = slices.Clone(callbacks)
		}
	}
	if _, err := b.Reload(); err != nil {
		return nil, err
	}
	return b, nil
}

func parseStateKey(raw []byte) ([32]byte, error) {
	var out [32]byte
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return out, errors.New("empty state key")
	}
	if len(trimmed) == 64 {
		if b, err := hex.DecodeString(trimmed); err == nil && len(b) == 32 {
			copy(out[:], b)
			return out, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(trimmed); err == nil && len(b) == 32 {
			copy(out[:], b)
			return out, nil
		}
	}
	if len(raw) == 32 {
		copy(out[:], raw)
		return out, nil
	}
	return out, errors.New("state key must be 32 raw bytes, 64 hex chars, or base64-encoded 32 bytes")
}

func (b *OAuthBroker) Reload() (changed bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var secRaw, keyRaw []byte
	defer func() {
		if !changed {
			b.State.Checked(err, secRaw, keyRaw)
		}
	}()
	secRaw, err = os.ReadFile(b.cfg.ClientSecretFile)
	if err != nil {
		return false, err
	}
	keyRaw, err = os.ReadFile(b.cfg.StateKeyFile)
	if err != nil {
		return false, err
	}
	hash := [2][32]byte{sha256.Sum256(secRaw), sha256.Sum256(keyRaw)}
	if old := b.active.Load(); old != nil && old.hash == hash {
		return false, nil
	}
	secret := strings.TrimSpace(string(secRaw))
	if secret == "" {
		return false, errors.New("empty Entra client secret")
	}
	// Stage the next key as a second line on all Pods before making it primary.
	var keys [][32]byte
	lines := []string{string(keyRaw)}
	if len(keyRaw) != 32 {
		lines = strings.Split(strings.TrimSpace(string(keyRaw)), "\n")
	}
	if len(lines) > 2 {
		return false, errors.New("expected one or two state keys")
	}
	for _, line := range lines {
		if len(lines) > 1 && len(strings.TrimSpace(line)) == 32 {
			return false, errors.New("encode both state keys as hex or base64")
		}
		key, err := parseStateKey([]byte(line))
		if err != nil {
			return false, err
		}
		keys = append(keys, key)
	}
	next := &oauthSecrets{clientSecret: secret, keys: keys, hash: hash}
	b.State.Publish(refresh.Unavailable, func() { b.active.Store(next) })
	return true, nil
}

func (b *OAuthBroker) Watch(ctx context.Context, log *slog.Logger) {
	b.State.Watch(ctx, []string{b.cfg.ClientSecretFile, b.cfg.StateKeyFile}, 30*time.Second, log, "entra_oauth", b.Reload)
}

func (b *OAuthBroker) PublicURL() string { return b.cfg.PublicURL }
func (b *OAuthBroker) IssuerURL() string { return b.cfg.IssuerURL }
func (b *OAuthBroker) Scope() string     { return b.scope }

func (b *OAuthBroker) ResourceMetadata(resourcePath string) map[string]any {
	res := b.cfg.PublicURL
	if resourcePath != "" {
		res += resourcePath
	}
	return map[string]any{
		"resource":                 res,
		"authorization_servers":    []string{b.cfg.IssuerURL},
		"scopes_supported":         []string{b.scope},
		"bearer_methods_supported": []string{"header"},
	}
}

func (b *OAuthBroker) AuthServerMetadata() map[string]any {
	iss := b.cfg.IssuerURL
	meta := map[string]any{
		"issuer":                                iss,
		"authorization_endpoint":                iss + "/oauth/authorize",
		"token_endpoint":                        iss + "/oauth/token",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported":                      []string{b.scope, "openid", "offline_access"},
	}
	if !b.PreauthorizedOnly() {
		meta["registration_endpoint"] = iss + "/oauth/register"
	}
	return meta
}

func (b *OAuthBroker) PreauthorizedOnly() bool { return b.preauthorized != nil }

func (b *OAuthBroker) redirectAllowed(hash, raw string) bool {
	if !b.PreauthorizedOnly() {
		return b.AllowedRedirect(raw)
	}
	allowed := b.preauthorized[hash]
	if len(allowed) == 0 || len(raw) > 512 {
		return false
	}
	if strings.HasPrefix(raw, "https://") {
		return slices.Contains(allowed, raw)
	}
	// RFC 8252 allows only the port to vary. Compare the original bytes
	// so escaped paths, extra queries, userinfo and fragments never match.
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil {
		return false
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return false
	}
	for _, cb := range allowed {
		host, path, ok := strings.Cut(strings.TrimPrefix(cb, "http://"), "/")
		if ok && (host == "127.0.0.1" || host == "[::1]") && raw == "http://"+host+":"+strconv.FormatUint(port, 10)+"/"+path {
			return true
		}
	}
	return false
}

func (b *OAuthBroker) WWWAuthenticate(group string) string {
	meta := b.cfg.PublicURL + "/.well-known/oauth-protected-resource"
	if group != "" {
		meta += "/mcp/" + group
	}
	return `Bearer resource_metadata="` + meta + `", scope="` + b.scope + `"`
}

func (b *OAuthBroker) AllowedRedirect(raw string) bool {
	if len(raw) > 512 || strings.ContainsAny(raw, "#\\") {
		return false
	}
	if _, ok := b.allowed[raw]; ok {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Fragment != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func (b *OAuthBroker) seal(prefix string, payload any) (string, error) {
	plain, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	key := b.active.Load().keys[0]
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nonce, nonce, plain, []byte(prefix))
	return prefix + base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

func (b *OAuthBroker) unseal(prefix, token string, dst any) error {
	encoded, ok := strings.CutPrefix(token, prefix)
	if !ok || encoded == "" {
		return errors.New("invalid token prefix")
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	for _, key := range b.active.Load().keys {
		block, err := aes.NewCipher(key[:])
		if err != nil {
			return err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return err
		}
		if len(raw) < gcm.NonceSize() {
			return errors.New("short ciphertext")
		}
		plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(prefix))
		if err == nil {
			return json.Unmarshal(plain, dst)
		}
	}
	return errors.New("invalid ticket")
}

type dcrClient struct {
	Name         string   `json:"n,omitempty"`
	RedirectURIs []string `json:"r"`
	IssuedAt     int64    `json:"i"`
}

type RegisterRequest struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
}

type RegisterResponse struct {
	ClientID                string   `json:"client_id"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

// Register implements RFC 7591 Dynamic Client Registration as a stateless public PKCE client.
func (b *OAuthBroker) Register(req RegisterRequest) (RegisterResponse, error) {
	if b.PreauthorizedOnly() {
		return RegisterResponse{}, errors.New("invalid_client")
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 8 {
		return RegisterResponse{}, errors.New("invalid_redirect_uri")
	}
	seen := make([]string, 0, len(req.RedirectURIs))
	for _, u := range req.RedirectURIs {
		if !b.AllowedRedirect(u) {
			return RegisterResponse{}, errors.New("invalid_redirect_uri")
		}
		if !slices.Contains(seen, u) {
			seen = append(seen, u)
		}
	}
	for _, g := range req.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			return RegisterResponse{}, errors.New("invalid_client_metadata")
		}
	}
	if len(req.ResponseTypes) > 0 && !slices.Equal(req.ResponseTypes, []string{"code"}) || req.TokenEndpointAuthMethod != "" && req.TokenEndpointAuthMethod != "none" {
		return RegisterResponse{}, errors.New("invalid_client_metadata")
	}
	name := strings.TrimSpace(req.ClientName)
	if len(name) > 128 {
		name = name[:128]
	}
	iat := b.now().Unix()
	id, err := b.seal(dcrPrefix, dcrClient{Name: name, RedirectURIs: seen, IssuedAt: iat})
	if err != nil {
		return RegisterResponse{}, err
	}
	return RegisterResponse{
		ClientID:                id,
		ClientIDIssuedAt:        iat,
		ClientName:              name,
		RedirectURIs:            seen,
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none",
	}, nil
}

type authState struct {
	ClientHash       string `json:"c"`
	Resource         string `json:"u"`
	RedirectURI      string `json:"r"`
	ClientState      string `json:"s,omitempty"`
	CodeChallenge    string `json:"k"`
	UpstreamVerifier string `json:"v"`
	Exp              int64  `json:"e"`
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomVerifier() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

var pkceChallenge = regexp.MustCompile("^[A-Za-z0-9_-]{43}$")
var pkceVerifier = regexp.MustCompile("^[A-Za-z0-9._~-]{43,128}$")

type Consent struct {
	Name, RedirectURI, Resource, Scope, Ticket, Nonce string
}

type consentTicket struct {
	State authState
	Nonce string
}

// Additional identity and refresh scopes never grant resource access by themselves.
func (b *OAuthBroker) validScope(raw string) bool {
	if raw == "" {
		return true
	}
	found := false
	for _, scope := range strings.Fields(raw) {
		switch scope {
		case b.scope:
			found = true
		case "openid", "offline_access":
		default:
			return false
		}
	}
	return found
}

func (b *OAuthBroker) authorization(q url.Values, hasGroup func(string) bool) (authState, error) {
	if q.Get("response_type") != "code" {
		return authState{}, errors.New("unsupported_response_type")
	}
	challenge := q.Get("code_challenge")
	if !pkceChallenge.MatchString(challenge) || q.Get("code_challenge_method") != "S256" || len(q.Get("state")) > 1024 {
		return authState{}, errors.New("invalid_request")
	}
	if !b.validScope(q.Get("scope")) {
		return authState{}, errors.New("invalid_scope")
	}
	resource := q.Get("resource")
	group, ok := strings.CutPrefix(resource, b.cfg.PublicURL+"/mcp/")
	if !ok || group == "" || !hasGroup(group) {
		return authState{}, errors.New("invalid_target")
	}
	return authState{ClientHash: pkceS256(q.Get("client_id")), Resource: resource, RedirectURI: q.Get("redirect_uri"), ClientState: q.Get("state"), CodeChallenge: challenge, Exp: b.now().Add(stateTTL).Unix()}, nil
}

// DirectAuthorize only accepts client IDs and callbacks provisioned by the
// operator. A dynamically registered client can never use this path.
func (b *OAuthBroker) DirectAuthorize(q url.Values, hasGroup func(string) bool) (string, string, error) {
	if !b.PreauthorizedOnly() || !b.redirectAllowed(pkceS256(q.Get("client_id")), q.Get("redirect_uri")) {
		return "", "", errors.New("invalid_client")
	}
	if q.Get("state") == "" {
		return "", "", errors.New("invalid_request")
	}
	st, err := b.authorization(q, hasGroup)
	if err != nil {
		return "", "", err
	}
	return b.redirectToEntra(st)
}

// A dynamically registered client must obtain explicit browser consent.
func (b *OAuthBroker) Prepare(q url.Values, hasGroup func(string) bool) (Consent, error) {
	id, redirect := q.Get("client_id"), q.Get("redirect_uri")
	var client dcrClient
	if b.PreauthorizedOnly() || b.unseal(dcrPrefix, id, &client) != nil || !slices.Contains(client.RedirectURIs, redirect) || !b.AllowedRedirect(redirect) {
		return Consent{}, errors.New("invalid_client")
	}
	st, err := b.authorization(q, hasGroup)
	if err != nil {
		return Consent{}, err
	}
	nonce, err := randomVerifier()
	if err != nil {
		return Consent{}, errors.New("server_error")
	}
	ticket, err := b.seal(consentPrefix, consentTicket{st, nonce})
	if err != nil {
		return Consent{}, errors.New("server_error")
	}
	return Consent{Name: client.Name, RedirectURI: redirect, Resource: st.Resource, Scope: b.scope, Nonce: nonce, Ticket: ticket}, nil
}

func (b *OAuthBroker) Decide(ticket, nonce string, allow bool) (string, string, error) {
	var c consentTicket
	if b.PreauthorizedOnly() || b.unseal(consentPrefix, ticket, &c) != nil || b.now().Unix() >= c.State.Exp || nonce == "" ||
		subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 || !b.AllowedRedirect(c.State.RedirectURI) {
		return "", "", errors.New("invalid_request")
	}
	if !allow {
		target, err := deniedRedirect(c.State)
		return target, "", err
	}
	return b.redirectToEntra(c.State)
}

func (b *OAuthBroker) redirectToEntra(st authState) (string, string, error) {
	verifier, err := randomVerifier()
	if err != nil {
		return "", "", errors.New("server_error")
	}
	st.UpstreamVerifier = verifier
	st.Exp = b.now().Add(stateTTL).Unix()
	sealedState, err := b.seal(statePrefix, st)
	if err != nil {
		return "", "", errors.New("server_error")
	}
	params := url.Values{
		"client_id":             {b.entra.cfg.Application},
		"response_type":         {"code"},
		"redirect_uri":          {b.cfg.IssuerURL + "/oauth/callback"},
		"response_mode":         {"query"},
		"scope":                 {b.scope + " openid offline_access"},
		"state":                 {sealedState},
		"code_challenge":        {pkceS256(verifier)},
		"code_challenge_method": {"S256"},
	}
	return "https://login.microsoftonline.com/" + b.entra.cfg.Tenant + "/oauth2/v2.0/authorize?" + params.Encode(), sealedState, nil
}

type authCode struct {
	ClientHash, Resource, RedirectURI, CodeChallenge, UpstreamVerifier, UpstreamCode string
	Exp                                                                              int64
}

type brokerToken struct {
	ClientHash, Resource, Token string
	Exp                         int64
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

func (b *OAuthBroker) exchangeEntra(ctx context.Context, form url.Values) (TokenResponse, User, error) {
	sec := b.active.Load()
	form.Set("client_id", b.entra.cfg.Application)
	form.Set("client_secret", sec.clientSecret)
	endpoint := "https://login.microsoftonline.com/" + b.entra.cfg.Tenant + "/oauth2/v2.0/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenResponse{}, User{}, errors.New("upstream_request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := b.entra.client.Do(req)
	if err != nil {
		return TokenResponse{}, User{}, errors.New("upstream_unavailable")
	}
	defer res.Body.Close()
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(body) > limit {
		return TokenResponse{}, User{}, errors.New("upstream_invalid")
	}
	if res.StatusCode != http.StatusOK {
		var rejection struct {
			Error string `json:"error"`
		}
		if res.StatusCode == 400 && json.Unmarshal(body, &rejection) == nil && rejection.Error == "invalid_grant" {
			return TokenResponse{}, User{}, errors.New("invalid_grant")
		}
		return TokenResponse{}, User{}, errors.New("upstream_rejected")
	}
	var out struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
	}
	if json.Unmarshal(body, &out) != nil || out.AccessToken == "" || !strings.EqualFold(out.TokenType, "Bearer") {
		return TokenResponse{}, User{}, errors.New("upstream_invalid")
	}
	user, err := b.entra.Authenticate(ctx, out.AccessToken)
	if err != nil {
		return TokenResponse{}, User{}, errors.New("upstream_invalid_token")
	}
	expiresIn := out.ExpiresIn
	if expiresIn <= 0 {
		if ttl := int(time.Until(user.Expires).Seconds()); ttl > 0 {
			expiresIn = ttl
		}
	}
	return TokenResponse{
		AccessToken:  out.AccessToken,
		TokenType:    "Bearer",
		ExpiresIn:    expiresIn,
		Scope:        b.scope,
		RefreshToken: out.RefreshToken,
	}, user, nil
}

func appendQuery(base string, values url.Values) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, vs := range values {
		for _, v := range vs {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func deniedRedirect(st authState) (string, error) {
	vals := url.Values{"error": {"access_denied"}}
	if st.ClientState != "" {
		vals.Set("state", st.ClientState)
	}
	return appendQuery(st.RedirectURI, vals)
}

// Carry the unredeemed Entra code to /token. Entra enforces one-time redemption
// across replicas, and neither access nor refresh tokens travel in a URL.
func (b *OAuthBroker) Callback(q url.Values, cookie string) (string, error) {
	var st authState
	state := q.Get("state")
	if cookie == "" || subtle.ConstantTimeCompare([]byte(cookie), []byte(state)) != 1 ||
		b.unseal(statePrefix, state, &st) != nil || b.now().Unix() >= st.Exp || !b.redirectAllowed(st.ClientHash, st.RedirectURI) {
		return "", errors.New("invalid_state")
	}
	vals := url.Values{}
	if st.ClientState != "" {
		vals.Set("state", st.ClientState)
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		return deniedRedirect(st)
	} else {
		code, err := b.seal(codePrefix, authCode{ClientHash: st.ClientHash, Resource: st.Resource, RedirectURI: st.RedirectURI,
			CodeChallenge: st.CodeChallenge, UpstreamVerifier: st.UpstreamVerifier, UpstreamCode: q.Get("code"), Exp: b.now().Add(codeTTL).Unix()})
		if err != nil {
			return "", errors.New("server_error")
		}
		vals.Set("code", code)
	}
	return appendQuery(st.RedirectURI, vals)
}

func (u User) brokerClient(hash string) User {
	u.AuthSource = SourceBroker
	u.ClientID = "mcp-" + hash
	u.ConfidentialClient = false
	return u
}

// Authenticate accepts existing direct Entra clients. Broker tokens only work
// on the MCP resource that was approved, even if the user has other roles.
func (b *OAuthBroker) Authenticate(ctx context.Context, raw, path string) (User, error) {
	if !strings.HasPrefix(raw, accessPrefix) {
		return b.entra.Authenticate(ctx, raw)
	}
	var at brokerToken
	if b.unseal(accessPrefix, raw, &at) != nil || at.Exp <= b.now().Unix() ||
		(b.PreauthorizedOnly() && b.preauthorized[at.ClientHash] == nil) || !strings.HasPrefix(path, "/mcp/") ||
		at.Resource != b.cfg.PublicURL+path {
		return User{}, ErrToken
	}
	user, err := b.entra.Authenticate(ctx, at.Token)
	if err != nil {
		return User{}, err
	}
	outerExp := time.Unix(at.Exp, 0).UTC()
	if user.Expires.IsZero() || outerExp.Before(user.Expires) {
		user.Expires = outerExp
	}
	if !b.now().Before(user.Expires) {
		return User{}, ErrToken
	}
	return user.brokerClient(at.ClientHash), nil
}

func (b *OAuthBroker) Token(ctx context.Context, form url.Values) (TokenResponse, User, error) {
	fail := func(code string) (TokenResponse, User, error) { return TokenResponse{}, User{}, errors.New(code) }
	id := form.Get("client_id")
	hash := pkceS256(id)
	if b.PreauthorizedOnly() {
		if b.preauthorized[hash] == nil {
			return fail("invalid_client")
		}
	} else {
		var client dcrClient
		if b.unseal(dcrPrefix, id, &client) != nil {
			return fail("invalid_client")
		}
	}
	resource := form.Get("resource")
	if !b.validScope(form.Get("scope")) {
		return fail("invalid_scope")
	}
	grant := form.Get("grant_type")
	upstream := url.Values{"grant_type": {grant}, "scope": {b.scope + " offline_access"}}
	switch grant {
	case "authorization_code":
		var ac authCode
		if b.unseal(codePrefix, form.Get("code"), &ac) != nil || b.now().Unix() >= ac.Exp || hash != ac.ClientHash ||
			form.Get("redirect_uri") != ac.RedirectURI || !b.redirectAllowed(hash, ac.RedirectURI) {
			return fail("invalid_grant")
		}
		if resource == "" {
			resource = ac.Resource
		}
		if resource != ac.Resource {
			return fail("invalid_target")
		}
		verifier := form.Get("code_verifier")
		if !pkceVerifier.MatchString(verifier) || subtle.ConstantTimeCompare([]byte(pkceS256(verifier)), []byte(ac.CodeChallenge)) != 1 {
			return fail("invalid_grant")
		}
		upstream.Set("code", ac.UpstreamCode)
		upstream.Set("code_verifier", ac.UpstreamVerifier)
		upstream.Set("redirect_uri", b.cfg.IssuerURL+"/oauth/callback")
	case "refresh_token":
		var rt brokerToken
		if b.unseal(refreshPrefix, form.Get("refresh_token"), &rt) != nil || rt.ClientHash != hash || rt.Exp <= b.now().Unix() {
			return fail("invalid_grant")
		}
		if resource == "" {
			resource = rt.Resource
		}
		if resource != rt.Resource {
			return fail("invalid_target")
		}
		upstream.Set("refresh_token", rt.Token)
	default:
		return fail("unsupported_grant_type")
	}
	tok, user, err := b.exchangeEntra(ctx, upstream)
	if err != nil {
		return TokenResponse{}, User{}, err
	}
	tok.ExpiresIn = min(tok.ExpiresIn, int(user.Expires.Unix()-b.now().Unix()))
	if tok.ExpiresIn <= 0 {
		return fail("invalid_grant")
	}
	tok.AccessToken, err = b.seal(accessPrefix, brokerToken{hash, resource, tok.AccessToken, b.now().Unix() + int64(tok.ExpiresIn)})
	if err != nil {
		return fail("server_error")
	}
	if tok.RefreshToken != "" {
		tok.RefreshToken, err = b.seal(refreshPrefix, brokerToken{hash, resource, tok.RefreshToken, b.now().Add(24 * time.Hour).Unix()})
		if err != nil {
			return fail("server_error")
		}
	}
	return tok, user.brokerClient(hash), nil
}
