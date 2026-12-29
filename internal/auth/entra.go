package auth

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/sdk/policy"
	"example.com/mcp-gateway/sdk/refresh"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type entraKeys struct {
	keys   map[string]*rsa.PublicKey
	raw    []byte
	loaded time.Time
}
type Entra struct {
	cfg      config.Entra
	issuer   string
	client   *http.Client
	current  atomic.Pointer[entraKeys]
	mu       sync.Mutex
	nextMiss time.Time
}

var tenantID = regexp.MustCompile(`(?i)^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

// The issuer is always tenant-specific. Tests can supply a local transport
// without allowing issuer URLs in the public configuration or in a token.
func NewEntra(ctx context.Context, c config.Entra, transport http.RoundTripper) (*Entra, error) {
	if !tenantID.MatchString(c.Tenant) || c.Application == "" || c.Scope == "" {
		return nil, errors.New("invalid Entra tenant, application or scope")
	}
	v := &Entra{cfg: c, issuer: "https://login.microsoftonline.com/" + c.Tenant + "/v2.0", client: &http.Client{
		Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if _, err := v.Reload(ctx); err != nil {
		return nil, err
	}
	return v, nil
}

func (e *Entra) read(ctx context.Context, address string) ([]byte, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("invalid Entra metadata URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("invalid Entra metadata request")
	}
	res, err := e.client.Do(req)
	if err != nil {
		return nil, errors.New("Entra metadata unavailable")
	}
	defer res.Body.Close()
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(b) > limit || res.StatusCode != 200 {
		return nil, errors.New("invalid Entra metadata response")
	}
	return b, nil
}

func (e *Entra) Reload(ctx context.Context) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.load(ctx)
}
func (e *Entra) load(ctx context.Context) (bool, error) {
	b, err := e.read(ctx, e.issuer+"/.well-known/openid-configuration")
	if err != nil {
		return false, err
	}
	var doc struct {
		Issuer  string
		KeysURL string `json:"jwks_uri"`
	}
	if json.Unmarshal(b, &doc) != nil || doc.Issuer != e.issuer {
		return false, errors.New("unexpected Entra discovery issuer")
	}
	b, err = e.read(ctx, doc.KeysURL)
	if err != nil {
		return false, err
	}
	var set struct{ Keys []json.RawMessage }
	if json.Unmarshal(b, &set) != nil {
		return false, errors.New("invalid Entra key set")
	}
	next := &entraKeys{keys: map[string]*rsa.PublicKey{}, raw: b, loaded: time.Now()}
	for _, item := range set.Keys {
		var k jose.JSONWebKey
		var meta struct {
			Ops    []string `json:"key_ops"`
			Issuer string
		}
		if json.Unmarshal(item, &k) != nil || json.Unmarshal(item, &meta) != nil || !k.IsPublic() || !k.Valid() || k.KeyID == "" || k.Use != "" && k.Use != "sig" || k.Algorithm != "" && k.Algorithm != "RS256" || meta.Ops != nil && !slices.Contains(meta.Ops, "verify") {
			continue
		}
		if meta.Issuer != "" && strings.ReplaceAll(meta.Issuer, "{tenantid}", e.cfg.Tenant) != e.issuer {
			continue
		}
		key, ok := k.Key.(*rsa.PublicKey)
		if !ok || key.N.BitLen() < 2048 {
			continue
		}
		if next.keys[k.KeyID] != nil {
			return false, errors.New("duplicate Entra signing key")
		}
		next.keys[k.KeyID] = key
	}
	if len(next.keys) == 0 {
		return false, errors.New("no trusted Entra signing keys")
	}
	prev := e.current.Swap(next)
	return prev == nil || !bytes.Equal(prev.raw, b), nil
}

func (e *Entra) Watch(ctx context.Context, log *slog.Logger) {
	refresh.Run(ctx, nil, 5*time.Minute, log.With("component", "entra_keys"), func() (bool, error) { return e.Reload(ctx) })
}

func (e *Entra) lookup(ctx context.Context, kid string) (*rsa.PublicKey, bool) {
	if kid == "" {
		return nil, false
	}
	s := e.current.Load()
	if s.keys[kid] == nil {
		// Coalesce misses during rotation, including misses for different IDs.
		e.mu.Lock()
		if e.current.Load().keys[kid] == nil && time.Now().After(e.nextMiss) {
			e.nextMiss = time.Now().Add(time.Minute)
			changed, err := e.load(ctx)
			if err != nil {
				slog.Warn("key refresh failed", "event", "reload_rejected", "component", "entra_keys")
			} else if changed {
				slog.Info("keys refreshed", "event", "reload_completed", "component", "entra_keys")
			}
		}
		s = e.current.Load()
		e.mu.Unlock()
	}
	return s.keys[kid], s.keys[kid] != nil && time.Since(s.loaded) < 30*time.Minute
}

type entraClaims struct {
	jwt.Claims
	Tenant      string          `json:"tid"`
	Version     string          `json:"ver"`
	ObjectID    string          `json:"oid"`
	Application string          `json:"azp"`
	Scope       string          `json:"scp"`
	Type        string          `json:"idtyp"`
	Username    string          `json:"preferred_username"`
	Groups      json.RawMessage `json:"groups"`
	Over        json.RawMessage `json:"hasgroups"`
	Names       json.RawMessage `json:"_claim_names"`
}

func (c *entraClaims) memberships() ([]string, string) {
	if len(c.Over) > 0 {
		return nil, "groups_incomplete"
	}
	if len(c.Names) > 0 {
		var refs map[string]json.RawMessage
		if json.Unmarshal(c.Names, &refs) != nil || refs["groups"] != nil {
			return nil, "groups_incomplete"
		}
	}
	if len(c.Groups) == 0 {
		return nil, "groups_missing"
	}
	var groups []string
	if json.Unmarshal(c.Groups, &groups) != nil || groups == nil {
		return nil, "groups_invalid"
	}
	for _, group := range groups {
		if !policy.ValidGroup(group) {
			return nil, "groups_invalid"
		}
	}
	return groups, ""
}

func (e *Entra) Authenticate(ctx context.Context, raw string) (User, error) {
	t, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(t.Headers) != 1 {
		return User{}, ErrToken
	}
	kid := t.Headers[0].KeyID
	if kid == "" {
		return User{}, ErrToken
	}
	if e.current.Load().keys[kid] == nil {
		// Reject an unrelated profile without spending the bounded refresh on
		// a local or internal key ID. This hint can only reject a request.
		// Never reuse it for authentication or choose a URL based on it.
		var hint struct {
			jwt.Claims
			Tenant string `json:"tid"`
		}
		if t.UnsafeClaimsWithoutVerification(&hint) != nil || hint.Issuer != e.issuer ||
			hint.Tenant != e.cfg.Tenant || len(hint.Audience) != 1 || hint.Audience[0] != e.cfg.Application {
			return User{}, ErrToken
		}
	}
	key, ok := e.lookup(ctx, kid)
	if !ok {
		return User{}, ErrToken
	}
	var c entraClaims
	if err = t.Claims(key, &c); err != nil {
		return User{}, ErrToken
	}
	return e.validate(&c, time.Now())
}

func (e *Entra) validate(c *entraClaims, now time.Time) (User, error) {
	expected := jwt.Expected{Issuer: e.issuer, AnyAudience: jwt.Audience{e.cfg.Application}, Time: now}
	if c.IssuedAt == nil || c.Expiry == nil || !now.Before(c.Expiry.Time()) || len(c.Audience) != 1 ||
		c.ValidateWithLeeway(expected, 30*time.Second) != nil || c.Tenant != e.cfg.Tenant || c.Version != "2.0" ||
		strings.TrimSpace(c.ObjectID) == "" || c.Type == "app" || strings.TrimSpace(c.Scope) == "" {
		return User{}, ErrToken
	}
	if !slices.Contains(strings.Split(c.Scope, " "), e.cfg.Scope) {
		return User{}, ErrScope
	}
	groups, issue := c.memberships()
	return User{Tenant: c.Tenant, ID: c.ObjectID, Name: c.Username, ClientID: c.Application, Groups: groups, GroupIssue: issue, Expires: c.Expiry.Time()}, nil
}
