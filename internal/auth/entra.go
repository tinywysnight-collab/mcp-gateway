package auth

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/refresh"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// EntraMetrics receives the age of the active Entra signing key set.
type EntraMetrics interface {
	SetEntraKeysAge(seconds float64)
}

type entraKeys struct {
	keys   map[string]*rsa.PublicKey
	loaded time.Time
}

type entraRefresh struct {
	done chan struct{}
}

type Entra struct {
	State        refresh.Tracker
	cfg          config.Entra
	issuer       string
	client       *http.Client
	now          func() time.Time
	metrics      atomic.Pointer[EntraMetrics]
	events       atomic.Pointer[slog.Logger]
	current      atomic.Pointer[entraKeys]
	refreshMu    sync.Mutex
	missMu       sync.Mutex
	nextMiss     time.Time
	missInflight *entraRefresh
}

func (e *Entra) clock() time.Time {
	if e.now != nil {
		return e.now()
	}
	return time.Now()
}

// SetMetrics registers a metrics sink for gateway_entra_keys_age_seconds.
func (e *Entra) SetMetrics(m EntraMetrics) {
	if m == nil {
		e.metrics.Store(nil)
		return
	}
	e.metrics.Store(&m)
	if s := e.current.Load(); s != nil {
		m.SetEntraKeysAge(e.clock().Sub(s.loaded).Seconds())
	}
}

// SetEvents registers the structured event logger for background key refreshes.
func (e *Entra) SetEvents(log *slog.Logger) {
	e.events.Store(log)
}

func (e *Entra) eventLogger() *slog.Logger {
	if l := e.events.Load(); l != nil {
		return l
	}
	return slog.New(slog.DiscardHandler)
}

func (e *Entra) reportAge(s *entraKeys) {
	if s == nil {
		return
	}
	if mp := e.metrics.Load(); mp != nil && *mp != nil {
		(*mp).SetEntraKeysAge(e.clock().Sub(s.loaded).Seconds())
	}
}

// The issuer is always tenant-specific. Tests can supply a local transport
// without allowing issuer URLs in the public configuration or in a token.
func NewEntra(ctx context.Context, c config.Entra, transport http.RoundTripper) (*Entra, error) {
	if !policy.ValidEntraID(c.Tenant) || c.Application == "" || c.Scope == "" {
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
		return nil, providerReadFailure(err)
	}
	defer res.Body.Close()
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if res.StatusCode != 200 {
		return nil, refresh.HTTPStatus(res.StatusCode)
	}
	if err != nil {
		return nil, providerReadFailure(err)
	}
	if len(b) > limit {
		return nil, errors.New("invalid Entra metadata response")
	}
	return b, nil
}

// A URL error can contain provider-controlled metadata. Preserve only its class.
func providerReadFailure(err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, context.Canceled):
		return context.Canceled
	default:
		return refresh.ErrUnavailable
	}
}

func (e *Entra) Reload(ctx context.Context) (bool, error) {
	changed, _, err := e.refresh(ctx)
	return changed, err
}

// Capture the evidence with the fetch result before another refresh can run.
func (e *Entra) refresh(ctx context.Context) (bool, refresh.Status, error) {
	e.refreshMu.Lock()
	changed, err := e.load(ctx)
	if !changed {
		e.State.Checked(err)
	}
	status := e.State.Snapshot()
	e.refreshMu.Unlock()
	e.reportAge(e.current.Load())
	return changed, status, err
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
	next := &entraKeys{keys: map[string]*rsa.PublicKey{}, loaded: e.clock()}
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
	keys := make([]refresh.PublicKey, 0, len(next.keys))
	for id, key := range next.keys {
		keys = append(keys, refresh.PublicKey{ID: id, Algorithm: "RS256", Key: key})
	}
	revision := refresh.KeysRevision(keys)
	if e.current.Load() != nil && e.State.Snapshot().Revision == revision {
		e.current.Store(next)
		return false, nil
	}
	e.State.Publish(revision, func() { e.current.Store(next) })
	return true, nil
}

func (e *Entra) Watch(ctx context.Context, log *slog.Logger) {
	log = log.With("component", "entra_keys")
	state := e.State.Snapshot()
	log.Info("keys loaded", "event", "reload_completed", "origin", state.Origin, "revision", state.Revision)
	refresh.Schedule(ctx, nil, 5*time.Minute, log, func() { e.refreshAndLog(ctx, log, false) })
}

func (e *Entra) refreshAndLog(ctx context.Context, log *slog.Logger, onDemand bool) {
	changed, state, err := e.refresh(ctx)
	if err != nil {
		log.Warn("key refresh failed", "event", "reload_rejected", "revision", state.Revision, "reason", refresh.FailureReason(err), "retained", true)
	} else if changed {
		log.Info("keys refreshed", "event", "reload_completed", "changed", true, "origin", state.Origin, "revision", state.Revision)
	} else if onDemand {
		log.Info("keys refreshed", "event", "reload_completed", "changed", false, "revision", state.Revision)
	}
}

func (e *Entra) lookup(ctx context.Context, kid string) (*rsa.PublicKey, bool) {
	if kid == "" || ctx.Err() != nil {
		return nil, false
	}
	s := e.current.Load()
	if s != nil && s.keys[kid] == nil {
		s = e.refreshOnMiss(ctx, kid)
		if ctx.Err() != nil {
			return nil, false
		}
	}
	now := e.clock()
	e.reportAge(s)
	if s == nil {
		return nil, false
	}
	return s.keys[kid], s.keys[kid] != nil && now.Sub(s.loaded) < e.cfg.EffectiveMaxKeyAge()
}

func (e *Entra) refreshOnMiss(ctx context.Context, kid string) *entraKeys {
	e.missMu.Lock()
	if s := e.current.Load(); s != nil && s.keys[kid] != nil {
		e.missMu.Unlock()
		return s
	}
	inflight := e.missInflight
	if inflight == nil {
		now := e.clock()
		if !now.After(e.nextMiss) {
			s := e.current.Load()
			e.missMu.Unlock()
			return s
		}
		e.nextMiss = now.Add(time.Minute)
		inflight = &entraRefresh{done: make(chan struct{})}
		e.missInflight = inflight
		go func(ref *entraRefresh) {
			defer func() {
				e.missMu.Lock()
				if e.missInflight == ref {
					e.missInflight = nil
				}
				close(ref.done)
				e.missMu.Unlock()
			}()
			fetchCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			e.refreshAndLog(fetchCtx, e.eventLogger().With("component", "entra_keys"), true)
		}(inflight)
	}
	e.missMu.Unlock()

	select {
	case <-ctx.Done():
		return e.current.Load()
	case <-inflight.done:
		return e.current.Load()
	}
}

type entraClaims struct {
	jwt.Claims
	Tenant      string          `json:"tid"`
	Version     string          `json:"ver"`
	ObjectID    string          `json:"oid"`
	Application string          `json:"azp"`
	ClientAuth  string          `json:"azpacr"`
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
	return e.validate(&c, e.clock())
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
	u := User{
		Tenant: c.Tenant, ID: c.ObjectID, Name: c.Username, Groups: groups, GroupIssue: issue,
		Expires: c.Expiry.Time(), AuthSource: SourceEntraDirect,
		ConfidentialClient: c.ClientAuth == "1" || c.ClientAuth == "2",
	}
	// A missing or malformed identifier cannot be registered or logged as a client.
	if policy.ValidEntraID(c.Application) {
		u.ClientID = c.Application
	}
	return u, nil
}
