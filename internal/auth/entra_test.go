package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/testkit"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestEntraClaimsAndRotation(t *testing.T) {
	ctx := t.Context()
	p := testkit.NewProvider(t)
	cfg := config.Entra{Tenant: testkit.Tenant, Application: testkit.Application, Scope: "gateway.access"}
	e, err := NewEntra(ctx, cfg, p.Transport)
	if err != nil {
		t.Fatal(err)
	}
	raw := p.Token(t, nil)
	u, err := e.Authenticate(ctx, raw)
	if err != nil || u.ID != "entra-alex" || u.ClientID != testkit.ClientID || u.Tenant != cfg.Tenant || len(u.Groups) != 2 ||
		u.AuthSource != SourceEntraDirect || !u.ConfidentialClient {
		t.Fatal("valid credential failed", err)
	}
	for _, tc := range []struct {
		method       any
		confidential bool
	}{{"1", true}, {"2", true}, {nil, false}, {"0", false}, {"3", false}, {" 1", false}} {
		u, err := e.Authenticate(ctx, p.Token(t, map[string]any{"azpacr": tc.method}))
		if err != nil || u.ConfidentialClient != tc.confidential || u.AuthSource != SourceEntraDirect {
			t.Fatalf("client auth method %v: %v", tc.method, err)
		}
	}
	for _, bad := range []map[string]any{
		{"azp": []string{testkit.ClientID}}, {"azpacr": 1},
		{"iss": "other"}, {"tid": "other"}, {"aud": "other"}, {"aud": []string{"other", testkit.Application}},
		{"ver": "1.0"}, {"iat": nil}, {"exp": nil}, {"oid": nil}, {"oid": " "}, {"idtyp": "app"}, {"scp": nil, "roles": []string{"Admin"}}, {"scp": ""},
		{"exp": time.Now().Unix()}, {"iat": time.Now().Unix() + 60}, {"nbf": time.Now().Unix() + 60},
	} {
		if _, err = e.Authenticate(ctx, p.Token(t, bad)); !errors.Is(err, ErrToken) {
			t.Fatal("bad token accepted", bad, err)
		}
	}
	if _, err = e.Authenticate(ctx, p.Token(t, map[string]any{"scp": "gateway.access.write"})); !errors.Is(err, ErrScope) {
		t.Fatal("scope error", err)
	}
	other := testkit.NewProvider(t)
	if _, err = e.Authenticate(ctx, other.Token(t, nil)); err == nil {
		t.Fatal("wrong signature")
	}
	other.Rotate(t, "other-profile")
	for _, invalid := range []map[string]any{{"iss": "other"}, {"tid": "local"}, {"aud": "internal"}} {
		if _, err = e.Authenticate(ctx, other.Token(t, invalid)); err == nil {
			t.Fatal("wrong token profile")
		}
	}
	if p.Requests.Load() != 2 {
		t.Fatal("unexpected network calls")
	}
	p.Rotate(t, "b")
	if _, err = e.Authenticate(ctx, p.Token(t, nil)); err != nil {
		t.Fatal("key rotation", err)
	}
	if _, err = e.Authenticate(ctx, raw); err == nil {
		t.Fatal("retired key")
	}
	p.BadIssuer.Store(true)
	if _, err = e.Reload(ctx); err == nil {
		t.Fatal("wrong metadata issuer accepted")
	}
	if _, err = e.Authenticate(ctx, p.Token(t, nil)); err != nil {
		t.Fatal("lost current keys")
	}
}
func TestEntraClockBoundaries(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	v := Entra{issuer: "test", cfg: config.Entra{Tenant: "trusted", Application: "gateway", Scope: "read"}}
	c := entraClaims{Tenant: "trusted", ObjectID: "id", Version: "2.0", Scope: "read"}
	c.Issuer = v.issuer
	c.Audience = jwt.Audience{"gateway"}
	c.Expiry = jwt.NewNumericDate(now.Add(time.Minute))
	for _, offset := range []int{0, 5, 30, 31} {
		c.IssuedAt = jwt.NewNumericDate(now.Add(time.Duration(offset) * time.Second))
		c.NotBefore = c.IssuedAt
		if _, err := v.validate(&c, now); (err == nil) != (offset <= 30) {
			t.Error("skew", offset, err)
		}
	}
	c.IssuedAt = jwt.NewNumericDate(now.Add(-time.Minute))
	c.NotBefore = nil
	c.Expiry = jwt.NewNumericDate(now)
	if _, err := v.validate(&c, now); err == nil {
		t.Fatal("expiry extended")
	}
}

func TestNoDirectoryFallback(t *testing.T) {
	p := testkit.NewProvider(t)
	v, err := NewEntra(t.Context(), config.Entra{Tenant: testkit.Tenant, Application: testkit.Application, Scope: "gateway.access"}, p.Transport)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		fields map[string]any
		reason string
	}{
		{map[string]any{"groups": []string{}}, ""},
		{map[string]any{"groups": nil}, "groups_missing"},
		{map[string]any{"groups": "tickets"}, "groups_invalid"},
		{map[string]any{"groups": []any{"tickets", 42}}, "groups_invalid"},
		{map[string]any{"groups": []string{"tickets", " "}}, "groups_invalid"},
		{map[string]any{"hasgroups": true}, "groups_incomplete"},
		{map[string]any{"_claim_names": map[string]string{"groups": "source"}, "_claim_sources": map[string]any{"source": map[string]string{"endpoint": "https://untrusted.invalid"}}}, "groups_incomplete"},
	} {
		tc.fields["roles"] = []string{"OrderReader"}
		u, err := v.Authenticate(t.Context(), p.Token(t, tc.fields))
		if err != nil || len(u.Groups)+len(u.Roles) != 0 || u.GroupIssue != tc.reason {
			t.Fatal("unexpected memberships", tc.reason, err)
		}
	}
	if p.Requests.Load() != 2 {
		t.Fatal("unexpected provider lookup")
	}
}

type fakeEntraMetrics struct {
	mu  sync.Mutex
	age float64
}

func (f *fakeEntraMetrics) SetEntraKeysAge(seconds float64) {
	f.mu.Lock()
	f.age = seconds
	f.mu.Unlock()
}

func (f *fakeEntraMetrics) getAge() float64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.age
}

func TestEntraMaxKeyAgeOutageAndRetirement(t *testing.T) {
	ctx := t.Context()
	p := testkit.NewProvider(t)
	cfg := config.Entra{
		Tenant:      testkit.Tenant,
		Application: testkit.Application,
		Scope:       "gateway.access",
		MaxKeyAge:   config.Duration(6 * time.Hour),
	}
	e, err := NewEntra(ctx, cfg, p.Transport)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.now = func() time.Time { return now }
	if s := e.current.Load(); s != nil {
		s.loaded = now
	}
	fm := &fakeEntraMetrics{}
	e.SetMetrics(fm)

	initialState := e.State.Snapshot()
	// Simulate Entra metadata outage for 2 hours: tokens signed with cached key still pass.
	p.BadIssuer.Store(true)
	now = now.Add(2 * time.Hour)
	if _, err := e.Reload(ctx); err == nil {
		t.Fatal("expected metadata reload error during outage")
	}
	if state := e.State.Snapshot(); state.Success || state.Rejections != 1 || state.Applied != initialState.Applied || state.Revision != initialState.Revision {
		t.Fatal(state)
	}
	if got := fm.getAge(); got < 7199 || got > 7201 {
		t.Fatalf("expected key age ~7200s, got %v", got)
	}
	tok2h := p.Token(t, map[string]any{"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(15 * time.Minute).Unix()})
	if _, err := e.Authenticate(ctx, tok2h); err != nil {
		t.Fatalf("token should succeed during 2h outage within 6h maxKeyAge: %v", err)
	}

	// Past maxKeyAge (6h): every token is rejected until refresh succeeds.
	now = now.Add(4*time.Hour + time.Minute)
	tokExpiredAge := p.Token(t, map[string]any{"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(15 * time.Minute).Unix()})
	if _, err := e.Authenticate(ctx, tokExpiredAge); !errors.Is(err, ErrToken) {
		t.Fatalf("expected rejection past maxKeyAge, got %v", err)
	}

	// Metadata recovers with a rotated key: new key passes, retired key is dropped at once.
	p.BadIssuer.Store(false)
	p.Rotate(t, "k-new")
	if _, err := e.Reload(ctx); err != nil {
		t.Fatalf("reload failed after recovery: %v", err)
	}
	if got := fm.getAge(); got > 1 {
		t.Fatalf("expected age reset after reload, got %v", got)
	}
	tokNew := p.Token(t, map[string]any{"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(15 * time.Minute).Unix()})
	if _, err := e.Authenticate(ctx, tokNew); err != nil {
		t.Fatalf("new key failed after recovery: %v", err)
	}
	if _, err := e.Authenticate(ctx, tokExpiredAge); !errors.Is(err, ErrToken) {
		t.Fatalf("retired key should be rejected immediately, got %v", err)
	}
}

func TestEntraVerifyNonBlockingDuringSlowReload(t *testing.T) {
	ctx := t.Context()
	p := testkit.NewProvider(t)
	var slow atomic.Bool
	inSlowFetch := make(chan struct{})
	releaseFetch := make(chan struct{})
	var signalOnce sync.Once

	transport := testkit.RoundTrip(func(req *http.Request) (*http.Response, error) {
		if slow.Load() && strings.Contains(req.URL.Path, "keys") {
			signalOnce.Do(func() { close(inSlowFetch) })
			<-releaseFetch
		}
		return p.Transport.RoundTrip(req)
	})

	cfg := config.Entra{Tenant: testkit.Tenant, Application: testkit.Application, Scope: "gateway.access"}
	e, err := NewEntra(ctx, cfg, transport)
	if err != nil {
		t.Fatal(err)
	}
	e.SetMetrics(&fakeEntraMetrics{})
	cachedTok := p.Token(t, nil)

	slow.Store(true)
	reloadDone := make(chan error, 1)
	go func() {
		_, rerr := e.Reload(ctx)
		reloadDone <- rerr
	}()
	<-inSlowFetch
	go func() {
		time.Sleep(400 * time.Millisecond)
		close(releaseFetch)
	}()

	start := time.Now()
	if _, err := e.Authenticate(ctx, cachedTok); err != nil {
		t.Fatalf("cached key Authenticate failed during slow Reload: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("cached key Authenticate blocked on Reload for %v, want <= 100ms", elapsed)
	}
	if rerr := <-reloadDone; rerr != nil {
		t.Fatalf("Reload failed: %v", rerr)
	}
}

func TestEntraUnknownKidDetachedSingleflightAndStructuredEvents(t *testing.T) {
	ctx := t.Context()
	p := testkit.NewProvider(t)
	var delayJWKS atomic.Bool
	transport := testkit.RoundTrip(func(req *http.Request) (*http.Response, error) {
		if delayJWKS.Load() && strings.Contains(req.URL.Path, "keys") {
			time.Sleep(100 * time.Millisecond)
		}
		return p.Transport.RoundTrip(req)
	})

	cfg := config.Entra{Tenant: testkit.Tenant, Application: testkit.Application, Scope: "gateway.access"}
	e, err := NewEntra(ctx, cfg, transport)
	if err != nil {
		t.Fatal(err)
	}
	var eventBuf bytes.Buffer
	e.SetEvents(slog.New(slog.NewJSONHandler(&eventBuf, nil)).With("log_type", "event"))

	beforeReqs := p.Requests.Load()
	p.Rotate(t, "kid-rotated-sf")
	rotatedTok := p.Token(t, nil)
	delayJWKS.Store(true)

	// Goroutine 0 triggers the unknown-kid refresh and cancels its context after 10ms;
	// 7 concurrent callers wait with valid 2s contexts and must all succeed via one coalesced detached fetch.
	shortCtx, cancelShort := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancelShort()

	const waiters = 7
	errs := make([]error, waiters)
	var wg sync.WaitGroup
	wg.Add(1 + waiters)
	go func() {
		defer wg.Done()
		_, _ = e.Authenticate(shortCtx, rotatedTok)
	}()
	for i := range waiters {
		go func(idx int) {
			defer wg.Done()
			time.Sleep(3 * time.Millisecond)
			cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			_, errs[idx] = e.Authenticate(cctx, rotatedTok)
		}(i)
	}
	wg.Wait()

	for i, werr := range errs {
		if werr != nil {
			t.Fatalf("waiter %d failed after caller-0 canceled: %v", i, werr)
		}
	}
	if delta := p.Requests.Load() - beforeReqs; delta != 2 {
		t.Fatalf("provider requests during concurrent unknown-kid burst = %d, want 2 (1 discovery + 1 JWKS)", delta)
	}
	var ev map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(eventBuf.Bytes()), &ev); err != nil {
		t.Fatalf("expected single-line JSON event log, got %q: %v", eventBuf.String(), err)
	}
	if ev["log_type"] != "event" || ev["event"] != "reload_completed" || ev["component"] != "entra_keys" || ev["changed"] != true {
		t.Fatalf("unexpected structured event payload: %+v", ev)
	}

	rotated := e.State.Snapshot()
	if rotated.Reloads != 1 || rotated.Origin != "reload" || rotated.Revision != ev["revision"] || ev["origin"] != "reload" {
		t.Fatal(rotated)
	}
	// Suppressed miss within the 1-minute cooldown makes zero network calls and emits zero events.
	eventBuf.Reset()
	reqsAfterFirst := p.Requests.Load()
	if _, ok := e.lookup(ctx, "still-unknown-1"); ok {
		t.Fatal("unexpected hit for unknown kid")
	}
	if p.Requests.Load() != reqsAfterFirst || eventBuf.Len() != 0 {
		t.Fatalf("suppressed miss made requests=%d or logged=%q", p.Requests.Load()-reqsAfterFirst, eventBuf.String())
	}

	// Advance past cooldown without rotating provider keys: actual detached refresh emits one event with changed=false.
	e.missMu.Lock()
	e.nextMiss = time.Time{}
	e.missMu.Unlock()
	delayJWKS.Store(false)
	if _, ok := e.lookup(ctx, "still-unknown-2"); ok {
		t.Fatal("unexpected hit for unknown kid")
	}
	if _, ok := e.lookup(ctx, "still-unknown-3"); ok {
		t.Fatal("unexpected hit for unknown kid")
	}
	if delta := p.Requests.Load() - reqsAfterFirst; delta != 2 {
		t.Fatalf("expected 1 discovery + 1 JWKS fetch, got %d", delta)
	}
	var evUnchanged map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(eventBuf.Bytes()), &evUnchanged); err != nil {
		t.Fatalf("expected single-line JSON event for unchanged refresh, got %q: %v", eventBuf.String(), err)
	}
	if state := e.State.Snapshot(); state.Reloads != 1 || state.Applied != rotated.Applied || !state.Checked.After(rotated.Checked) || evUnchanged["origin"] != nil {
		t.Fatal(state)
	}
	if evUnchanged["event"] != "reload_completed" || evUnchanged["changed"] != false || strings.Contains(eventBuf.String(), "still-unknown") {
		t.Fatalf("unexpected unchanged refresh event: %+v", evUnchanged)
	}
}
