package auth

import (
	"errors"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/sdk/testkit"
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
	if err != nil || u.ID != "entra-alex" || u.ClientID != "portal" || u.Tenant != cfg.Tenant || len(u.Groups) != 2 {
		t.Fatal("valid credential failed", err)
	}
	for _, bad := range []map[string]any{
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
