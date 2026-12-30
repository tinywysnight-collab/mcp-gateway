package tokens

import (
	"errors"
	"maps"
	"net/http"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/jwtkeys"
	"example.com/mcp-gateway/internal/testkit"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestBearer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"valid", []string{"Bearer a.b.c"}, "a.b.c"},
		{"mixed case", []string{"bEaReR a.b.c"}, "a.b.c"},
		{"missing", nil, ""},
		{"duplicate", []string{"Bearer a", "Bearer b"}, ""},
		{"wrong scheme", []string{"Basic a"}, ""},
		{"missing token", []string{"Bearer "}, ""},
		{"no separator", []string{"Bearer"}, ""},
		{"space", []string{"Bearer a b"}, ""},
		{"comma", []string{"Bearer a,b"}, ""},
		{"tab", []string{"Bearer a\tb"}, ""},
		{"line feed", []string{"Bearer a\nb"}, ""},
		{"carriage return", []string{"Bearer a\rb"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := make(http.Header)
			for _, value := range tc.values {
				h.Add("Authorization", value)
			}
			if Bearer(h) != tc.want {
				t.Fatal("unexpected bearer parsing result")
			}
		})
	}
}

func TestVerifyInternal(t *testing.T) {
	signer, file := testkit.NewJWTSigner(t)
	v, err := jwtkeys.New(t.Context(), jwtkeys.Config{File: file, Issuer: "gateway", Audience: "order", Algorithm: "RS256"})
	testkit.Check(t, err)
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": "gateway", "aud": "order-fulfillment-api", "iat": now - 60, "exp": now + 60,
		"tid": "tenant", "sub": "owner", "preferred_username": "alex@example.test",
		"permissions": []string{"order.read", "inventory.read"},
	}
	v, err = jwtkeys.New(t.Context(), jwtkeys.Config{File: file, Issuer: "gateway", Audience: "order-fulfillment-api", Algorithm: "RS256"})
	testkit.Check(t, err)
	sign := func(t *testing.T, claims map[string]any) string {
		t.Helper()
		raw, err := jwt.Signed(signer).Claims(claims).Serialize()
		testkit.Check(t, err)
		return raw
	}
	tok := sign(t, claims)
	// Hop 1 (Order service) and Hop 2 (Inventory service) verify the same forwarded token against their own required permission.
	for _, perm := range []string{"order.read", "inventory.read"} {
		user, err := VerifyInternal(v, tok, perm)
		testkit.Check(t, err)
		if user.Tenant != "tenant" || user.ID != "owner" || user.Username != "alex@example.test" || user.Expires.Unix() != now+60 || len(user.Permissions) != 2 {
			t.Fatalf("incorrect verified identity or permissions for %s: %+v", perm, user)
		}
	}
	if _, err := VerifyInternal(v, tok, "order.write"); !errors.Is(err, ErrToken) {
		t.Fatalf("expected ErrToken for ungranted permission, got %v", err)
	}
	if _, err := VerifyInternal(v, tok, ""); !errors.Is(err, ErrToken) {
		t.Fatalf("expected ErrToken for empty required permission, got %v", err)
	}
	noName := maps.Clone(claims)
	delete(noName, "preferred_username")
	user, err := VerifyInternal(v, sign(t, noName), "order.read")
	testkit.Check(t, err)
	if user.Tenant != "tenant" || user.ID != "owner" || user.Username != "" {
		t.Fatal("missing optional preferred_username should succeed with empty Username")
	}
	for _, tc := range []struct {
		name, field string
		value       any
	}{
		{"wrong permissions", "permissions", []string{"order.write"}},
		{"empty permissions", "permissions", []string{}},
		{"missing permissions", "permissions", nil},
		{"missing tenant", "tid", nil},
		{"missing subject", "sub", nil},
		{"expired", "exp", now - 1},
		{"multiple audiences", "aud", []string{"order-fulfillment-api", "other"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := maps.Clone(claims)
			if tc.value == nil {
				delete(bad, tc.field)
			} else {
				bad[tc.field] = tc.value
			}
			if _, err := VerifyInternal(v, sign(t, bad), "order.read"); !errors.Is(err, ErrToken) {
				t.Fatalf("expected ErrToken, got %v", err)
			}
		})
	}
	if _, err := VerifyInternal(v, "malformed", "order.read"); !errors.Is(err, ErrToken) {
		t.Fatalf("expected ErrToken for malformed token, got %v", err)
	}
}
