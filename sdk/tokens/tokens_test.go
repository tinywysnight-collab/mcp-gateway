package tokens

import (
	"errors"
	"maps"
	"net/http"
	"testing"
	"time"

	"example.com/mcp-gateway/sdk/jwtkeys"
	"example.com/mcp-gateway/sdk/testkit"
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
		"iss": "gateway", "aud": "order", "iat": now - 60, "exp": now + 60,
		"tid": "tenant", "sub": "owner", "action": "order.read", "operation": "get_order", "resourceId": "42",
	}
	scope := Scope{Action: "order.read", Operation: "get_order", ResourceID: "42"}
	sign := func(t *testing.T, claims map[string]any) string {
		t.Helper()
		raw, err := jwt.Signed(signer).Claims(claims).Serialize()
		testkit.Check(t, err)
		return raw
	}
	user, err := VerifyInternal(v, sign(t, claims), scope)
	testkit.Check(t, err)
	if user.Tenant != "tenant" || user.ID != "owner" || user.Expires.Unix() != now+60 {
		t.Fatal("incorrect verified identity or expiration")
	}
	for _, tc := range []struct {
		name, field string
		value       any
	}{
		{"wrong action", "action", "order.write"},
		{"wrong operation", "operation", "list_orders"},
		{"wrong resource", "resourceId", "43"},
		{"missing tenant", "tid", nil},
		{"missing subject", "sub", nil},
		{"expired", "exp", now - 1},
		{"multiple audiences", "aud", []string{"order", "other"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := maps.Clone(claims)
			if tc.value == nil {
				delete(bad, tc.field)
			} else {
				bad[tc.field] = tc.value
			}
			if _, err := VerifyInternal(v, sign(t, bad), scope); !errors.Is(err, ErrToken) {
				t.Fatalf("expected ErrToken, got %v", err)
			}
		})
	}
	if _, err := VerifyInternal(v, "malformed", scope); !errors.Is(err, ErrToken) {
		t.Fatalf("expected ErrToken for malformed token, got %v", err)
	}
}
