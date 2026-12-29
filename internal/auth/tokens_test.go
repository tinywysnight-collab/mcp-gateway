package auth_test

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/sdk/jwtkeys"
	"example.com/mcp-gateway/sdk/testkit"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestLocalProfileAndInternalScope(t *testing.T) {
	ctx := t.Context()
	d := t.TempDir()
	testkit.Check(t, demokit.Generate(d, "../../review", demokit.DefaultPorts()))
	c, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + filepath.Join(d, "gateway/gateway.yaml")})
	testkit.Check(t, err)
	local, err := auth.NewLocal(ctx, *c.Local)
	testkit.Check(t, err)
	block, _ := pem.Decode(testkit.Read(t, c.Local.SigningKey))
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	testkit.Check(t, err)
	now := time.Now().Unix()
	for _, bad := range []map[string]any{
		{"exp": now - 1}, {"iat": nil}, {"exp": nil}, {"iat": now + 30}, {"nbf": now + 30}, {"sub": nil}, {"tid": nil}, {"tid": "entra"}, {"iss": "wrong"}, {"aud": "wrong"}, {"kid": "wrong"}, {"operation": "get_order"},
	} {
		payload := map[string]any{"iss": c.Local.Issuer, "aud": c.Local.Audience, "tid": "local", "sub": "u-17", "exp": now + 60, "iat": now}
		kid := c.Local.Kid
		for k, v := range bad {
			if k == "kid" {
				kid = v.(string)
			} else {
				payload[k] = v
			}
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, nil)
		testkit.Check(t, err)
		token, err := jwt.Signed(signer).Claims(payload).Serialize()
		testkit.Check(t, err)
		if _, err = local.Authenticate(token); err == nil {
			t.Fatalf("invalid local profile accepted %v", bad)
		}
	}
	s, err := auth.NewSigner(c.Internal)
	testkit.Check(t, err)
	svc, err := config.ServiceArgs("order", []string{"--config=" + filepath.Join(d, "order/order.yaml")})
	testkit.Check(t, err)
	verifier, err := jwtkeys.New(ctx, svc.Verify.Keys(svc.Issuer, svc.Audience))
	testkit.Check(t, err)
	for _, u := range []auth.User{
		{Tenant: "local", ID: "u-17", Name: "alex", Expires: time.Now().Add(time.Hour)},
		{Tenant: testkit.Tenant, ID: "entra-alex", Name: "alex", Expires: time.Now().Add(20 * time.Second), Groups: []string{"sensitive"}},
	} {
		for _, scope := range []auth.Scope{{Action: "order.read", Operation: "get_order", ResourceID: "42"}, {Action: "order.read", Operation: "list_orders"}} {
			token, err := s.Internal(u, svc.Audience, scope)
			testkit.Check(t, err)
			got, err := auth.VerifyInternal(verifier, token, scope)
			testkit.Check(t, err)
			if got.ID != u.ID || got.Tenant != u.Tenant || got.Expires.After(u.Expires) || got.Expires.After(time.Now().Add(time.Minute)) {
				t.Fatal("unexpected token identity or lifetime")
			}
			payload, err := verifier.Verify(token)
			testkit.Check(t, err)
			var fields map[string]any
			testkit.Check(t, json.Unmarshal(payload, &fields))
			for _, key := range []string{"groups", "username", "roles", "azp", "oid"} {
				if _, ok := fields[key]; ok {
					t.Fatal("forwarded user data")
				}
			}
			if scope.ResourceID == "" && fields["resourceId"] != nil {
				t.Fatal("list token has resource ID")
			}
			for _, wrong := range []auth.Scope{{Action: "order.read", Operation: "get_order", ResourceID: "77"}, {Action: "ticket.read", Operation: scope.Operation, ResourceID: scope.ResourceID}, {Action: "order.read", Operation: "unrelated", ResourceID: scope.ResourceID}} {
				if _, err := auth.VerifyInternal(verifier, token, wrong); err == nil {
					t.Fatal("wrong scope accepted")
				}
			}
			if _, err := s.Internal(u, "", scope); err == nil {
				t.Fatal("empty audience")
			}
			wrong, err := s.Internal(u, "support-api", scope)
			testkit.Check(t, err)
			if _, err := auth.VerifyInternal(verifier, wrong, scope); err == nil {
				t.Fatal("wrong audience accepted")
			}
		}
	}
}
