package integration

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/sdk/testkit"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func expired(t *testing.T, key config.Signing, aud string, scope auth.Scope) string {
	t.Helper()
	block, _ := pem.Decode(testkit.Read(t, key.SigningKey))
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	testkit.Check(t, err)
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: k, KeyID: key.Kid}}, nil)
	testkit.Check(t, err)
	now := time.Now().Unix()
	token, err := jwt.Signed(s).Claims(map[string]any{"iss": key.Issuer, "aud": aud, "tid": "local", "sub": "u-17", "iat": now - 60, "exp": now - 1}).Claims(scope).Serialize()
	testkit.Check(t, err)
	return token
}

func (s *stack) profiles(t *testing.T) {
	t.Helper()
	order := s.apps["order"]
	before := order.businessCount(t)
	gw := s.apps["gateway"]
	cfg, err := config.GatewayArgs([]string{"--auth-mode=" + s.mode, "--config=" + filepath.Join(gw.dir, "gateway.yaml")})
	testkit.Check(t, err)
	scope := auth.Scope{Action: "order.read", Operation: "get_order", ResourceID: "42"}
	signer, err := auth.NewSigner(cfg.Internal)
	testkit.Check(t, err)
	audience := cfg.Targets["order"].Audience
	internal, err := signer.Internal(auth.User{Tenant: "local", ID: "u-17", Expires: time.Now().Add(time.Minute)}, audience, scope)
	testkit.Check(t, err)
	s.get(t, internal, "/orders/42", 401)
	if s.mode == "local" {
		s.get(t, expired(t, cfg.Local.Signing, cfg.Local.Audience, auth.Scope{}), "/orders/42", 401)
		for _, name := range []string{"alex", "unknown-name"} {
			h, b := testkit.Request(t, s.user, "POST", s.root+"/auth/login", "", []byte(`{"username":"`+name+`","password":"bad-secret"}`), 401)
			var r struct{ Code, Detail, TraceID string }
			testkit.Check(t, json.Unmarshal(b, &r))
			if r.Code != "INVALID_CREDENTIALS" || r.Detail != "Sign-in failed." || r.TraceID == "" || h.Get("X-Trace-Id") != r.TraceID {
				t.Fatal("login rejection contract")
			}
		}
	}
	if order.businessCount(t) != before {
		t.Fatal("wrong profile reached business handler")
	}
	c := testkit.Client(t, s.dir, "gateway", demokit.DNS("order"))
	for _, bad := range []string{s.alex, expired(t, cfg.Internal, audience, scope)} {
		h, _ := testkit.Request(t, c, "GET", "https://"+s.ports.Order+"/orders/42", bad, nil, 403)
		var count int
		for _, line := range strings.Split(order.logs(t), "\n") {
			if !strings.Contains(line, h.Get("X-Trace-Id")) {
				continue
			}
			count++
			if !strings.Contains(line, `"reason":"invalid_scope"`) || !strings.Contains(line, `"user_id":""`) {
				t.Fatal("unexpected identity from invalid token")
			}
		}
		if count != 1 {
			t.Fatal("missing single denial audit record")
		}
	}
	if strings.Contains(gw.logs(t), "bad-secret") || strings.Contains(gw.logs(t), internal) || strings.Contains(gw.logs(t), "unknown-name") {
		t.Fatal("leaked login or token")
	}
}
