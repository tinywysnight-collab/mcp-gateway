package auth_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/jwtkeys"
	"example.com/mcp-gateway/internal/testkit"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestLocalProfileAndInternalScope(t *testing.T) {
	t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)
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
		{"exp": now - 1}, {"iat": nil}, {"exp": nil}, {"iat": now + 30}, {"nbf": now + 30}, {"sub": nil}, {"tid": nil}, {"tid": "entra"}, {"iss": "wrong"}, {"aud": "wrong"}, {"kid": "wrong"}, {"permissions": []string{"order.read"}},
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
	svc, err := config.ServiceArgs("mcp-notes", []string{"--config=" + filepath.Join(d, "mcp-notes/mcp-notes.yaml")})
	testkit.Check(t, err)
	verifier, err := jwtkeys.New(ctx, svc.Verify.Keys(svc.Issuer, svc.Audience))
	testkit.Check(t, err)
	for _, u := range []auth.User{
		{Tenant: "local", ID: "u-17", Name: "alex", Expires: time.Now().Add(time.Hour)},
		{Tenant: testkit.Tenant, ID: "entra-alex", Name: "alex@example.test", Expires: time.Now().Add(20 * time.Second), Groups: []string{"sensitive"}},
		{Tenant: testkit.Tenant, ID: "entra-anon-name", Name: "", Expires: time.Now().Add(20 * time.Second)},
	} {
		perms := []string{"inventory.read", "order.read", "order.read"}
		token, err := s.Internal(u, svc.Audience, perms)
		testkit.Check(t, err)
		for _, wantPerm := range []string{"order.read", "inventory.read"} {
			got, err := auth.VerifyInternal(verifier, token, wantPerm)
			testkit.Check(t, err)
			if got.ID != u.ID || got.Tenant != u.Tenant || got.Name != u.Name || got.Expires.After(u.Expires) || got.Expires.After(time.Now().Add(time.Minute)) {
				t.Fatal("unexpected token identity or lifetime")
			}
		}
		payload, err := verifier.Verify(token)
		testkit.Check(t, err)
		var fields map[string]any
		testkit.Check(t, json.Unmarshal(payload, &fields))
		for _, key := range []string{"groups", "username", "roles", "azp", "oid", "action", "operation", "resourceId"} {
			if _, ok := fields[key]; ok {
				t.Fatalf("unexpected internal JWT claim %q", key)
			}
		}
		if u.Name == "" {
			if _, ok := fields["preferred_username"]; ok {
				t.Fatal("empty preferred_username should be omitted")
			}
		} else if fields["preferred_username"] != u.Name {
			t.Fatalf("preferred_username = %v, want %q", fields["preferred_username"], u.Name)
		}
		rawPerms, ok := fields["permissions"].([]any)
		if !ok || len(rawPerms) != 2 || rawPerms[0] != "inventory.read" || rawPerms[1] != "order.read" {
			t.Fatalf("expected sorted deduplicated permissions, got %#v", fields["permissions"])
		}
		if _, err := auth.VerifyInternal(verifier, token, "ticket.read"); err == nil {
			t.Fatal("ungranted permission accepted")
		}
		if _, err := s.Internal(u, "", perms); err == nil {
			t.Fatal("empty audience accepted")
		}
		for _, badPerms := range [][]string{nil, {}, {""}, {"catalog.read"}, {"auth.login"}, {"metrics.read"}, {"order.*"}} {
			if _, err := s.Internal(u, svc.Audience, badPerms); err == nil {
				t.Fatalf("invalid permissions accepted: %v", badPerms)
			}
		}
		wrong, err := s.Internal(u, "mcp-projects-api", perms)
		testkit.Check(t, err)
		if _, err := auth.VerifyInternal(verifier, wrong, "order.read"); err == nil {
			t.Fatal("wrong audience accepted")
		}
	}
}

func TestFastInternalSigningAlgorithms(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	testkit.Check(t, err)
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	testkit.Check(t, err)

	for _, tc := range []struct {
		name, alg string
		priv, pub any
	}{
		{"ES256", "ES256", ecKey, &ecKey.PublicKey},
		{"EdDSA", "EdDSA", edKey, edPub},
	} {
		t.Run(tc.name, func(t *testing.T) {
			privDER, err := x509.MarshalPKCS8PrivateKey(tc.priv)
			testkit.Check(t, err)
			pubDER, err := x509.MarshalPKIXPublicKey(tc.pub)
			testkit.Check(t, err)
			privPath := filepath.Join(dir, tc.name+".key")
			pubPath := filepath.Join(dir, tc.name+".pem")
			testkit.Check(t, os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0600))
			testkit.Check(t, os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0600))

			signer, err := auth.NewSigner(config.Signing{Issuer: "https://gateway.test/internal", Kid: "k1", SigningKey: privPath})
			testkit.Check(t, err)
			if !signer.Matches(tc.pub) {
				t.Fatal("Matches returned false for own public key")
			}
			verifier, err := jwtkeys.New(ctx, jwtkeys.Config{File: pubPath, Issuer: "https://gateway.test/internal", Audience: "notes-api", PEMKeyID: "k1"})
			testkit.Check(t, err)
			tok, err := signer.Internal(auth.User{Tenant: "local", ID: "u-17", Name: "alex", Expires: time.Now().Add(time.Minute)}, "notes-api", []string{"note.read"})
			testkit.Check(t, err)
			got, err := auth.VerifyInternal(verifier, tok, "note.read")
			testkit.Check(t, err)
			if got.Tenant != "local" || got.ID != "u-17" || got.Name != "alex" {
				t.Fatalf("unexpected verified user: %+v", got)
			}
		})
	}
}
