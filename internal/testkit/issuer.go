// Package testkit supplies synthetic keys and a loopback-only OpenID provider
// for integration tests. Production programs do not import this package.
package testkit

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const Tenant = "11111111-1111-4111-8111-111111111111"
const Issuer = "https://login.microsoftonline.com/" + Tenant + "/v2.0"
const Application = "22222222-2222-4222-8222-222222222222"
const ClientID = "33333333-3333-4333-8333-333333333333"

// NewJWTSigner returns a temporary RS256 signer and the path to its public key.
func NewJWTSigner(t *testing.T) (jose.Signer, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	Check(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	Check(t, err)
	file := filepath.Join(t.TempDir(), "public.pem")
	Write(t, file, pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)}))
	return signer, file
}

type Provider struct {
	Address     string
	Certificate []byte
	key         atomic.Pointer[jose.JSONWebKey]
	Requests    atomic.Int32
	BadIssuer   atomic.Bool
	Transport   http.RoundTripper
}

type RoundTrip func(*http.Request) (*http.Response, error)

func (f RoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func NewProvider(t *testing.T) *Provider {
	t.Helper()
	p := new(Provider)
	p.Rotate(t, "a")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.Requests.Add(1)
		switch r.URL.RequestURI() {
		case "/" + Tenant + "/v2.0/.well-known/openid-configuration":
			issuer := Issuer
			if p.BadIssuer.Load() {
				issuer = "https://invalid.example.test"
			}
			json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "jwks_uri": "https://login.microsoftonline.com/test/keys?app=fixed"})
		case "/test/keys?app=fixed":
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{
				map[string]string{"kid": "unrelated", "kty": "EC", "use": "enc"}, p.key.Load().Public(),
			}})
		default:
			t.Errorf("unexpected request to provider")
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	addr, _ := url.Parse(srv.URL)
	p.Address = addr.Host
	p.Certificate = srv.Certificate().Raw
	p.Transport = RoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != "login.microsoftonline.com" {
			t.Errorf("unexpected identity source")
		}
		req = req.Clone(req.Context())
		req.URL.Host = addr.Host
		return srv.Client().Transport.RoundTrip(req)
	})
	return p
}
func (p *Provider) Rotate(t *testing.T, kid string) {
	t.Helper()
	k, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	p.key.Store(&jose.JSONWebKey{Key: k, KeyID: kid, Use: "sig", Algorithm: "RS256"})
}
func (p *Provider) Token(t *testing.T, overrides map[string]any) string {
	t.Helper()
	now := time.Now().Unix()
	values := map[string]any{
		"iss": Issuer, "aud": Application, "iat": now, "exp": now + 600, "tid": Tenant, "oid": "entra-alex",
		"ver": "2.0", "scp": "profile gateway.access", "azp": ClientID, "azpacr": "1",
		"preferred_username": "alex", "groups": []string{`CORP\Order Readers`, "tickets"},
	}
	maps.Copy(values, overrides)
	for k, v := range overrides {
		if v == nil {
			delete(values, k)
		}
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: *p.key.Load()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(s).Claims(values).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
