package auth

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/sdk/jwtkeys"
	"example.com/mcp-gateway/sdk/tokens"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const ClientLifetime = 15 * time.Minute

var (
	ErrToken = tokens.ErrToken
	ErrScope = errors.New("required scope missing")
	Bearer   = tokens.Bearer
)

type User struct {
	Tenant, ID, Name, ClientID string
	Roles, Groups              []string
	GroupIssue                 string
	Expires                    time.Time
}

type Scope = tokens.Scope

func VerifyInternal(v *jwtkeys.Verifier, raw string, want Scope) (User, error) {
	u, err := tokens.VerifyInternal(v, raw, want)
	if err != nil {
		return User{}, err
	}
	return User{Tenant: u.Tenant, ID: u.ID, Expires: u.Expires}, nil
}

type Signer struct {
	issuer string
	signer jose.Signer
	public *rsa.PublicKey
}

func NewSigner(c config.Signing) (*Signer, error) {
	b, err := os.ReadFile(c.SigningKey)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("expected one PKCS8 signing key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	rsaKey, ok := k.(*rsa.PrivateKey)
	if err != nil || !ok || rsaKey.N.BitLen() < 2048 || c.Kid == "" || c.Issuer == "" {
		return nil, errors.New("invalid signing key or profile")
	}
	key := jose.JSONWebKey{Key: rsaKey, KeyID: c.Kid, Algorithm: "RS256", Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, new(jose.SignerOptions).WithType("JWT"))
	if err != nil {
		return nil, err
	}
	return &Signer{issuer: c.Issuer, signer: signer, public: &rsaKey.PublicKey}, nil
}

func (s *Signer) Matches(key any) bool { return s.public.Equal(key) }

func (s *Signer) sign(u User, aud string, scope Scope, ttl time.Duration) (string, error) {
	now := time.Now()
	exp := now.Add(ttl)
	if !u.Expires.IsZero() && u.Expires.Before(exp) {
		exp = u.Expires
	}
	if u.Tenant == "" || u.ID == "" || aud == "" || exp.Unix() <= now.Unix() {
		return "", ErrToken
	}
	body := tokens.Claims{Claims: jwt.Claims{Issuer: s.issuer, Subject: u.ID, Audience: jwt.Audience{aud}, IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(exp)}, Tenant: u.Tenant, Scope: scope}
	return jwt.Signed(s.signer).Claims(body).Serialize()
}

// Internal issues one operation-specific token, never copying client claims.
func (s *Signer) Internal(u User, aud string, scope Scope) (string, error) {
	if scope.Action == "" || scope.Operation == "" || u.Expires.IsZero() {
		return "", ErrToken
	}
	return s.sign(u, aud, scope, time.Minute)
}

type Local struct {
	Accounts *Accounts
	Keys     *jwtkeys.Verifier
	Signer   *Signer
	audience string
}

func NewLocal(ctx context.Context, c config.Local) (*Local, error) {
	a, err := NewAccounts(c.Users)
	if err != nil {
		return nil, err
	}
	s, err := NewSigner(c.Signing)
	if err != nil {
		return nil, err
	}
	v, err := jwtkeys.New(ctx, c.Verify.Keys(c.Issuer, c.Audience))
	if err != nil {
		return nil, err
	}
	if !v.AcceptsKey(c.Kid, s.public) {
		return nil, errors.New("local signing and verification keys disagree")
	}
	return &Local{Accounts: a, Keys: v, Signer: s, audience: c.Audience}, nil
}

func (l *Local) Login(name, password string) (string, User, error) {
	id, ok := l.Accounts.CheckPassword(name, password)
	if !ok {
		return "", User{}, ErrToken
	}
	u := User{Tenant: "local", ID: id, Name: name}
	token, err := l.Signer.sign(u, l.audience, Scope{}, ClientLifetime)
	return token, u, err
}

func (l *Local) Authenticate(raw string) (User, error) {
	c, err := tokens.Verify(l.Keys, raw)
	if err != nil || c.Tenant != "local" || c.Scope != (Scope{}) {
		return User{}, ErrToken
	}
	name, roles, ok := l.Accounts.Lookup(c.Subject)
	if !ok {
		return User{}, ErrToken
	}
	return User{Tenant: "local", ID: c.Subject, Name: name, Roles: roles, Expires: c.Expiry.Time()}, nil
}

func (s *Signer) SameKey(other *Signer) bool { return s.Matches(other.public) }
