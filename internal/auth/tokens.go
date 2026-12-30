package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/jwtkeys"
	"example.com/mcp-gateway/internal/tokens"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const ClientLifetime = 15 * time.Minute

var (
	ErrToken              = tokens.ErrToken
	ErrTokenExpired       = errors.New("user token expired")
	ErrScope              = errors.New("required scope missing")
	ErrSigningUnavailable = errors.New("local signing key unavailable")
	Bearer                = tokens.Bearer
)

const (
	SourceEntraDirect = "entra_direct"
	SourceBroker      = "broker"
)

type User struct {
	Tenant, ID, Name, ClientID string
	// Set by the verifier only. A public broker client does not inherit
	// the confidential credential used by the broker to contact Entra.
	AuthSource         string
	ConfidentialClient bool
	Roles, Groups      []string
	GroupIssue         string
	Expires            time.Time
}

func VerifyInternal(v *jwtkeys.Verifier, raw string, requiredPermission string) (User, error) {
	u, err := tokens.VerifyInternal(v, raw, requiredPermission)
	if err != nil {
		return User{}, err
	}
	return User{Tenant: u.Tenant, ID: u.ID, Name: u.Username, Expires: u.Expires}, nil
}

type Signer struct {
	issuer string
	signer jose.Signer
	public crypto.PublicKey
	alg    jose.SignatureAlgorithm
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
	if c.Kid == "" || c.Issuer == "" {
		return nil, errors.New("invalid signing key or profile")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid signing key or profile")
	}
	var (
		alg jose.SignatureAlgorithm
		pub crypto.PublicKey
	)
	switch key := k.(type) {
	case *rsa.PrivateKey:
		if key.N.BitLen() < 2048 {
			return nil, errors.New("invalid signing key or profile")
		}
		alg, pub = jose.RS256, &key.PublicKey
	case *ecdsa.PrivateKey:
		if key.Curve != elliptic.P256() {
			return nil, errors.New("invalid signing key or profile")
		}
		alg, pub = jose.ES256, &key.PublicKey
	case ed25519.PrivateKey:
		if len(key) != ed25519.PrivateKeySize {
			return nil, errors.New("invalid signing key or profile")
		}
		alg, pub = jose.EdDSA, key.Public()
	default:
		return nil, errors.New("invalid signing key or profile")
	}
	jwk := jose.JSONWebKey{Key: k, KeyID: c.Kid, Algorithm: string(alg), Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jwk}, new(jose.SignerOptions).WithType("JWT"))
	if err != nil {
		return nil, err
	}
	return &Signer{issuer: c.Issuer, signer: signer, public: pub, alg: alg}, nil
}

func (s *Signer) Matches(key any) bool {
	eq, ok := s.public.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return false
	}
	pub, ok := key.(crypto.PublicKey)
	return ok && eq.Equal(pub)
}

func (s *Signer) sign(u User, aud string, permissions []string, includeUsername bool, ttl time.Duration) (string, error) {
	now := time.Now()
	if !u.Expires.IsZero() && u.Expires.Unix() <= now.Unix() {
		return "", ErrTokenExpired
	}
	exp := now.Add(ttl)
	if !u.Expires.IsZero() && u.Expires.Before(exp) {
		exp = u.Expires
	}
	if u.Tenant == "" || u.ID == "" || aud == "" || exp.Unix() <= now.Unix() {
		return "", ErrToken
	}
	body := tokens.Claims{
		Claims:      jwt.Claims{Issuer: s.issuer, Subject: u.ID, Audience: jwt.Audience{aud}, IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(exp)},
		Tenant:      u.Tenant,
		Permissions: permissions,
	}
	if includeUsername {
		body.Username = u.Name
	}
	return jwt.Signed(s.signer).Claims(body).Serialize()
}

func validInternalPermissions(in []string) ([]string, bool) {
	if len(in) == 0 {
		return nil, false
	}
	clean := make([]string, 0, len(in))
	for _, p := range in {
		if p == "" || p == "catalog.read" || p == "auth.login" || p == "metrics.read" || strings.Contains(p, "*") || strings.IndexFunc(p, unicode.IsSpace) >= 0 {
			return nil, false
		}
		clean = append(clean, p)
	}
	slices.Sort(clean)
	return slices.Compact(clean), true
}

// Internal issues a short-lived internal JWT carrying only verified identity
// claims (tid, sub, optional preferred_username) and the user's granted
// permissions array so both entry and downstream services check permissions uniformly.
func (s *Signer) Internal(u User, aud string, permissions []string) (string, error) {
	if u.Expires.IsZero() {
		return "", ErrToken
	}
	clean, ok := validInternalPermissions(permissions)
	if !ok {
		return "", ErrToken
	}
	return s.sign(u, aud, clean, true, time.Minute)
}

type Local struct {
	Accounts      *Accounts
	Keys          *jwtkeys.Verifier
	Signer        *Signer
	kid, audience string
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
	return &Local{Accounts: a, Keys: v, Signer: s, kid: c.Kid, audience: c.Audience}, nil
}

func (l *Local) Login(name, password string) (string, User, error) {
	id, ok := l.Accounts.CheckPassword(name, password)
	if !ok {
		return "", User{}, ErrToken
	}
	if l.Keys == nil || !l.Keys.AcceptsKey(l.kid, l.Signer.public) {
		return "", User{}, ErrSigningUnavailable
	}
	u := User{Tenant: "local", ID: id, Name: name}
	token, err := l.Signer.sign(u, l.audience, nil, false, ClientLifetime)
	return token, u, err
}

func (l *Local) Authenticate(raw string) (User, error) {
	c, err := tokens.Verify(l.Keys, raw)
	if err != nil || c.Tenant != "local" || len(c.Permissions) != 0 {
		return User{}, ErrToken
	}
	name, roles, ok := l.Accounts.Lookup(c.Subject)
	if !ok {
		return User{}, ErrToken
	}
	return User{Tenant: "local", ID: c.Subject, Name: name, Roles: roles, Expires: c.Expiry.Time()}, nil
}

func (s *Signer) SameKey(other *Signer) bool { return s.Matches(other.public) }
