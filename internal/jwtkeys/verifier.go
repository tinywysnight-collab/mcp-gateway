package jwtkeys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/internal/refresh"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type Config struct {
	File, HTTPSURL              string         // Exactly one. Never derived from a token.
	HTTPSRoots                  *x509.CertPool // nil uses system trust
	Issuer, Audience, Algorithm string
	PEMKeyID                    string // Exact kid for a single PEM. Empty means no kid.
	Interval, MaxStale          time.Duration
}

type snapshot struct {
	keys   keyset
	raw    []byte
	loaded time.Time
}

type Verifier struct {
	State  refresh.Tracker
	cfg    Config
	client *http.Client
	mu     sync.Mutex
	active atomic.Pointer[snapshot]
}

func New(ctx context.Context, c Config) (*Verifier, error) {
	if (c.File == "") == (c.HTTPSURL == "") {
		return nil, errors.New("configure exactly one JWT key source")
	}
	if c.Issuer == "" || c.Audience == "" || !validAlgorithm(c.Algorithm) {
		return nil, errors.New("require issuer, audience and RS256, ES256 or EdDSA")
	}
	if c.Interval == 0 {
		c.Interval = 30 * time.Second
		if c.HTTPSURL != "" {
			c.Interval = 5 * time.Minute
		}
	}
	if c.MaxStale == 0 {
		c.MaxStale = 30 * time.Minute
	}
	if c.Interval <= 0 || c.MaxStale <= c.Interval {
		return nil, errors.New("require 0 < interval < max stale")
	}
	v := &Verifier{cfg: c}
	if c.HTTPSURL != "" {
		u, err := url.Parse(c.HTTPSURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
			return nil, errors.New("require fixed HTTPS URL without credentials, query or fragment")
		}
		v.client = &http.Client{
			Timeout:       5 * time.Second,
			Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.HTTPSRoots}, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if _, err := v.Reload(ctx); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *Verifier) open(ctx context.Context) (io.ReadCloser, error) {
	if v.cfg.File != "" {
		return os.Open(v.cfg.File)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.HTTPSURL, nil)
	if err != nil {
		return nil, err
	}
	res, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, refresh.HTTPStatus(res.StatusCode)
	}
	return res.Body, nil
}

// Reload publishes a complete valid key set. An error never resets its age.
func (v *Verifier) Reload(ctx context.Context) (changed bool, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var b []byte
	defer func() {
		if !changed {
			if v.cfg.File == "" {
				v.State.Checked(err)
			} else {
				v.State.Checked(err, b)
			}
		}
	}()
	r, err := v.open(ctx)
	if err != nil {
		return false, err
	}
	defer r.Close()
	const limit = 1 << 20
	b, err = io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return false, err
	}
	if len(b) > limit {
		return false, errors.New("public key input exceeds 1 MiB")
	}
	if prev := v.active.Load(); prev != nil && bytes.Equal(prev.raw, b) {
		v.active.Store(&snapshot{keys: prev.keys, raw: b, loaded: time.Now()})
		return false, nil
	}
	keys, err := parse(b, v.cfg.Algorithm, v.cfg.PEMKeyID)
	if err != nil {
		return false, err
	}
	next := &snapshot{keys: keys, raw: b, loaded: time.Now()}
	revision := keyRevision(keys)
	if v.active.Load() != nil && v.State.Snapshot().Revision == revision {
		v.active.Store(next)
		return false, nil
	}
	v.State.Publish(revision, func() { v.active.Store(next) })
	return true, nil
}

func keyRevision(keys keyset) string {
	public := make([]refresh.PublicKey, 0, len(keys))
	for id, entry := range keys {
		public = append(public, refresh.PublicKey{ID: id, Algorithm: string(entry.alg), Key: entry.key})
	}
	return refresh.KeysRevision(public)
}

func (v *Verifier) Watch(ctx context.Context, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	var paths []string
	if v.cfg.File != "" {
		paths = []string{v.cfg.File}
	}
	v.State.Watch(ctx, paths, v.cfg.Interval, log, "jwtkeys", func() (bool, error) { return v.Reload(ctx) })
}

// Verify never performs I/O. The caller checks business claims after success.
func (v *Verifier) Verify(raw string) (json.RawMessage, error) {
	s := v.active.Load()
	if time.Since(s.loaded) >= v.cfg.MaxStale {
		return nil, errors.New("verification key cache expired")
	}
	algs := supportedAlgorithms
	if v.cfg.Algorithm != "" {
		algs = []jose.SignatureAlgorithm{jose.SignatureAlgorithm(v.cfg.Algorithm)}
	}
	t, err := jwt.ParseSigned(raw, algs)
	if err != nil || len(t.Headers) != 1 {
		return nil, errors.New("invalid signed JWT")
	}
	entry, ok := s.keys[t.Headers[0].KeyID]
	if !ok || jose.SignatureAlgorithm(t.Headers[0].Algorithm) != entry.alg {
		return nil, errors.New("unknown signing key")
	}
	var c jwt.Claims
	var payload json.RawMessage
	if err := t.Claims(entry.key, &c, &payload); err != nil {
		return nil, errors.New("JWT verification failed")
	}
	now := time.Now()
	expected := jwt.Expected{Issuer: v.cfg.Issuer, AnyAudience: jwt.Audience{v.cfg.Audience}, Time: now}
	if c.IssuedAt == nil || c.Expiry == nil || !now.Before(c.Expiry.Time()) || c.ValidateWithLeeway(expected, 0) != nil {
		return nil, errors.New("invalid JWT claims")
	}
	return payload, nil
}

// AcceptsKey checks the local signer's public key without exposing cached keys.
func (v *Verifier) AcceptsKey(kid string, key crypto.PublicKey) bool {
	s := v.active.Load()
	if s == nil || time.Since(s.loaded) >= v.cfg.MaxStale {
		return false
	}
	entry, ok := s.keys[kid]
	if !ok {
		return false
	}
	eq, ok := entry.key.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(key)
}
