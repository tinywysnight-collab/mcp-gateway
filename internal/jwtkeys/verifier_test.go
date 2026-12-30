package jwtkeys

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const issuer = "https://gateway.test"
const aud = "order-fulfillment-api"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func signingKey(t *testing.T, id string) jose.JSONWebKey {
	k, e := rsa.GenerateKey(rand.Reader, 2048)
	must(t, e)
	return jose.JSONWebKey{Key: k, KeyID: id, Use: "sig", Algorithm: "RS256"}
}
func signed(t *testing.T, k jose.JSONWebKey, a string) string {
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, nil)
	must(t, e)
	raw, e := jwt.Signed(signer).Claims(jwt.Claims{Issuer: issuer, Audience: jwt.Audience{a}, IssuedAt: jwt.NewNumericDate(time.Now()), Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute)), Subject: "u42"}).Serialize()
	must(t, e)
	return raw
}
func jwks(t *testing.T, ks ...jose.JSONWebKey) []byte {
	var set jose.JSONWebKeySet
	for _, k := range ks {
		set.Keys = append(set.Keys, k.Public())
	}
	b, e := json.Marshal(set)
	must(t, e)
	return b
}

func TestMountedFileRotation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	k1, k2 := signingKey(t, "a"), signingKey(t, "b")
	a, b := signed(t, k1, aud), signed(t, k2, aud)
	d := t.TempDir()
	path := filepath.Join(d, "public.pem")
	// Same symlink layout used by a Linux Kubernetes Secret volume.
	publish := func(version string, content []byte) {
		target := filepath.Join(d, version)
		must(t, os.Mkdir(target, 0700))
		must(t, os.WriteFile(filepath.Join(target, "public.pem"), content, 0600))
		must(t, os.Symlink(version, filepath.Join(d, "..temp")))
		must(t, os.Rename(filepath.Join(d, "..temp"), filepath.Join(d, "..data")))
	}
	der, e := x509.MarshalPKIXPublicKey(k1.Public().Key)
	must(t, e)
	publish("..v1", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	must(t, os.Symlink("..data/public.pem", path))
	v, e := New(ctx, Config{File: path, Issuer: issuer, Audience: aud, Algorithm: "RS256", PEMKeyID: "a"})
	must(t, e)
	payload, e := v.Verify(a)
	must(t, e)
	var claims jwt.Claims
	must(t, json.Unmarshal(payload, &claims))
	if claims.Subject != "u42" {
		t.Fatal("missing subject")
	}
	if _, e = v.Verify(signed(t, k1, "other-api")); e == nil {
		t.Fatal("wrong audience accepted")
	}
	if _, e = v.Verify(b); e == nil {
		t.Fatal("unpublished key accepted")
	}
	done := make(chan struct{})
	go func() { defer close(done); v.Watch(ctx, nil) }()
	defer func() { cancel(); <-done }()
	publish("..v2", jwks(t, k1, k2))
	for deadline := time.Now().Add(4 * time.Second); ; {
		if _, e = v.Verify(b); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("rotation not observed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, e = v.Verify(a)
	must(t, e)
	publish("..v3", jwks(t, k2))
	_, e = v.Reload(ctx)
	must(t, e)
	if _, e = v.Verify(a); e == nil {
		t.Fatal("retired key still accepted")
	}
	_, e = v.Verify(b)
	must(t, e)
}
func TestHTTPSCache(t *testing.T) {
	ctx := t.Context()
	k := signingKey(t, "v1")
	data := jwks(t, k)
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Write(data)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	v, e := New(ctx, Config{HTTPSURL: server.URL, HTTPSRoots: roots, Issuer: issuer, Audience: aud, Algorithm: "RS256"})
	must(t, e)
	raw := signed(t, k, aud)
	for range 4 {
		_, e = v.Verify(raw)
		must(t, e)
	}
	if requests.Load() != 1 {
		t.Fatal("network request during verification")
	}
}

func TestHTTPSKeyRefresh(t *testing.T) {
	var data atomic.Value
	a, b := signingKey(t, "a"), signingKey(t, "b")
	data.Store(jwks(t, a))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/keys" {
			t.Error("unexpected key path")
		}
		w.Write(data.Load().([]byte))
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	cfg := Config{HTTPSURL: server.URL + "/keys", HTTPSRoots: roots, Issuer: issuer, Audience: aud, Algorithm: "RS256"}
	v, e := New(t.Context(), cfg)
	must(t, e)
	token := signed(t, b, aud)
	if _, e = v.Verify(token); e == nil {
		t.Fatal("unpublished key")
	}
	data.Store(jwks(t, b))
	changed, e := v.Reload(t.Context())
	must(t, e)
	if !changed {
		t.Fatal("missing refresh")
	}
	_, e = v.Verify(token)
	must(t, e)
	data.Store([]byte("invalid"))
	if _, e = v.Reload(t.Context()); e == nil {
		t.Fatal("invalid update")
	}
	_, e = v.Verify(token)
	must(t, e)
	state := v.State.Snapshot()
	if state.Success || state.Reloads != 1 || state.Rejections != 1 {
		t.Fatal(state)
	}
	if _, err := v.Reload(t.Context()); err == nil {
		t.Fatal("accepted invalid fetch")
	}
	data.Store(append(jwks(t, b), '\n'))
	if changed, err := v.Reload(t.Context()); err != nil || changed {
		t.Fatal("same keys counted as activation")
	}
	if got := v.State.Snapshot(); !got.Success || got.Rejections != 2 || got.Applied != state.Applied || got.Reloads != 1 {
		t.Fatal(got)
	}
	cfg.File = "extra"
	if _, e = New(t.Context(), cfg); e == nil {
		t.Fatal("ambiguous source")
	}
}

func TestAcceptsKeyFreshness(t *testing.T) {
	ctx := t.Context()
	k1 := signingKey(t, "local-v1")
	pub1 := k1.Public().Key
	file := filepath.Join(t.TempDir(), "keys.json")
	must(t, os.WriteFile(file, jwks(t, k1), 0600))

	v, err := New(ctx, Config{File: file, Issuer: issuer, Audience: aud, Algorithm: "RS256"})
	must(t, err)
	if !v.AcceptsKey("local-v1", pub1) || v.AcceptsKey("other", pub1) {
		t.Fatal("unexpected initial AcceptsKey result")
	}

	prev := v.active.Load()
	v.active.Store(&snapshot{keys: prev.keys, raw: prev.raw, loaded: time.Now().Add(-v.cfg.MaxStale)})
	must(t, os.WriteFile(file, []byte("invalid"), 0600))
	if _, err = v.Reload(ctx); err == nil || v.AcceptsKey("local-v1", pub1) {
		t.Fatal("stale verifier accepted key after failed reload")
	}
	must(t, os.WriteFile(file, jwks(t, k1), 0600))
	_, err = v.Reload(ctx)
	must(t, err)
	if !v.AcceptsKey("local-v1", pub1) {
		t.Fatal("verifier did not recover after valid reload")
	}
}

func TestES256EdDSAAndMixedAlgorithmRotation(t *testing.T) {
	ctx := t.Context()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	rsaJWK := signingKey(t, "rsa-1")
	ecJWK := jose.JSONWebKey{Key: ecKey, KeyID: "ec-1", Use: "sig", Algorithm: "ES256"}
	edJWK := jose.JSONWebKey{Key: edPriv, KeyID: "ed-1", Use: "sig", Algorithm: "EdDSA"}

	signWith := func(alg jose.SignatureAlgorithm, k jose.JSONWebKey) string {
		s, e := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: k}, nil)
		must(t, e)
		raw, e := jwt.Signed(s).Claims(jwt.Claims{
			Issuer: issuer, Audience: jwt.Audience{aud}, Subject: "u42",
			IssuedAt: jwt.NewNumericDate(time.Now()), Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		}).Serialize()
		must(t, e)
		return raw
	}
	ecTok := signWith(jose.ES256, ecJWK)
	edTok := signWith(jose.EdDSA, edJWK)
	rsaTok := signed(t, rsaJWK, aud)

	// Single PEM files for ES256 and EdDSA with explicit algorithm and key-pinned empty algorithm.
	dir := t.TempDir()
	ecDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	must(t, err)
	ecFile := filepath.Join(dir, "ec.pem")
	must(t, os.WriteFile(ecFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER}), 0600))
	ecV, err := New(ctx, Config{File: ecFile, Issuer: issuer, Audience: aud, Algorithm: "ES256", PEMKeyID: "ec-1"})
	must(t, err)
	if _, err := ecV.Verify(ecTok); err != nil {
		t.Fatalf("ES256 PEM verify failed: %v", err)
	}
	if !ecV.AcceptsKey("ec-1", &ecKey.PublicKey) || ecV.AcceptsKey("ec-1", edPub) {
		t.Fatal("unexpected ECDSA AcceptsKey result")
	}

	edDER, err := x509.MarshalPKIXPublicKey(edPub)
	must(t, err)
	edFile := filepath.Join(dir, "ed.pem")
	must(t, os.WriteFile(edFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER}), 0600))
	edV, err := New(ctx, Config{File: edFile, Issuer: issuer, Audience: aud, Algorithm: "EdDSA", PEMKeyID: "ed-1"})
	must(t, err)
	if _, err := edV.Verify(edTok); err != nil {
		t.Fatalf("EdDSA PEM verify failed: %v", err)
	}
	if !edV.AcceptsKey("ed-1", edPub) || edV.AcceptsKey("ed-1", &ecKey.PublicKey) {
		t.Fatal("unexpected Ed25519 AcceptsKey result")
	}

	// Mixed-algorithm JWKS for zero-downtime RS256 -> ES256/EdDSA key rotation (Algorithm: "").
	jwksFile := filepath.Join(dir, "mixed.json")
	must(t, os.WriteFile(jwksFile, jwks(t, rsaJWK, ecJWK, edJWK), 0600))
	mixed, err := New(ctx, Config{File: jwksFile, Issuer: issuer, Audience: aud})
	must(t, err)
	for name, tok := range map[string]string{"RS256": rsaTok, "ES256": ecTok, "EdDSA": edTok} {
		if _, err := mixed.Verify(tok); err != nil {
			t.Fatalf("mixed JWKS rejected valid %s token: %v", name, err)
		}
	}
	// Reject symmetric HS256 token and unsupported config algorithm.
	hsSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("01234567890123456789012345678901")}, (&jose.SignerOptions{}).WithHeader("kid", "ec-1"))
	must(t, err)
	hsTok, err := jwt.Signed(hsSigner).Claims(jwt.Claims{
		Issuer: issuer, Audience: jwt.Audience{aud}, Subject: "u42",
		IssuedAt: jwt.NewNumericDate(time.Now()), Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute)),
	}).Serialize()
	must(t, err)
	if _, err := mixed.Verify(hsTok); err == nil {
		t.Fatal("symmetric HS256 token accepted")
	}
	if _, err := New(ctx, Config{File: jwksFile, Issuer: issuer, Audience: aud, Algorithm: "HS256"}); err == nil {
		t.Fatal("unsupported HS256 verifier config accepted")
	}
	// Strict single-algorithm verifier rejects other key types in JWKS.
	if _, err := New(ctx, Config{File: jwksFile, Issuer: issuer, Audience: aud, Algorithm: "ES256"}); err == nil {
		t.Fatal("strict ES256 verifier accepted mixed-algorithm JWKS")
	}

	// Corrupted first PEM block followed by a valid second PEM block must not skip the broken block.
	validPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER})
	corruptPrefix := append([]byte("-----BEGIN PUBLIC KEY-----\n!!broken!!\n-----END PUBLIC KEY-----\n"), validPEM...)
	if _, err := parse(corruptPrefix, "EdDSA", "ed-1"); err == nil {
		t.Fatal("parse skipped corrupted leading PEM block")
	}
}
