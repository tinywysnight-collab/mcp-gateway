package jwtkeys

import (
	"context"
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
	cfg.File = "extra"
	if _, e = New(t.Context(), cfg); e == nil {
		t.Fatal("ambiguous source")
	}
}
