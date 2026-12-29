// Package jwtkeys verifies signed JWTs from one configured issuer.
// Public keys come from a local file OR a fixed HTTPS endpoint.
package jwtkeys

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"

	jose "github.com/go-jose/go-jose/v4"
)

type keyset map[string]crypto.PublicKey

func compatible(key crypto.PublicKey, alg string) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return alg == "RS256" && k.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		return alg == "ES256" && k.Curve == elliptic.P256()
	}
	return false
}

func parse(data []byte, alg, pemID string) (keyset, error) {
	data = bytes.TrimSpace(data)
	if bytes.HasPrefix(data, []byte("-----BEGIN ")) {
		b, extra := pem.Decode(data)
		if b == nil || len(bytes.TrimSpace(extra)) != 0 {
			return nil, errors.New("expected a single public PEM block")
		}
		var k crypto.PublicKey
		var err error
		switch b.Type {
		case "PUBLIC KEY":
			k, err = x509.ParsePKIXPublicKey(b.Bytes)
		case "RSA PUBLIC KEY":
			k, err = x509.ParsePKCS1PublicKey(b.Bytes)
		default:
			return nil, errors.New("expected PUBLIC KEY or RSA PUBLIC KEY")
		}
		if err != nil || !compatible(k, alg) {
			return nil, errors.New("invalid public key for configured algorithm")
		}
		return keyset{pemID: k}, nil
	}

	// A dedicated signing JWKS. Mixed purposes/algorithms are rejected.
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(data, &set) != nil || len(set.Keys) == 0 {
		return nil, errors.New("invalid or empty JWKS")
	}
	out := make(keyset, len(set.Keys))
	for _, raw := range set.Keys {
		var k jose.JSONWebKey
		var meta struct {
			Ops []string `json:"key_ops"`
		}
		if json.Unmarshal(raw, &k) != nil || json.Unmarshal(raw, &meta) != nil || !k.IsPublic() || !k.Valid() ||
			!compatible(k.Key, alg) || (k.Algorithm != "" && k.Algorithm != alg) || (k.Use != "" && k.Use != "sig") ||
			(meta.Ops != nil && (len(meta.Ops) != 1 || meta.Ops[0] != "verify")) {
			return nil, errors.New("invalid verification key in JWKS")
		}
		if k.KeyID == "" || out[k.KeyID] != nil {
			return nil, errors.New("missing or duplicate JWKS kid")
		}
		out[k.KeyID] = k.Key
	}
	return out, nil
}
