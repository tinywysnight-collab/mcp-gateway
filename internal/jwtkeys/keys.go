// Package jwtkeys verifies signed JWTs from one configured issuer.
// Public keys come from a local file OR a fixed HTTPS endpoint.
package jwtkeys

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"

	jose "github.com/go-jose/go-jose/v4"
)

type keyEntry struct {
	key crypto.PublicKey
	alg jose.SignatureAlgorithm
}

type keyset map[string]keyEntry

var supportedAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.EdDSA}

func validAlgorithm(alg string) bool {
	return alg == "" || alg == "RS256" || alg == "ES256" || alg == "EdDSA"
}

func keyAlgorithm(key crypto.PublicKey) (jose.SignatureAlgorithm, bool) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() >= 2048 {
			return jose.RS256, true
		}
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() {
			return jose.ES256, true
		}
	case ed25519.PublicKey:
		if len(k) == ed25519.PublicKeySize {
			return jose.EdDSA, true
		}
	}
	return "", false
}

func compatible(key crypto.PublicKey, alg string) (jose.SignatureAlgorithm, bool) {
	keyAlg, ok := keyAlgorithm(key)
	if !ok {
		return "", false
	}
	if alg != "" && string(keyAlg) != alg {
		return "", false
	}
	return keyAlg, true
}

func decodeSinglePublicPEM(data []byte) (*pem.Block, error) {
	nl := bytes.IndexByte(data, '\n')
	if nl < 0 {
		return nil, errors.New("expected a single public PEM block")
	}
	hdr := bytes.TrimSuffix(data[:nl], []byte("\r"))
	if len(hdr) <= len("-----BEGIN -----") || !bytes.HasSuffix(hdr, []byte("-----")) {
		return nil, errors.New("expected a single public PEM block")
	}
	label := string(hdr[len("-----BEGIN ") : len(hdr)-len("-----")])
	endMarker := []byte("\n-----END " + label + "-----")
	endRel := bytes.Index(data[nl:], endMarker)
	if endRel < 0 || bytes.Contains(data[nl:nl+endRel], []byte("-----BEGIN ")) {
		return nil, errors.New("expected a single public PEM block")
	}
	endPos := nl + endRel + len(endMarker)
	if len(bytes.TrimSpace(data[endPos:])) != 0 {
		return nil, errors.New("expected a single public PEM block")
	}
	b, extra := pem.Decode(data[:endPos])
	if b == nil || b.Type != label || len(bytes.TrimSpace(extra)) != 0 {
		return nil, errors.New("expected a single public PEM block")
	}
	return b, nil
}

func parse(data []byte, alg, pemID string) (keyset, error) {
	data = bytes.TrimSpace(data)
	if bytes.HasPrefix(data, []byte("-----BEGIN ")) {
		b, err := decodeSinglePublicPEM(data)
		if err != nil {
			return nil, err
		}
		var k crypto.PublicKey
		switch b.Type {
		case "PUBLIC KEY":
			k, err = x509.ParsePKIXPublicKey(b.Bytes)
		case "RSA PUBLIC KEY":
			k, err = x509.ParsePKCS1PublicKey(b.Bytes)
		default:
			return nil, errors.New("expected PUBLIC KEY or RSA PUBLIC KEY")
		}
		keyAlg, ok := compatible(k, alg)
		if err != nil || !ok {
			return nil, errors.New("invalid public key for configured algorithm")
		}
		return keyset{pemID: {key: k, alg: keyAlg}}, nil
	}

	// A dedicated signing JWKS. Mixed purposes or unsupported algorithms are rejected.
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
		if json.Unmarshal(raw, &k) != nil || json.Unmarshal(raw, &meta) != nil || !k.IsPublic() || !k.Valid() {
			return nil, errors.New("invalid verification key in JWKS")
		}
		keyAlg, ok := compatible(k.Key, alg)
		if !ok || (k.Algorithm != "" && k.Algorithm != string(keyAlg)) || (k.Use != "" && k.Use != "sig") ||
			(meta.Ops != nil && (len(meta.Ops) != 1 || meta.Ops[0] != "verify")) {
			return nil, errors.New("invalid verification key in JWKS")
		}
		if k.KeyID == "" || out[k.KeyID].key != nil {
			return nil, errors.New("missing or duplicate JWKS kid")
		}
		out[k.KeyID] = keyEntry{key: k.Key, alg: keyAlg}
	}
	return out, nil
}

// PublicRevision uses the same parser and algorithm pins as the local verifier.
func PublicRevision(raw []byte, kid, alg string) (string, error) {
	keys, err := parse(raw, alg, kid)
	if err != nil {
		return "", err
	}
	return keyRevision(keys), nil
}
