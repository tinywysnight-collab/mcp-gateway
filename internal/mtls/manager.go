// Package mtls loads a service identity and its trust bundle from local PEM files.
package mtls

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/internal/refresh"
)

type Files struct{ Certificate, PrivateKey, TrustBundle string }
type material struct{ chain, key, cas []byte }
type generation struct {
	revision string
	pair     tls.Certificate
	roots    *x509.CertPool
	hash     [3][32]byte
	expires  time.Time
}

type Manager struct {
	State  refresh.Tracker
	files  Files
	names  []string
	mu     sync.Mutex
	active atomic.Pointer[generation]
}

// New requires the local certificate to cover every supplied DNS SAN.
func New(f Files, ownDNS ...string) (*Manager, error) {
	if len(ownDNS) == 0 {
		return nil, errors.New("expected local DNS SAN required")
	}
	m := &Manager{files: f, names: slices.Clone(ownDNS)}
	if _, err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}

// The files can arrive independently. Only publish a validated set.
func (m *Manager) Reload() (changed bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var chain, key, cas []byte
	defer func() {
		if !changed {
			m.State.Checked(err, chain, key, cas)
		}
	}()
	chain, err = os.ReadFile(m.files.Certificate)
	if err != nil {
		return false, err
	}
	key, err = os.ReadFile(m.files.PrivateKey)
	if err != nil {
		return false, err
	}
	cas, err = os.ReadFile(m.files.TrustBundle)
	if err != nil {
		return false, err
	}

	hash := [3][32]byte{sha256.Sum256(chain), sha256.Sum256(key), sha256.Sum256(cas)}
	if old := m.active.Load(); old != nil && old.hash == hash {
		return false, nil
	}
	next, err := validate(material{chain, key, cas}, m.names, time.Now())
	if err != nil {
		return false, err
	}
	next.hash = hash
	m.State.Publish(next.revision, func() { m.active.Store(next) })
	return true, nil
}

func (m *Manager) ExpiresAt() time.Time { return m.active.Load().expires }

func (m *Manager) current() (*generation, error) {
	g := m.active.Load()
	if !time.Now().Before(g.expires) {
		return nil, errors.New("local certificate chain expired")
	}
	return g, nil
}

func hasDNS(cert *x509.Certificate, name string) bool {
	return !strings.Contains(name, "*") && slices.ContainsFunc(cert.DNSNames, func(s string) bool { return strings.EqualFold(s, name) })
}

func decodeStrictPEM(raw []byte, expectedTypes ...string) ([]*pem.Block, error) {
	rest := bytes.TrimSpace(raw)
	if len(rest) == 0 {
		return nil, errors.New("empty PEM bundle")
	}
	var blocks []*pem.Block
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("unexpected non-PEM content")
		}
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			return nil, errors.New("malformed PEM header")
		}
		hdr := bytes.TrimSuffix(rest[:nl], []byte("\r"))
		if len(hdr) <= len("-----BEGIN -----") || !bytes.HasSuffix(hdr, []byte("-----")) {
			return nil, errors.New("malformed PEM header")
		}
		label := string(hdr[len("-----BEGIN ") : len(hdr)-len("-----")])
		if strings.Contains(label, "-----") || (len(expectedTypes) > 0 && !slices.Contains(expectedTypes, label)) {
			return nil, errors.New("unexpected PEM block type")
		}
		endMarker := []byte("\n-----END " + label + "-----")
		endRel := bytes.Index(rest[nl:], endMarker)
		if endRel < 0 {
			return nil, errors.New("unterminated PEM block")
		}
		if bytes.Contains(rest[nl:nl+endRel], []byte("-----BEGIN ")) {
			return nil, errors.New("nested or malformed PEM block")
		}
		markerEnd := nl + endRel + len(endMarker)
		nextPos := markerEnd
		if nextPos < len(rest) {
			if rest[nextPos] == '\r' {
				nextPos++
			}
			if nextPos < len(rest) {
				if rest[nextPos] != '\n' {
					return nil, errors.New("malformed PEM footer")
				}
				nextPos++
			}
		}
		blk, rem := pem.Decode(rest[:markerEnd])
		if blk == nil || blk.Type != label || len(bytes.TrimSpace(rem)) != 0 {
			return nil, errors.New("corrupted PEM block")
		}
		blocks = append(blocks, blk)
		rest = bytes.TrimSpace(rest[nextPos:])
	}
	return blocks, nil
}

func validate(b material, names []string, now time.Time) (*generation, error) {
	if _, err := decodeStrictPEM(b.chain, "CERTIFICATE"); err != nil {
		return nil, errors.New("invalid certificate chain PEM")
	}
	if keyBlocks, err := decodeStrictPEM(b.key, "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"); err != nil || len(keyBlocks) != 1 {
		return nil, errors.New("invalid private key PEM")
	}
	pair, err := tls.X509KeyPair(b.chain, b.key)
	if err != nil {
		return nil, errors.New("invalid certificate or mismatched key")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	pair.Leaf = leaf
	for _, name := range names {
		if !hasDNS(leaf, name) {
			return nil, fmt.Errorf("missing local DNS SAN %q", name)
		}
	}
	caBlocks, err := decodeStrictPEM(b.cas, "CERTIFICATE")
	if err != nil {
		return nil, errors.New("invalid CA bundle PEM")
	}
	roots := x509.NewCertPool()
	for _, blk := range caBlocks {
		caCert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || !caCert.IsCA {
			return nil, errors.New("invalid CA certificate")
		}
		if now.Before(caCert.NotBefore) || !now.Before(caCert.NotAfter) {
			return nil, errors.New("CA certificate expired or not yet valid")
		}
		roots.AddCert(caCert)
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool(), CurrentTime: now}
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		opts.Intermediates.AddCert(cert)
	}
	// KeyUsages uses OR semantics. Verify the two mTLS roles separately.
	expires := leaf.NotAfter
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if !slices.Contains(leaf.ExtKeyUsage, usage) {
			return nil, errors.New("certificate requires serverAuth and clientAuth")
		}
		opts.KeyUsages = []x509.ExtKeyUsage{usage}
		paths, err := leaf.Verify(opts)
		if err != nil {
			return nil, err
		}
		for _, cert := range paths[0] {
			if cert.NotAfter.Before(expires) {
				expires = cert.NotAfter
			}
		}
	}
	return &generation{revision: refresh.TLSRevision(pair.Certificate, caBlocks), pair: pair, roots: roots, expires: expires}, nil
}

// PublicKey returns the leaf public key for a startup key separation check.
func (m *Manager) PublicKey() any { return m.active.Load().pair.Leaf.PublicKey }

// PublicRevision computes release intent from public PEM only. A publisher
// never needs the workload's private key or a copy of its live Secret.
func PublicRevision(cert, bundle []byte) (string, error) {
	chain, err := decodeStrictPEM(cert, "CERTIFICATE")
	if err != nil {
		return "", err
	}
	roots, err := decodeStrictPEM(bundle, "CERTIFICATE")
	if err != nil {
		return "", err
	}
	der := make([][]byte, 0, len(chain))
	for _, block := range chain {
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", err
		}
		der = append(der, block.Bytes)
	}
	for _, block := range roots {
		if ca, err := x509.ParseCertificate(block.Bytes); err != nil || !ca.IsCA {
			return "", errors.New("invalid CA certificate")
		}
	}
	return refresh.TLSRevision(der, roots), nil
}
