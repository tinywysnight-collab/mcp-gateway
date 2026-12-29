// Package mtls loads a service identity and its trust bundle from local PEM files.
package mtls

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Files struct{ Certificate, PrivateKey, TrustBundle string }
type material struct{ chain, key, cas []byte }
type generation struct {
	pair    tls.Certificate
	roots   *x509.CertPool
	hash    [3][32]byte
	expires time.Time
}

type Manager struct {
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
func (m *Manager) Reload() (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chain, err := os.ReadFile(m.files.Certificate)
	if err != nil {
		return false, err
	}
	key, err := os.ReadFile(m.files.PrivateKey)
	if err != nil {
		return false, err
	}
	cas, err := os.ReadFile(m.files.TrustBundle)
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
	m.active.Store(next)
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

func validate(b material, names []string, now time.Time) (*generation, error) {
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
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(b.cas) {
		return nil, errors.New("no usable CA certificate")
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
	return &generation{pair: pair, roots: roots, expires: expires}, nil
}

// PublicKey returns the leaf public key for a startup key separation check.
func (m *Manager) PublicKey() any { return m.active.Load().pair.Leaf.PublicKey }
