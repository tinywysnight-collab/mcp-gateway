package testkit

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/config"
)

// NewTLS issues a server certificate and client certificates under a temporary
// test CA. Use Client with the same directory and a peer name to connect.
func NewTLS(t *testing.T, dir, server string, peers ...string) config.TLS {
	t.Helper()
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	Check(t, err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	Check(t, err)
	caFile := filepath.Join(dir, "client", "ca.crt")
	Check(t, os.Mkdir(filepath.Dir(caFile), 0700))
	Write(t, caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}))
	for i, name := range append([]string{server}, peers...) {
		subdir := filepath.Join(dir, name)
		Check(t, os.Mkdir(subdir, 0700))
		public, private, err := ed25519.GenerateKey(rand.Reader)
		Check(t, err)
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)), DNSNames: []string{name + ".test", name + ".example.com"},
			NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		cert, err := x509.CreateCertificate(rand.Reader, leaf, ca, public, key)
		Check(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(private)
		Check(t, err)
		Write(t, filepath.Join(subdir, "tls.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
		Write(t, filepath.Join(subdir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	return config.TLS{
		Cert: filepath.Join(dir, server, "tls.crt"), Key: filepath.Join(dir, server, "tls.key"),
		CA: caFile, DNS: server + ".test", CompanyDNS: server + ".example.com",
	}
}
