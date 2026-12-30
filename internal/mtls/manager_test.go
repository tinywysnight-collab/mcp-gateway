package mtls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	raw  []byte
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func block(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}
func makeCA(t *testing.T, id int64) testCA {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, e)
	c := &x509.Certificate{SerialNumber: big.NewInt(id), Subject: pkix.Name{CommonName: fmt.Sprint("test-root-", id)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	d, e := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	check(t, e)
	return testCA{c, k, block("CERTIFICATE", d)}
}
func (ca testCA) issue(t *testing.T, name string, id int64, client bool) material {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, e)
	c := &x509.Certificate{SerialNumber: big.NewInt(id), DNSNames: []string{name, name + ".business.svc.cluster.local"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if client {
		c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	d, e := x509.CreateCertificate(rand.Reader, c, ca.cert, &k.PublicKey, ca.key)
	check(t, e)
	key, e := x509.MarshalPKCS8PrivateKey(k)
	check(t, e)
	return material{block("CERTIFICATE", d), block("PRIVATE KEY", key), ca.raw}
}
func write(t *testing.T, path string, b []byte) { t.Helper(); check(t, os.WriteFile(path, b, 0600)) }
func stage(t *testing.T, f Files, b material) {
	write(t, f.Certificate, b.chain)
	write(t, f.PrivateKey, b.key)
	write(t, f.TrustBundle, b.cas)
}
func setup(t *testing.T, b material, name string) (Files, *Manager) {
	f := Files{filepath.Join(t.TempDir(), "tls.crt"), filepath.Join(t.TempDir(), "tls.key"), filepath.Join(t.TempDir(), "ca.crt")}
	stage(t, f, b)
	m, e := New(f, name)
	check(t, e)
	return f, m
}
func TestSeparateSecrets(t *testing.T) {
	a, b := makeCA(t, 1), makeCA(t, 2)
	old := a.issue(t, "order", 10, true)
	next := b.issue(t, "order", 11, true)
	f, m := setup(t, old, "order")
	original := m.active.Load()
	initial := m.State.Snapshot()
	write(t, f.Certificate, next.chain)
	if _, e := m.Reload(); e == nil {
		t.Fatal("accepted wrong key")
	}
	write(t, f.PrivateKey, next.key)
	if _, e := m.Reload(); e == nil {
		t.Fatal("accepted wrong CA")
	}
	if m.active.Load() != original {
		t.Fatal("replaced valid snapshot")
	}
	if got := m.State.Snapshot(); got.Revision != initial.Revision || got.Applied != initial.Applied || got.Success || got.Rejections != 2 {
		t.Fatal(got)
	}
	write(t, f.TrustBundle, append(a.raw, b.raw...))
	changed, e := m.Reload()
	check(t, e)
	if !changed || m.active.Load().pair.Leaf.SerialNumber.Int64() != 11 {
		t.Fatal("no rotation")
	}
	rotated := m.State.Snapshot()
	if rotated.Revision == initial.Revision || rotated.Reloads != 1 || !rotated.Success {
		t.Fatal(rotated)
	}
	write(t, f.TrustBundle, b.raw)
	changed, e = m.Reload()
	check(t, e)
	if !changed || len(m.active.Load().roots.Subjects()) != 1 || m.State.Snapshot().Revision == rotated.Revision || m.State.Snapshot().Reloads != 2 {
		t.Fatal("CA-only update lost")
	}
}
func TestStartupAndValidation(t *testing.T) {
	ca := makeCA(t, 1)
	b := ca.issue(t, "order", 10, true)
	f, _ := setup(t, b, "order")
	if _, e := New(f, "inventory"); e == nil {
		t.Fatal("wrong SAN accepted")
	}
	if _, e := validate(b, []string{"order"}, time.Now().Add(2*time.Hour)); e == nil {
		t.Fatal("expired leaf accepted")
	}
	stage(t, f, ca.issue(t, "order", 12, false))
	if _, e := New(f, "order"); e == nil {
		t.Fatal("missing clientAuth accepted")
	}
	write(t, f.TrustBundle, []byte("broken"))
	if _, e := New(f, "order"); e == nil {
		t.Fatal("bad PEM accepted")
	}
}
func TestMutualTLSRotation(t *testing.T) {
	ca := makeCA(t, 1)
	cf, client := setup(t, ca.issue(t, "order", 10, true), "order")
	sf, server := setup(t, ca.issue(t, "inventory", 20, true), "inventory")
	svc := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.TLS.VerifiedChains[0][0].SerialNumber)
	}))
	svc.Config.ErrorLog = log.New(io.Discard, "", 0)
	svc.TLS = server.ServerTLS(func(c *x509.Certificate) bool { return hasDNS(c, "order") })
	svc.StartTLS()
	defer svc.Close()
	endpoint, e := url.Parse(svc.URL)
	check(t, e)
	c := &http.Client{Transport: client.Transport(endpoint.Host), Timeout: 3 * time.Second}
	defer c.CloseIdleConnections()
	verify := func(wantPeer string, wantLocal int64) {
		t.Helper()
		res, e := c.Get(svc.URL)
		check(t, e)
		defer res.Body.Close()
		body, e := io.ReadAll(res.Body)
		check(t, e)
		if string(body) != wantPeer || res.TLS.PeerCertificates[0].SerialNumber.Int64() != wantLocal {
			t.Fatalf("unexpected mTLS identities %s/%s", body, res.TLS.PeerCertificates[0].SerialNumber)
		}
	}
	verify("10", 20)
	stage(t, sf, ca.issue(t, "inventory", 21, true))
	_, e = server.Reload()
	check(t, e)
	c.CloseIdleConnections()
	verify("10", 21)
	stage(t, cf, ca.issue(t, "order", 11, true))
	_, e = client.Reload()
	check(t, e)
	verify("11", 21)
	_, other := setup(t, ca.issue(t, "other", 40, true), "other")
	wrong := &http.Client{Transport: other.Transport(endpoint.Host), Timeout: 3 * time.Second}
	if r, e := wrong.Get(svc.URL); e == nil {
		r.Body.Close()
		t.Fatal("unlisted caller admitted")
	}
}
func TestConcurrentHandshakeSelection(t *testing.T) {
	ca := makeCA(t, 1)
	a, b := ca.issue(t, "order", 10, true), ca.issue(t, "order", 11, true)
	f, m := setup(t, a, "order")
	cfg := m.ServerTLS(func(c *x509.Certificate) bool { return hasDNS(c, "gateway") })
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 500 {
				selected, e := cfg.GetConfigForClient(nil)
				if e != nil || len(selected.Certificates) != 1 {
					t.Error("invalid generation")
					return
				}
			}
		}()
	}
	for _, candidate := range []material{b, a, b, a} {
		stage(t, f, candidate)
		_, e := m.Reload()
		check(t, e)
	}
	wg.Wait()
}

func TestEntryTLSAndLoopbackPin(t *testing.T) {
	ca := makeCA(t, 51)
	f, m := setup(t, ca.issue(t, "gateway", 52, true), "gateway")
	svc := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 0 {
			t.Error("client identity required on entry")
		}
		w.WriteHeader(204)
	}))
	svc.Config.ErrorLog = log.New(io.Discard, "", 0)
	svc.TLS = m.EntryTLS()
	svc.StartTLS()
	defer svc.Close()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.raw)
	c := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}}
	for _, serial := range []int64{52, 53} {
		res, err := c.Get(svc.URL)
		check(t, err)
		res.Body.Close()
		if res.StatusCode != 204 || res.TLS.PeerCertificates[0].SerialNumber.Int64() != serial {
			t.Fatal("certificate not rotated")
		}
		stage(t, f, ca.issue(t, "gateway", 53, true))
		_, err = m.Reload()
		check(t, err)
	}
	u, _ := url.Parse(svc.URL)
	for _, name := range []string{"gateway.business.svc.cluster.local", "wrong.test"} {
		client := http.Client{Transport: m.TransportFor(u.Host, name)}
		res, err := client.Get(svc.URL)
		if res != nil {
			res.Body.Close()
		}
		if (err == nil) != (name == "gateway.business.svc.cluster.local") {
			t.Fatal("pin validation", name, err)
		}
		client.CloseIdleConnections()
	}
}

func TestPoolReuseCapAndDisableCompression(t *testing.T) {
	ca := makeCA(t, 1)
	_, srvM := setup(t, ca.issue(t, "backend", 60, true), "backend")
	_, cliM := setup(t, ca.issue(t, "gateway", 61, true), "gateway")

	var handshakes atomic.Int32
	var activeConns, peakConns atomic.Int32
	var gotAcceptEncoding atomic.Value

	baseTLS := srvM.ServerTLS(func(*x509.Certificate) bool { return true })
	origGetCfg := baseTLS.GetConfigForClient
	baseTLS.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		return origGetCfg(h)
	}

	svc := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAcceptEncoding.Store(r.Header.Get("Accept-Encoding"))
		cur := activeConns.Add(1)
		for {
			p := peakConns.Load()
			if cur <= p || peakConns.CompareAndSwap(p, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		activeConns.Add(-1)
		w.WriteHeader(http.StatusOK)
	}))
	svc.TLS = baseTLS
	svc.Config.ErrorLog = log.New(io.Discard, "", 0)
	svc.StartTLS()
	defer svc.Close()

	u, _ := url.Parse(svc.URL)
	tr := cliM.TransportForWithOptions(u.Host, "backend.business.svc.cluster.local", PoolOptions{
		MaxIdleConnsPerHost: 2,
		MaxConnsPerHost:     2,
		DisableCompression:  true,
	})
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

	// Send 16 concurrent requests through a pool capped at 2 connections.
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := client.Get(svc.URL)
			if err != nil {
				t.Errorf("request failed: %v", err)
				return
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}()
	}
	wg.Wait()

	if peakConns.Load() > 2 {
		t.Fatalf("MaxConnsPerHost exceeded: peak=%d", peakConns.Load())
	}
	warmHandshakes := handshakes.Load()
	if warmHandshakes == 0 || warmHandshakes > 4 {
		t.Fatalf("unexpected warm-up handshakes: %d", warmHandshakes)
	}
	// Further sequential requests reuse idle connections without new handshakes.
	for range 8 {
		res, err := client.Get(svc.URL)
		check(t, err)
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
	}
	if handshakes.Load() != warmHandshakes {
		t.Fatalf("idle connections were not reused: before=%d after=%d", warmHandshakes, handshakes.Load())
	}
	if ae, _ := gotAcceptEncoding.Load().(string); ae != "" {
		t.Fatalf("DisableCompression did not suppress automatic Accept-Encoding: got %q", ae)
	}
}

func TestReloadRejectsPartiallyCorruptedCABundleAndChain(t *testing.T) {
	caA, caB := makeCA(t, 71), makeCA(t, 72)
	mat := caB.issue(t, "gw", 73, true)
	mat.cas = append(bytes.Clone(caA.raw), caB.raw...)
	f, m := setup(t, mat, "gw")

	corruptBlock := []byte("-----BEGIN CERTIFICATE-----\n??bad-base64??\n-----END CERTIFICATE-----\n")
	for _, tc := range []struct {
		name string
		cas  []byte
	}{
		{"corrupt-first", append(bytes.Clone(corruptBlock), caB.raw...)},
		{"corrupt-last", append(bytes.Clone(caB.raw), corruptBlock...)},
		{"middle-garbage", append(append(bytes.Clone(caA.raw), []byte("not-pem\n")...), caB.raw...)},
		{"trailing-garbage", append(bytes.Clone(mat.cas), []byte("extra")...)},
	} {
		write(t, f.TrustBundle, tc.cas)
		if changed, err := m.Reload(); err == nil || changed {
			t.Fatalf("%s: expected Reload failure, got changed=%v err=%v", tc.name, changed, err)
		}
		cur, err := m.current()
		check(t, err)
		if got := len(cur.roots.Subjects()); got != 2 {
			t.Fatalf("%s: active trusted CA count changed to %d, want 2", tc.name, got)
		}
	}

	// Valid CRLF multi-CA and chain PEM bundles must succeed, while non-CA leaf certs in TrustBundle
	// and corrupted leading private-key blocks must be rejected without replacing the active generation.
	crlf := func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")) }
	write(t, f.Certificate, crlf(append(bytes.Clone(mat.chain), caB.raw...)))
	write(t, f.PrivateKey, crlf(mat.key))
	write(t, f.TrustBundle, crlf(mat.cas))
	if changed, err := m.Reload(); err != nil || !changed {
		t.Fatalf("CRLF multi-CA/chain reload failed: changed=%v err=%v", changed, err)
	}
	for _, badCA := range [][]byte{
		mat.chain,
		append(bytes.Clone(caA.raw), mat.chain...),
	} {
		write(t, f.TrustBundle, badCA)
		if changed, err := m.Reload(); err == nil || changed {
			t.Fatalf("Reload accepted non-CA leaf in TrustBundle: changed=%v err=%v", changed, err)
		}
	}
	write(t, f.TrustBundle, mat.cas)
	write(t, f.PrivateKey, append([]byte("-----BEGIN PRIVATE KEY-----\n!!broken!!\n-----END PRIVATE KEY-----\n"), mat.key...))
	if changed, err := m.Reload(); err == nil || changed {
		t.Fatalf("Reload accepted corrupted leading private key block: changed=%v err=%v", changed, err)
	}
}
