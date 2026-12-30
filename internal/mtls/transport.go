package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

// EntryTLS serves the user-facing port without requiring a client certificate.
// The same rotating key pair is used separately for internal mTLS connections.
func (m *Manager) EntryTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		g, err := m.current()
		if err != nil {
			return nil, err
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true, Certificates: []tls.Certificate{g.pair}, NextProtos: []string{"http/1.1"}}, nil
	}}
}

// ServerTLS calls admit with a verified client leaf on each handshake.
// The request handler must still check the action on each request.
func (m *Manager) ServerTLS(admit func(*x509.Certificate) bool) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS12,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		SessionTicketsDisabled: true,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			g, err := m.current()
			if err != nil {
				return nil, err
			}
			return &tls.Config{
				MinVersion:             tls.VersionTLS12,
				SessionTicketsDisabled: true,
				NextProtos:             []string{"http/1.1"},
				Certificates:           []tls.Certificate{g.pair},
				ClientCAs:              g.roots,
				ClientAuth:             tls.RequireAndVerifyClientCert,
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.VerifiedChains) > 0 && admit != nil && admit(cs.VerifiedChains[0][0]) {
						return nil
					}
					return errors.New("client identity not allowed")
				},
			}, nil
		},
	}
}

// PoolOptions tunes the underlying HTTP/1.1 mTLS connection pool for one target.
type PoolOptions struct {
	MaxIdleConnsPerHost int
	MaxConnsPerHost     int
	DisableCompression  bool
}

// Transport scopes one connection pool to a single HTTPS host[:port].
// Each new HTTP request picks the current generation. Old in-flight requests
// can finish without pinning new requests to old mTLS connections.
type Transport struct {
	manager    *Manager
	authority  string
	serverName string
	opts       PoolOptions
	mu         sync.Mutex
	gen        *generation
	pool       *http.Transport
}

func (m *Manager) Transport(authority string) *Transport {
	return m.TransportFor(authority, "")
}

// TransportFor supports a pinned service identity when dialing a loopback address.
// Server names come from local settings, never from request headers.
func (m *Manager) TransportFor(authority, serverName string) *Transport {
	return m.TransportForWithOptions(authority, serverName, PoolOptions{})
}

// TransportForWithOptions scopes a bounded mTLS connection pool to one target.
func (m *Manager) TransportForWithOptions(authority, serverName string, opts PoolOptions) *Transport {
	return &Transport{manager: m, authority: authority, serverName: serverName, opts: opts}
}

func (t *Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || t.authority == "" || !strings.EqualFold(r.URL.Host, t.authority) ||
		(r.Host != "" && !strings.EqualFold(r.Host, t.authority)) || r.URL.User != nil {
		return nil, errors.New("mTLS transport rejected target")
	}
	pool, err := t.currentPool()
	if err != nil {
		return nil, err
	}
	return pool.RoundTrip(r)
}

func (t *Transport) currentPool() (*http.Transport, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	g, err := t.manager.current()
	if err != nil {
		return nil, err
	}
	if t.gen != g {
		if t.pool != nil {
			t.pool.CloseIdleConnections()
		}
		t.gen = g
		maxIdle := t.opts.MaxIdleConnsPerHost
		if maxIdle <= 0 {
			maxIdle = 16
		}
		// Use the configured name or derive it from the pinned host with the standard
		// TLS verifier. Do not inherit environment proxy settings for the mesh.
		t.pool = &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12, RootCAs: g.roots, ServerName: t.serverName,
				Certificates:           []tls.Certificate{g.pair},
				SessionTicketsDisabled: true,
			},
			TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 45 * time.Second,
			MaxIdleConnsPerHost: maxIdle,
			MaxConnsPerHost:     t.opts.MaxConnsPerHost,
			DisableCompression:  t.opts.DisableCompression,
		}
	}
	return t.pool, nil
}

func (t *Transport) CloseIdleConnections() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pool != nil {
		t.pool.CloseIdleConnections()
	}
}
