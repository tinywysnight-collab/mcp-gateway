package testkit

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/catalog"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func Check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func Read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	Check(t, err)
	return b
}
func Write(t *testing.T, path string, b []byte) { t.Helper(); Check(t, os.WriteFile(path, b, 0600)) }

func Client(t *testing.T, dir, name, serverName string) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(Read(t, filepath.Join(dir, "client", "ca.crt"))) {
		t.Fatal("invalid test CA")
	}
	cfg := &tls.Config{RootCAs: roots, ServerName: serverName}
	if name != "" {
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, name, "tls.crt"), filepath.Join(dir, name, "tls.key"))
		Check(t, err)
		cfg.Certificates = []tls.Certificate{cert}
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 10 * time.Second}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func Request(t *testing.T, c *http.Client, method, endpoint, token string, body []byte, want int) (http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, endpoint, bytes.NewReader(body))
	Check(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User", "spoof")
	req.Header.Set("X-Roles", "NotesReader,ProjectsReader,ProfileReader,ReportsReader,OrderReader")
	req.Header.Set("X-Permission", "note.read,project.read,profile.read,report.read,order.read")
	res, err := c.Do(req)
	Check(t, err)
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	Check(t, err)
	if res.StatusCode != want {
		t.Fatalf("%s %s returned %d, want %d", method, req.URL.Path, res.StatusCode, want)
	}
	return res.Header, b
}

func Login(t *testing.T, c *http.Client, root, dir, name string) string {
	t.Helper()
	h, b := Request(t, c, "POST", root+"/auth/login", "", Read(t, filepath.Join(dir, "client", name+".json")), 200)
	var out struct {
		Data struct {
			AccessToken, TokenType string
			ExpiresIn              int
		}
		Meta struct{ TraceID string }
	}
	Check(t, json.Unmarshal(b, &out))
	if h.Get("Cache-Control") != "no-store" || h.Get("X-Trace-Id") == "" || h.Get("X-Trace-Id") != out.Meta.TraceID || out.Data.TokenType != "Bearer" || out.Data.AccessToken == "" || out.Data.ExpiresIn <= 0 {
		t.Fatal("wrong login contract")
	}
	return out.Data.AccessToken
}

func Session(t *testing.T, c *http.Client, endpoint, token, version string) *mcp.ClientSession {
	t.Helper()
	h := *c
	h.Transport = RoundTrip(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		r.Header.Set("X-Roles", "NotesReader,ProjectsReader,ProfileReader,ReportsReader,OrderReader")
		r.Header.Set("X-Permission", "note.read,project.read,profile.read,report.read,order.read")
		return c.Transport.RoundTrip(r)
	})
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ClientOptions{Logger: slog.New(slog.DiscardHandler)})
	sess, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: &h, DisableStandaloneSSE: true}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	Check(t, err)
	t.Cleanup(func() { sess.Close() })
	return sess
}

func Tools(t *testing.T, s *mcp.ClientSession) []string {
	t.Helper()
	var names []string
	for tool, err := range s.Tools(t.Context(), nil) {
		Check(t, err)
		if tool.InputSchema == nil || tool.Description == "" || tool.Meta[catalog.MetaKey] == nil || tool.Meta[catalog.RetryKey] == nil {
			t.Fatalf("incomplete tool %s", tool.Name)
		}
		names = append(names, tool.Name)
	}
	return names
}
