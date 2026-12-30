package gwauth

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This fixture is shared with the Gateway without importing its implementation.
func TestConfigStatusConformance(t *testing.T) {
	var v struct {
		Chain, Roots [][]byte
		TLS, JWTKeys string
		Keys         []struct {
			ID  string
			Key ed25519.PublicKey
		}
		Steps []struct {
			Op, Input, Revision string
			OK                  bool
			Reloads, Rejected   uint64
		}
	}
	body, err := os.ReadFile("../../testdata/reload.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	var roots []*pem.Block
	for _, b := range v.Roots {
		roots = append(roots, &pem.Block{Bytes: b})
	}
	var keys []pinnedKey
	for _, k := range v.Keys {
		keys = append(keys, pinnedKey{kid: k.ID, alg: "EdDSA", key: k.Key})
	}
	if tlsRevision(v.Chain, roots) != v.TLS || tlsRevision(v.Chain, roots[1:]) != v.TLS || tlsRevision(v.Chain, roots[:1]) == v.TLS || keysRevision(keys) != v.JWTKeys || keysRevision(keys[:1]) == v.JWTKeys {
		t.Fatal("public identity mismatch")
	}
	g := &Guard{serviceName: "orders", permFile: filepath.Join(t.TempDir(), "permissions.yaml")}
	var good string
	for i, step := range v.Steps {
		before := g.ConfigStatus()["policy"]
		switch step.Op {
		case "apply":
			good = fmt.Sprintf("version: %s\nservices: {orders: []}\n# edit %d\n", step.Input, i)
		case "check", "reject":
		default:
			t.Fatal(step.Op)
		}
		raw := good
		if step.Op == "reject" {
			raw = step.Input
		}
		if err = os.WriteFile(g.permFile, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		_, changed, err := g.ReloadPermissions()
		rows := g.ConfigStatus()
		got := rows["policy"]
		origin := "startup"
		if step.Reloads > 0 {
			origin = "reload"
		}
		if len(rows) != 1 || changed != (step.Op == "apply") || (err == nil) != step.OK || got.Origin != origin || got.Success != step.OK || got.Revision != step.Revision || got.Rejections != step.Rejected || got.Reloads != step.Reloads || got.Checked.Before(before.Checked) || (!changed && before.Applied != got.Applied) {
			t.Fatalf("step %d: %+v", i, got)
		}
	}
}

func TestMetricsGrantRevocationOnOpenConnection(t *testing.T) {
	tlsCfg, client, catalog := testPKI(t, "orders")
	defer client.CloseIdleConnections()
	defer catalog.CloseIdleConnections()
	g := &Guard{serviceName: "orders", permFile: filepath.Join(t.TempDir(), "policy.yaml")}
	publish := func(body string) {
		t.Helper()
		if err := os.WriteFile(g.permFile, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, changed, err := g.ReloadPermissions(); err != nil || !changed {
			t.Fatal(err)
		}
	}
	publish("version: v1\nservices:\n  orders:\n    - {caller: reader.test, action: metrics.read}\n    - {caller: gateway.test, action: catalog.read}\n")
	bind := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return ln
	}
	ln, health, metrics := bind(), bind(), bind()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() {
		done <- serveListeners(ctx, ln, health, metrics, tlsCfg, http.NotFoundHandler(), g.MetricsHandler(), 0, time.Second, nil)
	}()
	url := "https://" + metrics.Addr().String() + "/metrics"
	check := func(c *http.Client, target string, status int, reuse bool) {
		t.Helper()
		reused := false
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }})
		req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != status || (reuse && !reused) || strings.Contains(string(body), "config_active_info") != (status == 200) {
			t.Fatalf("status %d, reused=%v", res.StatusCode, reused)
		}
	}
	check(client, url, 200, false)
	check(catalog, url, 403, false)
	check(client, "http://"+health.Addr().String()+"/metrics", 404, false)
	check(client, "https://"+ln.Addr().String()+"/metrics", 404, false)
	publish("version: v2\nservices: {orders: []}\n")
	check(client, url, 403, true)
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, l := range []net.Listener{metrics, health, ln} {
		if conn, err := net.DialTimeout("tcp", l.Addr().String(), time.Second); err == nil {
			conn.Close()
			t.Fatal("listener survived shutdown")
		}
	}
}
