package mtls

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/policy"
)

func TestPolicyRevocationOnOpenConnection(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "permissions.yaml")
	publish := func(ver, yaml string) {
		target := filepath.Join(dir, ver)
		check(t, os.Mkdir(target, 0700))
		write(t, filepath.Join(target, "permissions.yaml"), []byte(yaml))
		check(t, os.Symlink(ver, filepath.Join(dir, "..tmp")))
		check(t, os.Rename(filepath.Join(dir, "..tmp"), filepath.Join(dir, "..data")))
	}
	publish("..v1", `version: v1
services:
  inventory:
    - {caller: order.business.svc.cluster.local, action: inventory.read}
    - {caller: order-job.business.svc.cluster.local, action: inventory.snapshot.read}
  logistics:
    - {caller: inventory.business.svc.cluster.local, action: shipment.read}
`)
	check(t, os.Symlink("..data/permissions.yaml", file))
	p, err := policy.New(file, "inventory")
	check(t, err)
	if _, ok := p.Check(nil, "inventory.read"); ok {
		t.Fatal("accepted an unverified caller")
	}
	other, err := policy.New(file, "logistics")
	check(t, err)
	ca := makeCA(t, 1)
	_, client := setup(t, ca.issue(t, "order", 10, true), "order")
	_, server := setup(t, ca.issue(t, "inventory", 20, true), "inventory")
	svc := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, ok := p.Check(r.TLS, "inventory.read")
		if _, allowed := other.Check(r.TLS, "inventory.read"); allowed {
			t.Error("rule leaked to another receiver")
		}
		w.Header().Set("Version", v)
		w.Header().Set("Peer", r.RemoteAddr)
		if _, ok := p.Check(r.TLS, "inventory.snapshot.read"); ok {
			t.Error("unlisted action accepted")
		}
		if !ok {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	svc.TLS = server.ServerTLS(p.Admit)
	svc.StartTLS()
	defer svc.Close()
	u, err := url.Parse(svc.URL)
	check(t, err)
	c := http.Client{Transport: client.Transport(u.Host), Timeout: 3 * time.Second}
	defer c.CloseIdleConnections()
	var remote string
	call := func(want int, v string) {
		res, e := c.Get(svc.URL)
		check(t, e)
		defer res.Body.Close()
		_, e = io.Copy(io.Discard, res.Body)
		check(t, e)
		if res.StatusCode != want || res.Header.Get("Version") != v {
			t.Fatalf("unexpected status or policy %v", res)
		}
		if remote != "" && remote != res.Header.Get("Peer") {
			t.Fatal("expected reuse of the original connection")
		}
		remote = res.Header.Get("Peer")
	}
	call(200, "v1")
	publish("..invalid", "version: v2\nservces: {}\n")
	if _, err = p.Reload(); err == nil {
		t.Fatal("invalid update accepted")
	}
	call(200, "v1")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); p.Watch(ctx, nil) }()
	defer func() { cancel(); <-done }()
	publish("..v2", "version: v2\nservices:\n  inventory: []\n")
	for deadline := time.Now().Add(4 * time.Second); ; {
		if v, _ := p.Check(nil, ""); v == "v2" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("mounted policy did not reload")
		}
		time.Sleep(20 * time.Millisecond)
	}
	call(403, "v2")
	publish("..v3", "version: v3\nservices:\n  inventory:\n    - caller: order.business.svc.cluster.local\n      action: inventory.read\n")
	if _, err = p.Reload(); err != nil {
		t.Fatal(err)
	}
	call(200, "v3")
	// Switch the same caller to a shared role. Revoke the role without
	// touching the caller binding or reconnecting the client.
	const binding = "services:\n  inventory:\n    - {caller: order.business.svc.cluster.local, roles: [Reader]}\n"
	publish("..v4", "version: v4\nroles: {Reader: [inventory.read]}\n"+binding)
	_, err = p.Reload()
	check(t, err)
	call(200, "v4")
	publish("..v5", "version: v5\nroles: {Reader: []}\n"+binding)
	_, err = p.Reload()
	check(t, err)
	call(403, "v5")
}
