package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/host"
	"example.com/mcp-gateway/internal/refresh"
	"example.com/mcp-gateway/internal/testkit"
)

func TestDenyAuditAndIsolation(t *testing.T) {
	l, e := setup(t, "local"), setup(t, "entra")
	raw, external := l.token(t), e.token(t)
	subject, err := l.g.local.Authenticate(raw)
	testkit.Check(t, err)
	internal, err := l.g.internal.Internal(subject, "order-fulfillment-api", []string{"order.read"})
	testkit.Check(t, err)
	// A valid local token never enters the Entra verification pipeline as a fallback.
	for _, tc := range []struct {
		f   *fixture
		bad []string
	}{{l, []string{external, internal}}, {e, []string{raw, internal}}} {
		for _, token := range tc.bad {
			before := tc.f.out.Text()
			h, _ := testkit.Request(t, tc.f.c, "GET", tc.f.url+"/orders/42", token, nil, 401)
			if h.Get("WWW-Authenticate") != "Bearer" {
				t.Fatal("missing challenge")
			}
			var count int
			for _, line := range strings.Split(strings.TrimSpace(strings.TrimPrefix(tc.f.out.Text(), before)), "\n") {
				var v map[string]any
				testkit.Check(t, json.Unmarshal([]byte(line), &v))
				if v["log_type"] != "access" {
					continue
				}
				count++
				if v["decision"] != "deny" || v["user_id"] != "" || v["tenant_id"] != "" || v["trace_id"] != h.Get("X-Trace-Id") || v["protocol"] != "REST" {
					t.Fatal("bad early rejection log")
				}
			}
			if count != 1 || tc.f.upstream.rest.Load() != 0 {
				t.Fatal("denial count or forwarding")
			}
		}
	}
}
func TestReloadEvents(t *testing.T) {
	f := setup(t, "local")
	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	log := f.g.Monitor.Events()
	wg.Go(func() { f.g.Rules.Watch(ctx, log) })
	wg.Go(func() { f.g.routes.Watch(ctx, log) })
	wg.Go(func() { f.g.local.Accounts.Watch(ctx, log) })
	defer func() { stop(); wg.Wait() }()
	await := func(needle string) {
		t.Helper()
		for deadline := time.Now().Add(4 * time.Second); !strings.Contains(f.out.Text(), needle); {
			if time.Now().After(deadline) {
				t.Fatal("missing", needle)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	f.g.ready.Store(true)
	for _, file := range []struct {
		path, component string
		state           *refresh.Tracker
		reload          func() (bool, error)
	}{
		{f.g.cfg.Routes, "routes", &f.g.routes.State, f.g.routes.Reload},
		{f.g.cfg.Permissions, "policy", &f.g.Rules.State, f.g.Rules.Reload},
		{f.g.cfg.Local.Users, "users", &f.g.local.Accounts.State, f.g.local.Accounts.Reload},
	} {
		field := file.component + "_version"
		await(`"` + field + `":"v1"`)
		before := file.state.Snapshot()
		if !before.Success || before.Origin != "startup" || before.Reloads != 0 {
			t.Fatal(before)
		}
		old := testkit.Read(t, file.path)
		testkit.Write(t, file.path, []byte("secret-test: failure\n"))
		for deadline := time.Now().Add(4 * time.Second); file.state.Snapshot().Success; {
			if time.Now().After(deadline) {
				t.Fatal("no failed check", file.component)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if changed, err := file.reload(); changed || err == nil {
			t.Fatal("invalid update")
		}
		failed := file.state.Snapshot()
		if failed.Applied != before.Applied || failed.Revision != "v1" || failed.Rejections != 1 || failed.Reloads != 0 {
			t.Fatal(failed)
		}
		testkit.Request(t, f.c, "GET", f.url+"/readyz", "", nil, 200)
		testkit.Write(t, file.path, bytes.Replace(old, []byte("version: v1"), []byte("version: v2"), 1))
		await(`"` + field + `":"v2"`)
		if changed, err := file.reload(); err != nil || changed {
			t.Fatal("unchanged check")
		}
		after := file.state.Snapshot()
		if !after.Success || after.Revision != "v2" || after.Origin != "reload" || after.Reloads != 1 || after.Rejections != 1 || !after.Applied.After(before.Applied) {
			t.Fatal(after)
		}
	}
	for _, pattern := range []string{`"origin":"startup"`, `"origin":"reload"`, `"event":"reload_rejected"`} {
		if strings.Count(f.out.Text(), pattern) != 3 {
			t.Fatal("expected one event per reader", pattern)
		}
	}
	if strings.Contains(f.out.Text(), "secret-test") || strings.Contains(f.out.Text(), "$argon2") {
		t.Fatal("logged user file")
	}
	bad := f.g.cfg
	bad.Routes = filepath.Join(f.dir, "bad.yaml")
	testkit.Write(t, bad.Routes, []byte("bad: true"))
	if instance, err := New(ctx, bad, nil, nil); err == nil {
		instance.Close()
		t.Fatal("startup with invalid routes")
	}
	if _, err := config.GatewayArgs([]string{"--auth-mode=local", "--config=" + bad.Routes}); err == nil {
		t.Fatal("invalid startup accepted")
	}
}

func TestLocalModeRequiresEnvOptIn(t *testing.T) {
	t.Setenv(config.LocalAuthEnvVar, "")
	err := Run(t.Context(), []string{"--auth-mode=local", "--config=" + filepath.Join(t.TempDir(), "gateway.yaml")})
	if err == nil {
		t.Fatal("expected local mode startup failure without env opt-in")
	}
	if comp := host.FailureComponent(err); comp != "auth-mode" {
		t.Fatalf("expected failure component auth-mode, got %q (err=%v)", comp, err)
	}
}
