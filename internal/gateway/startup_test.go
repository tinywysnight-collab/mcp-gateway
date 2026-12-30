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
	for _, file := range []struct{ path, field string }{{f.g.cfg.Routes, "routes_version"}, {f.g.cfg.Permissions, "policy_version"}, {f.g.cfg.Local.Users, "users_version"}} {
		await(`"` + file.field + `":"v1"`)
		old := testkit.Read(t, file.path)
		testkit.Write(t, file.path, []byte("secret-test: failure\n"))
		if file.field == "routes_version" {
			await("reload_rejected")
		}
		testkit.Write(t, file.path, bytes.Replace(old, []byte("version: v1"), []byte("version: v2"), 1))
		await(`"` + file.field + `":"v2"`)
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
