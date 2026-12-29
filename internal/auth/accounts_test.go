package auth

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAccountReload(t *testing.T) {
	f := filepath.Join(t.TempDir(), "users.yaml")
	write := func(s string) {
		if err := os.WriteFile(f, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("unknown: secret")
	if _, err := NewAccounts(f); err == nil {
		t.Fatal("bad startup")
	}
	hash := HashPassword("demo one")
	if hash == HashPassword("demo one") {
		t.Fatal("same salt")
	}
	cfg := "version: v1\nusers:\n  alex: {id: human, enabled: true, roles: [Reader], passwordHash: '" + hash + "'}\n"
	write(cfg)
	a, err := NewAccounts(f)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := a.CheckPassword("alex", "demo one"); !ok || id != "human" {
		t.Fatal("login failed")
	}
	write("invalid: secret")
	if _, err := a.Reload(); err == nil {
		t.Fatal("accepted invalid file")
	}
	if _, _, ok := a.Lookup("human"); !ok {
		t.Fatal("lost valid users")
	}
	var logs bytes.Buffer
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); a.Watch(ctx, slog.New(slog.NewJSONHandler(&logs, nil))) }()
	write(strings.NewReplacer("v1\n", "v2\n", "true", "false").Replace(cfg))
	for deadline := time.Now().Add(4 * time.Second); ; {
		if _, _, ok := a.Lookup("human"); !ok {
			break
		}
		if time.Now().After(deadline) {
			stop()
			t.Fatal("disable not observed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	<-done
	if !strings.Contains(logs.String(), `"users_version":"v2"`) || strings.Contains(logs.String(), hash) || strings.Contains(logs.String(), "alex") {
		t.Fatal("version event missing or unsafe")
	}
	if _, ok := a.CheckPassword("alex", "demo one"); ok {
		t.Fatal("disabled login")
	}
	write(strings.Replace(cfg, hash, HashPassword("changed"), 1))
	if _, err = a.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.CheckPassword("alex", "demo one"); ok {
		t.Fatal("old password")
	}
	if _, _, ok := a.Lookup("human"); !ok {
		t.Fatal("password change ended session")
	}
	write("version: v3\nusers: {}\n")
	if _, err = a.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := a.Lookup("human"); ok {
		t.Fatal("removed account")
	}
}
