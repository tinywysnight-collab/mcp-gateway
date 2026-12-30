// Package auth separates client credentials from downstream identities.
package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/internal/refresh"
	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/argon2"
)

// One supported PHC profile. A file cannot request arbitrary memory or CPU cost.
const profile = "$argon2id$v=19$m=19456,t=2,p=1$"

func derive(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, 32)
}
func HashPassword(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	b64 := base64.RawStdEncoding
	return profile + b64.EncodeToString(salt) + "$" + b64.EncodeToString(derive(password, salt))
}

type account struct {
	ID           string
	Enabled      bool
	Roles        []string
	PasswordHash string `yaml:"passwordHash"`
	salt, hash   []byte
}
type users struct {
	Version string
	Users   map[string]*account
	names   map[string]string
	raw     []byte
}
type Accounts struct {
	file   string
	mu     sync.Mutex
	active atomic.Pointer[users]
}

func NewAccounts(file string) (*Accounts, error) {
	a := &Accounts{file: file}
	_, err := a.Reload()
	if err != nil {
		return nil, err
	}
	return a, nil
}
func (a *Accounts) Reload() (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	b, err := os.ReadFile(a.file)
	if err != nil {
		return false, err
	}
	if old := a.active.Load(); old != nil && bytes.Equal(old.raw, b) {
		return false, nil
	}
	u := &users{raw: b, names: make(map[string]string)}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if d.Decode(u) != nil || d.Decode(new(any)) != io.EOF || strings.TrimSpace(u.Version) == "" || u.Users == nil {
		return false, errors.New("invalid account file")
	}
	for name, user := range u.Users {
		if strings.TrimSpace(name) == "" || user == nil || strings.TrimSpace(user.ID) == "" || u.names[user.ID] != "" || user.Roles == nil {
			return false, errors.New("account needs a unique ID, name and roles")
		}
		for _, role := range user.Roles {
			if strings.TrimSpace(role) == "" || role == "*" {
				return false, errors.New("invalid account role")
			}
		}
		u.names[user.ID] = name
		raw, valid := strings.CutPrefix(user.PasswordHash, profile)
		salt, hash, ok := strings.Cut(raw, "$")
		var e1, e2 error
		user.salt, e1 = base64.RawStdEncoding.Strict().DecodeString(salt)
		user.hash, e2 = base64.RawStdEncoding.Strict().DecodeString(hash)
		if !valid || !ok || e1 != nil || e2 != nil || len(user.salt) != 16 || len(user.hash) != 32 {
			return false, errors.New("expected a valid Argon2id password hash")
		}
		user.PasswordHash = ""
	}
	a.active.Store(u)
	return true, nil
}
func (a *Accounts) Watch(ctx context.Context, log *slog.Logger) {
	log = log.With("component", "users")
	loaded := func() { log.Info("users loaded", "event", "users_loaded", "users_version", a.active.Load().Version) }
	loaded()
	refresh.Run(ctx, []string{a.file}, 30*time.Second, log, func() (bool, error) {
		changed, err := a.Reload()
		if changed {
			loaded()
		}
		return false, err
	})
}

// CheckPassword always performs one derivation, even for an unknown login.
func (a *Accounts) CheckPassword(name, password string) (string, bool) {
	u := a.active.Load().Users[name]
	salt, hash := make([]byte, 16), make([]byte, 32)
	if u != nil {
		salt, hash = u.salt, u.hash
	}
	same := subtle.ConstantTimeCompare(hash, derive(password, salt))
	if u == nil || !u.Enabled || same != 1 {
		return "", false
	}
	return u.ID, true
}

func (a *Accounts) Lookup(id string) (string, []string, bool) {
	s := a.active.Load()
	name := s.names[id]
	user := s.Users[name]
	if user == nil || !user.Enabled {
		return "", nil, false
	}
	return name, slices.Clone(user.Roles), true
}
