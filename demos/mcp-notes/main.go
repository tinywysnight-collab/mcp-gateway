// Command mcp-notes is a pure-MCP HTTP server guide built directly on the
// official go-sdk/mcp server plus the thin two-file pkg/gwauth decorator
// (gwauth.go + mcp.go, zero Gateway internal imports).
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"example.com/mcp-gateway/pkg/gwauth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"
)

const serviceName = "mcp-notes"

type settings struct {
	// Only the owned record lookup is slowed, never discovery or authorization.
	ptDelay       time.Duration
	Listen        string `yaml:"listen"`
	HealthListen  string `yaml:"healthListen,omitempty"`
	MetricsListen string `yaml:"metricsListen,omitempty"`
	Permissions   string `yaml:"permissions"`
	Issuer        string `yaml:"issuer"`
	Audience      string `yaml:"audience"`
	TLS           struct {
		Cert       string `yaml:"cert"`
		Key        string `yaml:"key"`
		CA         string `yaml:"ca"`
		DNS        string `yaml:"dns,omitempty"`
		CompanyDNS string `yaml:"companyDNS,omitempty"`
	} `yaml:"tls"`
	Verify struct {
		PublicKey string `yaml:"publicKey"`
		Kid       string `yaml:"kid"`
	} `yaml:"verify"`
	DrainDelay *time.Duration `yaml:"drainDelay,omitempty"`
}

type note struct {
	NoteID        string `json:"noteID"`
	Title         string `json:"title"`
	Summary       string `json:"summary"`
	OwnerUsername string `json:"ownerUsername,omitempty"`
}

type principal struct{ tenant, id string }

var sampleNotes = map[principal]note{
	{"local", "u-17"}: {NoteID: "N-101", Title: "Q4 Architecture Review", Summary: "Gateway decoupling checklist."},
	{"local", "u-23"}: {NoteID: "N-202", Title: "Support Runbook", Summary: "Escalation workflow notes."},
	{"11111111-1111-4111-8111-111111111111", "entra-alex"}: {NoteID: "N-101", Title: "Q4 Architecture Review", Summary: "Gateway decoupling checklist."},
	{"11111111-1111-4111-8111-111111111111", "entra-sam"}:  {NoteID: "N-202", Title: "Support Runbook", Summary: "Escalation workflow notes."},
}

var knownNoteIDs = map[string]bool{"N-101": true, "N-202": true}

func noteForUser(user gwauth.User) (note, bool) {
	if rec, ok := sampleNotes[principal{user.Tenant, user.ID}]; ok {
		rec.OwnerUsername = user.Username
		return rec, true
	}
	if user.Tenant == "local" || user.Tenant == "11111111-1111-4111-8111-111111111111" {
		return note{}, false
	}
	sum := sha256.Sum256([]byte("note:" + user.Tenant + ":" + user.ID))
	return note{
		NoteID:        "N-" + strings.ToUpper(hex.EncodeToString(sum[:3])),
		Title:         "Personal Architecture Note",
		Summary:       "Workspace note scoped to your verified Entra identity.",
		OwnerUsername: user.Username,
	}, true
}

// buildServer wires the official *mcp.Server with gwauth's single-source-of-truth
// tool decorators so every handler's runtime permission matches its published _meta.
func buildServer(guard *gwauth.Guard, cfg settings) (http.Handler, *gwauth.MCPRegistry) {
	closed := false
	readOnly := func(title string) *mcp.ToolAnnotations {
		return &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, IdempotentHint: true, DestructiveHint: &closed, OpenWorldHint: &closed}
	}

	srv := mcp.NewServer(&mcp.Implementation{Name: serviceName, Version: "1"}, &mcp.ServerOptions{
		PageSize: 1,
		Logger:   slog.New(slog.DiscardHandler),
	})
	reg := guard.NewMCPRegistry()

	reg.AddToolWithOptions(srv, &mcp.Tool{
		Name:        "list_notes",
		Title:       "List Notes",
		Description: "List notes owned by the authenticated user.",
		Annotations: readOnly("List Notes"),
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
	}, "note.read", "", gwauth.ToolOptions{Groups: []string{"notes", "workspace"}}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		user, _ := gwauth.UserFromContext(ctx)
		out := []note{}
		if rec, ok := noteForUser(user); ok {
			out = append(out, rec)
		}
		raw, err := json.Marshal(out)
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, nil
	})

	reg.AddToolWithOptions(srv, &mcp.Tool{
		Name:        "get_note",
		Title:       "Get Note",
		Description: "Read one note owned by the authenticated user by noteID.",
		Annotations: readOnly("Get Note"),
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"noteID": map[string]any{"type": "string", "minLength": 1, "description": "Note identifier."},
			},
			"required":             []string{"noteID"},
			"additionalProperties": false,
		},
	}, "note.read", "noteID", gwauth.ToolOptions{Groups: []string{"notes", "workspace"}}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		user, _ := gwauth.UserFromContext(ctx)
		noteID := gwauth.ResourceIDFromContext(ctx)
		if rec, ok := noteForUser(user); ok && rec.NoteID == noteID {
			if cfg.ptDelay > 0 {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(cfg.ptDelay):
				}
			}
			raw, err := json.Marshal(rec)
			if err != nil {
				return nil, err
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, nil
		}
		if knownNoteIDs[noteID] {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "Access denied."}}}, nil
		}
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "Note not found."}}}, nil
	})

	return reg.HTTPHandler(srv, "/mcp"), reg
}

func expectedServerDNS(cfg settings) []string {
	var out []string
	for _, d := range []string{cfg.TLS.DNS, cfg.TLS.CompanyDNS} {
		if v := strings.TrimSpace(d); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func loadSettings(args []string) (settings, error) {
	fs := flag.NewFlagSet(serviceName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgFile := fs.String("config", serviceName+".yaml", "settings file")
	delay := fs.Duration("pt-delay", 0, "test-only delay for authorized record reads")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return settings{}, errors.New("expected --config=FILE [--pt-delay=DURATION]")
	}
	if *delay < 0 {
		return settings{}, fmt.Errorf("negative pt-delay")
	}
	f, err := os.Open(*cfgFile)
	if err != nil {
		return settings{}, err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	var cfg settings
	if err := dec.Decode(&cfg); err != nil {
		return settings{}, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return settings{}, errors.New("multiple YAML documents are not allowed")
	}
	if _, port, err := net.SplitHostPort(cfg.Listen); err != nil || port == "" {
		return settings{}, errors.New("listen requires host:port")
	}
	if cfg.HealthListen != "" {
		if _, hport, err := net.SplitHostPort(cfg.HealthListen); err != nil || hport == "" || cfg.HealthListen == cfg.Listen {
			return settings{}, errors.New("healthListen requires a separate host:port")
		}
	}
	if err := gwauth.ValidateMetricsListen(cfg.MetricsListen, cfg.Listen, cfg.HealthListen); err != nil {
		return settings{}, err
	}
	if cfg.DrainDelay != nil && *cfg.DrainDelay < 0 {
		return settings{}, errors.New("negative drainDelay")
	}
	for _, req := range []string{cfg.Permissions, cfg.Issuer, cfg.Audience, cfg.TLS.Cert, cfg.TLS.Key, cfg.TLS.CA, cfg.Verify.PublicKey} {
		if strings.TrimSpace(req) == "" {
			return settings{}, errors.New("missing required service settings")
		}
	}
	cfg.ptDelay = *delay
	dir := filepath.Dir(*cfgFile)
	resolve := func(p *string) {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	resolve(&cfg.Permissions)
	resolve(&cfg.TLS.Cert)
	resolve(&cfg.TLS.Key)
	resolve(&cfg.TLS.CA)
	resolve(&cfg.Verify.PublicKey)
	return cfg, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := gwauth.NewJSONLogger(serviceName, os.Stdout)

	cfg, err := loadSettings(os.Args[1:])
	if err != nil {
		logger.Error("startup failed", "log_type", "event", "event", "startup_failed", "reason", "config")
		os.Exit(1)
	}
	guard, err := gwauth.New(ctx, gwauth.Options{
		ServiceName:      serviceName,
		PermissionsFile:  cfg.Permissions,
		JWTPublicKeyFile: cfg.Verify.PublicKey,
		JWTKeyID:         cfg.Verify.Kid,
		MTLS:             &gwauth.MTLSFiles{CertFile: cfg.TLS.Cert, KeyFile: cfg.TLS.Key, CAFile: cfg.TLS.CA, ExpectedDNS: expectedServerDNS(cfg)},
		Issuer:           cfg.Issuer,
		Audience:         cfg.Audience,
		Logger:           logger,
	})
	if err != nil {
		logger.Error("startup failed", "log_type", "event", "event", "startup_failed", "reason", "guard")
		os.Exit(1)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = guard.Close(shutCtx)
	}()
	go guard.Watch(ctx)

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		logger.Error("startup failed", "log_type", "event", "event", "startup_failed", "reason", "listener")
		os.Exit(1)
	}
	var healthLn net.Listener
	if cfg.HealthListen != "" {
		healthLn, err = net.Listen("tcp", cfg.HealthListen)
		if err != nil {
			_ = ln.Close()
			logger.Error("startup failed", "log_type", "event", "event", "startup_failed", "reason", "health_listener")
			os.Exit(1)
		}
	}
	handler, _ := buildServer(guard, cfg)
	drainDelay := 5 * time.Second
	if cfg.DrainDelay != nil && *cfg.DrainDelay >= 0 {
		drainDelay = *cfg.DrainDelay
	}
	if err := guard.ServeWithMetrics(ctx, ln, healthLn, cfg.MetricsListen, handler, drainDelay, 10*time.Second); err != nil {
		logger.Error("server error", "log_type", "event", "event", "startup_failed", "reason", "listener")
		os.Exit(1)
	}
}
