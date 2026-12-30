// Command mcp-projects is a second pure-MCP HTTP server guide built on the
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

const serviceName = "mcp-projects"

type settings struct {
	Listen       string `yaml:"listen"`
	HealthListen string `yaml:"healthListen,omitempty"`
	Permissions  string `yaml:"permissions"`
	Issuer      string `yaml:"issuer"`
	Audience    string `yaml:"audience"`
	TLS         struct {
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

type project struct {
	ProjectID     string `json:"projectID"`
	Name          string `json:"name"`
	Status        string `json:"status"`
	OwnerUsername string `json:"ownerUsername,omitempty"`
}

type principal struct{ tenant, id string }

var sampleProjects = map[principal]project{
	{"local", "u-17"}:                                      {ProjectID: "PRJ-01", Name: "Gateway Platform", Status: "active"},
	{"local", "u-23"}:                                      {ProjectID: "PRJ-02", Name: "Customer Helpdesk", Status: "active"},
	{"11111111-1111-4111-8111-111111111111", "entra-alex"}: {ProjectID: "PRJ-01", Name: "Gateway Platform", Status: "active"},
	{"11111111-1111-4111-8111-111111111111", "entra-sam"}:  {ProjectID: "PRJ-02", Name: "Customer Helpdesk", Status: "active"},
}

var knownProjectIDs = map[string]bool{"PRJ-01": true, "PRJ-02": true}

func projectForUser(user gwauth.User) (project, bool) {
	if rec, ok := sampleProjects[principal{user.Tenant, user.ID}]; ok {
		rec.OwnerUsername = user.Username
		return rec, true
	}
	if user.Tenant == "local" || user.Tenant == "11111111-1111-4111-8111-111111111111" {
		return project{}, false
	}
	sum := sha256.Sum256([]byte("project:" + user.Tenant + ":" + user.ID))
	return project{
		ProjectID:     "PRJ-" + strings.ToUpper(hex.EncodeToString(sum[:3])),
		Name:          "Gateway Platform",
		Status:        "active",
		OwnerUsername: user.Username,
	}, true
}

func buildServer(guard *gwauth.Guard) (http.Handler, *gwauth.MCPRegistry) {
	closed := false
	readOnly := func(title string) *mcp.ToolAnnotations {
		return &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, IdempotentHint: true, DestructiveHint: &closed, OpenWorldHint: &closed}
	}

	srv := mcp.NewServer(&mcp.Implementation{Name: serviceName, Version: "1"}, &mcp.ServerOptions{
		PageSize: 1,
		Logger:   slog.New(slog.DiscardHandler),
	})
	reg := guard.NewMCPRegistry()

	reg.AddTool(srv, &mcp.Tool{
		Name:        "list_projects",
		Title:       "List Projects",
		Description: "List projects owned by the authenticated user.",
		Annotations: readOnly("List Projects"),
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
	}, "project.read", "", func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		user, _ := gwauth.UserFromContext(ctx)
		out := []project{}
		if rec, ok := projectForUser(user); ok {
			out = append(out, rec)
		}
		raw, err := json.Marshal(out)
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, nil
	})

	reg.AddTool(srv, &mcp.Tool{
		Name:        "get_project",
		Title:       "Get Project",
		Description: "Read one project owned by the authenticated user by projectID.",
		Annotations: readOnly("Get Project"),
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"projectID": map[string]any{"type": "string", "minLength": 1, "description": "Project identifier."},
			},
			"required":             []string{"projectID"},
			"additionalProperties": false,
		},
	}, "project.read", "projectID", func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		user, _ := gwauth.UserFromContext(ctx)
		projectID := gwauth.ResourceIDFromContext(ctx)
		if rec, ok := projectForUser(user); ok && rec.ProjectID == projectID {
			raw, err := json.Marshal(rec)
			if err != nil {
				return nil, err
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, nil
		}
		if knownProjectIDs[projectID] {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "Access denied."}}}, nil
		}
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "Project not found."}}}, nil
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
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return settings{}, errors.New("expected --config=FILE")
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
	if cfg.DrainDelay != nil && *cfg.DrainDelay < 0 {
		return settings{}, errors.New("negative drainDelay")
	}
	for _, req := range []string{cfg.Permissions, cfg.Issuer, cfg.Audience, cfg.TLS.Cert, cfg.TLS.Key, cfg.TLS.CA, cfg.Verify.PublicKey} {
		if strings.TrimSpace(req) == "" {
			return settings{}, errors.New("missing required service settings")
		}
	}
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
	handler, _ := buildServer(guard)
	drainDelay := 5 * time.Second
	if cfg.DrainDelay != nil && *cfg.DrainDelay >= 0 {
		drainDelay = *cfg.DrainDelay
	}
	if err := gwauth.ServeWithDrainHealth(ctx, ln, healthLn, guard.TLSConfig(), handler, drainDelay, 10*time.Second, logger); err != nil {
		logger.Error("server error", "log_type", "event", "event", "startup_failed", "reason", "listener")
		os.Exit(1)
	}
}
