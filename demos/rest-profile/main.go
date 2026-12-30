// Command rest-profile is a pure-REST API server guide using the single-file
// pkg/gwauth middleware (gwauth.go, zero Gateway internal imports) to enforce
// mTLS + internal JWT permissions, create OTel child spans, follow
// docs/API-Responses.html, and log/return the verified login username.
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"example.com/mcp-gateway/pkg/gwauth"
	"go.yaml.in/yaml/v3"
)

const serviceName = "rest-profile"

type settings struct {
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

type profilePayload struct {
	TenantID string `json:"tenantId"`
	UserID   string `json:"userId"`
	Username string `json:"username"`
	Message  string `json:"message"`
}

// buildServer binds REST routes, Guard.Require middleware, and OpenAPI metadata
// from a single registration call.
func buildServer(guard *gwauth.Guard) (http.Handler, *gwauth.RESTRegistry) {
	reg := guard.NewRESTRegistry("1.0.0")
	reg.Handle(gwauth.RESTRoute{
		Expose:     true,
		Method:     http.MethodGet,
		Path:       "/profile",
		ID:         "get_profile",
		Permission: "profile.read",
		Retry:      gwauth.IdempotentGETRetry(3),
	}, func(w http.ResponseWriter, r *http.Request) {
		user, _ := gwauth.UserFromContext(r.Context())
		traceID := gwauth.TraceIDFromContext(r.Context())
		guard.Logger().Info("profile read",
			"log_type", "event", "event", "profile_read",
			"trace_id", traceID)
		gwauth.WriteOK(w, traceID, profilePayload{
			TenantID: user.Tenant,
			UserID:   user.ID,
			Username: user.Username,
			Message:  "Authenticated as " + user.Username,
		})
	})
	return reg.Handler(), reg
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
	if err := guard.ServeWithMetrics(ctx, ln, healthLn, cfg.MetricsListen, handler, drainDelay, 10*time.Second); err != nil {
		logger.Error("server error", "log_type", "event", "event", "startup_failed", "reason", "listener")
		os.Exit(1)
	}
}
