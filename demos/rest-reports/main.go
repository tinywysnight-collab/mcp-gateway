// Command rest-reports is a pure-REST API server guide using the single-file
// pkg/gwauth middleware (gwauth.go, zero Gateway internal imports) to serve
// multi-parameter nested routes (/workspaces/{workspaceID}/reports/{reportID}),
// enforce per-user ownership, follow docs/API-Responses.html (including 404
// REPORT_NOT_FOUND), and log/return the verified login username.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"example.com/mcp-gateway/pkg/gwauth"
	"go.yaml.in/yaml/v3"
)

const serviceName = "rest-reports"

type settings struct {
	// Only the owned record lookup is slowed, never discovery or authorization.
	ptDelay       time.Duration
	ptFailEvery   uint64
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

type report struct {
	WorkspaceID string `json:"workspaceId"`
	ReportID    string `json:"reportId"`
	Title       string `json:"title"`
	Username    string `json:"username"`
}

type principal struct{ tenant, id string }

var sampleReports = map[principal]report{
	{"local", "u-17"}: {WorkspaceID: "ws-eng", ReportID: "RPT-101", Title: "Weekly Latency Report"},
	{"local", "u-23"}: {WorkspaceID: "ws-ops", ReportID: "RPT-202", Title: "Support SLA Report"},
	{"11111111-1111-4111-8111-111111111111", "entra-alex"}: {WorkspaceID: "ws-eng", ReportID: "RPT-101", Title: "Weekly Latency Report"},
	{"11111111-1111-4111-8111-111111111111", "entra-sam"}:  {WorkspaceID: "ws-ops", ReportID: "RPT-202", Title: "Support SLA Report"},
}

var knownReports = map[string]string{"RPT-101": "ws-eng", "RPT-202": "ws-ops"}

func reportForUser(user gwauth.User) (report, bool) {
	if rec, ok := sampleReports[principal{user.Tenant, user.ID}]; ok {
		rec.Username = user.Username
		return rec, true
	}
	if user.Tenant == "local" || user.Tenant == "11111111-1111-4111-8111-111111111111" {
		return report{}, false
	}
	sum := sha256.Sum256([]byte("report:" + user.Tenant + ":" + user.ID))
	return report{
		WorkspaceID: "ws-eng",
		ReportID:    "RPT-" + strings.ToUpper(hex.EncodeToString(sum[:3])),
		Title:       "Weekly Latency Report",
		Username:    user.Username,
	}, true
}

func buildServer(guard *gwauth.Guard, cfg settings) (http.Handler, *gwauth.RESTRegistry) {
	var reads atomic.Uint64
	reg := guard.NewRESTRegistry("1.0.0")

	reg.Handle(gwauth.RESTRoute{
		Expose:     true,
		Method:     http.MethodGet,
		Path:       "/reports",
		ID:         "list_reports",
		AuthModes:  []string{gwauth.ModeUser, gwauth.ModeWorkload},
		Permission: "report.read",
		Retry:      gwauth.IdempotentGETRetry(3),
	}, func(w http.ResponseWriter, r *http.Request) {
		id, _ := gwauth.IdentityFromContext(r.Context())
		traceID := gwauth.TraceIDFromContext(r.Context())
		if id.Mode == gwauth.ModeWorkload {
			// A job may count reports only for the fixed engineering workspace.
			// Request parameters cannot widen its scope or select another user.
			const workspace = "ws-eng"
			count := 0
			for _, ws := range knownReports {
				if ws == workspace {
					count++
				}
			}
			gwauth.WriteOK(w, traceID, map[string]any{"workspaceId": workspace, "reportCount": count})
			return
		}
		user := id.User
		guard.Logger().Info("reports listed",
			"log_type", "event", "event", "report_list",
			"trace_id", traceID)
		out := []report{}
		if rec, ok := reportForUser(user); ok {
			out = append(out, rec)
		}
		gwauth.WriteOK(w, traceID, out)
	})

	reg.Handle(gwauth.RESTRoute{
		Expose:        true,
		Method:        http.MethodGet,
		Path:          "/workspaces/{workspaceID}/reports/{reportID}",
		ID:            "get_report",
		Permission:    "report.read",
		ResourceParam: "reportID",
		Retry:         gwauth.IdempotentGETRetry(3),
	}, func(w http.ResponseWriter, r *http.Request) {
		user, _ := gwauth.UserFromContext(r.Context())
		traceID := gwauth.TraceIDFromContext(r.Context())
		ws := r.PathValue("workspaceID")
		reportID := gwauth.ResourceIDFromContext(r.Context())
		if rec, ok := reportForUser(user); ok && rec.WorkspaceID == ws && rec.ReportID == reportID {
			if cfg.ptDelay > 0 {
				select {
				case <-r.Context().Done():
					return
				case <-time.After(cfg.ptDelay):
				}
			}
			if cfg.ptFailEvery > 0 && reads.Add(1)%cfg.ptFailEvery == 0 {
				gwauth.WriteProblem(w, traceID, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Report temporarily unavailable.")
				return
			}
			guard.Logger().Info("report read",
				"log_type", "event", "event", "report_read",
				"trace_id", traceID)
			gwauth.WriteOK(w, traceID, rec)
			return
		}
		if knownWS, exists := knownReports[reportID]; exists && knownWS == ws {
			gwauth.WriteProblem(w, traceID, http.StatusForbidden, "ACCESS_DENIED", "You do not have access to this report.")
			return
		}
		gwauth.WriteProblem(w, traceID, http.StatusNotFound, "REPORT_NOT_FOUND", "The requested report was not found.")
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
	delay := fs.Duration("pt-delay", 0, "test-only delay for authorized record reads")
	failEvery := fs.Uint64("pt-fail-every", 0, "return 503 on every Nth authorized record read, 0 disables")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return settings{}, errors.New("expected --config=FILE [--pt-delay=DURATION] [--pt-fail-every=N]")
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
	cfg.ptFailEvery = *failEvery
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
