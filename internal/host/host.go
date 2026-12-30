// Package host manages the two listeners and shared dependencies of a process.
package host

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/mtls"
	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/telemetry"
)

type Host struct {
	Settings config.Server
	TLS      *mtls.Manager
	Rules    *policy.Store
	Monitor  *telemetry.Monitor
	// EntryTLS allows clients without certificates on the main listener.
	// By default, both listeners require mutual TLS.
	EntryTLS bool
	// WriteTimeout overrides the default 45-second HTTP server write timeout.
	WriteTimeout time.Duration
	// DrainDelay keeps serving after context cancellation while OnDrain marks
	// readiness unhealthy, so upstream load balancers stop routing traffic first.
	DrainDelay time.Duration
	// ShutdownTimeout caps graceful server shutdown after draining (default 5s).
	ShutdownTimeout time.Duration
	// OnDrain is invoked immediately on context cancellation before DrainDelay.
	OnDrain func()
}

func New(ctx context.Context, name string, c config.Server, tenant string, out io.Writer) (*Host, error) {
	id, err := c.Identity()
	if err != nil {
		return nil, Fail("tls", err)
	}
	p, err := policy.NewForTenant(c.Permissions, name, tenant)
	if err != nil {
		return nil, Fail("permissions", err)
	}
	mon, err := telemetry.New(ctx, name, out)
	if err != nil {
		return nil, Fail("telemetry", err)
	}
	return &Host{Settings: c, TLS: id, Rules: p, Monitor: mon}, nil
}

func (h *Host) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if h.Monitor.Shutdown(ctx) != nil {
		h.Monitor.Events().Warn("trace flush failed", "event", "trace_flush_failed")
	}
}

// Run binds both ports before accepting any request.
func (h *Host) Run(ctx context.Context, app http.Handler) error {
	main, err := net.Listen("tcp", h.Settings.Listen)
	if err != nil {
		return err
	}
	defer main.Close()
	metrics, err := net.Listen("tcp", h.Settings.Metrics)
	if err != nil {
		return err
	}
	defer metrics.Close()
	return h.Serve(ctx, app, main, metrics)
}

func (h *Host) Serve(ctx context.Context, app http.Handler, main, metrics net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	events := h.Monitor.Events()
	go h.Rules.Watch(ctx, events)
	go h.TLS.Watch(ctx, 30*time.Second, events)
	appTLS := h.TLS.ServerTLS(h.Rules.Admit)
	if h.EntryTLS {
		appTLS = h.TLS.EntryTLS()
	}
	writeTimeout := h.WriteTimeout
	if writeTimeout < 45*time.Second {
		writeTimeout = 45 * time.Second
	}
	done := make(chan error, 2)
	serve := func(l net.Listener, c *tls.Config, handler http.Handler) *http.Server {
		srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: writeTimeout, IdleTimeout: 90 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
		go func() { done <- srv.Serve(tls.NewListener(l, c)) }()
		return srv
	}
	business := serve(main, appTLS, app)
	monitoring := serve(metrics, h.TLS.ServerTLS(h.Rules.Admit), h.Monitor.Metrics(h.Rules))
	events.Info("listeners ready", "event", "started")
	var err error
	ctxShutdown := false
	select {
	case <-ctx.Done():
		ctxShutdown = true
		if h.OnDrain != nil {
			h.OnDrain()
		}
		if h.DrainDelay > 0 {
			events.Info("draining traffic", "event", "draining", "drain_delay_ms", h.DrainDelay.Milliseconds())
			timer := time.NewTimer(h.DrainDelay)
			select {
			case <-timer.C:
			case err = <-done:
				ctxShutdown = false
				timer.Stop()
			}
		}
	case err = <-done:
	}
	shutdownTimeout := h.ShutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = 5 * time.Second
	}
	stop, release := context.WithTimeout(context.Background(), shutdownTimeout)
	defer release()
	timedOut := false
	for _, srv := range []*http.Server{business, monitoring} {
		if shutdown := srv.Shutdown(stop); shutdown != nil {
			_ = srv.Close()
			if ctxShutdown {
				timedOut = true
			} else {
				err = errors.Join(err, shutdown)
			}
		}
	}
	if timedOut {
		events.Warn("graceful shutdown timed out", "event", "shutdown_timeout", "shutdown_timeout_ms", shutdownTimeout.Milliseconds())
	}
	events.Info("listeners stopped", "event", "stopped")
	return err
}

// Main keeps startup errors on the structured event stream. Do not emit raw
// decoder or transport errors, which may include credentials or request data.
func Main(name string, run func(context.Context, []string) error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := telemetry.EventLogger(name, os.Stdout)
	slog.SetDefault(log)
	if err := run(ctx, os.Args[1:]); err != nil {
		log.Error("could not run service", "event", "startup_failed", "component", FailureComponent(err))
		os.Exit(1)
	}
}

type failure struct {
	component string
	error
}

func Fail(component string, err error) error { return failure{component, err} }
func FailureComponent(err error) string {
	var f failure
	if errors.As(err, &f) {
		return f.component
	}
	return "listener"
}
