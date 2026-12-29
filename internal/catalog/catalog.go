// Package catalog runs Gateway runtime metadata discovery over mTLS.
// Catalog entries never grant access.
package catalog

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/routes"
	sdkcatalog "example.com/mcp-gateway/sdk/catalog"
	"example.com/mcp-gateway/sdk/mtls"
)

const (
	MetaKey  = sdkcatalog.MetaKey
	RetryKey = sdkcatalog.RetryKey
)

type (
	Operation      = sdkcatalog.Operation
	Operations     = sdkcatalog.Operations
	ServiceCatalog = sdkcatalog.ServiceCatalog
)

func Read(ctx context.Context, c *http.Client, s routes.Service) (Operations, error) {
	return sdkcatalog.Read(ctx, c, sdkcatalog.Endpoint{Address: s.Address, OpenAPI: s.OpenAPI, MCP: s.MCP})
}

// Catalog is local to a Gateway replica. No grants, routes or Secrets are written.
type Catalog struct {
	mu       sync.RWMutex
	services map[string]ServiceCatalog
	sources  map[string]routes.Service
}

func (c *Catalog) ForService(name string) Operations {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return maps.Clone(c.services[name].Operations)
}

// Service returns the discovered operations, resources and instructions for
// name when the cached catalog still matches source.
func (c *Catalog) Service(name string, source routes.Service) (ServiceCatalog, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if known, ok := c.sources[name]; !ok || known != source {
		return ServiceCatalog{}, false
	}
	sc, ok := c.services[name]
	if !ok {
		return ServiceCatalog{}, false
	}
	return ServiceCatalog{
		Operations:   maps.Clone(sc.Operations),
		Resources:    slices.Clone(sc.Resources),
		Instructions: sc.Instructions,
	}, true
}

// Lookup never applies an old catalog to a newly configured service address.
func (c *Catalog) Lookup(name string, source routes.Service, operation string) (Operation, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if known, ok := c.sources[name]; !ok || known != source {
		return Operation{}, false
	}
	op, ok := c.services[name].Operations[operation]
	return op, ok
}

type ClientFor func(name string, svc routes.Service) *http.Client

// Keep addresses, request data and upstream error messages out of the event log.
func discoveryFailure(err error) (reason string, transient bool) {
	var status sdkcatalog.OpenAPIStatus
	var dns *net.DNSError
	var op *net.OpError
	switch {
	case errors.As(err, &status):
		return fmt.Sprintf("http_%d", status), status == 502 || status == 503 || status == 504
	case errors.As(err, &dns):
		return "dns", true
	case errors.As(err, &op):
		return "network", true
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout", true
	default:
		return "catalog_read", false
	}
}

func (c *Catalog) Refresh(ctx context.Context, services map[string]routes.Service, clientFor ClientFor, log *slog.Logger) {
	c.discover(ctx, services, clientFor, log, false)
}

func (c *Catalog) discover(ctx context.Context, services map[string]routes.Service, clientFor ClientFor, log *slog.Logger, startup bool) {
	next := map[string]ServiceCatalog{}
	fetch := func(ctx context.Context, name string, s routes.Service) (transient bool) {
		client := clientFor(name, s)
		defer client.CloseIdleConnections()
		readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		sc, err := sdkcatalog.ReadServiceWithWarn(readCtx, client, sdkcatalog.Endpoint{Address: s.Address, OpenAPI: s.OpenAPI, MCP: s.MCP}, func(operation string) {
			log.Warn("retry disabled", "event", "invalid_retry", "component", "catalog", "target", name, "operation", operation)
		})
		if err != nil {
			reason, again := discoveryFailure(err)
			log.Warn("catalog unavailable", "event", "catalog_unavailable", "component", "catalog", "target", name, "reason", reason)
			return again
		}
		next[name] = sc
		return false
	}

	var pending []string
	for name, s := range services {
		if ctx.Err() != nil {
			return
		}
		if fetch(ctx, name, s) && startup {
			pending = append(pending, name)
		}
	}
	// A new pod can start before its DNS or service networking is ready.
	// Give just those targets one more metadata pass with a shared time limit.
	if len(pending) > 0 {
		grace, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		select {
		case <-grace.Done():
		case <-time.After(time.Second):
			for _, name := range pending {
				if grace.Err() != nil {
					break
				}
				fetch(grace, name, services[name])
			}
		}
	}
	var available []string
	c.mu.Lock()
	for name := range next {
		if _, exists := c.services[name]; !exists || c.sources[name] != services[name] {
			available = append(available, name)
		}
	}
	c.services = next
	c.sources = maps.Clone(services)
	c.mu.Unlock()
	for _, name := range available {
		log.Info("catalog available", "event", "catalog_loaded", "component", "catalog", "target", name)
	}
}

// Start finishes the initial discovery pass before the Gateway announces
// readiness. A missing target does not keep healthy services offline.
func (c *Catalog) Start(ctx context.Context, g *routes.Gateway, clientFor ClientFor, interval time.Duration, log *slog.Logger) {
	c.discover(ctx, g.Services(), clientFor, log, true)
	go c.watch(ctx, g, clientFor, interval, log)
}

func (c *Catalog) watch(ctx context.Context, g *routes.Gateway, clientFor ClientFor, interval time.Duration, log *slog.Logger) {
	if interval <= 0 {
		interval = time.Minute
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.Refresh(ctx, g.Services(), clientFor, log)
		}
	}
}

func (c *Catalog) Run(ctx context.Context, g *routes.Gateway, id *mtls.Manager, interval time.Duration) {
	clientFor := func(_ string, s routes.Service) *http.Client {
		return &http.Client{Transport: id.Transport(s.Address), Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	c.discover(ctx, g.Services(), clientFor, slog.Default(), true)
	c.watch(ctx, g, clientFor, interval, slog.Default())
}

// RetryFor is consulted only after the Gateway has authorized the REST route.
// Missing or inconsistent metadata cannot enable retries.
func (c *Catalog) RetryFor(service string, route routes.Route) retry.Policy {
	c.mu.RLock()
	defer c.mu.RUnlock()
	op, ok := c.services[service].Operations[route.Method+" "+route.Path]
	if !ok || op.Permission != route.Permission || route.Tool != "" && op.ID != route.Tool || !op.Retry.Valid(route.Method) {
		return retry.Policy{}
	}
	return op.Retry
}
