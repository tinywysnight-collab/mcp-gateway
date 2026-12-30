// Package catalog runs Gateway runtime metadata discovery over mTLS.
// Catalog entries never grant access.
package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/internal/telemetry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	discoveryConcurrency   = 4
	defaultCatalogMaxStale = 10 * time.Minute
)

// Metrics receives catalog quarantine and upstream MCP session state updates.
type Metrics interface {
	SetCatalogQuarantined(target string, count int)
	SetMCPUpstreamStateful(target string, stateful bool)
}

// Catalog is local to a Gateway replica. No grants, routes or Secrets are written.
type Catalog struct {
	publisher    *routes.Gateway
	mu           sync.RWMutex
	gen          uint64
	maxStale     time.Duration
	now          func() time.Time
	metrics      Metrics
	services     map[string]ServiceCatalog
	sources      map[string]routes.Service
	updated      map[string]time.Time
	staleUntil   map[string]time.Time
	nextExpiry   time.Time
	fingerprints map[string][32]byte
	quarantined  map[string]map[string]string
	stateful     map[string]bool
}

func (c *Catalog) SetMaxStale(d time.Duration) {
	c.mu.Lock()
	c.maxStale = d
	c.mu.Unlock()
}

func (c *Catalog) SetMetrics(m Metrics) {
	c.mu.Lock()
	c.metrics = m
	c.mu.Unlock()
}

func (c *Catalog) staleTTL() time.Duration {
	if c.maxStale > 0 {
		return c.maxStale
	}
	return defaultCatalogMaxStale
}

func (c *Catalog) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func computeNextExpiry(staleUntil map[string]time.Time) time.Time {
	var earliest time.Time
	for _, ts := range staleUntil {
		if ts.IsZero() {
			continue
		}
		if earliest.IsZero() || ts.Before(earliest) {
			earliest = ts
		}
	}
	return earliest
}

func (c *Catalog) evictExpired(now time.Time) {
	var metrics Metrics
	var evicted []string
	c.mu.Lock()
	if !c.nextExpiry.IsZero() && !now.Before(c.nextExpiry) {
		for name, deadline := range c.staleUntil {
			if !now.Before(deadline) {
				c.removeLocked(name)
				evicted = append(evicted, name)
			}
		}
		c.nextExpiry = computeNextExpiry(c.staleUntil)
		if len(evicted) > 0 {
			if c.publisher != nil {
				// Removal cannot introduce a collision in the validated subset.
				_, _ = c.publisher.PublishApproved(c.publisher.Services(), bindings(c.services))
			}
			c.gen++
			metrics = c.metrics
		}
	}
	c.mu.Unlock()
	if metrics != nil {
		for _, name := range evicted {
			metrics.SetCatalogQuarantined(name, 0)
			metrics.SetMCPUpstreamStateful(name, false)
		}
	}
}

func (c *Catalog) rlockFresh() {
	for {
		now := c.clock()
		c.mu.RLock()
		if c.nextExpiry.IsZero() || now.Before(c.nextExpiry) {
			return
		}
		c.mu.RUnlock()
		c.evictExpired(now)
	}
}

func (c *Catalog) Generation() uint64 {
	c.rlockFresh()
	defer c.mu.RUnlock()
	return c.gen
}

func (c *Catalog) ForService(name string) Operations {
	c.rlockFresh()
	defer c.mu.RUnlock()
	return maps.Clone(c.services[name].Operations)
}

// Service returns the discovered operations, resources and instructions for
// name when the cached catalog still matches source.
func (c *Catalog) Service(name string, source routes.Service) (ServiceCatalog, bool) {
	c.rlockFresh()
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

// ServiceMeta returns the discovered instructions and resources for name
// without cloning its operations map.
func (c *Catalog) ServiceMeta(name string, source routes.Service) (string, []*mcp.Resource, bool) {
	c.rlockFresh()
	defer c.mu.RUnlock()
	if known, ok := c.sources[name]; !ok || known != source {
		return "", nil, false
	}
	sc, ok := c.services[name]
	if !ok {
		return "", nil, false
	}
	return sc.Instructions, slices.Clone(sc.Resources), true
}

// Lookup never applies an old catalog to a newly configured service address.
func (c *Catalog) Lookup(name string, source routes.Service, operation string) (Operation, bool) {
	c.rlockFresh()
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
	var status OpenAPIStatus
	var dns *net.DNSError
	var op *net.OpError
	var request *url.Error
	switch {
	case errors.As(err, &status):
		return fmt.Sprintf("http_%d", status), status == 502 || status == 503 || status == 504
	case errors.As(err, &dns):
		return "dns", true
	case errors.As(err, &op), errors.Is(err, io.ErrUnexpectedEOF):
		return "network", true
	case errors.As(err, &request) && errors.Is(request.Err, io.EOF):
		// The peer closed before sending HTTP response headers.
		return "network", true
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout", true
	default:
		return "catalog_read", false
	}
}

func serviceFingerprint(source routes.Service, sc ServiceCatalog) [32]byte {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\x00%t\x00%s\x00", source.Address, source.OpenAPI, source.MCP, source.Anonymous, sc.Instructions)
	for _, opKey := range slices.Sorted(maps.Keys(sc.Operations)) {
		_, _ = io.WriteString(h, opKey)
		_, _ = h.Write([]byte{0})
		b, _ := json.Marshal(sc.Operations[opKey])
		_, _ = h.Write(b)
		_, _ = h.Write([]byte{0})
	}
	for _, res := range sc.Resources {
		b, _ := json.Marshal(res)
		_, _ = h.Write(b)
		_, _ = h.Write([]byte{0})
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

type fetchOutcome struct {
	catalog              ServiceCatalog
	quarantined          []Quarantine
	stateful             bool
	invalidRetries       []string
	failReason           string
	step, transportError string
	transient            bool
	attempted            bool
	ok                   bool
}

func (c *Catalog) Refresh(ctx context.Context, services map[string]routes.Service, clientFor ClientFor, log *slog.Logger) {
	c.discoverPass(ctx, services, clientFor, false, log, false)
}

func (c *Catalog) discover(ctx context.Context, services map[string]routes.Service, clientFor ClientFor, log *slog.Logger, startup bool) {
	c.discoverPass(ctx, services, clientFor, false, log, startup)
}

func (c *Catalog) discoverPass(ctx context.Context, services map[string]routes.Service, clientFor ClientFor, closeClient bool, log *slog.Logger, startup bool) {
	if ctx.Err() != nil {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	names := slices.Sorted(maps.Keys(services))
	next := make(map[string]ServiceCatalog, len(names))
	nextUpdated := make(map[string]time.Time, len(names))
	nextQuarantined := make(map[string][]Quarantine, len(names))
	nextStateful := make(map[string]bool, len(names))
	failed := make(map[string]fetchOutcome, len(names))

	fetchOne := func(batchCtx context.Context, name string, s routes.Service) fetchOutcome {
		if c.publisher != nil && s.ApprovedDigest == "" {
			return fetchOutcome{attempted: true, step: "approval", failReason: "approval_missing"}
		}
		client := clientFor(name, s)
		if closeClient {
			defer client.CloseIdleConnections()
		}
		readCtx, cancel := context.WithTimeout(batchCtx, 10*time.Second)
		defer cancel()
		var invalid []string
		sc, quarantined, stateful, err := ReadServiceRuntime(readCtx, client, Endpoint{Address: s.Address, OpenAPI: s.OpenAPI, MCP: s.MCP}, s.Anonymous, func(operation string) {
			invalid = append(invalid, operation)
		})
		if err != nil {
			reason, again := discoveryFailure(err)
			failure := fetchOutcome{invalidRetries: invalid, failReason: reason, transient: again, stateful: stateful, attempted: true, step: "openapi"}
			var mcpErr mcpDiscoveryError
			if errors.As(err, &mcpErr) {
				failure.step = mcpErr.step
			}
			if detail := telemetry.TransportError(err); detail != "other" && (reason != "catalog_read" || detail == "tls") {
				failure.transportError = detail
			}
			return failure
		}
		if c.publisher != nil {
			if len(quarantined) != 0 || len(invalid) != 0 {
				return fetchOutcome{attempted: true, step: "approval", failReason: "incomplete_metadata", invalidRetries: invalid, quarantined: quarantined}
			}
			review, err := ReviewService(name, sc)
			if err != nil || review.ApprovedDigest != s.ApprovedDigest {
				return fetchOutcome{attempted: true, step: "approval", failReason: "approval_mismatch"}
			}
		}
		return fetchOutcome{catalog: sc, quarantined: quarantined, stateful: stateful, invalidRetries: invalid, attempted: true, ok: true}
	}

	runBatch := func(batchCtx context.Context, targets []string, collectPending bool) (pending []string) {
		outcomes := make([]fetchOutcome, len(targets))
		if len(targets) > 0 && batchCtx.Err() == nil {
			workers := min(discoveryConcurrency, len(targets))
			var cursor atomic.Int64
			var wg sync.WaitGroup
			for range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						if batchCtx.Err() != nil {
							return
						}
						i := int(cursor.Add(1) - 1)
						if i >= len(targets) || batchCtx.Err() != nil {
							return
						}
						name := targets[i]
						outcomes[i] = fetchOne(batchCtx, name, services[name])
					}
				}()
			}
			wg.Wait()
		}
		if ctx.Err() != nil {
			return nil
		}
		now := c.clock()
		for i, name := range targets {
			out := outcomes[i]
			if !out.attempted {
				continue
			}
			for _, op := range out.invalidRetries {
				log.Warn("retry disabled", "event", "invalid_retry", "component", "catalog", "target", name, "operation", op)
			}
			if !out.ok {
				failed[name] = out
				if collectPending && out.transient {
					pending = append(pending, name)
				}
				continue
			}
			delete(failed, name)
			next[name] = out.catalog
			nextUpdated[name] = now
			nextQuarantined[name] = out.quarantined
			nextStateful[name] = out.stateful
		}
		return pending
	}

	pending := runBatch(ctx, names, startup)
	if ctx.Err() != nil {
		return
	}
	// A new pod can start before its DNS or service networking is ready.
	// Give just those targets one more metadata pass with a shared time limit.
	if len(pending) > 0 {
		grace, cancel := context.WithTimeout(ctx, 3*time.Second)
		timer := time.NewTimer(time.Second)
		select {
		case <-grace.Done():
			timer.Stop()
		case <-timer.C:
			runBatch(grace, pending, false)
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
	}

	type failureLog struct {
		target               string
		reason               string
		retained             bool
		step, transportError string
	}
	type quarantineLog struct {
		target    string
		operation string
		reason    string
	}
	var (
		available       []string
		failures        []failureLog
		newQuarantines  []quarantineLog
		newlyStateful   []string
		quarantineCount = make(map[string]int, len(names))
		statefulReport  = make(map[string]bool, len(names))
	)

	c.mu.Lock()
	if c.publisher != nil && !maps.Equal(services, c.publisher.Services()) {
		// Approvals changed while discovery was in flight. The settings
		// publisher already queued a pass over the current snapshot.
		c.mu.Unlock()
		return
	}
	now := c.clock()
	ttl := c.staleTTL()
	metrics := c.metrics
	nextFingerprints := make(map[string][32]byte, len(names))
	nextQState := make(map[string]map[string]string, len(names))
	nextStatefulState := make(map[string]bool, len(names))
	nextStaleUntil := make(map[string]time.Time)

	for _, name := range names {
		if sc, ok := next[name]; ok {
			if _, exists := c.services[name]; !exists || c.sources[name] != services[name] {
				available = append(available, name)
			}
			nextFingerprints[name] = serviceFingerprint(services[name], sc)
			prevQ := c.quarantined[name]
			curQ := make(map[string]string, len(nextQuarantined[name]))
			for _, q := range nextQuarantined[name] {
				curQ[q.Operation] = q.Reason
				if prevQ[q.Operation] != q.Reason {
					newQuarantines = append(newQuarantines, quarantineLog{target: name, operation: q.Operation, reason: q.Reason})
				}
			}
			nextQState[name] = curQ
			quarantineCount[name] = len(curQ)

			isStateful := nextStateful[name]
			nextStatefulState[name] = isStateful
			statefulReport[name] = isStateful
			if isStateful && !c.stateful[name] {
				newlyStateful = append(newlyStateful, name)
			}
			continue
		}
		out, hadFailure := failed[name]
		if !hadFailure {
			continue
		}
		retained := false
		if !startup && out.transient {
			if prev, exists := c.services[name]; exists && c.sources[name] == services[name] {
				if ts, hasTS := c.updated[name]; hasTS && now.Sub(ts) < ttl {
					next[name] = prev
					nextUpdated[name] = ts
					nextFingerprints[name] = c.fingerprints[name]
					if prevQ := c.quarantined[name]; prevQ != nil {
						nextQState[name] = prevQ
						quarantineCount[name] = len(prevQ)
					}
					nextStatefulState[name] = c.stateful[name]
					statefulReport[name] = c.stateful[name]
					nextStaleUntil[name] = ts.Add(ttl)
					retained = true
				}
			}
		}
		if !retained {
			quarantineCount[name] = len(out.quarantined)
			statefulReport[name] = false
		}
		failures = append(failures, failureLog{target: name, reason: out.failReason, retained: retained, step: out.step, transportError: out.transportError})
	}

	if c.publisher != nil && !maps.Equal(nextFingerprints, c.fingerprints) {
		rejected, err := c.publisher.PublishApproved(services, bindings(next))
		if err != nil {
			// A broken publication cannot leave the previous catalog usable.
			rejected = make(map[string]bool, len(next))
			for name := range next {
				rejected[name] = true
			}
		}
		for name := range rejected {
			delete(next, name)
			delete(nextUpdated, name)
			delete(nextFingerprints, name)
			delete(nextStaleUntil, name)
			delete(nextQState, name)
			delete(nextStatefulState, name)
			quarantineCount[name] = 1
			statefulReport[name] = false
			failures = append(failures, failureLog{target: name, reason: "invalid_or_conflicting_routes", step: "approval"})
		}
		available = slices.DeleteFunc(available, func(name string) bool { return rejected[name] })
	}
	changed := len(nextFingerprints) != len(c.fingerprints)
	if !changed {
		for name, fp := range nextFingerprints {
			if prevFP, ok := c.fingerprints[name]; !ok || prevFP != fp {
				changed = true
				break
			}
		}
	}
	for name := range c.sources {
		if _, active := services[name]; !active {
			quarantineCount[name] = 0
			statefulReport[name] = false
		}
	}
	c.services = next
	c.sources = maps.Clone(services)
	c.updated = nextUpdated
	c.staleUntil = nextStaleUntil
	c.nextExpiry = computeNextExpiry(nextStaleUntil)
	c.fingerprints = nextFingerprints
	c.quarantined = nextQState
	c.stateful = nextStatefulState
	if changed || c.gen == 0 {
		c.gen++
	}
	c.mu.Unlock()

	if metrics != nil {
		for name, count := range quarantineCount {
			metrics.SetCatalogQuarantined(name, count)
		}
		for name, st := range statefulReport {
			metrics.SetMCPUpstreamStateful(name, st)
		}
	}
	for _, f := range failures {
		event := log.With("discovery_step", f.step)
		if f.transportError != "" {
			event = event.With("upstream_error", f.transportError)
		}
		event.Warn("catalog unavailable", "event", "catalog_unavailable", "component", "catalog", "target", f.target, "reason", f.reason, "retained", f.retained)
	}
	for _, q := range newQuarantines {
		log.Warn("operation quarantined", "event", "operation_quarantined", "component", "catalog", "target", q.target, "operation", q.operation, "reason", q.reason)
	}
	for _, name := range newlyStateful {
		log.Warn("stateful upstream MCP session", "event", "mcp_upstream_stateful", "component", "catalog", "target", name)
	}
	for _, name := range available {
		log.Info("catalog available", "event", "catalog_loaded", "component", "catalog", "target", name)
	}
}

// Start finishes the initial discovery pass before the Gateway announces
// readiness. A missing target does not keep healthy services offline.
func (c *Catalog) Start(ctx context.Context, g *routes.Gateway, clientFor ClientFor, interval time.Duration, log *slog.Logger) {
	c.discoverPass(ctx, g.Services(), clientFor, false, log, true)
	go c.watch(ctx, g, clientFor, false, interval, log)
}

func (c *Catalog) watch(ctx context.Context, g *routes.Gateway, clientFor ClientFor, closeClient bool, interval time.Duration, log *slog.Logger) {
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
		case <-g.DiscoveryChanges():
		}
		// Keep scheduled and reload-driven discovery serialized.
		c.discoverPass(ctx, g.Services(), clientFor, closeClient, log, false)
	}
}

// RetryFor is consulted only after the Gateway has authorized the REST route.
// Missing or inconsistent metadata cannot enable retries.
func (c *Catalog) RetryFor(service string, route routes.Route) retry.Policy {
	c.rlockFresh()
	defer c.mu.RUnlock()
	op, ok := c.services[service].Operations[route.Method+" "+route.Path]
	if !ok || op.Permission != route.Permission || route.Tool != "" && op.ID != route.Tool || !op.Retry.Valid(route.Method) {
		return retry.Policy{}
	}
	return op.Retry
}
