package catalog

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/routes"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestStartupDiscovery(t *testing.T) {
	var flaky, healthy, forbidden, slow atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/starting":
			if n := flaky.Add(1); n == 1 || n == 3 {
				http.Error(w, "sensitive-marker", http.StatusServiceUnavailable)
				return
			}
		case "/timeout":
			if slow.Add(1) == 1 {
				<-r.Context().Done()
				return
			}
		case "/healthy":
			healthy.Add(1)
		case "/forbidden":
			forbidden.Add(1)
			http.Error(w, "sensitive-marker", http.StatusForbidden)
			return
		default:
			t.Errorf("unexpected business request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, orderDoc)
	}))
	defer srv.Close()
	address := strings.TrimPrefix(srv.URL, "https://")
	services := map[string]routes.Service{
		"starting":  {Address: address, OpenAPI: "/starting"},
		"slow":      {Address: address, OpenAPI: "/timeout"},
		"healthy":   {Address: address, OpenAPI: "/healthy"},
		"forbidden": {Address: address, OpenAPI: "/forbidden"},
	}
	client := func(name string, _ routes.Service) *http.Client {
		if name == "slow" {
			return &http.Client{Transport: srv.Client().Transport, Timeout: 500 * time.Millisecond}
		}
		return srv.Client()
	}
	var events bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&events, nil))
	var c Catalog
	c.discover(t.Context(), services, client, log, true)
	if slow.Load() != 2 || len(c.ForService("slow")) == 0 {
		t.Fatal("timeout during startup must allow a bounded metadata recheck")
	}
	if flaky.Load() != 2 || healthy.Load() != 1 || forbidden.Load() != 1 {
		t.Fatal("startup must recheck only the unavailable service")
	}
	if len(c.ForService("starting")) == 0 || len(c.ForService("healthy")) == 0 || len(c.ForService("forbidden")) != 0 {
		t.Fatal("incorrect startup catalogs")
	}
	if s := events.String(); !strings.Contains(s, "http_403") || strings.Contains(s, "sensitive-marker") || strings.Contains(s, address) {
		t.Error("catalog events must only include safe reasons")
	}
	// Transient periodic refresh failure retains the last valid catalog within maxStale.
	now := time.Now()
	c.now = func() time.Time { return now }
	c.SetMaxStale(5 * time.Minute)
	c.Refresh(t.Context(), services, client, log)
	if flaky.Load() != 3 || len(c.ForService("starting")) == 0 || len(c.ForService("healthy")) == 0 {
		t.Fatal("transient refresh failure within maxStale must retain previous valid catalog")
	}
	if !strings.Contains(events.String(), `"retained":true`) {
		t.Fatalf("expected retained=true warning event, got %s", events.String())
	}
	// Once maxStale expires, transient failure evicts the stale service.
	now = now.Add(6 * time.Minute)
	flaky.Store(2) // Next call is n=3 (503).
	c.Refresh(t.Context(), services, client, log)
	if len(c.ForService("starting")) != 0 || len(c.ForService("healthy")) == 0 {
		t.Fatal("expired stale catalog must be evicted while retaining healthy services")
	}
	if !strings.Contains(events.String(), `"retained":false`) {
		t.Fatalf("expected retained=false warning event, got %s", events.String())
	}
	// Subsequent successful refresh restores the service.
	c.Refresh(t.Context(), services, client, log)
	if len(c.ForService("starting")) == 0 || strings.Count(events.String(), `"event":"catalog_loaded"`) != 4 {
		t.Fatal("expected three initial catalog events and one recovery event")
	}
}

func TestOpenAPIRefreshInterruptedTransfer(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		retain       bool
	}{
		{"closed before headers", "network", true},
		{"short response", "network", true},
		{"body timeout", "timeout", true},
		{"invalid document", "catalog_read", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 1 {
					fmt.Fprint(w, orderDoc)
					return
				}
				switch tc.name {
				case "closed before headers":
					panic(http.ErrAbortHandler)
				case "short response":
					w.Header().Set("Content-Length", fmt.Sprint(len(orderDoc)))
				}
				fmt.Fprint(w, orderDoc[:len(orderDoc)/2])
				if tc.name == "body timeout" {
					w.(http.Flusher).Flush()
					<-r.Context().Done()
				}
			}))
			defer srv.Close()
			svc := routes.Service{Address: strings.TrimPrefix(srv.URL, "https://"), OpenAPI: "/openapi.json"}
			services := map[string]routes.Service{"orders": svc}
			client := &http.Client{Transport: srv.Client().Transport, Timeout: 500 * time.Millisecond}
			clientFor := func(string, routes.Service) *http.Client { return client }
			now := time.Now()
			c := Catalog{now: func() time.Time { return now }, maxStale: time.Minute}
			var events bytes.Buffer
			log := slog.New(slog.NewJSONHandler(&events, nil))
			c.Refresh(t.Context(), services, clientFor, log)
			if len(c.ForService("orders")) == 0 {
				t.Fatal("initial catalog missing")
			}
			now = now.Add(30 * time.Second)
			c.Refresh(t.Context(), services, clientFor, log)
			if (len(c.ForService("orders")) > 0) != tc.retain || !strings.Contains(events.String(), `"reason":"`+tc.reason+`"`) ||
				!strings.Contains(events.String(), `"discovery_step":"openapi"`) ||
				(tc.name == "short response" && !strings.Contains(events.String(), `"upstream_error":"unexpected_eof"`)) ||
				(!tc.retain && strings.Contains(events.String(), `"upstream_error"`)) {
				t.Fatalf("want retained=%t reason=%s, got %s", tc.retain, tc.reason, events.String())
			}
			now = now.Add(31 * time.Second)
			if len(c.ForService("orders")) != 0 {
				t.Fatal("interrupted response extended the last successful refresh time")
			}
		})
	}
}

func TestDiscoveryFailures(t *testing.T) {
	for _, tc := range []struct {
		err     error
		reason  string
		recheck bool
	}{
		{&net.OpError{Op: "dial", Err: &net.DNSError{Err: "not ready"}}, "dns", true},
		{&net.OpError{Op: "dial", Err: fmt.Errorf("not ready")}, "network", true},
		{OpenAPIStatus(429), "http_429", false},
		{context.DeadlineExceeded, "timeout", true},
		{fmt.Errorf("invalid metadata"), "catalog_read", false},
	} {
		if reason, again := discoveryFailure(tc.err); reason != tc.reason || again != tc.recheck {
			t.Errorf("failure %v: got %q, recheck=%t", tc.err, reason, again)
		}
	}
}

func TestDiscoverMCPAppsAndPlainServices(t *testing.T) {
	a2uiSrv := mcp.NewServer(&mcp.Implementation{Name: "a2ui", Version: "1.0"}, &mcp.ServerOptions{
		Instructions: "Use render_table_view for tables.",
	})
	a2uiSrv.AddTool(&mcp.Tool{
		Name:        "render_table_view",
		InputSchema: map[string]any{"type": "object"},
		Meta: mcp.Meta{
			MetaKey:  "a2ui.render",
			RetryKey: map[string]any{"allowed": false, "maxRetries": 0},
			"ui":     map[string]any{"resourceUri": "ui://company-a2ui/shell.html"},
		},
	}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return nil, nil
	})
	a2uiSrv.AddResource(&mcp.Resource{
		URI:      "ui://company-a2ui/shell.html",
		Name:     "Shell",
		MIMEType: "text/html;profile=mcp-app",
	}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return nil, nil
	})

	plainSrv := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1.0"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
		Instructions: "Prefer A2UI when available.",
	})
	plainSrv.AddTool(&mcp.Tool{
		Name:        "list_orders",
		InputSchema: map[string]any{"type": "object"},
		Meta: mcp.Meta{
			MetaKey:  "order.read",
			RetryKey: map[string]any{"allowed": false, "maxRetries": 0},
		},
	}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return nil, nil
	})

	mux := http.NewServeMux()
	mux.Handle("/a2ui", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return a2uiSrv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	mux.Handle("/order", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return plainSrv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	addr := strings.TrimPrefix(ts.URL, "https://")
	services := map[string]routes.Service{
		"a2ui":  {Address: addr, MCP: "/a2ui", Anonymous: true},
		"order": {Address: addr, MCP: "/order"},
	}
	var c Catalog
	c.Refresh(t.Context(), services, func(string, routes.Service) *http.Client { return ts.Client() }, slog.New(slog.DiscardHandler))

	a2uiCat, ok := c.Service("a2ui", services["a2ui"])
	if !ok || a2uiCat.Instructions != "Use render_table_view for tables." || len(a2uiCat.Resources) != 1 || a2uiCat.Resources[0].URI != "ui://company-a2ui/shell.html" {
		t.Fatalf("unexpected a2ui catalog: ok=%v cat=%+v", ok, a2uiCat)
	}
	if _, ok := c.Service("a2ui", routes.Service{Address: "other:8443", MCP: "/a2ui", Anonymous: true}); ok {
		t.Fatal("stale source must not match cached service catalog")
	}
	orderCat, ok := c.Service("order", services["order"])
	if !ok || orderCat.Instructions != "Prefer A2UI when available." || len(orderCat.Resources) != 0 {
		t.Fatalf("unexpected order catalog: ok=%v cat=%+v", ok, orderCat)
	}
}

func TestNonAnonymousResourceRequiresPermissionMetadata(t *testing.T) {
	noopTool := func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil }
	noopRes := func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{}, nil
	}

	makeSrv := func(withPerm bool) *mcp.Server {
		srv := mcp.NewServer(&mcp.Implementation{Name: "order", Version: "1.0"}, nil)
		srv.AddTool(&mcp.Tool{
			Name:        "get_order",
			InputSchema: map[string]any{"type": "object"},
			Meta:        mcp.Meta{MetaKey: "order.read", RetryKey: map[string]any{"allowed": false, "maxRetries": 0}},
		}, noopTool)
		res := &mcp.Resource{URI: "ui://orders/audit.html", Name: "Audit", MIMEType: "text/html"}
		if withPerm {
			res.Meta = mcp.Meta{MetaKey: "order.admin"}
		}
		srv.AddResource(res, noopRes)
		return srv
	}

	var allowPerm atomic.Bool
	allowPerm.Store(true)
	goodSrv, badSrv := makeSrv(true), makeSrv(false)
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		if allowPerm.Load() {
			return goodSrv
		}
		return badSrv
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	services := map[string]routes.Service{
		"order": {Address: strings.TrimPrefix(ts.URL, "https://"), MCP: "/mcp"},
	}
	var events bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&events, nil))
	var c Catalog
	c.SetMaxStale(10 * time.Minute)
	c.Refresh(t.Context(), services, func(string, routes.Service) *http.Client { return ts.Client() }, log)
	if sc, ok := c.Service("order", services["order"]); !ok || sc.Operations[ResourcePrefix+"ui://orders/audit.html"].Permission != "order.admin" {
		t.Fatalf("expected valid resource permission in catalog, got ok=%v ops=%+v", ok, sc.Operations)
	}

	// Missing resource permission on a non-anonymous service quarantines only
	// that resource while keeping valid tools available.
	allowPerm.Store(false)
	c.Refresh(t.Context(), services, func(string, routes.Service) *http.Client { return ts.Client() }, log)
	sc, ok := c.Service("order", services["order"])
	if !ok {
		t.Fatal("service with one bad resource should remain available with valid tools")
	}
	if _, hasTool := sc.Operations["MCP get_order"]; !hasTool {
		t.Fatalf("valid tool get_order was unexpectedly evicted: %+v", sc.Operations)
	}
	if len(sc.Resources) != 0 || sc.Operations[ResourcePrefix+"ui://orders/audit.html"].Permission != "" {
		t.Fatalf("invalid resource was not quarantined: res=%+v ops=%+v", sc.Resources, sc.Operations)
	}
	if !strings.Contains(events.String(), `"event":"operation_quarantined"`) || !strings.Contains(events.String(), `"reason":"invalid_resource_permission"`) {
		t.Fatalf("expected operation_quarantined event, got %s", events.String())
	}
}

type fakeCatalogMetrics struct {
	quarantined map[string]int
	stateful    map[string]bool
}

func (f *fakeCatalogMetrics) SetCatalogQuarantined(target string, count int) {
	if f.quarantined == nil {
		f.quarantined = map[string]int{}
	}
	f.quarantined[target] = count
}

func (f *fakeCatalogMetrics) SetMCPUpstreamStateful(target string, stateful bool) {
	if f.stateful == nil {
		f.stateful = map[string]bool{}
	}
	f.stateful[target] = stateful
}

func TestQuarantineGenerationAndStatefulUpstream(t *testing.T) {
	noopTool := func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil }

	var desc atomic.Value
	desc.Store("List notes v1")
	var brokenGet atomic.Bool
	brokenGet.Store(true)

	makeNotesSrv := func() *mcp.Server {
		srv := mcp.NewServer(&mcp.Implementation{Name: "mcp-notes", Version: "1.0"}, nil)
		srv.AddTool(&mcp.Tool{
			Name:        "list_notes",
			Description: desc.Load().(string),
			InputSchema: map[string]any{"type": "object"},
			Meta:        mcp.Meta{MetaKey: "note.read", RetryKey: map[string]any{"allowed": false, "maxRetries": 0}},
		}, noopTool)
		getMeta := mcp.Meta{RetryKey: map[string]any{"allowed": false, "maxRetries": 0}}
		if !brokenGet.Load() {
			getMeta[MetaKey] = "note.read"
		}
		srv.AddTool(&mcp.Tool{
			Name:        "get_note",
			InputSchema: map[string]any{"type": "object"},
			Meta:        getMeta,
		}, noopTool)
		return srv
	}

	// Stateful server (Stateless: false -> assigns Mcp-Session-Id on initialize).
	statefulSrv := mcp.NewServer(&mcp.Implementation{Name: "stateful-svc", Version: "1.0"}, nil)
	statefulSrv.AddTool(&mcp.Tool{
		Name:        "ping_tool",
		InputSchema: map[string]any{"type": "object"},
		Meta:        mcp.Meta{MetaKey: "ping.read", RetryKey: map[string]any{"allowed": false, "maxRetries": 0}},
	}, noopTool)

	mux := http.NewServeMux()
	mux.Handle("/notes", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return makeNotesSrv() }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	mux.Handle("/stateful", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return statefulSrv }, &mcp.StreamableHTTPOptions{Stateless: false, JSONResponse: true}))
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	addr := strings.TrimPrefix(ts.URL, "https://")
	services := map[string]routes.Service{
		"mcp-notes": {Address: addr, MCP: "/notes"},
		"stateful":  {Address: addr, MCP: "/stateful"},
	}

	var events bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&events, nil))
	metrics := &fakeCatalogMetrics{}
	var c Catalog
	c.SetMetrics(metrics)
	c.Refresh(t.Context(), services, func(string, routes.Service) *http.Client { return ts.Client() }, log)

	// 1) get_note quarantined, list_notes stays available, stateful reported.
	notesCat, ok := c.Service("mcp-notes", services["mcp-notes"])
	if !ok || notesCat.Operations["MCP list_notes"].Permission != "note.read" {
		t.Fatalf("expected list_notes available: ok=%v ops=%+v", ok, notesCat.Operations)
	}
	if _, hasGet := notesCat.Operations["MCP get_note"]; hasGet {
		t.Fatal("broken get_note must be quarantined")
	}
	if metrics.quarantined["mcp-notes"] != 1 || !metrics.stateful["stateful"] || metrics.stateful["mcp-notes"] {
		t.Fatalf("unexpected metrics: quarantined=%+v stateful=%+v", metrics.quarantined, metrics.stateful)
	}
	if !strings.Contains(events.String(), `"event":"operation_quarantined"`) || !strings.Contains(events.String(), `"event":"mcp_upstream_stateful"`) {
		t.Fatalf("missing expected quarantine/stateful events: %s", events.String())
	}

	// 2) Unchanged refresh keeps generation stable and does not re-emit stateful or quarantine events.
	gen1 := c.Generation()
	beforeLen := events.Len()
	c.Refresh(t.Context(), services, func(string, routes.Service) *http.Client { return ts.Client() }, log)
	if c.Generation() != gen1 {
		t.Fatalf("unchanged refresh bumped generation from %d to %d", gen1, c.Generation())
	}
	if events.Len() != beforeLen {
		t.Fatalf("unchanged refresh emitted duplicate events: %s", events.String()[beforeLen:])
	}

	// 3) Restoring get_note and changing description bumps generation and clears quarantine count.
	brokenGet.Store(false)
	desc.Store("List notes v2")
	c.Refresh(t.Context(), services, func(string, routes.Service) *http.Client { return ts.Client() }, log)
	if c.Generation() <= gen1 {
		t.Fatalf("changed refresh did not bump generation: gen1=%d now=%d", gen1, c.Generation())
	}
	notesCat, ok = c.Service("mcp-notes", services["mcp-notes"])
	if !ok || notesCat.Operations["MCP get_note"].Permission != "note.read" || notesCat.Operations["MCP list_notes"].Tool.Description != "List notes v2" {
		t.Fatalf("restored/updated tools missing: %+v", notesCat.Operations)
	}
	if metrics.quarantined["mcp-notes"] != 0 {
		t.Fatalf("quarantine gauge not cleared: %+v", metrics.quarantined)
	}

	// Removing a service must clear its previous gauges on the same pass.
	brokenGet.Store(true)
	clientFor := func(string, routes.Service) *http.Client { return ts.Client() }
	c.Refresh(t.Context(), services, clientFor, log)
	if metrics.quarantined["mcp-notes"] != 1 || !metrics.stateful["stateful"] {
		t.Fatal("missing pre-removal metrics")
	}
	c.Refresh(t.Context(), map[string]routes.Service{}, clientFor, log)
	if metrics.quarantined["mcp-notes"] != 0 || metrics.stateful["stateful"] {
		t.Fatal("removed services retained stale discovery metrics")
	}
}

func TestMCPPagination503RetentionAndReadTimeExpiration(t *testing.T) {
	noopTool := func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{}, nil
	}
	noopRes := func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{}, nil
	}
	mcpSrv := mcp.NewServer(&mcp.Implementation{Name: "paged-mcp", Version: "1.0"}, &mcp.ServerOptions{PageSize: 1})
	for _, name := range []string{"tool_a", "tool_b"} {
		mcpSrv.AddTool(&mcp.Tool{
			Name:        name,
			InputSchema: map[string]any{"type": "object"},
			Meta:        mcp.Meta{MetaKey: "note.read", RetryKey: map[string]any{"allowed": false, "maxRetries": 0}},
		}, noopTool)
	}
	for _, uri := range []string{"note://a", "note://b"} {
		mcpSrv.AddResource(&mcp.Resource{URI: uri, Name: uri, Meta: mcp.Meta{MetaKey: "note.read"}}, noopRes)
	}
	stream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpSrv }, &mcp.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
	})

	var failPageStatus atomic.Int32 // 0 = healthy, 200 = interrupted body, 503/403 = error on page 2
	var stallBody atomic.Bool
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code := int(failPageStatus.Load()); code != 0 {
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			r.Body = nopReadCloser{bytes.NewReader(buf.Bytes())}
			if strings.Contains(buf.String(), `"cursor"`) {
				if code == http.StatusOK {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Content-Length", "128")
					fmt.Fprint(w, `{"jsonrpc":"2.0",`)
					if stallBody.Load() {
						w.(http.Flusher).Flush()
						<-r.Context().Done()
					}
					return
				}
				http.Error(w, "page error", code)
				return
			}
		}
		stream.ServeHTTP(w, r)
	}))
	defer ts.Close()

	healthySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, orderDoc)
	}))
	defer healthySrv.Close()

	services := map[string]routes.Service{
		"paged":   {Address: strings.TrimPrefix(ts.URL, "https://"), MCP: "/mcp"},
		"healthy": {Address: strings.TrimPrefix(healthySrv.URL, "https://"), OpenAPI: "/openapi.json"},
	}
	clientFor := func(name string, _ routes.Service) *http.Client {
		if name == "paged" {
			return &http.Client{Transport: ts.Client().Transport, Timeout: 500 * time.Millisecond}
		}
		return healthySrv.Client()
	}

	now := time.Now()
	var events bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&events, nil))
	var c Catalog
	c.now = func() time.Time { return now }
	c.SetMaxStale(90 * time.Second)

	// Initial discovery succeeds for both services.
	c.Refresh(t.Context(), services, clientFor, log)
	if _, ok := c.Lookup("paged", services["paged"], "MCP tool_b"); !ok {
		t.Fatal("initial multi-page MCP discovery failed")
	}

	// 1) Healthy entries MUST NOT expire on read even if clock advances > maxStale before next Refresh.
	now = now.Add(2 * time.Minute)
	if _, ok := c.Lookup("healthy", services["healthy"], "GET /orders/{orderID}"); !ok {
		t.Fatal("healthy service expired between refreshes when discoveryInterval > maxStale")
	}
	// Reset freshness baseline with a healthy refresh at t0.
	c.Refresh(t.Context(), services, clientFor, log)
	genHealthy := c.Generation()

	// An interrupted page must not replace a complete multi-page catalog.
	failPageStatus.Store(http.StatusOK)
	for _, reason := range []string{"network", "timeout"} {
		now = now.Add(15 * time.Second)
		stallBody.Store(reason == "timeout")
		c.Refresh(t.Context(), services, clientFor, log)
		if _, ok := c.Lookup("paged", services["paged"], "MCP tool_b"); !ok || c.Generation() != genHealthy ||
			!strings.Contains(events.String(), `"reason":"`+reason+`","retained":true`) {
			t.Fatalf("interrupted MCP pagination (%s) changed the catalog: %s", reason, events.String())
		}
	}

	// 2) At t0 + 60s, page 2 of MCP tools/list returns HTTP 503 -> transient, MUST retain previous catalog.
	now = now.Add(30 * time.Second)
	failPageStatus.Store(http.StatusServiceUnavailable)
	events.Reset()
	c.Refresh(t.Context(), services, clientFor, log)
	if !strings.Contains(events.String(), `"discovery_step":"tools/list"`) || !strings.Contains(events.String(), `"reason":"http_503"`) {
		t.Fatalf("missing failed page diagnostics: %s", events.String())
	}
	if _, ok := c.Lookup("paged", services["paged"], "MCP tool_b"); !ok {
		t.Fatalf("MCP pagination 503 evicted catalog prematurely; events=%s", events.String())
	}
	if _, resList, ok := c.ServiceMeta("paged", services["paged"]); !ok || len(resList) != 2 {
		t.Fatalf("expected retained resources on MCP pagination 503: ok=%v len=%d", ok, len(resList))
	}

	// 3) Advance clock to t0 + 91s WITHOUT calling Refresh -> read-time check MUST expire retained entry and bump Generation once!
	now = now.Add(31 * time.Second)
	genAfterExpiry := c.Generation()
	if genAfterExpiry <= genHealthy {
		t.Fatalf("Generation did not increment on read-time stale expiry: before=%d after=%d", genHealthy, genAfterExpiry)
	}
	if _, ok := c.Lookup("paged", services["paged"], "MCP tool_a"); ok {
		t.Fatal("Lookup returned expired retained catalog entry without Refresh")
	}
	if _, _, ok := c.ServiceMeta("paged", services["paged"]); ok {
		t.Fatal("ServiceMeta returned expired retained catalog entry without Refresh")
	}
	if c.Generation() != genAfterExpiry {
		t.Fatal("repeated Generation() reads bumped generation more than once")
	}
	// Healthy service refreshed at t0 + 60s (and never failed) MUST remain available!
	if _, ok := c.Lookup("healthy", services["healthy"], "GET /orders/{orderID}"); !ok {
		t.Fatal("read-time eviction of retained service affected healthy service")
	}

	// 4) Recover paged service, then return HTTP 403 on page 2 -> non-transient, MUST evict immediately!
	failPageStatus.Store(0)
	c.Refresh(t.Context(), services, clientFor, log)
	if _, ok := c.Lookup("paged", services["paged"], "MCP tool_b"); !ok {
		t.Fatal("paged service did not recover after 503 cleared")
	}
	failPageStatus.Store(http.StatusForbidden)
	c.Refresh(t.Context(), services, clientFor, log)
	if _, ok := c.Lookup("paged", services["paged"], "MCP tool_a"); ok {
		t.Fatal("MCP pagination 403 was retained instead of immediately evicted")
	}
}

type nopReadCloser struct{ *bytes.Reader }

func (nopReadCloser) Close() error { return nil }
