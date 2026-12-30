package catalog

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/routes"
	"example.com/mcp-gateway/internal/telemetry"
)

func TestApprovedDiscovery(t *testing.T) {
	file := filepath.Join(t.TempDir(), "permissions.yaml")
	if err := os.WriteFile(file, []byte("version: v1\nroles: {reader: [order.read]}\nservices: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	grants, err := policy.New(file, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	var mode atomic.Int32
	started, finish := make(chan struct{}), make(chan struct{})
	second := strings.ReplaceAll(publicationDoc, "/orders/", "/others/")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/second" {
			io.WriteString(w, second)
			return
		}
		switch mode.Load() {
		case 1:
			io.WriteString(w, strings.ReplaceAll(publicationDoc, "lookup", "changed"))
		case 2:
			http.Error(w, "failed", 503)
		case 3:
			io.WriteString(w, strings.Replace(publicationDoc, "maxRetries: 2", "maxRetries: 22", 1))
		case 4:
			close(started)
			<-finish
			io.WriteString(w, publicationDoc)
		case 5:
			io.WriteString(w, strings.Replace(publicationDoc, "order.edit", "", 1))
		default:
			io.WriteString(w, publicationDoc)
		}
	}))
	defer srv.Close()
	service := func(name, doc, path string) routes.Service {
		ops := Operations{}
		if err := ReadOpenAPI(strings.NewReader(doc), ops); err != nil {
			t.Fatal(err)
		}
		review, err := ReviewService(name, ServiceCatalog{Operations: ops})
		if err != nil {
			t.Fatal(err)
		}
		return routes.Service{Address: srv.Listener.Addr().String(), OpenAPI: path, ApprovedDigest: review.ApprovedDigest}
	}
	first := service("orders", publicationDoc, "/first")
	services := map[string]routes.Service{"orders": first, "other": service("other", second, "/second")}
	g, err := routes.NewDerived(grants, map[string]routes.Target{"orders": {Audience: "demo"}, "other": {Audience: "demo"}}, services, nil)
	if err != nil {
		t.Fatal(err)
	}
	var c Catalog
	now := time.Now()
	c.now = func() time.Time { return now }
	c.SetMaxStale(time.Minute)
	c.BindPublisher(g)
	refresh := func() {
		c.Refresh(t.Context(), g.Services(), func(string, routes.Service) *http.Client { return srv.Client() }, slog.New(slog.DiscardHandler))
	}
	check := func(want bool) {
		t.Helper()
		for _, test := range []struct {
			method, path string
			allowed      bool
		}{{"GET", "/orders/42", want}, {"POST", "/orders/42", false}, {"GET", "/others/42", true}} {
			route, ok := g.HTTP(httptest.NewRequest(test.method, test.path, nil), []string{"reader"}, &telemetry.Access{})
			if ok != test.allowed || ok && route.ResourceParam != "id" {
				t.Fatalf("mode=%d %s %s allowed=%v", mode.Load(), test.method, test.path, ok)
			}
		}
		if _, ok := c.Lookup("orders", first, "GET /orders/{id}"); ok != want {
			t.Fatalf("unexpected cached operation: %v", ok)
		}
	}
	refresh()
	check(true)
	before := g.For(grants.Grants(nil, nil)).Generation()
	refresh()
	if g.For(grants.Grants(nil, nil)).Generation() != before {
		t.Fatal("unchanged metadata churned route generation")
	}
	for _, bad := range []int32{1, 3, 5} {
		mode.Store(bad)
		refresh()
		check(false)
		mode.Store(0)
		refresh()
		check(true)
	}
	mode.Store(2)
	refresh()
	check(true)
	now = now.Add(time.Minute)
	c.Generation()
	check(false)
	mode.Store(0)
	refresh()
	check(true)
	mode.Store(4)
	done := make(chan struct{})
	go func() { defer close(done); refresh() }()
	<-started
	removed := g.Services()
	unapproved := first
	unapproved.ApprovedDigest = ""
	removed["orders"] = unapproved
	changed, err := c.ReplaceApprovals(removed)
	close(finish)
	<-done
	if !changed || err != nil {
		t.Fatalf("withdrawal: %v", err)
	}
	check(false)
	mode.Store(0)
	refresh()
	check(false)
	if _, err := c.ReplaceApprovals(services); err != nil {
		t.Fatal(err)
	}
	check(false)
	refresh()
	check(true)
}
