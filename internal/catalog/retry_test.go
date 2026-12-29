package catalog

import (
	"strings"
	"testing"

	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/routes"
	sdkcatalog "example.com/mcp-gateway/sdk/catalog"
)

func TestCatalogRetryFor(t *testing.T) {
	ops := Operations{}
	if err := sdkcatalog.ReadOpenAPI(strings.NewReader(orderDoc), ops); err != nil {
		t.Fatal(err)
	}
	c := Catalog{services: map[string]ServiceCatalog{"order": {Operations: ops}}}
	route := routes.Route{Method: "GET", Path: "/orders/{orderID}", Permission: "order.read"}
	if c.RetryFor("order", route) != retry.Default("GET") || c.RetryFor("missing", route).Allowed {
		t.Fatal("catalog mismatch")
	}
	route.Permission = "order.write"
	if c.RetryFor("order", route).Allowed {
		t.Fatal("wrong operation permission")
	}
}
