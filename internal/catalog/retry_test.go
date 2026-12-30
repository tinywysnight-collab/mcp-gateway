package catalog

import (
	"strings"
	"testing"

	"example.com/mcp-gateway/internal/retry"
	"example.com/mcp-gateway/internal/routes"
)

func TestCatalogRetryFor(t *testing.T) {
	ops := Operations{}
	if err := ReadOpenAPI(strings.NewReader(orderDoc), ops); err != nil {
		t.Fatal(err)
	}
	c := Catalog{services: map[string]ServiceCatalog{"order": {Operations: ops}}}
	route := routes.Route{Method: "GET", Path: "/orders/{orderID}", Permission: "order.read"}
	if c.RetryFor("order", route) != retry.IdempotentGET(3) || c.RetryFor("missing", route).Allowed {
		t.Fatal("catalog mismatch")
	}
	route.Permission = "order.write"
	if c.RetryFor("order", route).Allowed {
		t.Fatal("wrong operation permission")
	}
}
