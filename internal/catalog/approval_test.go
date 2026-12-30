package catalog

import (
	"strings"
	"testing"

	"example.com/mcp-gateway/internal/routes"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const publicationDoc = `openapi: 3.1.0
paths:
 /orders/{id}:
  get:
   operationId: lookup
   x-permission: order.read
   x-gateway-expose: true
   x-resource-param: id
   x-auth-modes: [workload, user]
   x-retry: {allowed: true, maxRetries: 2}
  post:
   operationId: edit
   x-permission: order.edit
   x-retry: {allowed: false, maxRetries: 0}
`

func TestCanonicalContract(t *testing.T) {
	digest := func(name, doc string, groups []string) string {
		t.Helper()
		ops := Operations{}
		if err := ReadOpenAPI(strings.NewReader(doc), ops); err != nil {
			t.Fatal(err)
		}
		tool := &mcp.Tool{Name: "list", InputSchema: map[string]any{"type": "object"}, Meta: mcp.Meta{GroupsKey: groups, AuthModesKey: []string{"user"}}}
		pub, err := toolPublication(tool)
		if err != nil {
			t.Fatal(err)
		}
		ops["MCP list"] = Operation{ID: "list", Permission: "order.read", Tool: tool, Publication: pub}
		r, err := ReviewService(name, ServiceCatalog{Operations: ops})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Contract.Operations) != 3 || r.Contract.Operations[2].Expose || len(r.Contract.Operations[2].Modes) != 1 || r.Contract.Operations[2].Modes[0] != "user" {
			t.Fatal("unmarked method must remain private")
		}
		return r.ApprovedDigest
	}
	groups := []string{"workspace", "orders"}
	want := digest("orders", publicationDoc, groups)
	if groups[0] != "workspace" || digest("orders", strings.Replace(publicationDoc, "workload, user", "user, workload", 1), []string{"orders", "workspace"}) != want {
		t.Fatal("order affected digest or input mutated")
	}
	if digest("other", publicationDoc, groups) == want || digest("orders", publicationDoc, groups[:1]) == want {
		t.Fatal("missing target or group binding")
	}
	for before, after := range map[string]string{"lookup": "fetch", "/orders/": "/purchases/", "post:": "put:", "order.read": "order.view", "expose: true": "expose: false", "param: id": "param: key", "workload, user": "user", "maxRetries: 2": "maxRetries: 1"} {
		if digest("orders", strings.Replace(publicationDoc, before, after, 1), groups) == want {
			t.Errorf("%s not bound", before)
		}
	}
}

func TestRejectInvalidPublication(t *testing.T) {
	for _, bad := range []string{"x-gateway-expose: 'true'", "x-gateway-expose: null", "x-auth-modes: [workload]", "x-auth-modes: []", "x-auth-modes: null", "x-auth-modes: [user, null]", "x-auth-modes: [user, user]", "x-resource-param: ''", "x-resource-param: 123"} {
		key, _, _ := strings.Cut(bad, ":")
		start := strings.Index(publicationDoc, key)
		doc := publicationDoc[:start] + bad + publicationDoc[start+strings.Index(publicationDoc[start:], "\n"):]
		if ReadOpenAPI(strings.NewReader(doc), Operations{}) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, meta := range []mcp.Meta{{GroupsKey: nil}, {GroupsKey: []string{"."}}, {GroupsKey: []string{"a", "a"}}, {GroupsKey: "notes"}, {GroupsKey: []string{"notes"}, AuthModesKey: []string{"workload"}}, {AuthModesKey: []string{}}, {ResourceParamKey: 2}} {
		if _, err := toolPublication(&mcp.Tool{Meta: meta}); err == nil {
			t.Errorf("accepted %v", meta)
		}
	}
}

func TestRejectUnpublishableToolCandidates(t *testing.T) {
	services := map[string]routes.Service{
		"internal": {Address: "orders:8443", MCP: "/mcp"},
		"other":    {Address: "another:8443", MCP: "/mcp"},
		"public":   {Address: "renderer:8443", MCP: "/mcp", Anonymous: true},
	}
	settings := map[string]routes.ToolGroupSettings{"public": {Auth: "none"}}
	tool := func(group, resource string) ServiceCatalog {
		return ServiceCatalog{Operations: Operations{
			"MCP list": {ID: "list", Permission: "order.read", Tool: &mcp.Tool{Name: "list"},
				Publication: Publication{Expose: true, Groups: []string{group}, ResourceParam: resource, Modes: []string{"user"}}},
		}}
	}
	private := tool("orders", "")
	public := tool("public", "")
	for name, selected := range map[string]map[string]ServiceCatalog{
		"duplicate name across services":  {"internal": private, "other": private},
		"private tool in anonymous group": {"internal": public},
		"public tool in required group":   {"public": private},
		"public tool with resource":       {"public": tool("public", "id")},
	} {
		t.Run(name, func(t *testing.T) {
			if candidates, err := ReviewCandidates(services, selected, settings); err == nil || len(candidates) != 0 {
				t.Fatalf("returned invalid candidates: %v", candidates)
			}
		})
	}
	valid, err := ReviewCandidates(services, map[string]ServiceCatalog{"public": public}, settings)
	if err != nil || len(valid) != 1 || services["public"].ApprovedDigest != "" {
		t.Fatalf("invalid read-only review: %v", err)
	}
}
