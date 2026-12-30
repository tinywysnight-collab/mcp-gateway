package catalog

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"example.com/mcp-gateway/internal/restresponse"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Call connects the registered operation to this request's authenticated
// peer, headers, path values or MCP arguments. Exactly one request is set.
type Call struct {
	ID, Permission string
	REST           *http.Request
	Tool           *mcp.CallToolRequest
	Resource       *mcp.ReadResourceRequest
}

// Bindings records the actual permission passed to the host's request check.
// Register business operations during startup, before serving requests.
type Bindings struct {
	registered Operations
	allow      func(context.Context, Call) bool
}

func NewBindings(allow func(context.Context, Call) bool) *Bindings {
	return &Bindings{registered: Operations{}, allow: allow}
}

func (b *Bindings) REST(mux *http.ServeMux, pattern, id, permission string, h http.Handler) {
	method, _, _ := strings.Cut(pattern, " ")
	b.RESTWithRetry(mux, pattern, id, permission, DefaultRetry(method), h)
}

func (b *Bindings) RESTWithRetry(mux *http.ServeMux, pattern, id, permission string, p RetryPolicy, h http.Handler) {
	b.RESTWithPublication(mux, pattern, id, permission, p, Publication{}, h)
}

// RESTWithPublication records the route's publication declaration alongside
// its authorization and retry binding, independently of the OpenAPI document.
func (b *Bindings) RESTWithPublication(mux *http.ServeMux, pattern, id, permission string, p RetryPolicy, publication Publication, h http.Handler) {
	pub, err := publication.normalizedCopy()
	if err != nil || len(pub.Groups) != 0 || pub.Expose && permission == "catalog.read" {
		panic("invalid REST publication for " + pattern)
	}
	if err := b.registered.add(pattern, id, permission, p, nil); err != nil {
		panic(err)
	}
	bound := b.registered[pattern]
	bound.Publication = pub
	b.registered[pattern] = bound
	method, _, _ := strings.Cut(pattern, " ")
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method || !b.allow(r.Context(), Call{ID: id, Permission: permission, REST: r}) {
			if err := restresponse.Fail(r.Context(), w, http.StatusForbidden, "ACCESS_DENIED", "Access denied."); err != nil {
				w.WriteHeader(http.StatusForbidden)
			}
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (b *Bindings) Tool(server *mcp.Server, tool *mcp.Tool, permission string, h mcp.ToolHandler) {
	p := DefaultRetry("MCP")
	pub, err := toolPublication(tool)
	if err != nil {
		panic(err)
	}
	key := "MCP " + tool.Name
	if err := b.registered.add(key, tool.Name, permission, p, tool); err != nil {
		panic(err)
	}
	bound := b.registered[key]
	bound.Publication = pub
	b.registered[key] = bound
	if tool.Meta == nil {
		tool.Meta = mcp.Meta{}
	}
	tool.Meta[MetaKey] = permission
	tool.Meta[RetryKey] = p
	server.AddTool(tool, func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if r == nil || r.Params == nil || r.Params.Name != tool.Name || !b.allow(ctx, Call{ID: tool.Name, Permission: permission, Tool: r}) {
			return nil, errors.New("forbidden")
		}
		return h(ctx, r)
	})
}

func (b *Bindings) Resource(server *mcp.Server, res *mcp.Resource, permission string, h mcp.ResourceHandler) {
	if res == nil || strings.TrimSpace(res.URI) == "" {
		panic("MCP resource requires a URI")
	}
	if err := b.registered.add(ResourcePrefix+res.URI, res.URI, permission, DefaultRetry("MCP"), nil); err != nil {
		panic(err)
	}
	if res.Meta == nil {
		res.Meta = mcp.Meta{}
	}
	res.Meta[MetaKey] = permission
	server.AddResource(res, func(ctx context.Context, r *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		if r == nil || r.Params == nil || r.Params.URI != res.URI || !b.allow(ctx, Call{ID: "resources/read", Permission: permission, Resource: r}) {
			return nil, errors.New("forbidden")
		}
		return h(ctx, r)
	})
}

func (b *Bindings) Check(ops Operations) error { return ops.Check(b.registered) }

// CheckService verifies all REST operations, MCP tools, and MCP resources
// bidirectionally, ensuring every published resource has a matching permission
// binding as well.
func (b *Bindings) CheckService(sc ServiceCatalog) error {
	if err := sc.Operations.Check(b.registered); err != nil {
		return err
	}
	for _, res := range sc.Resources {
		if res == nil || res.URI == "" {
			return errors.New("published MCP resource missing URI")
		}
		key := ResourcePrefix + res.URI
		want, ok := b.registered[key]
		if !ok {
			return errors.New("no handler registered for " + key)
		}
		got, hasPerm := sc.Operations[key]
		if !hasPerm || got.Permission != want.Permission {
			return errors.New("missing or mismatched permission metadata for " + key)
		}
	}
	return nil
}
