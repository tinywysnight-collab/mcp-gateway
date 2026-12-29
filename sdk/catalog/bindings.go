package catalog

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"example.com/mcp-gateway/sdk/restresponse"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Call connects the registered operation to this request's authenticated
// peer, headers, path values or MCP arguments. Exactly one request is set.
type Call struct {
	ID, Permission string
	REST           *http.Request
	Tool           *mcp.CallToolRequest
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
	if err := b.registered.add(pattern, id, permission, p, nil); err != nil {
		panic(err)
	}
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
	if err := b.registered.add("MCP "+tool.Name, tool.Name, permission, p, tool); err != nil {
		panic(err)
	}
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

func (b *Bindings) Check(ops Operations) error { return ops.Check(b.registered) }
