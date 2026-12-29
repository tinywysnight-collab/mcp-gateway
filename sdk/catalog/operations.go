// Package catalog registers REST and MCP operations with permission and retry
// metadata and verifies published OpenAPI and tools/list catalogs against them.
package catalog

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"
)

const MetaKey = "com.example/permission"
const RetryKey = "com.example/retry"

type Endpoint struct {
	Address, OpenAPI, MCP string
}

type Operation struct {
	ID, Permission string
	Retry          RetryPolicy
	Tool           *mcp.Tool // Immutable, complete definition for a discovered tool.
}

// ServiceCatalog holds all metadata discovered from one upstream service.
type ServiceCatalog struct {
	Operations   Operations
	Resources    []*mcp.Resource
	Instructions string
}

type OpenAPIStatus int

func (s OpenAPIStatus) Error() string { return fmt.Sprintf("OpenAPI returned HTTP %d", s) }

func parseRetry(value any) (RetryPolicy, error) {
	var fields struct {
		Allowed    *bool `json:"allowed"`
		MaxRetries *int  `json:"maxRetries"`
	}
	b, err := json.Marshal(value)
	if err != nil || json.Unmarshal(b, &fields) != nil || fields.Allowed == nil || fields.MaxRetries == nil {
		return RetryPolicy{}, errors.New("retry metadata needs allowed and maxRetries")
	}
	return RetryPolicy{Allowed: *fields.Allowed, MaxRetries: *fields.MaxRetries}, nil
}

// Keys are "GET /orders/{orderID}" or "MCP get_order".
type Operations map[string]Operation

func (ops Operations) add(name, id, permission string, policy RetryPolicy, tool *mcp.Tool) error {
	if strings.TrimSpace(id) == "" || strings.ContainsAny(id, "* \t\n\r") {
		return fmt.Errorf("%s requires an operation ID", name)
	}
	if permission == "auth.login" || permission == "metrics.read" {
		return fmt.Errorf("%s uses a reserved permission", name)
	}
	if strings.TrimSpace(permission) == "" || strings.ContainsAny(permission, "* \t\r\n") {
		return fmt.Errorf("%s requires one explicit permission", name)
	}
	if _, ok := ops[name]; ok {
		return fmt.Errorf("duplicate operation %s", name)
	}
	method, _, _ := strings.Cut(name, " ")
	if !policy.Valid(method) {
		return fmt.Errorf("invalid retry policy for %s", name)
	}
	if method != "MCP" {
		for other, op := range ops {
			if !strings.HasPrefix(other, "MCP ") && op.ID == id {
				return fmt.Errorf("duplicate operation ID %s for %s and %s", id, name, other)
			}
		}
	}
	ops[name] = Operation{ID: id, Permission: permission, Retry: policy, Tool: tool}
	return nil
}

// Check compares the public metadata to the permissions bound to the handlers.
// Missing, extra or mismatched operations are all errors.
func (ops Operations) Check(handlers Operations) error {
	if len(handlers) == 0 {
		return errors.New("no handlers registered")
	}
	for name, want := range handlers {
		got := ops[name]
		if want.Permission == "" || got.ID != want.ID || got.Permission != want.Permission || got.Retry != want.Retry {
			return fmt.Errorf("%s declares %+v, handler requires %+v", name, ops[name], want)
		}
	}
	for name := range ops {
		if _, ok := handlers[name]; !ok {
			return fmt.Errorf("no handler registered for %s", name)
		}
	}
	return nil
}

func ReadOpenAPI(reader io.Reader, ops Operations) error {
	return ReadDocument(reader, ops, nil)
}

// ReadDocument parses an OpenAPI 3 document. Runtime discovery may pass warn to
// retain an authorized operation when only x-retry is defective. Independent
// metadata checks pass nil for strict validation.
func ReadDocument(reader io.Reader, ops Operations, warn func(string)) error {
	var doc struct {
		OpenAPI string
		Paths   map[string]map[string]yaml.Node
	}
	if err := yaml.NewDecoder(reader).Decode(&doc); err != nil || !strings.HasPrefix(doc.OpenAPI, "3.") || doc.Paths == nil {
		return errors.New("expected an OpenAPI 3 document with paths")
	}
	for path, item := range doc.Paths {
		if _, ref := item["$ref"]; ref {
			return errors.New("provide a resolved OpenAPI document")
		}
		for method, node := range item {
			switch method {
			case "get", "post", "put", "delete", "patch", "head", "options", "trace", "query":
				var op struct {
					ID         any               `yaml:"operationId"`
					Security   *[]map[string]any `yaml:"security"`
					Permission any               `yaml:"x-permission"`
					Retry      any               `yaml:"x-retry"`
				}
				if err := node.Decode(&op); err != nil {
					return errors.New("invalid OpenAPI operation")
				}
				permission, _ := op.Permission.(string)
				name := strings.ToUpper(method) + " " + path
				id, _ := op.ID.(string)
				if op.Security != nil {
					if len(*op.Security) == 0 {
						return fmt.Errorf("%s cannot be anonymous", name)
					}
					for _, req := range *op.Security {
						if len(req) == 0 {
							return fmt.Errorf("%s cannot be anonymous", name)
						}
					}
				}
				p, err := parseRetry(op.Retry)
				if err != nil || !p.Valid(strings.ToUpper(method)) {
					if warn == nil {
						return fmt.Errorf("%s: invalid retry policy", name)
					}
					warn(name)
					p = RetryPolicy{}
				}
				if err := ops.add(name, id, permission, p, nil); err != nil {
					return err
				}
			case "additionalOperations":
				return errors.New("custom HTTP methods are unsupported in this example")
			}
		}
	}
	return nil
}

// Read uses a trusted HTTPS client. It never follows links from API documents.
func Read(ctx context.Context, c *http.Client, s Endpoint) (Operations, error) {
	return ReadWithWarn(ctx, c, s, nil)
}

func ReadWithWarn(ctx context.Context, c *http.Client, s Endpoint, warn func(string)) (Operations, error) {
	sc, err := ReadServiceWithWarn(ctx, c, s, warn)
	if err != nil {
		return nil, err
	}
	return sc.Operations, nil
}

// ReadService reads OpenAPI operations, MCP tools, optional MCP resources and
// upstream MCP server instructions over a trusted HTTPS client.
func ReadService(ctx context.Context, c *http.Client, s Endpoint) (ServiceCatalog, error) {
	return ReadServiceWithWarn(ctx, c, s, nil)
}

func ReadServiceWithWarn(ctx context.Context, c *http.Client, s Endpoint, warn func(string)) (ServiceCatalog, error) {
	ops := Operations{}
	out := ServiceCatalog{Operations: ops}
	base := "https://" + s.Address
	if s.OpenAPI != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+s.OpenAPI, nil)
		if err != nil {
			return ServiceCatalog{}, err
		}
		res, err := c.Do(req)
		if err != nil {
			return ServiceCatalog{}, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return ServiceCatalog{}, OpenAPIStatus(res.StatusCode)
		}
		if err := ReadDocument(io.LimitReader(res.Body, 8<<20), ops, warn); err != nil {
			return ServiceCatalog{}, err
		}
	}
	if s.MCP != "" {
		client := mcp.NewClient(&mcp.Implementation{Name: "gateway-catalog", Version: "1.0"}, &mcp.ClientOptions{Logger: slog.New(slog.DiscardHandler)})
		session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: base + s.MCP, HTTPClient: c, DisableStandaloneSSE: true}, nil)
		if err != nil {
			return ServiceCatalog{}, err
		}
		defer session.Close()
		var hasResources bool
		if initRes := session.InitializeResult(); initRes != nil {
			out.Instructions = strings.TrimSpace(initRes.Instructions)
			hasResources = initRes.Capabilities != nil && initRes.Capabilities.Resources != nil
		}
		for tool, err := range session.Tools(ctx, nil) {
			if err != nil {
				return ServiceCatalog{}, err
			}
			permission, _ := tool.Meta[MetaKey].(string)
			p, e := parseRetry(tool.Meta[RetryKey])
			if e != nil {
				return ServiceCatalog{}, fmt.Errorf("MCP %s: %w", tool.Name, e)
			}
			if err := checkTool(tool); err != nil {
				return ServiceCatalog{}, err
			}
			if err := ops.add("MCP "+tool.Name, tool.Name, permission, p, tool); err != nil {
				return ServiceCatalog{}, err
			}
		}
		if hasResources {
			seen := map[string]struct{}{}
			for res, err := range session.Resources(ctx, nil) {
				if err != nil {
					return ServiceCatalog{}, err
				}
				if res == nil || strings.TrimSpace(res.URI) == "" {
					return ServiceCatalog{}, errors.New("MCP resource requires a URI")
				}
				if _, dup := seen[res.URI]; dup {
					return ServiceCatalog{}, fmt.Errorf("duplicate MCP resource %s", res.URI)
				}
				if err := checkResource(res); err != nil {
					return ServiceCatalog{}, err
				}
				seen[res.URI] = struct{}{}
				out.Resources = append(out.Resources, res)
			}
			slices.SortFunc(out.Resources, func(a, b *mcp.Resource) int {
				return cmp.Compare(a.URI, b.URI)
			})
		}
	}
	return out, nil
}

// Validate schemas before passing external definitions to Server.AddTool,
// which treats an invalid definition as a programming error.
func checkTool(tool *mcp.Tool) (err error) {
	defer func() {
		if recover() != nil {
			err = fmt.Errorf("invalid definition for MCP %s", tool.Name)
		}
	}()
	s := mcp.NewServer(&mcp.Implementation{Name: "validate", Version: "1"}, &mcp.ServerOptions{Logger: slog.New(slog.DiscardHandler)})
	s.AddTool(tool, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return nil, errors.New("metadata only")
	})
	return nil
}

// Validate resource URIs before passing external definitions to Server.AddResource,
// which panics on malformed or relative URIs.
func checkResource(res *mcp.Resource) (err error) {
	defer func() {
		if recover() != nil {
			err = fmt.Errorf("invalid MCP resource %s", res.URI)
		}
	}()
	s := mcp.NewServer(&mcp.Implementation{Name: "validate", Version: "1"}, &mcp.ServerOptions{Logger: slog.New(slog.DiscardHandler)})
	s.AddResource(res, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return nil, errors.New("metadata only")
	})
	return nil
}
