// Package catalog registers REST and MCP operations with permission and retry
// metadata and verifies published OpenAPI and tools/list catalogs against them.
package catalog

import (
	"bytes"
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
	"sync/atomic"
	"time"

	"example.com/mcp-gateway/internal/retry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"
)

type RetryPolicy = retry.Policy

var DefaultRetry = retry.Default

const MetaKey = "com.example/permission"
const RetryKey = "com.example/retry"
const ResourcePrefix = "MCP-RESOURCE "

type Endpoint struct {
	Address, OpenAPI, MCP string
}

type Operation struct {
	Publication
	ID, Permission string
	Retry          RetryPolicy
	Tool           *mcp.Tool // Immutable, complete definition for a discovered tool.
}

// Quarantine describes one invalid operation or resource isolated during
// runtime discovery without taking down the rest of the service.
type Quarantine struct {
	Operation string
	Reason    string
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
	var fields map[string]json.RawMessage
	var allowed *bool
	var maxRetries *int
	b, err := json.Marshal(value)
	if err != nil || json.Unmarshal(b, &fields) != nil ||
		json.Unmarshal(fields["allowed"], &allowed) != nil || allowed == nil ||
		json.Unmarshal(fields["maxRetries"], &maxRetries) != nil || maxRetries == nil {
		return RetryPolicy{}, errors.New("retry metadata needs allowed and maxRetries")
	}
	return RetryPolicy{Allowed: *allowed, MaxRetries: *maxRetries}, nil
}

// Keys are "GET /orders/{orderID}" or "MCP get_order".
type Operations map[string]Operation

func validatePermission(name, id, permission string, tool *mcp.Tool) string {
	if strings.TrimSpace(id) == "" || strings.ContainsAny(id, "* \t\n\r") {
		return "invalid_operation_id"
	}
	method, path, _ := strings.Cut(name, " ")
	if permission == "auth.login" || permission == "metrics.read" ||
		(permission == "catalog.read" && (method != http.MethodGet || tool != nil || !strings.HasPrefix(strings.TrimSpace(path), "/") || id != "read_openapi")) {
		return "reserved_permission"
	}
	if strings.TrimSpace(permission) == "" || strings.ContainsAny(permission, "* \t\r\n") {
		return "invalid_permission"
	}
	return ""
}

func (ops Operations) add(name, id, permission string, policy RetryPolicy, tool *mcp.Tool) error {
	switch validatePermission(name, id, permission, tool) {
	case "invalid_operation_id":
		return fmt.Errorf("%s requires an operation ID", name)
	case "reserved_permission":
		return fmt.Errorf("%s uses a reserved permission", name)
	case "invalid_permission":
		return fmt.Errorf("%s requires one explicit permission", name)
	}
	if _, ok := ops[name]; ok {
		return fmt.Errorf("duplicate operation %s", name)
	}
	method, _, _ := strings.Cut(name, " ")
	if !policy.Valid(method) {
		return fmt.Errorf("invalid retry policy for %s", name)
	}
	if method != "MCP" && method != "MCP-RESOURCE" {
		for other, op := range ops {
			if !strings.HasPrefix(other, "MCP ") && !strings.HasPrefix(other, ResourcePrefix) && op.ID == id {
				return fmt.Errorf("duplicate operation ID %s for %s and %s", id, name, other)
			}
		}
	}
	ops[name] = Operation{ID: id, Permission: permission, Retry: policy, Tool: tool}
	return nil
}

// Check compares the public metadata to the contracts bound to the handlers.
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
		bound, err := want.Publication.normalizedCopy()
		if err != nil {
			return fmt.Errorf("%s invalid registration: %w", name, err)
		}
		published, err := got.Publication.normalizedCopy()
		if err != nil || bound.Expose != published.Expose || bound.ResourceParam != published.ResourceParam ||
			!slices.Equal(bound.Groups, published.Groups) || !slices.Equal(bound.Modes, published.Modes) {
			return fmt.Errorf("%s publication mismatch: declared %+v, handler requires %+v", name, published, bound)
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
	_, err := readDocument(reader, ops, warn, false)
	return err
}

func readDocument(reader io.Reader, ops Operations, warn func(string), quarantineInvalid bool) ([]Quarantine, error) {
	var doc struct {
		OpenAPI string
		Paths   map[string]map[string]yaml.Node
	}
	decoder := yaml.NewDecoder(reader)
	if err := decoder.Decode(&doc); err != nil || decoder.Decode(new(any)) != io.EOF || !strings.HasPrefix(doc.OpenAPI, "3.") || doc.Paths == nil {
		return nil, errors.New("expected an OpenAPI 3 document with paths")
	}
	var quarantined []Quarantine
	addQ := func(op, reason string) {
		quarantined = append(quarantined, Quarantine{Operation: op, Reason: reason})
	}
	// Track seen REST operation IDs so duplicates quarantine both members.
	seenID := map[string]string{}
	dupIDs := map[string]bool{}

	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	for _, path := range paths {
		item := doc.Paths[path]
		if _, ref := item["$ref"]; ref {
			return nil, errors.New("provide a resolved OpenAPI document")
		}
		methods := make([]string, 0, len(item))
		for m := range item {
			methods = append(methods, m)
		}
		slices.Sort(methods)
		for _, method := range methods {
			node := item[method]
			switch method {
			case "get", "post", "put", "delete", "patch", "head", "options", "trace", "query":
				var op struct {
					ID         any               `yaml:"operationId"`
					Security   *[]map[string]any `yaml:"security"`
					Permission any               `yaml:"x-permission"`
					Retry      any               `yaml:"x-retry"`
					Expose     yaml.Node         `yaml:"x-gateway-expose"`
					Param      yaml.Node         `yaml:"x-resource-param"`
					Modes      yaml.Node         `yaml:"x-auth-modes"`
				}
				name := strings.ToUpper(method) + " " + path
				if err := node.Decode(&op); err != nil {
					if !quarantineInvalid {
						return nil, errors.New("invalid OpenAPI operation")
					}
					addQ(name, "invalid_operation")
					continue
				}
				permission, _ := op.Permission.(string)
				id, _ := op.ID.(string)
				if op.Security != nil {
					anon := len(*op.Security) == 0
					for _, req := range *op.Security {
						if len(req) == 0 {
							anon = true
						}
					}
					if anon {
						if !quarantineInvalid {
							return nil, fmt.Errorf("%s cannot be anonymous", name)
						}
						addQ(name, "anonymous_security")
						continue
					}
				}
				pub, err := restPublication(op.Expose, op.Param, op.Modes)
				if err != nil || (permission == "catalog.read" && pub.Expose) {
					if !quarantineInvalid {
						return nil, fmt.Errorf("%s: invalid publication metadata", name)
					}
					addQ(name, "invalid_publication")
					continue
				}
				p, err := parseRetry(op.Retry)
				if m, ok := op.Retry.(map[string]any); ok {
					if _, isFloat := m["maxRetries"].(float64); isFloat {
						err = errors.New("retry metadata needs allowed and maxRetries")
					}
				}
				if err != nil || !p.Valid(strings.ToUpper(method)) {
					if warn == nil {
						return nil, fmt.Errorf("%s: invalid retry policy", name)
					}
					warn(name)
					p = RetryPolicy{}
				}
				if !quarantineInvalid {
					if err := ops.add(name, id, permission, p, nil); err != nil {
						return nil, err
					}
					bound := ops[name]
					bound.Publication = pub
					ops[name] = bound
					continue
				}
				if reason := validatePermission(name, id, permission, nil); reason != "" {
					addQ(name, reason)
					continue
				}
				if dupIDs[id] {
					addQ(name, "duplicate_operation_id")
					continue
				}
				if prev, exists := seenID[id]; exists {
					delete(ops, prev)
					dupIDs[id] = true
					addQ(prev, "duplicate_operation_id")
					addQ(name, "duplicate_operation_id")
					continue
				}
				seenID[id] = name
				ops[name] = Operation{ID: id, Permission: permission, Retry: p, Publication: pub}
			case "additionalOperations":
				if !quarantineInvalid {
					return nil, errors.New("custom HTTP methods are unsupported in this example")
				}
				addQ("ADDITIONAL "+path, "unsupported_method")
			}
		}
	}
	return quarantined, nil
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
	sc, _, _, err := readService(ctx, c, s, false, warn, false)
	return sc, err
}

// ReadServiceRuntime runs runtime discovery with per-operation and per-resource
// quarantine instead of whole-service eviction on individual metadata defects,
// and reports whether an MCP upstream assigned a stateful Mcp-Session-Id.
func ReadServiceRuntime(ctx context.Context, c *http.Client, s Endpoint, anonymous bool, warn func(string)) (ServiceCatalog, []Quarantine, bool, error) {
	return readService(ctx, c, s, anonymous, warn, true)
}

type mcpDiscoveryStatusTransport struct {
	next    http.RoundTripper
	failure atomic.Pointer[error]
}

// The SDK converts JSON response read errors to text. Preserve the transport
// cause so an interrupted page is distinct from a malformed, complete page.
type mcpDiscoveryBody struct {
	io.ReadCloser
	transport *mcpDiscoveryStatusTransport
	deadline  time.Time
}

func (b *mcpDiscoveryBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		cause := err
		// net/http may report a plain request-canceled error here before
		// http.Client wraps the body read as a timeout.
		if !b.deadline.IsZero() && !time.Now().Before(b.deadline) {
			cause = context.DeadlineExceeded
		}
		b.transport.failure.Store(&cause)
	}
	return n, err
}

func (t *mcpDiscoveryStatusTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.next
	if base == nil {
		base = http.DefaultTransport
	}
	res, err := base.RoundTrip(req)
	t.failure.Store(nil)
	if res != nil {
		if res.StatusCode >= 400 {
			var cause error = OpenAPIStatus(res.StatusCode)
			t.failure.Store(&cause)
		} else if res.Body != nil {
			deadline, _ := req.Context().Deadline()
			res.Body = &mcpDiscoveryBody{ReadCloser: res.Body, transport: t, deadline: deadline}
		}
	}
	return res, err
}

type mcpDiscoveryError struct {
	step string
	error
}

func (e mcpDiscoveryError) Unwrap() error { return e.error }

func wrapMCPDiscoveryErr(t *mcpDiscoveryStatusTransport, step string, err error) error {
	if err == nil || t == nil {
		return err
	}
	if cause := t.failure.Load(); cause != nil {
		err = *cause
	}
	return mcpDiscoveryError{step, err}
}

func readService(ctx context.Context, c *http.Client, s Endpoint, anonymous bool, warn func(string), quarantineInvalid bool) (ServiceCatalog, []Quarantine, bool, error) {
	ops := Operations{}
	out := ServiceCatalog{Operations: ops}
	var quarantined []Quarantine
	addQ := func(op, reason string) {
		quarantined = append(quarantined, Quarantine{Operation: op, Reason: reason})
	}
	var stateful bool

	base := "https://" + s.Address
	if s.OpenAPI != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+s.OpenAPI, nil)
		if err != nil {
			return ServiceCatalog{}, nil, false, err
		}
		res, err := c.Do(req)
		if err != nil {
			return ServiceCatalog{}, nil, false, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return ServiceCatalog{}, nil, false, OpenAPIStatus(res.StatusCode)
		}
		// The YAML decoder turns transport errors into parse errors. Finish a
		// bounded read first so an interrupted refresh keeps its real cause.
		const maxDocumentSize = 8 << 20
		body, err := io.ReadAll(io.LimitReader(res.Body, maxDocumentSize+1))
		if err != nil {
			return ServiceCatalog{}, nil, false, err
		}
		if len(body) > maxDocumentSize {
			return ServiceCatalog{}, nil, false, errors.New("OpenAPI document exceeds 8 MiB")
		}
		q, err := readDocument(bytes.NewReader(body), ops, warn, quarantineInvalid)
		if err != nil {
			return ServiceCatalog{}, nil, false, err
		}
		quarantined = append(quarantined, q...)
	}
	if s.MCP != "" {
		statusTransport := &mcpDiscoveryStatusTransport{next: c.Transport}
		mcpHTTPClient := *c
		mcpHTTPClient.Transport = statusTransport
		client := mcp.NewClient(&mcp.Implementation{Name: "gateway-catalog", Version: "1.0"}, &mcp.ClientOptions{Logger: slog.New(slog.DiscardHandler)})
		session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: base + s.MCP, HTTPClient: &mcpHTTPClient, DisableStandaloneSSE: true}, nil)
		if err != nil {
			return ServiceCatalog{}, nil, false, wrapMCPDiscoveryErr(statusTransport, "mcp_connect", err)
		}
		defer session.Close()
		stateful = session.ID() != ""
		var hasResources bool
		if initRes := session.InitializeResult(); initRes != nil {
			out.Instructions = strings.TrimSpace(initRes.Instructions)
			hasResources = initRes.Capabilities != nil && initRes.Capabilities.Resources != nil
		}
		seenTools := map[string]bool{}
		dupTools := map[string]bool{}
		for tool, err := range session.Tools(ctx, nil) {
			if err != nil {
				return ServiceCatalog{}, nil, stateful, wrapMCPDiscoveryErr(statusTransport, "tools/list", err)
			}
			if tool == nil {
				return ServiceCatalog{}, nil, stateful, errors.New("missing MCP tool")
			}
			opName := "MCP " + tool.Name
			pub, pubErr := toolPublication(tool)
			permission, _ := tool.Meta[MetaKey].(string)
			p, e := parseRetry(tool.Meta[RetryKey])
			if !quarantineInvalid {
				if pubErr != nil {
					return ServiceCatalog{}, nil, stateful, fmt.Errorf("MCP %s: %w", tool.Name, pubErr)
				}
				if e != nil {
					return ServiceCatalog{}, nil, stateful, fmt.Errorf("MCP %s: %w", tool.Name, e)
				}
				if err := checkTool(tool); err != nil {
					return ServiceCatalog{}, nil, stateful, err
				}
				if err := ops.add(opName, tool.Name, permission, p, tool); err != nil {
					return ServiceCatalog{}, nil, stateful, err
				}
				bound := ops[opName]
				bound.Publication = pub
				ops[opName] = bound
				continue
			}
			if dupTools[opName] {
				addQ(opName, "duplicate_tool")
				continue
			}
			if seenTools[opName] {
				delete(ops, opName)
				dupTools[opName] = true
				addQ(opName, "duplicate_tool")
				continue
			}
			seenTools[opName] = true
			if pubErr != nil {
				addQ(opName, "invalid_publication")
				continue
			}
			if e != nil || !p.Valid("MCP") {
				addQ(opName, "invalid_retry")
				continue
			}
			if err := checkTool(tool); err != nil {
				addQ(opName, "invalid_tool")
				continue
			}
			if reason := validatePermission(opName, tool.Name, permission, tool); reason != "" {
				addQ(opName, reason)
				continue
			}
			ops[opName] = Operation{ID: tool.Name, Permission: permission, Retry: p, Tool: tool, Publication: pub}
		}
		if hasResources {
			seenRes := map[string]int{}
			dupRes := map[string]bool{}
			resList := []*mcp.Resource{}
			for res, err := range session.Resources(ctx, nil) {
				if err != nil {
					return ServiceCatalog{}, nil, stateful, wrapMCPDiscoveryErr(statusTransport, "resources/list", err)
				}
				if res == nil || strings.TrimSpace(res.URI) == "" {
					if !quarantineInvalid {
						return ServiceCatalog{}, nil, stateful, errors.New("MCP resource requires a URI")
					}
					addQ(ResourcePrefix+"<empty>", "invalid_resource_uri")
					continue
				}
				opName := ResourcePrefix + res.URI
				if !quarantineInvalid {
					if _, dup := seenRes[res.URI]; dup {
						return ServiceCatalog{}, nil, stateful, fmt.Errorf("duplicate MCP resource %s", res.URI)
					}
					if err := checkResource(res); err != nil {
						return ServiceCatalog{}, nil, stateful, err
					}
					if res.Meta != nil {
						if rawPerm, hasPerm := res.Meta[MetaKey]; hasPerm {
							perm, _ := rawPerm.(string)
							if err := ops.add(opName, res.URI, perm, DefaultRetry("MCP"), nil); err != nil {
								return ServiceCatalog{}, nil, stateful, err
							}
						}
					}
					seenRes[res.URI] = len(resList)
					resList = append(resList, res)
					continue
				}
				if dupRes[res.URI] {
					addQ(opName, "duplicate_resource")
					continue
				}
				if prevIdx, dup := seenRes[res.URI]; dup {
					delete(ops, opName)
					if prevIdx >= 0 && prevIdx < len(resList) {
						resList[prevIdx] = nil
					}
					dupRes[res.URI] = true
					addQ(opName, "duplicate_resource")
					continue
				}
				seenRes[res.URI] = -1
				if err := checkResource(res); err != nil {
					addQ(opName, "invalid_resource")
					continue
				}
				if !anonymous {
					var perm string
					if res.Meta != nil {
						perm, _ = res.Meta[MetaKey].(string)
					}
					if reason := validatePermission(opName, res.URI, perm, nil); reason != "" {
						addQ(opName, "invalid_resource_permission")
						continue
					}
					ops[opName] = Operation{ID: res.URI, Permission: perm, Retry: DefaultRetry("MCP")}
				} else if res.Meta != nil {
					if rawPerm, hasPerm := res.Meta[MetaKey]; hasPerm {
						perm, _ := rawPerm.(string)
						if reason := validatePermission(opName, res.URI, perm, nil); reason != "" {
							addQ(opName, "invalid_resource_permission")
							continue
						}
						ops[opName] = Operation{ID: res.URI, Permission: perm, Retry: DefaultRetry("MCP")}
					}
				}
				seenRes[res.URI] = len(resList)
				resList = append(resList, res)
			}
			for _, res := range resList {
				if res != nil {
					out.Resources = append(out.Resources, res)
				}
			}
			slices.SortFunc(out.Resources, func(a, b *mcp.Resource) int {
				return cmp.Compare(a.URI, b.URI)
			})
		}
	}
	slices.SortFunc(quarantined, func(a, b Quarantine) int {
		if c := cmp.Compare(a.Operation, b.Operation); c != 0 {
			return c
		}
		return cmp.Compare(a.Reason, b.Reason)
	})
	quarantined = slices.Compact(quarantined)
	return out, quarantined, stateful, nil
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
