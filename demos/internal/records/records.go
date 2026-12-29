// Package records is the shared, read-only handler for the two synthetic demos.
// Each process supplies its own operations, record keys and owner assignments.
package records

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"example.com/mcp-gateway/sdk/catalog"
	"example.com/mcp-gateway/sdk/config"
	"example.com/mcp-gateway/sdk/host"
	"example.com/mcp-gateway/sdk/restresponse"
	"example.com/mcp-gateway/sdk/service"
	"example.com/mcp-gateway/sdk/telemetry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Definition struct {
	Name, Path, Field, Permission, Get, List, AlexRecord, SamRecord string
	IDPrefix                                                        string
	Instructions                                                    string
	ListTitle, GetTitle                                             string
	ListDescription, GetDescription, FieldDescription               string
	Build                                                           func(id string) any
}

func (d Definition) Run(ctx context.Context, args []string) error {
	cfg, err := ConfigArgs(d.Name, args)
	if err != nil {
		return host.Fail(config.Component(err), err)
	}
	s, err := service.New(ctx, d.Name, cfg.Service, nil)
	if err != nil {
		return err
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go s.Keys.Watch(ctx, s.Monitor.Events())
	handler, _, err := d.Register(s, cfg)
	if err != nil {
		return err
	}
	return s.Run(ctx, handler)
}

func (d Definition) resource(c catalog.Call) (string, string, bool) {
	if c.ID != d.List && c.ID != d.Get {
		return "", "", false
	}
	if c.REST != nil {
		if c.ID == d.List {
			return "", "", true
		}
		id := c.REST.PathValue(d.Field)
		return d.Field, id, id != ""
	}
	var args map[string]json.RawMessage
	if len(c.Tool.Params.Arguments) > 0 && json.Unmarshal(c.Tool.Params.Arguments, &args) != nil {
		return "", "", false
	}
	if c.ID == d.List {
		return "", "", len(args) == 0
	}
	var id string
	ok := len(args) == 1 && json.Unmarshal(args[d.Field], &id) == nil && id != ""
	return d.Field, id, ok
}

type owner struct{ tenant, subject string }

// Derive the same synthetic record on every replica. Each lookup is scoped
// to the verified principal. The public number is never an authorization grant.
func (d Definition) generatedID(user owner) string {
	sum := sha256.Sum256([]byte(d.Name + "\x00" + user.tenant + "\x00" + user.subject))
	return fmt.Sprintf("%s%018d", d.IDPrefix, binary.BigEndian.Uint64(sum[:8])%1_000_000_000_000_000_000)
}

func (d Definition) Register(s *service.Service, c Config) (http.Handler, *catalog.Bindings, error) {
	owners := map[owner]string{{"local", "u-17"}: d.AlexRecord, {"local", "u-23"}: d.SamRecord}
	if c.DemoAlex != "" && c.DemoSam != "" {
		owners[owner{c.DemoTenant, c.DemoAlex}] = d.AlexRecord
		owners[owner{c.DemoTenant, c.DemoSam}] = d.SamRecord
	}
	build := d.Build
	if build == nil {
		build = func(id string) any { return map[string]string{d.Field: id} }
	}
	visible := func(ctx context.Context) (any, int) {
		req := service.Current(ctx)
		id := req.ResourceID
		user := owner{req.User.Tenant, req.User.ID}
		mine := owners[user]
		if mine == "" && c.AutoDemoRecords && user.tenant == c.DemoTenant && user.subject != "" {
			mine = d.generatedID(user)
		}
		if id == "" {
			list := []any{}
			if mine != "" {
				list = append(list, build(mine))
			}
			return list, 200
		}
		if id == mine {
			return build(id), 200
		}
		if id != d.AlexRecord && id != d.SamRecord {
			return nil, 404
		}
		a := telemetry.Current(ctx)
		a.Decision = "deny"
		a.Outcome = "denied"
		a.Reason = "not_owner"
		return nil, 403
	}
	rest := http.NewServeMux()
	tools := s.ToolServerWithInstructions(d.Name, d.Instructions)
	b := s.Bindings(d.resource)
	var document []byte
	b.REST(rest, "GET /openapi.json", "read_openapi", "catalog.read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(document)
	}))
	business := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		result, status := visible(r.Context())
		switch status {
		case 200:
			_ = restresponse.OK(r.Context(), w, result)
		case 404:
			_ = restresponse.Fail(r.Context(), w, 404, strings.ToUpper(strings.TrimSuffix(d.Field, "ID"))+"_NOT_FOUND", "Record not found.")
		default:
			_ = restresponse.Fail(r.Context(), w, 403, "ACCESS_DENIED", "Access denied.")
		}
	})
	b.REST(rest, "GET "+d.Path, d.List, d.Permission, business)
	b.REST(rest, "GET "+d.Path+"/{"+d.Field+"}", d.Get, d.Permission, business)
	handler := func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		result, status := visible(ctx)
		if status != 200 {
			msg := "Access denied."
			if status == 404 {
				msg = "Record not found."
			}
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}, nil
		}
		data, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}}, nil
	}
	listDesc := d.ListDescription
	if listDesc == "" {
		listDesc = "List your " + d.Name + " records."
	}
	getDesc := d.GetDescription
	if getDesc == "" {
		getDesc = "Read one of your " + d.Name + " records by ID."
	}
	fieldSchema := map[string]any{"type": "string", "minLength": 1}
	if d.FieldDescription != "" {
		fieldSchema["description"] = d.FieldDescription
	}
	closed := false
	readOnly := func(title string) *mcp.ToolAnnotations {
		return &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, IdempotentHint: true, DestructiveHint: &closed, OpenWorldHint: &closed}
	}
	b.Tool(tools, &mcp.Tool{
		Name: d.List, Title: d.ListTitle, Description: listDesc, Annotations: readOnly(d.ListTitle),
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
	}, d.Permission, handler)
	b.Tool(tools, &mcp.Tool{
		Name: d.Get, Title: d.GetTitle, Description: getDesc, Annotations: readOnly(d.GetTitle),
		InputSchema: map[string]any{
			"type": "object", "properties": map[string]any{d.Field: fieldSchema}, "required": []string{d.Field}, "additionalProperties": false,
		},
	}, d.Permission, handler)
	var err error
	document, err = b.OpenAPI(d.Name)
	if err != nil {
		return nil, nil, err
	}
	return s.Handler(rest, tools), b, nil
}
