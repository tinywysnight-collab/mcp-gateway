package catalog

import (
	"encoding/json"
	"strings"
)

// OpenAPI publishes the bindings of a read-only service. Call after registering
// the document endpoint and all operations on the business listener.
func (b *Bindings) OpenAPI(title string) ([]byte, error) {
	paths := map[string]map[string]any{}
	for name, op := range b.registered {
		method, path, _ := strings.Cut(name, " ")
		if method == "MCP" {
			continue
		}
		item := paths[path]
		if item == nil {
			item = map[string]any{}
			paths[path] = item
		}
		operation := map[string]any{
			"operationId": op.ID, "x-permission": op.Permission, "x-retry": op.Retry,
			"responses": map[string]any{"200": map[string]string{"description": "Successful response"}, "403": map[string]string{"description": "Access denied"}},
		}
		var params []map[string]any
		for _, part := range strings.Split(path, "/") {
			if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
				params = append(params, map[string]any{"name": part[1 : len(part)-1], "in": "path", "required": true, "schema": map[string]string{"type": "string"}})
			}
		}
		if len(params) > 0 {
			operation["parameters"] = params
		}
		item[strings.ToLower(method)] = operation
	}
	return json.Marshal(map[string]any{"openapi": "3.1.0", "info": map[string]string{"title": title, "version": "1.0.0"}, "paths": paths})
}
