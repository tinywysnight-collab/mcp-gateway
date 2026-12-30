package gateway

import (
	"fmt"
	"strings"
	"testing"

	"example.com/mcp-gateway/internal/testkit"
	"go.yaml.in/yaml/v3"
)

func checkOAuthMetadata(data []byte) error {
	var doc struct {
		Paths map[string]map[string]struct {
			ID         string `yaml:"operationId"`
			Permission string `yaml:"x-permission"`
			Retry      struct {
				Allowed *bool
				Max     *int `yaml:"maxRetries"`
			} `yaml:"x-retry"`
		}
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return err
	}
	ids := map[string]bool{}
	for _, op := range oauthOperations {
		method := strings.ToLower(op.Method)
		methods := doc.Paths[op.Path]
		entry, ok := methods[method]
		if !ok || op.Handle == nil || op.Permission == "" || ids[op.ID] || op.ID == "" || entry.ID != op.ID ||
			entry.Permission != op.Permission || !op.Retry.Valid(op.Method) || entry.Retry.Allowed == nil || entry.Retry.Max == nil ||
			*entry.Retry.Allowed != op.Retry.Allowed || *entry.Retry.Max != op.Retry.MaxRetries {
			return fmt.Errorf("OAuth binding mismatch for %s %s", op.Method, op.Path)
		}
		ids[op.ID] = true
		delete(methods, method)
	}
	for path, methods := range doc.Paths {
		for method := range methods {
			return fmt.Errorf("unexpected operation %s %s", method, path)
		}
	}
	return nil
}

func TestPermissionMetadataOAuth(t *testing.T) {
	data := testkit.Read(t, "../../review/oauth.openapi.yaml")
	testkit.Check(t, checkOAuthMetadata(data))
	for _, tc := range []struct{ field, bad string }{
		{"x-permission: oauth.token.exchange", ""},
		{"oauth.token.exchange", "oauth.callback"},
		{"/oauth/token:", "/wrong:"},
		{"operationId: token", "operationId: callback"},
		{"maxRetries: 3", "maxRetries: 0"},
		{"allowed: true, ", ""},
		{"  /oauth/token:", "  /extra:\n    post: {}\n  /oauth/token:"},
		{"  /oauth/token:", "  /oauth/token: {}\n  /oauth/token:"},
	} {
		if err := checkOAuthMetadata([]byte(strings.Replace(string(data), tc.field, tc.bad, 1))); err == nil {
			t.Errorf("accepted invalid metadata %q", tc.bad)
		}
	}
}
