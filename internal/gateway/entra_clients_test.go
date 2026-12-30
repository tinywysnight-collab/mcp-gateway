package gateway

import (
	"bytes"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"example.com/mcp-gateway/internal/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const otherClient = "44444444-4444-4444-8444-444444444444"

func TestClientLimitReachesDownstream(t *testing.T) {
	f := setup(t, "entra")
	file := filepath.Join(f.dir, "gateway", "permissions.yaml")
	doc := string(testkit.Read(t, file))
	update := func(version, role string) {
		t.Helper()
		next := strings.Replace(doc, "version: v1", "version: "+version, 1)
		if role != "" {
			next += "    \"" + otherClient + "\": [" + role + "]\n"
		}
		testkit.Write(t, file, []byte(next))
		_, err := f.g.Rules.Reload()
		testkit.Check(t, err)
	}
	check := func(want ...string) {
		t.Helper()
		u := f.upstream.lastUser.Swap(nil)
		if u == nil || u.Tenant != testkit.Tenant || u.ID != "entra-alex" || u.Username != "alex" ||
			!slices.Equal(u.Permissions, want) {
			t.Fatal("incorrect employee or permission intersection in verified internal token")
		}
	}
	update("v2", "OrderReader")
	full := f.provider.Token(t, nil)
	limited := f.provider.Token(t, map[string]any{"azp": otherClient, "azpacr": "2"})
	f.get(t, full, 200)
	check("order.read", "ticket.read")
	f.get(t, limited, 200)
	check("order.read")
	s := testkit.Session(t, f.c, f.url+"/mcp/orders", limited, "")
	params := &mcp.CallToolParams{Name: "get_order", Arguments: map[string]any{"orderID": "42"}}
	if _, err := s.CallTool(t.Context(), params); err != nil {
		t.Fatal(err)
	}
	check("order.read")
	update("v3", "SupportReader")
	f.get(t, limited, 403)
	if len(testkit.Tools(t, s)) != 0 {
		t.Fatal("withdrawn tool still listed")
	}
	if _, err := s.CallTool(t.Context(), params); err == nil || f.upstream.lastUser.Load() != nil {
		t.Fatal("withdrawn permission reached a business handler")
	}
	update("v4", "")
	f.get(t, limited, 403)
	testkit.Request(t, f.c, "POST", f.url+"/mcp/orders", limited, nil, 403)
	f.get(t, full, 200)
	check("order.read", "ticket.read")
	var allowed, denied bool
	for _, a := range parseAccessLogs(t, f.out.Text()) {
		if a["client_id"] == otherClient && a["user_id"] == "entra-alex" && a["auth_source"] == "entra_direct" {
			allowed = allowed || a["policy_version"] == "v2" && a["decision"] == "allow"
			denied = denied || a["policy_version"] == "v4" && a["reason"] == "client_not_allowed"
		}
	}
	if !allowed || !denied {
		t.Fatal("missing allow or revocation audit for the same user and application")
	}
}

func TestDirectEntraClientAdmission(t *testing.T) {
	f := setup(t, "entra")
	// Headers and claims that the broker never verified must not switch paths.
	c := *f.c
	c.Transport = testkit.RoundTrip(func(req *http.Request) (*http.Response, error) {
		r := req.Clone(req.Context())
		r.Header.Set("X-Client-ID", testkit.ClientID)
		r.Header.Set("X-Auth-Source", "broker")
		return f.c.Transport.RoundTrip(r)
	})
	for _, tc := range []struct {
		name, client, reason string
		claims               map[string]any
	}{
		{"unknown", otherClient, "client_not_allowed", map[string]any{"azp": otherClient, "roles": []string{"OrderReader"}}},
		{"gateway", testkit.Application, "client_not_allowed", map[string]any{"azp": testkit.Application}},
		{"missing ID", "", "client_not_allowed", map[string]any{"azp": nil}},
		{"malformed ID", "", "client_not_allowed", map[string]any{"azp": "private-client-marker"}},
		{"absent method", testkit.ClientID, "client_auth_required", map[string]any{"azpacr": nil}},
		{"public", testkit.ClientID, "client_auth_required", map[string]any{"azpacr": "0", "auth_source": "broker"}},
		{"unknown method", testkit.ClientID, "client_auth_required", map[string]any{"azpacr": "3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := f.provider.Token(t, tc.claims)
			h, body := testkit.Request(t, &c, "GET", f.url+"/orders/42", token, nil, 403)
			if !strings.HasPrefix(h.Get("Content-Type"), "application/problem+json") ||
				!bytes.Contains(body, []byte(`"ACCESS_DENIED"`)) || h.Get("X-Trace-Id") == "" ||
				!bytes.Contains(body, []byte(h.Get("X-Trace-Id"))) {
				t.Fatal("wrong REST client denial")
			}
			_, body = testkit.Request(t, &c, "POST", f.url+"/mcp/orders", token, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), 403)
			if len(body) != 0 {
				t.Fatal("unexpected MCP denial envelope")
			}
			logs := f.out.Text()
			if strings.Contains(logs, token) || strings.Contains(logs, "private-client-marker") || strings.Contains(logs, "X-Auth-Source") {
				t.Fatal("client rejection logged sensitive data")
			}
			entries := parseAccessLogs(t, logs)
			if len(entries) < 2 {
				t.Fatal("missing access log")
			}
			for _, a := range entries[len(entries)-2:] {
				if a["client_id"] != tc.client || a["auth_source"] != "entra_direct" ||
					a["user_id"] != "entra-alex" || a["tenant_id"] != testkit.Tenant || a["reason"] != tc.reason ||
					a["policy_version"] != "v1" || a["decision"] != "deny" || a["http_status"] != float64(403) {
					t.Fatal("missing verified identity or denial reason")
				}
			}
		})
	}
	if f.upstream.rest.Load() != 0 || f.upstream.calls.Load() != 0 {
		t.Fatal("unapproved application reached a business handler")
	}
	for _, method := range []string{"1", "2"} {
		f.get(t, f.provider.Token(t, map[string]any{"azpacr": method}), 200)
	}
}
