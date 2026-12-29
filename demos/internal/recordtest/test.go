// Package recordtest exercises the handler registration used by each demo binary.
package recordtest

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/mcp-gateway/demos/internal/records"
	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/sdk/catalog"
	"example.com/mcp-gateway/sdk/service"
	"example.com/mcp-gateway/sdk/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fixture struct {
	url                     string
	bind                    *catalog.Bindings
	client, reader, monitor *http.Client
	signer                  *auth.Signer
	audience                string
	local                   string
}

// AddEntraOwners gives both demos the same synthetic owners as the test issuer.
func AddEntraOwners(t *testing.T, file string) {
	t.Helper()
	const owners = "\ndemoTenant: " + testkit.Tenant + "\ndemoAlex: entra-alex\ndemoSam: entra-sam\n"
	testkit.Write(t, file, append(testkit.Read(t, file), owners...))
}

func start(t *testing.T, d records.Definition) *fixture {
	t.Helper()
	dir := t.TempDir()
	testkit.Check(t, demokit.Generate(dir, "../../review", demokit.DefaultPorts()))
	file := filepath.Join(dir, d.Name, d.Name+".yaml")
	AddEntraOwners(t, file)
	cfg, err := records.ConfigArgs(d.Name, []string{"--config=" + file})
	testkit.Check(t, err)
	other := "support"
	if d.Name == "support" {
		other = "order"
	}
	rules := testkit.Read(t, cfg.Permissions)
	grant := "    " + d.Name + ":\n"
	testkit.Write(t, cfg.Permissions, bytes.Replace(rules, []byte(grant), []byte(grant+"        - {caller: "+demokit.DNS(other)+", action: catalog.read}\n"), 1))
	s, err := service.New(t.Context(), d.Name, cfg.Service, io.Discard)
	testkit.Check(t, err)
	t.Cleanup(s.Close)
	h, bind, err := d.Register(s, cfg)
	testkit.Check(t, err)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = s.TLS.ServerTLS(s.Rules.Admit)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	gateway, err := config.GatewayArgs([]string{"--config=" + filepath.Join(dir, "gateway/gateway.yaml"), "--auth-mode=local"})
	testkit.Check(t, err)
	signer, err := auth.NewSigner(gateway.Internal)
	testkit.Check(t, err)
	local, err := auth.NewLocal(t.Context(), *gateway.Local)
	testkit.Check(t, err)
	var login struct{ Username, Password string }
	testkit.Check(t, json.Unmarshal(testkit.Read(t, filepath.Join(dir, "client/alex.json")), &login))
	token, _, err := local.Login(login.Username, login.Password)
	testkit.Check(t, err)
	return &fixture{srv.URL, bind, testkit.Client(t, dir, "gateway", cfg.TLS.DNS), testkit.Client(t, dir, other, cfg.TLS.DNS), testkit.Client(t, dir, "client", cfg.TLS.DNS), signer, cfg.Audience, token}
}

func PermissionMetadata(t *testing.T, d records.Definition) {
	t.Helper()
	f := start(t, d)
	ops, err := catalog.Read(t.Context(), f.reader, catalog.Endpoint{Address: strings.TrimPrefix(f.url, "https://"), OpenAPI: "/openapi.json", MCP: "/mcp"})
	testkit.Check(t, err)
	testkit.Check(t, f.bind.Check(ops))
	if _, ok := ops["GET /metrics"]; ok {
		t.Fatal("scrape path in business metadata")
	}
	for key, entry := range ops {
		delete(ops, key)
		if err = f.bind.Check(ops); err == nil || !strings.Contains(err.Error(), key) {
			t.Fatalf("missing %s", key)
		}
		bad := entry
		bad.Permission = ""
		ops[key] = bad
		if f.bind.Check(ops) == nil {
			t.Fatal("blank permission", key)
		}
		bad.Permission = "incorrect"
		ops[key] = bad
		if f.bind.Check(ops) == nil {
			t.Fatal("wrong permission", key)
		}
		ops[key] = entry
	}
	testkit.Request(t, f.reader, "GET", f.url+d.Path, "", nil, 403)
	testkit.Request(t, f.monitor, "GET", f.url+"/openapi.json", "", nil, 403)
	testkit.Request(t, f.reader, "GET", f.url+"/metrics", "", nil, 404)
	s := testkit.Session(t, f.reader, f.url+"/mcp", "", "")
	if _, err = s.CallTool(t.Context(), &mcp.CallToolParams{Name: d.List}); err == nil {
		t.Fatal("catalog reader executed tool")
	}
}

func OwnerAndScope(t *testing.T, d records.Definition) {
	t.Helper()
	f := start(t, d)
	ctx := t.Context()
	token := func(tenant, user, action, op, id string) string {
		raw, err := f.signer.Internal(auth.User{Tenant: tenant, ID: user, Name: "alex", Expires: time.Now().Add(time.Minute)}, f.audience, auth.Scope{Operation: op, Action: action, ResourceID: id})
		testkit.Check(t, err)
		return raw
	}
	detail := func(id string) string { return token("local", "u-17", d.Permission, d.Get, id) }
	checkList := func(data []byte, want string) {
		t.Helper()
		var rows []map[string]any
		testkit.Check(t, json.Unmarshal(data, &rows))
		if rows == nil || (want == "" && len(rows) != 0) || (want != "" && (len(rows) != 1 || rows[0][d.Field] != want)) {
			t.Fatalf("unexpected owner list for %s: %s", d.Field, data)
		}
		if want != "" {
			for _, required := range []string{"status", "statusLabel", "createdAt", "updatedAt", "tags"} {
				if rows[0][required] == nil {
					t.Fatalf("missing rich field %s in %s payload", required, d.Name)
				}
			}
			if d.Field == "orderID" && (rows[0]["items"] == nil || rows[0]["shipping"] == nil || rows[0]["timeline"] == nil || rows[0]["total"] == nil) {
				t.Fatalf("missing rich order sections: %s", data)
			}
			if d.Field == "ticketID" && (rows[0]["subject"] == nil || rows[0]["sla"] == nil || rows[0]["comments"] == nil || rows[0]["checklist"] == nil) {
				t.Fatalf("missing rich ticket sections: %s", data)
			}
		}
	}
	for _, tc := range []struct{ tenant, id, want, other string }{
		{"local", "u-17", d.AlexRecord, d.SamRecord}, {"local", "u-23", d.SamRecord, d.AlexRecord},
		{testkit.Tenant, "entra-alex", d.AlexRecord, d.SamRecord}, {testkit.Tenant, "u-17", "", d.AlexRecord},
	} {
		list := token(tc.tenant, tc.id, d.Permission, d.List, "")
		_, b := testkit.Request(t, f.client, "GET", f.url+d.Path, list, nil, 200)
		var envelope struct{ Data json.RawMessage }
		testkit.Check(t, json.Unmarshal(b, &envelope))
		checkList(envelope.Data, tc.want)
		sess := testkit.Session(t, f.client, f.url+"/mcp", list, "")
		result, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: d.List})
		testkit.Check(t, err)
		if result.IsError {
			t.Fatal("authorized list failed")
		}
		if len(result.Content) != 1 {
			t.Fatal("expected exactly one result")
		}
		content, ok := result.Content[0].(*mcp.TextContent)
		if !ok {
			t.Fatal("expected JSON text")
		}
		checkList([]byte(content.Text), tc.want)
		if tc.want != "" {
			testkit.Request(t, f.client, "GET", f.url+d.Path+"/"+tc.want, token(tc.tenant, tc.id, d.Permission, d.Get, tc.want), nil, 200)
		}
		testkit.Request(t, f.client, "GET", f.url+d.Path+"/"+tc.other, token(tc.tenant, tc.id, d.Permission, d.Get, tc.other), nil, 403)
	}
	for _, bad := range []string{"", f.local, detail(d.SamRecord), token("local", "u-17", d.Permission, d.List, ""), token("local", "u-17", "incorrect", d.Get, d.AlexRecord)} {
		h, b := testkit.Request(t, f.client, "GET", f.url+d.Path+"/"+d.AlexRecord, bad, nil, 403)
		if h.Get("Content-Type") != "application/problem+json" || !bytes.Contains(b, []byte(h.Get("X-Trace-Id"))) || !bytes.Contains(b, []byte("ACCESS_DENIED")) {
			t.Fatal("invalid denial")
		}
	}
	testkit.Request(t, f.client, "GET", f.url+d.Path+"/unknown", detail("unknown"), nil, 404)
	good := detail(d.AlexRecord)
	testkit.Request(t, f.reader, "GET", f.url+d.Path+"/"+d.AlexRecord, good, nil, 403)
	// Keep the session and transport, changing only this call's bearer token.
	var current atomic.Value
	current.Store(good)
	c := *f.client
	c.Transport = testkit.RoundTrip(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", "Bearer "+current.Load().(string))
		return f.client.Transport.RoundTrip(r)
	})
	sess := testkit.Session(t, &c, f.url+"/mcp", "", "")
	call := func(session *mcp.ClientSession, id string) (*mcp.CallToolResult, error) {
		return session.CallTool(ctx, &mcp.CallToolParams{Name: d.Get, Arguments: map[string]string{d.Field: id}})
	}
	result, err := call(sess, d.AlexRecord)
	testkit.Check(t, err)
	if result.IsError {
		t.Fatal("authorized resource failed")
	}
	if _, err = call(sess, d.SamRecord); err == nil {
		t.Fatal("reused detail grant on different arguments")
	}
	current.Store(f.local)
	if _, err = call(sess, d.AlexRecord); err == nil {
		t.Fatal("client token on service listener")
	}
	current.Store(detail(d.SamRecord))
	result, err = call(sess, d.SamRecord)
	testkit.Check(t, err)
	if !result.IsError {
		t.Fatal("ownership check bypassed")
	}
	current.Store(token("local", "u-23", d.Permission, d.Get, d.SamRecord))
	result, err = call(sess, d.SamRecord)
	testkit.Check(t, err)
	if result.IsError {
		t.Fatal("second user retained previous identity")
	}
}
