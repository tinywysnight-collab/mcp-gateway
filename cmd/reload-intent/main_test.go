package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/testkit"
	"go.yaml.in/yaml/v3"
)

func TestPublisherHistoryAndVerification(t *testing.T) {
	dir := t.TempDir()
	testkit.Check(t, os.Chmod(dir, 0700))
	o := options{action: "publish", cluster: "mcp", namespace: "business", monitoring: "observability", scope: "policy", artifact: filepath.Join(dir, "input"), history: dir, kubeContext: "test", timeout: time.Second}
	var observed []map[string]any
	// Serialize mutation with the in-process HTTP handler.
	var mu sync.Mutex
	complete := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		query := r.URL.Query().Get("query")
		if !strings.Contains(query, `marker="mcp-business-policy"`) || !strings.Contains(query, "timestamp(") {
			t.Error("unscoped or stale query")
		}
		results := observed
		if strings.Contains(query, "mcp_reload:complete") && !complete {
			results = nil
		}
		json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": results}})
	}))
	defer server.Close()
	o.prometheus = server.URL
	var out bytes.Buffer
	sent := 0
	send := func(_ context.Context, kctx string, body []byte) error {
		mu.Lock()
		defer mu.Unlock()
		sent++
		var doc struct {
			Metadata struct {
				Name, Namespace string
				Labels          map[string]string
			}
		}
		testkit.Check(t, yaml.Unmarshal(body, &doc))
		if kctx != "test" || doc.Metadata.Name != "mcp-business-policy" || doc.Metadata.Namespace != "observability" || len(doc.Metadata.Labels) != 2 || bytes.Contains(body, []byte("private-marker")) {
			t.Fatal("unexpected marker")
		}
		observed = []map[string]any{{"metric": map[string]string{"cluster": "mcp", "namespace": "business", "marker": doc.Metadata.Name, "desired_revision": doc.Metadata.Labels["monitoring.example.com/revision"], "urgency": doc.Metadata.Labels["monitoring.example.com/urgency"]}}}
		return nil
	}
	attempt := func(rev, extra string, ok bool) {
		t.Helper()
		testkit.Write(t, o.artifact, []byte("version: "+rev+"\nservices: {}\n# private-marker "+extra+"\n"))
		err := run(t.Context(), o, &out, send)
		if (err == nil) != ok || strings.Contains(out.String(), "private-marker") {
			t.Fatalf("publication %s, want %v, error %v", rev, ok, err)
		}
	}
	o.action = "render"
	attempt("v1", "a", true)
	if sent != 0 || !strings.Contains(out.String(), "kind: ConfigMap") {
		t.Fatal("non-dry preview")
	}
	o.action = "publish"
	attempt("v1", "a", true)
	attempt("v1", "a", true)
	attempt("v1", "edited", false)
	attempt("bad version", "a", false)
	attempt("unavailable", "a", false)
	o.urgent = true
	attempt("v2", "b", true)
	o.urgent = false
	attempt("v2", "b", false)
	o.verifiedDenials = true
	attempt("v2", "b", false)
	mu.Lock()
	complete = true
	mu.Unlock()
	attempt("v2", "b", true)
	attempt("v1", "a", false)
	attempt("v3", "a", true)
	o.action = "verify"
	attempt("v3", "a", true)
	if sent != 5 {
		t.Fatal("unexpected mutation count", sent)
	}
	if o.confirmed(t.Context(), "v4", "normal", false) || o.confirmed(t.Context(), "v3", "urgent", false) {
		t.Fatal("wrong target matched")
	}
	mu.Lock()
	observed = append(observed, observed[0])
	mu.Unlock()
	if o.confirmed(t.Context(), "v3", "normal", false) {
		t.Fatal("ambiguous target")
	}
	mu.Lock()
	observed = nil
	mu.Unlock()
	if o.confirmed(t.Context(), "v3", "normal", false) {
		t.Fatal("missing target")
	}
}

func TestApprovedPublicRotations(t *testing.T) {
	seen := map[string]string{}
	for range 2 {
		dir := t.TempDir()
		testkit.Check(t, demokit.Generate(dir, "../../review", demokit.DefaultPorts()))
		for scope, file := range map[string]string{"gateway-tls": "gateway/tls.crt", "local-jwtkeys": "gateway/local.pem", "internal-jwtkeys": "mcp-notes/internal.pem"} {
			o := options{action: "render", cluster: "mcp", namespace: "business", monitoring: "observability", scope: scope, artifact: filepath.Join(dir, file), roots: filepath.Join(dir, "gateway/ca.crt"), kid: "test-kid"}
			var output bytes.Buffer
			testkit.Check(t, run(t.Context(), o, &output, nil))
			rev, err := o.revision(testkit.Read(t, o.artifact))
			testkit.Check(t, err)
			if rev == seen[scope] || !strings.HasPrefix(rev, "p-") || !strings.Contains(output.String(), rev) || strings.Contains(output.String(), "BEGIN") || strings.Contains(output.String(), "test-kid") {
				t.Fatal("invalid rotation", scope)
			}
			seen[scope] = rev
			o.artifact = filepath.Join(dir, "gateway/tls.key")
			output.Reset()
			if run(t.Context(), o, &output, nil) == nil || output.Len() != 0 {
				t.Fatal("accepted private artifact")
			}
		}
	}
}

func TestPublicApprovalRevision(t *testing.T) {
	o := options{scope: "routes"}
	b := testkit.Read(t, "../../deploy/kubernetes/v1/local/gateway-settings.yaml")
	rev, err := o.revision(b)
	testkit.Check(t, err)
	if !strings.HasPrefix(rev, "approved-") {
		t.Fatal("missing approval revision")
	}
	entra, err := o.revision(testkit.Read(t, "../../deploy/kubernetes/v1/entra/gateway-settings.yaml"))
	testkit.Check(t, err)
	if rev != entra {
		t.Fatal("login configuration affected approval revision")
	}
	without := strings.Replace(string(b), "approvedDigest: sha256:", "# approvedDigest: sha256:", 1)
	changed, err := o.revision([]byte(without))
	testkit.Check(t, err)
	if changed == rev {
		t.Fatal("withdrawal invisible to operator")
	}
	for _, replacement := range [][2]string{
		{"discoveryInterval: 1m", "discoveryInterval: -1m"},
		{"metrics: \":9090\"", "metrics: \":8443\""},
		{"discoveryInterval: 1m", "resilience: {maxInflightRequests: -1}"},
		{"protocols: [mcp]", "protocols: [mcp]\n    mcpTimeout: -30s"},
		{"protocols: [mcp]", "protocols: [mcp]\n    resilience: {maxConcurrentRequests: -1}"},
		{"protocols: [mcp]", "protocols: [mcp]\n    anonymous: true\n    audience: ignored"},
		{"users: /etc/accounts/users.yaml", "users: ''"},
	} {
		bad := strings.Replace(string(b), replacement[0], replacement[1], 1)
		if bad == string(b) {
			t.Fatalf("fixture missing %q", replacement[0])
		}
		if _, err := o.revision([]byte(bad)); err == nil {
			t.Errorf("invalid settings produced a revision after %s", replacement[1])
		}
	}
	for _, bad := range []string{
		strings.Replace(string(b), "approvedDigest: sha256:", "approvedDigest: invalid-", 1),
		strings.Replace(string(b), "protocols: [rest]", "protocols: [rest, null]", 1),
		"targets: {orders: {protocols: [rest]}}",
	} {
		if _, err := o.revision([]byte(bad)); err == nil {
			t.Fatal("invalid or incomplete Gateway settings produced a revision")
		}
	}
}
