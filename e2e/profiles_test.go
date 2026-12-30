package e2e

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/testkit"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func expired(t *testing.T, key config.Signing, aud string, perms []string) string {
	t.Helper()
	block, _ := pem.Decode(testkit.Read(t, key.SigningKey))
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	testkit.Check(t, err)
	alg := jose.RS256
	switch k.(type) {
	case *ecdsa.PrivateKey:
		alg = jose.ES256
	case ed25519.PrivateKey:
		alg = jose.EdDSA
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: k, KeyID: key.Kid}}, nil)
	testkit.Check(t, err)
	now := time.Now().Unix()
	claims := map[string]any{"iss": key.Issuer, "aud": aud, "tid": "local", "sub": "u-17", "iat": now - 60, "exp": now - 1}
	if len(perms) > 0 {
		claims["permissions"] = perms
	}
	token, err := jwt.Signed(s).Claims(claims).Serialize()
	testkit.Check(t, err)
	return token
}

func (s *stack) profiles(t *testing.T) {
	t.Helper()
	reports := s.apps["rest-reports"]
	before := reports.businessCount(t)
	gw := s.apps["gateway"]
	if s.mode == "local" {
		t.Setenv(config.LocalAuthEnvVar, config.LocalAuthDevValue)
	}
	cfg, err := config.GatewayArgs([]string{"--auth-mode=" + s.mode, "--config=" + filepath.Join(gw.dir, "gateway.yaml")})
	testkit.Check(t, err)
	perms := []string{"report.read"}
	signer, err := auth.NewSigner(cfg.Internal)
	testkit.Check(t, err)
	audience := cfg.Targets["rest-reports"].Audience
	internal, err := signer.Internal(auth.User{Tenant: "local", ID: "u-17", Expires: time.Now().Add(time.Minute)}, audience, perms)
	testkit.Check(t, err)
	s.get(t, internal, "/reports", 401)
	if s.mode == "local" {
		s.get(t, expired(t, cfg.Local.Signing, cfg.Local.Audience, nil), "/reports", 401)
		for _, name := range []string{"alex", "unknown-name"} {
			h, b := testkit.Request(t, s.user, "POST", s.root+"/auth/login", "", []byte(`{"username":"`+name+`","password":"bad-secret"}`), 401)
			var r struct{ Code, Detail, TraceID string }
			testkit.Check(t, json.Unmarshal(b, &r))
			if r.Code != "INVALID_CREDENTIALS" || r.Detail != "Sign-in failed." || r.TraceID == "" || h.Get("X-Trace-Id") != r.TraceID {
				t.Fatal("login rejection contract")
			}
		}
	}
	if reports.businessCount(t) != before {
		t.Fatal("wrong profile reached business handler")
	}
	c := testkit.Client(t, s.dir, "gateway", demokit.DNS("rest-reports"))
	for _, bad := range []string{s.alex, expired(t, cfg.Internal, audience, perms)} {
		h, _ := testkit.Request(t, c, "GET", "https://"+s.ports.RESTReports+"/reports", bad, nil, 403)
		var count int
		for _, line := range strings.Split(reports.logs(t), "\n") {
			if !strings.Contains(line, h.Get("X-Trace-Id")) || !strings.Contains(line, `"log_type":"access"`) {
				continue
			}
			count++
			if !strings.Contains(line, `"reason":"invalid_scope"`) || !strings.Contains(line, `"user_id":""`) {
				t.Fatalf("unexpected identity from invalid token: %s", line)
			}
		}
		if count != 1 {
			t.Fatalf("missing single denial audit record (count=%d)", count)
		}
	}
	if strings.Contains(gw.logs(t), "bad-secret") || strings.Contains(gw.logs(t), internal) || strings.Contains(gw.logs(t), "unknown-name") {
		t.Fatal("leaked login or token")
	}

	if cfg.Internal.Audience != "business-internal-api" || cfg.Targets["rest-profile"].Audience != audience || audience != cfg.Internal.Audience {
		t.Fatal("demo must explicitly share the internal audience")
	}
	// The same unmodified user token works at both approved receivers.
	person := auth.User{Tenant: "local", ID: "u-17", Name: "alex", Expires: time.Now().Add(time.Minute)}
	shared, err := signer.Internal(person, audience, []string{"profile.read", "report.read"})
	testkit.Check(t, err)
	testkit.Request(t, c, "GET", "https://"+s.ports.RESTReports+"/reports", shared, nil, 200)
	profileClient := testkit.Client(t, s.dir, "gateway", demokit.DNS("rest-profile"))
	testkit.Request(t, profileClient, "GET", "https://"+s.ports.RESTProfile+"/profile", shared, nil, 200)
	isolated, err := signer.Internal(person, "isolated-api", []string{"report.read"})
	testkit.Check(t, err)
	testkit.Request(t, c, "GET", "https://"+s.ports.RESTReports+"/reports", isolated, nil, 403)
	testkit.Request(t, c, "GET", "https://"+s.ports.RESTReports+"/reports", "", nil, 403)
	s.reportJob(t, shared)
}

func (s *stack) reportJob(t *testing.T, delegated string) {
	t.Helper()
	client := testkit.Client(t, s.dir, "report-job", demokit.DNS("rest-reports"))
	root := "https://" + s.ports.RESTReports
	reports := s.apps["rest-reports"]
	h, body := testkit.Request(t, client, "GET", root+"/reports?workspaceID=ws-ops", "", nil, 200)
	var result struct {
		Data map[string]any
		Meta struct{ TraceID string }
	}
	testkit.Check(t, json.Unmarshal(body, &result))
	if len(result.Data) != 2 || result.Data["reportCount"] != float64(1) || result.Data["workspaceId"] != "ws-eng" || result.Meta.TraceID != h.Get("X-Trace-Id") || len(result.Meta.TraceID) != 32 {
		t.Fatal("job must see only its fixed workspace summary")
	}
	waitFor(t, "verified workload audit", func() bool {
		for _, line := range strings.Split(reports.logs(t), "\n") {
			if !strings.Contains(line, result.Meta.TraceID) || !strings.Contains(line, `"log_type":"access"`) {
				continue
			}
			var event map[string]any
			testkit.Check(t, json.Unmarshal([]byte(line), &event))
			if event["caller"] != demokit.DNS("report-job") || event["auth_mode"] != "workload" || event["user_id"] != "" || event["tenant_id"] != "" || event["username"] != "" || event["decision"] != "allow" || event["permission"] != "report.read" {
				t.Fatal("incorrect workload audit")
			}
			return true
		}
		return false
	})
	testkit.Request(t, client, "GET", root+"/reports", delegated, nil, 403)
	testkit.Request(t, client, "GET", root+"/workspaces/ws-eng/reports/RPT-101", "", nil, 403)
	testkit.Request(t, client, "GET", root+"/openapi.json", "", nil, 403)
	rules := testkit.Read(t, filepath.Join(reports.dir, "permissions.yaml"))
	reports.update(t, "permissions", "withdraw-report", replace(t, rules, "- report.read", "- report.revoked"))
	testkit.Request(t, client, "GET", root+"/reports", "", nil, 403)
	reports.update(t, "permissions", "restore-report", rules)
	testkit.Request(t, client, "GET", root+"/reports", "", nil, 200)
	if strings.Contains(reports.logs(t), delegated) {
		t.Fatal("sensitive data in job logs")
	}
}
