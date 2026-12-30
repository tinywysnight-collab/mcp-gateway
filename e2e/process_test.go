// These tests start independent processes with separate ports, files and keys.
// Only the test executable can direct Microsoft metadata traffic to loopback.
package e2e

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/demokit"
	"example.com/mcp-gateway/internal/gateway"
	"example.com/mcp-gateway/internal/host"
	"example.com/mcp-gateway/internal/testkit"
)

func TestMain(m *testing.M) {
	if os.Getenv("DEMO_GATEWAY_CHILD") != "1" {
		os.Exit(m.Run())
	}
	addr := os.Getenv("DEMO_ISSUER_ADDR")
	tr := &http.Transport{}
	if addr != "" {
		der, err := os.ReadFile("issuer.der")
		if err != nil {
			os.Exit(2)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			os.Exit(2)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: x509.NewCertPool()}
		tr.TLSClientConfig.RootCAs.AddCert(leaf)
	}
	http.DefaultTransport = testkit.RoundTrip(func(req *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(addr, "127.0.0.1:") || req.URL.Host != "login.microsoftonline.com" || req.URL.Scheme != "https" {
			return nil, errors.New("unexpected external network request")
		}
		req = req.Clone(req.Context())
		req.URL.Host = addr
		return tr.RoundTrip(req)
	})
	host.Main("gateway", gateway.Run)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(8 * time.Second); !ok(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(40 * time.Millisecond)
	}
}

type process struct {
	cmd          *exec.Cmd
	dir, logFile string
}

func (p *process) logs(t *testing.T) string { return string(testkit.Read(t, p.logFile)) }
func (p *process) waitFor(t *testing.T, text string) {
	t.Helper()
	waitFor(t, filepath.Base(p.dir)+" "+text, func() bool { return strings.Contains(p.logs(t), text) })
}
func (p *process) stop(t *testing.T) {
	t.Helper()
	if p.cmd == nil {
		return
	}
	testkit.Check(t, p.cmd.Process.Signal(os.Interrupt))
	end := make(chan error, 1)
	go func() { end <- p.cmd.Wait() }()
	select {
	case err := <-end:
		if err != nil {
			t.Errorf("unexpected %s exit: %v", filepath.Base(p.dir), err)
		}
	case <-time.After(10 * time.Second):
		p.cmd.Process.Kill()
		<-end
		t.Errorf("shutdown timed out for %s", filepath.Base(p.dir))
	}
	p.cmd = nil
}

type stack struct {
	dir, bin, mode, root string
	apps                 map[string]*process
	ports                demokit.Ports
	user                 *http.Client
	issuer               *testkit.Provider
	alex, sam            string
}

func (s *stack) start(t *testing.T, name string) *process {
	t.Helper()
	var cmd *exec.Cmd
	switch name {
	case "gateway":
		exe, err := os.Executable()
		testkit.Check(t, err)
		cmd = exec.Command(exe, "--auth-mode="+s.mode)
		cmd.Env = []string{"DEMO_GATEWAY_CHILD=1", "GORACE=atexit_sleep_ms=0"}
		if s.mode == "local" {
			cmd.Env = append(cmd.Env, "MCP_GATEWAY_LOCAL_AUTH=development")
		}
		if s.issuer != nil {
			cmd.Env = append(cmd.Env, "DEMO_ISSUER_ADDR="+s.issuer.Address)
		}
	case "mcp-notes", "mcp-projects", "rest-profile", "rest-reports":
		cmd = exec.Command(filepath.Join(s.bin, name))
	default:
		t.Fatalf("unknown process %q", name)
	}
	cmd.Dir = filepath.Join(s.dir, name)
	if cmd.Env == nil {
		cmd.Env = []string{"GORACE=atexit_sleep_ms=0"}
	}
	logFile, err := os.CreateTemp(s.dir, name+"-*.jsonl")
	testkit.Check(t, err)
	defer logFile.Close()
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	testkit.Check(t, cmd.Start())
	p := &process{cmd, cmd.Dir, logFile.Name()}
	s.apps[name] = p
	t.Cleanup(func() { p.stop(t) })
	p.waitFor(t, `"event":"started"`)
	if name == "gateway" {
		// The listening socket opens before discovery. Newly derived MCP
		// groups do not exist until the initial pass has finished.
		waitFor(t, "initial Gateway discovery", func() bool {
			res, err := s.user.Get(s.root + "/readyz")
			if err != nil {
				return false
			}
			defer res.Body.Close()
			return res.StatusCode == http.StatusOK
		})
	}
	return p
}

func temporaryPorts(t *testing.T) demokit.Ports {
	t.Helper()
	var p demokit.Ports
	for _, a := range []*string{
		&p.Gateway, &p.GatewayMetrics,
		&p.MCPNotes,
		&p.MCPProjects,
		&p.RESTProfile,
		&p.RESTReports,
	} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		testkit.Check(t, err)
		defer l.Close()
		*a = l.Addr().String()
	}
	p.ReceiverMetrics = map[string]string{}
	for _, name := range []string{"mcp-notes", "mcp-projects", "rest-profile", "rest-reports"} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		testkit.Check(t, err)
		defer l.Close()
		p.ReceiverMetrics[name] = l.Addr().String()
	}
	return p
}

func replace(t *testing.T, b []byte, from, to string) []byte {
	t.Helper()
	if !bytes.Contains(b, []byte(from)) {
		t.Fatalf("fixture field not found: %q", from)
	}
	return bytes.Replace(b, []byte(from), []byte(to), 1)
}

const clientMapping = `
entraClientRoles:
    '` + testkit.Tenant + `':
        '` + testkit.ClientID + `': [NotesReader, ProjectsReader, ProfileReader, ReportsReader]
`

const groupMapping = `
entraGroupRoles:
    '11111111-1111-4111-8111-111111111111':
        notes: [NotesReader]
        projects: {action: project.read}
        profile: {roles: [ProfileReader]}
        reports: [ReportsReader]
`

func startStack(t *testing.T, bin, mode string) *stack {
	t.Helper()
	s := &stack{dir: t.TempDir(), bin: bin, mode: mode, ports: temporaryPorts(t), apps: map[string]*process{}}
	testkit.Check(t, demokit.Generate(s.dir, "../review", s.ports))
	s.root = "https://" + s.ports.Gateway
	s.user = testkit.Client(t, s.dir, "", "")
	file := filepath.Join(s.dir, "gateway/gateway.yaml")
	cfg := replace(t, testkit.Read(t, file), "discoveryInterval: 0s", "discoveryInterval: 750ms\ncatalogMaxStale: 1500ms\ndrainDelay: 100ms\nshutdownTimeout: 2s")
	for _, svcName := range []string{"mcp-notes", "mcp-projects", "rest-profile", "rest-reports"} {
		svcFile := filepath.Join(s.dir, svcName, svcName+".yaml")
		testkit.Write(t, svcFile, append(testkit.Read(t, svcFile), []byte("\ndrainDelay: 100ms\n")...))
	}
	if mode == "entra" {
		s.issuer = testkit.NewProvider(t)
		testkit.Write(t, filepath.Join(s.dir, "gateway/issuer.der"), s.issuer.Certificate)
		cfg = replace(t, cfg, "entra: null", "entra: {tenant: "+testkit.Tenant+", application: "+testkit.Application+", scope: gateway.access}")
		for _, f := range []string{"users.yaml", "local.pem", "local.key"} {
			testkit.Check(t, os.Remove(filepath.Join(s.dir, "gateway", f)))
		}
		policy := filepath.Join(s.dir, "gateway/permissions.yaml")
		testkit.Write(t, policy, append(testkit.Read(t, policy), (clientMapping+groupMapping)...))
	}
	testkit.Write(t, file, cfg)
	if _, err := os.Stat(filepath.Join(s.dir, "gateway/routes.yaml")); !os.IsNotExist(err) {
		t.Fatal("generated demo must run without a routes file")
	}
	identities := map[string]bool{string(testkit.Read(t, filepath.Join(s.dir, "report-job/tls.crt"))): true}
	for _, name := range []string{"mcp-notes", "mcp-projects", "rest-profile", "rest-reports", "gateway"} {
		p := s.start(t, name)
		cert := string(testkit.Read(t, filepath.Join(p.dir, "tls.crt")))
		if identities[cert] {
			t.Fatal("reused TLS identity")
		}
		identities[cert] = true
		if name != "gateway" {
			for _, f := range []string{"users.yaml", "internal.key", "local.key", "routes.yaml"} {
				if _, err := os.Stat(filepath.Join(p.dir, f)); !os.IsNotExist(err) {
					t.Fatal("unexpected Gateway file on service")
				}
			}
		}
	}
	if mode == "local" {
		s.alex = testkit.Login(t, s.user, s.root, s.dir, "alex")
		s.sam = testkit.Login(t, s.user, s.root, s.dir, "sam")
	} else {
		s.alex = s.issuer.Token(t, map[string]any{
			"oid": "entra-alex", "preferred_username": "alex",
			"groups": []string{"notes", "projects", "profile", "reports"},
		})
		s.sam = s.issuer.Token(t, map[string]any{
			"oid": "entra-sam", "preferred_username": "sam",
			"groups": []string{"projects", "profile", "reports"},
		})
		testkit.Request(t, s.user, "POST", s.root+"/auth/login", "", nil, 404)
	}
	return s
}
