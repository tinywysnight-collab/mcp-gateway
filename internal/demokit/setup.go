// Package demokit creates disposable, loopback-only settings from the reviewed
// fixtures. Its local CA key exists only in memory while generating the files.
package demokit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"example.com/mcp-gateway/internal/auth"
	"example.com/mcp-gateway/internal/config"
	"go.yaml.in/yaml/v3"
)

const (
	LocalIssuer    = "https://gateway.example.com/local"
	InternalIssuer = "https://gateway.example.com/internal"
	MonitoringDNS  = "prometheus.observability.svc.cluster.local"
)

type Ports struct {
	Gateway                  string
	MCPNotes, MCPProjects    string
	RESTProfile, RESTReports string
	GatewayMetrics           string
	ReceiverMetrics          map[string]string
}

func DefaultPorts() Ports {
	return Ports{
		Gateway:        "127.0.0.1:8443",
		MCPNotes:       "127.0.0.1:9443",
		MCPProjects:    "127.0.0.1:9444",
		RESTProfile:    "127.0.0.1:9445",
		RESTReports:    "127.0.0.1:9446",
		GatewayMetrics: "127.0.0.1:9090",
	}
}

func (p Ports) withDefaults() Ports {
	d := DefaultPorts()
	if p.MCPNotes == "" {
		p.MCPNotes = d.MCPNotes
	}
	if p.MCPProjects == "" {
		p.MCPProjects = d.MCPProjects
	}
	if p.RESTProfile == "" {
		p.RESTProfile = d.RESTProfile
	}
	if p.RESTReports == "" {
		p.RESTReports = d.RESTReports
	}
	return p
}

func DNS(name string) string { return name + ".business.svc.cluster.local" }

var backendServices = []string{"mcp-notes", "mcp-projects", "rest-profile", "rest-reports"}

type setup struct {
	root string
	err  error
}

func (s *setup) write(file string, data []byte) {
	if s.err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(s.root, file), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		s.err = err
		return
	}
	_, err = f.Write(data)
	s.err = errors.Join(err, f.Close())
}
func (s *setup) yaml(file string, v any) {
	b, err := yaml.Marshal(v)
	if err != nil {
		s.err = err
		return
	}
	s.write(file, b)
}

func (s *setup) certificates() error {
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "MCP loopback demo"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour)}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
	if err != nil {
		return err
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certs := append([]string{"gateway"}, backendServices...)
	certs = append(certs, "client", "report-job")
	for i, name := range certs {
		leaf, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), DNSNames: []string{DNS(name), name + ".internal.company.com"},
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
		if name == "gateway" {
			c.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		if name == "report-job" {
			c.DNSNames = []string{DNS(name)}
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		if name == "client" {
			c.DNSNames = []string{MonitoringDNS}
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		b, err := x509.CreateCertificate(rand.Reader, c, ca, leaf.Public(), key)
		if err != nil {
			return err
		}
		raw, err := x509.MarshalPKCS8PrivateKey(leaf)
		if err != nil {
			return err
		}
		s.write(name+"/ca.crt", root)
		s.write(name+"/tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}))
		s.write(name+"/tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
	}
	return s.err
}

func (s *setup) signingKey(name string, readers ...string) error {
	var (
		priv, pubKey any
		err          error
	)
	if name == "internal" {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		priv, pubKey, err = key, &key.PublicKey, e
	} else {
		key, e := rsa.GenerateKey(rand.Reader, 2048)
		priv, pubKey, err = key, &key.PublicKey, e
	}
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	s.write("gateway/"+name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	pub, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return err
	}
	for _, reader := range readers {
		s.write(reader+"/"+name+".pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))
	}
	return s.err
}

func (s *setup) fixtures(review string, ports Ports, legacy bool) error {
	read := func(file string, dst any) error {
		b, err := os.ReadFile(filepath.Join(review, file))
		if err != nil {
			return err
		}
		return yaml.Unmarshal(b, dst)
	}
	var users struct {
		Version string
		Users   map[string]map[string]any
	}
	if err := read("users.example.yaml", &users); err != nil {
		return err
	}
	for _, name := range []string{"alex", "sam"} {
		if users.Users[name] == nil {
			return errors.New("expected demo users")
		}
		password := rand.Text()
		users.Users[name]["passwordHash"] = auth.HashPassword(password)
		b, err := json.Marshal(map[string]string{"username": name, "password": password})
		if err != nil {
			return err
		}
		s.write("client/"+name+".json", b)
	}
	s.yaml("gateway/users.yaml", users)
	if legacy {
		var routes struct {
			Version  string
			Services map[string]map[string]string
			Routes   []map[string]any
			Groups   map[string][]string `yaml:"toolGroups"`
		}
		if err := read("routes.yaml", &routes); err != nil {
			return err
		}
		addrs := map[string]string{
			"mcp-notes":    ports.MCPNotes,
			"mcp-projects": ports.MCPProjects,
			"rest-profile": ports.RESTProfile,
			"rest-reports": ports.RESTReports,
		}
		if routes.Services["mcp-notes"] == nil || routes.Services["mcp-projects"] == nil || routes.Services["rest-profile"] == nil || routes.Services["rest-reports"] == nil {
			return errors.New("expected protocol guide demo routes")
		}
		for name, addr := range addrs {
			if routes.Services[name] != nil {
				routes.Services[name]["address"] = addr
			}
		}
		s.yaml("gateway/routes.yaml", routes)
	}

	var rules struct {
		Version  string
		Roles    map[string][]string
		Services map[string][]map[string]any
		Other    map[string]yaml.Node `yaml:",inline"`
	}
	if err := read("permissions.yaml", &rules); err != nil {
		return err
	}
	if rules.Services == nil {
		return errors.New("missing caller grants")
	}
	allProcesses := append([]string{"gateway"}, backendServices...)
	for _, name := range allProcesses {
		if name == "gateway" || ports.ReceiverMetrics[name] != "" {
			rules.Services[name] = append(rules.Services[name], map[string]any{"caller": MonitoringDNS, "action": "metrics.read"})
		}
	}
	for _, name := range allProcesses {
		s.yaml(name+"/permissions.yaml", rules)
	}
	return s.err
}

// Generate writes only to an empty directory. The caller selects loopback ports.
func Generate(dir, review string, p Ports) error {
	return generate(dir, review, p, false)
}

// GenerateLegacy preserves the explicit route-file fixtures for regression
// tests that modify hand-written bindings and isolated target audiences.
func GenerateLegacy(dir, review string, p Ports) error { return generate(dir, review, p, true) }

func generate(dir, review string, p Ports, legacy bool) error {
	p = p.withDefaults()
	addresses := []string{p.Gateway, p.MCPNotes, p.MCPProjects, p.RESTProfile, p.RESTReports, p.GatewayMetrics}
	for _, addr := range p.ReceiverMetrics {
		addresses = append(addresses, addr)
	}
	for _, addr := range addresses {
		h, _, err := net.SplitHostPort(addr)
		if err != nil || h != "127.0.0.1" {
			return errors.New("demo requires IPv4 loopback")
		}
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		return errors.New("choose an empty private output directory")
	}
	dirs := append([]string{"gateway"}, backendServices...)
	dirs = append(dirs, "client", "report-job")
	for _, name := range dirs {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			return err
		}
	}
	s := setup{root: dir}
	if err := s.certificates(); err != nil {
		return err
	}
	if err := s.signingKey("local", "gateway"); err != nil {
		return err
	}
	if err := s.signingKey("internal", backendServices...); err != nil {
		return err
	}
	if err := s.fixtures(review, p, legacy); err != nil {
		return err
	}
	server := func(name, addr, metrics string) config.Server {
		return config.Server{Listen: addr, Metrics: metrics, Permissions: "permissions.yaml", TLS: config.TLS{Cert: "tls.crt", Key: "tls.key", CA: "ca.crt", DNS: DNS(name), CompanyDNS: name + ".internal.company.com"}}
	}
	var approved struct {
		Internal struct{ Audience string }
		Targets  map[string]config.Target
	}
	var routeFile string
	if legacy {
		routeFile = "routes.yaml"
		approved.Targets = map[string]config.Target{}
		for _, name := range backendServices {
			approved.Targets[name] = config.Target{Audience: name + "-api"}
		}
	} else {
		if err := config.Read(filepath.Join(review, "gateway-targets.yaml"), &approved); err != nil {
			return err
		}
		if approved.Internal.Audience == "" || len(approved.Targets) != len(backendServices) {
			return errors.New("expected shared audience and reviewed demo targets")
		}
	}
	targets := approved.Targets
	addrs := map[string]string{"mcp-notes": p.MCPNotes, "mcp-projects": p.MCPProjects, "rest-profile": p.RESTProfile, "rest-reports": p.RESTReports}
	for name, addr := range addrs {
		t := targets[name]
		if !legacy {
			if t.ApprovedDigest == "" || len(t.Protocols) != 1 {
				return errors.New("missing demo contract")
			}
			t.Address = addr
		}
		t.ServerName = DNS(name)
		targets[name] = t
	}
	s.yaml("gateway/gateway.yaml", config.Gateway{
		Server: server("gateway", p.Gateway, p.GatewayMetrics), Routes: routeFile, Targets: targets,
		Internal:    config.Signing{Issuer: InternalIssuer, Audience: approved.Internal.Audience, Kid: "internal-1", SigningKey: "internal.key"},
		Local:       &config.Local{Users: "users.yaml", Signing: config.Signing{Audience: "mcp-gateway", Issuer: LocalIssuer, Kid: "local-1", SigningKey: "local.key"}, Verify: config.Verification{PublicKey: "local.pem", Kid: "local-1"}},
		MCPPageSize: 1,
	})
	svcConfigs := []struct {
		name string
		addr string
	}{
		{"mcp-notes", p.MCPNotes},
		{"mcp-projects", p.MCPProjects},
		{"rest-profile", p.RESTProfile},
		{"rest-reports", p.RESTReports},
	}
	for _, sc := range svcConfigs {
		aud := targets[sc.name].Audience
		if aud == "" {
			aud = approved.Internal.Audience
		}
		s.yaml(fmt.Sprintf("%s/%s.yaml", sc.name, sc.name), config.Service{
			Server:        server(sc.name, sc.addr, ""),
			MetricsListen: p.ReceiverMetrics[sc.name],
			Issuer:        InternalIssuer,
			Audience:      aud,
			Verify:        config.Verification{PublicKey: "internal.pem", Kid: "internal-1"},
		})
	}
	return s.err
}
