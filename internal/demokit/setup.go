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
	"strings"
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
	Gateway, Order, Support                      string
	GatewayMetrics, OrderMetrics, SupportMetrics string
}

func DefaultPorts() Ports {
	return Ports{"127.0.0.1:8443", "127.0.0.1:9441", "127.0.0.1:9442", "127.0.0.1:9090", "127.0.0.1:9091", "127.0.0.1:9092"}
}
func DNS(name string) string { return name + ".business.svc.cluster.local" }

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
	for i, name := range []string{"gateway", "order", "support", "client"} {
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
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	s.write("gateway/"+name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}
	for _, reader := range readers {
		s.write(reader+"/"+name+".pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))
	}
	return s.err
}

func (s *setup) fixtures(review string, ports Ports) error {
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
	var routes struct {
		Version  string
		Services map[string]map[string]string
		Routes   []map[string]any
		Groups   map[string][]string `yaml:"toolGroups"`
	}
	if err := read("routes.yaml", &routes); err != nil {
		return err
	}
	if routes.Services["order"] == nil || routes.Services["support"] == nil {
		return errors.New("expected order and support routes")
	}
	routes.Services["order"]["address"] = ports.Order
	routes.Services["support"]["address"] = ports.Support
	s.yaml("gateway/routes.yaml", routes)

	var rules struct {
		Version  string
		Roles    map[string][]string
		Services map[string][]map[string]string
	}
	if err := read("permissions.yaml", &rules); err != nil {
		return err
	}
	if rules.Services == nil {
		return errors.New("missing caller grants")
	}
	for _, name := range []string{"gateway", "order", "support"} {
		rules.Services[name] = append(rules.Services[name], map[string]string{"caller": MonitoringDNS, "action": "metrics.read"})
	}
	for _, name := range []string{"gateway", "order", "support"} {
		s.yaml(name+"/permissions.yaml", rules)
	}
	return s.err
}

// Generate writes only to an empty directory. The caller selects loopback ports.
func Generate(dir, review string, p Ports) error {
	for _, addr := range []string{p.Gateway, p.Order, p.Support, p.GatewayMetrics, p.OrderMetrics, p.SupportMetrics} {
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
	for _, name := range []string{"gateway", "order", "support", "client"} {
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
	if err := s.signingKey("internal", "order", "support"); err != nil {
		return err
	}
	if err := s.fixtures(review, p); err != nil {
		return err
	}
	server := func(name, addr, metrics string) config.Server {
		return config.Server{Listen: addr, Metrics: metrics, Permissions: "permissions.yaml", TLS: config.TLS{Cert: "tls.crt", Key: "tls.key", CA: "ca.crt", DNS: DNS(name), CompanyDNS: name + ".internal.company.com"}}
	}
	targets := map[string]config.Target{"order": {Audience: "order-fulfillment-api", ServerName: DNS("order")}, "support": {Audience: "support-api", ServerName: DNS("support")}}
	s.yaml("gateway/gateway.yaml", config.Gateway{
		Server: server("gateway", p.Gateway, p.GatewayMetrics), Routes: "routes.yaml", Targets: targets,
		Internal: config.Signing{Issuer: InternalIssuer, Kid: "internal-1", SigningKey: "internal.key"},
		Local:    &config.Local{Users: "users.yaml", Audience: "mcp-gateway", Signing: config.Signing{Issuer: LocalIssuer, Kid: "local-1", SigningKey: "local.key"}, Verify: config.Verification{PublicKey: "local.pem", Kid: "local-1"}},
	})
	for _, svc := range []config.Server{server("order", p.Order, p.OrderMetrics), server("support", p.Support, p.SupportMetrics)} {
		name, _, _ := strings.Cut(svc.TLS.DNS, ".")
		s.yaml(fmt.Sprintf("%s/%s.yaml", name, name), config.Service{Server: svc, Issuer: InternalIssuer, Audience: targets[name].Audience, Verify: config.Verification{PublicKey: "internal.pem", Kid: "internal-1"}})
	}
	return s.err
}
