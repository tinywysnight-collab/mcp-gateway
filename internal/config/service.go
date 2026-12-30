// Package config validates startup settings for the Gateway and internal reference services.
// Credential contents and live policies are loaded by the packages that watch them.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"example.com/mcp-gateway/internal/jwtkeys"
	"example.com/mcp-gateway/internal/mtls"
	"go.yaml.in/yaml/v3"
)

type settingError struct {
	name string
	error
}

// Component returns a fixed identifier for startup events. Raw parser errors
// and file names must stay out of the log.
func Component(err error) string {
	var field settingError
	if errors.As(err, &field) {
		return field.name
	}
	return "config"
}

func Invalid(name, reason string) error { return settingError{name, errors.New(reason)} }

type TLS struct {
	Cert, Key, CA, DNS string
	CompanyDNS         string `yaml:"companyDNS"`
}

type Server struct {
	Listen      string
	Metrics     string `yaml:"metrics,omitempty"`
	Permissions string
	TLS         TLS
}

type Verification struct {
	PublicKey string `yaml:"publicKey,omitempty"`
	KeysURL   string `yaml:"keysURL,omitempty"`
	Kid       string `yaml:"kid,omitempty"`
	Algorithm string `yaml:"algorithm,omitempty"`
}

type Service struct {
	Server           `yaml:",inline"`
	MetricsListen    string         `yaml:"metricsListen,omitempty"`
	HealthListen     string         `yaml:"healthListen,omitempty"`
	DrainDelay       *time.Duration `yaml:"drainDelay,omitempty"`
	Issuer, Audience string
	Verify           Verification
}

func Read(file string, dst any) error {
	f, err := os.Open(file)
	if err != nil {
		return fmt.Errorf("open settings: %w", err)
	}
	defer f.Close()
	d := yaml.NewDecoder(f)
	d.KnownFields(true)
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid settings document")
	}
	return nil
}

func Resolve(dir string, paths ...*string) {
	for _, p := range paths {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
}

func (s *Server) Validate(dir string) error {
	return s.validate(dir, true)
}

func (s *Server) validate(dir string, requireMetrics bool) error {
	if _, port, err := net.SplitHostPort(s.Listen); err != nil || port == "" {
		return Invalid("listener", "listen and metrics require host:port")
	}
	if requireMetrics || s.Metrics != "" {
		if _, port, err := net.SplitHostPort(s.Metrics); err != nil || port == "" {
			return Invalid("listener", "listen and metrics require host:port")
		}
		if s.Listen == s.Metrics {
			return Invalid("metrics", "metrics requires a separate listener")
		}
	}
	if s.Permissions == "" {
		return Invalid("permissions", "permissions file required")
	}
	if s.TLS.Cert == "" || s.TLS.Key == "" || s.TLS.CA == "" || s.TLS.DNS == "" || s.TLS.CompanyDNS == "" {
		return Invalid("tls", "complete TLS settings required")
	}
	Resolve(dir, &s.Permissions, &s.TLS.Cert, &s.TLS.Key, &s.TLS.CA)
	return nil
}

func (s Server) Identity() (*mtls.Manager, error) {
	return mtls.New(mtls.Files{Certificate: s.TLS.Cert, PrivateKey: s.TLS.Key, TrustBundle: s.TLS.CA}, s.TLS.CompanyDNS, s.TLS.DNS)
}

func (v Verification) Keys(issuer, audience string) jwtkeys.Config {
	return jwtkeys.Config{File: v.PublicKey, HTTPSURL: v.KeysURL, Issuer: issuer, Audience: audience, Algorithm: v.Algorithm, PEMKeyID: v.Kid}
}

func (v Verification) Valid() bool {
	return (v.PublicKey == "") != (v.KeysURL == "") && (v.Algorithm == "" || v.Algorithm == "RS256" || v.Algorithm == "ES256" || v.Algorithm == "EdDSA")
}

// ReadArgs reads --config (default name.yaml) into dst and returns the
// directory to use when resolving relative paths.
func ReadArgs(name string, args []string, dst any) (string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("config", name+".yaml", "settings file")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return "", errors.New("expected --config=FILE")
	}
	if err := Read(*file, dst); err != nil {
		return "", err
	}
	return filepath.Dir(*file), nil
}

// Validate checks service settings and resolves paths relative to dir.
func (c *Service) Validate(dir string) error {
	if err := c.Server.validate(dir, false); err != nil {
		return err
	}
	if c.HealthListen != "" {
		if _, port, err := net.SplitHostPort(c.HealthListen); err != nil || port == "" {
			return Invalid("health_listener", "healthListen requires host:port")
		}
		if c.HealthListen == c.Listen || (c.Metrics != "" && c.HealthListen == c.Metrics) {
			return Invalid("health_listener", "healthListen requires a separate listener")
		}
	}
	if c.MetricsListen != "" {
		if _, port, err := net.SplitHostPort(c.MetricsListen); err != nil || port == "" || c.MetricsListen == c.Listen || c.MetricsListen == c.HealthListen || c.Metrics != "" {
			return Invalid("metrics_listener", "metricsListen requires a separate host:port")
		}
	}
	if c.DrainDelay != nil && *c.DrainDelay < 0 {
		return Invalid("drainDelay", "invalid drain delay")
	}
	if c.Issuer == "" || c.Audience == "" || !c.Verify.Valid() {
		return Invalid("internal_verifier", "internal token verification settings required")
	}
	Resolve(dir, &c.Verify.PublicKey)
	return nil
}

func ServiceArgs(name string, args []string) (Service, error) {
	var c Service
	dir, err := ReadArgs(name, args, &c)
	if err != nil {
		return c, err
	}
	err = c.Validate(dir)
	return c, err
}
