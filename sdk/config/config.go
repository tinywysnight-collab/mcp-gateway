// Package config validates startup settings for services using the MCP Gateway SDK.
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

	"example.com/mcp-gateway/sdk/jwtkeys"
	"example.com/mcp-gateway/sdk/mtls"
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
	Listen, Metrics, Permissions string
	TLS                          TLS
}

type Verification struct {
	PublicKey string `yaml:"publicKey"`
	KeysURL   string `yaml:"keysURL"`
	Kid       string
}

type Service struct {
	Server           `yaml:",inline"`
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
	for _, addr := range []string{s.Listen, s.Metrics} {
		_, port, err := net.SplitHostPort(addr)
		if err != nil || port == "" {
			return Invalid("listener", "listen and metrics require host:port")
		}
	}
	if s.Listen == s.Metrics {
		return Invalid("metrics", "metrics requires a separate listener")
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
	return jwtkeys.Config{File: v.PublicKey, HTTPSURL: v.KeysURL, Issuer: issuer, Audience: audience, Algorithm: "RS256", PEMKeyID: v.Kid}
}

func (v Verification) Valid() bool { return (v.PublicKey == "") != (v.KeysURL == "") }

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
	if err := c.Server.Validate(dir); err != nil {
		return err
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
