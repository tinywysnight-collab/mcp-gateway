// Package config validates Gateway startup settings on top of sdk/config.
package config

import (
	"errors"
	"flag"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	sdkconfig "example.com/mcp-gateway/sdk/config"
)

type (
	TLS          = sdkconfig.TLS
	Server       = sdkconfig.Server
	Verification = sdkconfig.Verification
	Service      = sdkconfig.Service
)

var (
	Component   = sdkconfig.Component
	ServiceArgs = sdkconfig.ServiceArgs
)

type Signing struct {
	Issuer, Kid string
	SigningKey  string `yaml:"signingKey"`
}

func (s Signing) valid() bool { return s.Issuer != "" && s.Kid != "" && s.SigningKey != "" }

type Local struct {
	Users, Audience string
	Signing         `yaml:",inline"`
	Verify          Verification
}

type EntraOAuth struct {
	PublicURL             string              `yaml:"publicURL"`
	IssuerURL             string              `yaml:"issuerURL"`
	ClientSecretFile      string              `yaml:"clientSecretFile"`
	StateKeyFile          string              `yaml:"stateKeyFile"`
	AllowedRedirectURIs   []string            `yaml:"allowedRedirectURIs"`
	AllowedBrowserOrigins []string            `yaml:"allowedBrowserOrigins"`
	PreauthorizedClients  map[string][]string `yaml:"preauthorizedClients"`
}

var publicClientID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Preauthorized clients have a fixed set of callbacks. A native client
// supplies its ephemeral loopback port only when it starts a login.
func (o EntraOAuth) ValidateClients() error {
	if o.PreauthorizedClients == nil {
		return nil
	}
	if len(o.PreauthorizedClients) == 0 {
		return errors.New("preauthorizedClients must contain at least one client")
	}
	for id, redirects := range o.PreauthorizedClients {
		if !publicClientID.MatchString(id) || len(redirects) == 0 {
			return errors.New("invalid preauthorized client or missing callback")
		}
		for _, raw := range redirects {
			u, err := url.Parse(raw)
			if err != nil || len(raw) > 512 || u.User != nil || u.Hostname() == "" || u.Path == "" ||
				strings.ContainsAny(raw, "*?#\\") || u.RawPath != "" ||
				!(u.Scheme == "https" || u.Scheme == "http" && (u.Host == "127.0.0.1" || u.Host == "[::1]")) {
				return errors.New("preauthorized callback requires exact HTTPS or a portless HTTP loopback IP and path")
			}
		}
	}
	return nil
}

type Entra struct {
	Tenant, Application, Scope string
	OAuth                      *EntraOAuth `yaml:"oauth"`
}

type Target struct {
	Audience  string
	Anonymous bool `yaml:"anonymous,omitempty"`
	// ServerName pins the service's DNS identity for loopback demos.
	ServerName string `yaml:"serverName"`
}

type Gateway struct {
	Server            `yaml:",inline"`
	Mode              string `yaml:"-"`
	Routes            string
	Internal          Signing
	Targets           map[string]Target
	Local             *Local
	Entra             *Entra
	DiscoveryInterval time.Duration `yaml:"discoveryInterval"`
}

func validHTTPSBaseURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Path == "" && !strings.ContainsAny(raw, "?#*")
}

func validAllowedRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.User != nil || strings.ContainsAny(raw, "*#\\") || u.Opaque != "" {
		return false
	}
	switch u.Scheme {
	case "https", "vscode", "vscode-insiders":
		return u.Hostname() != ""
	default:
		// Native app schemes must use a reverse-domain prefix.
		return strings.Contains(u.Scheme, ".") && u.Path != ""
	}
}

func GatewayArgs(args []string) (Gateway, error) {
	var c Gateway
	fs := flag.NewFlagSet("gateway", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", "gateway.yaml", "settings file")
	fs.Func("auth-mode", "local or entra", func(mode string) error {
		if c.Mode != "" || (mode != "local" && mode != "entra") {
			return errors.New("select one mode")
		}
		c.Mode = mode
		return nil
	})
	if fs.Parse(args) != nil || fs.NArg() != 0 || c.Mode == "" {
		return c, sdkconfig.Invalid("auth-mode", "usage: gateway --auth-mode=local|entra [--config=FILE]")
	}
	if err := sdkconfig.Read(*path, &c); err != nil {
		return c, err
	}
	dir := filepath.Dir(*path)
	if err := c.Server.Validate(dir); err != nil {
		return c, err
	}
	switch {
	case c.Routes == "":
		return c, sdkconfig.Invalid("routes", "routes file required")
	case !c.Internal.valid():
		return c, sdkconfig.Invalid("internal_signer", "internal signing settings required")
	case len(c.Targets) == 0:
		return c, sdkconfig.Invalid("targets", "trusted targets required")
	case c.DiscoveryInterval < 0:
		return c, sdkconfig.Invalid("discoveryInterval", "invalid discovery interval")
	}
	sdkconfig.Resolve(dir, &c.Routes, &c.Internal.SigningKey)
	if c.Internal.SigningKey == c.TLS.Key {
		return c, sdkconfig.Invalid("internal_signer", "separate TLS and signing keys required")
	}
	for name, t := range c.Targets {
		if name == "" {
			return c, sdkconfig.Invalid("targets", "target name required")
		}
		if t.Anonymous {
			if strings.TrimSpace(t.Audience) != "" {
				return c, sdkconfig.Invalid("targets", "anonymous target must not set audience")
			}
			continue
		}
		if strings.TrimSpace(t.Audience) == "" {
			return c, sdkconfig.Invalid("targets", "target audience required")
		}
	}
	if c.Mode == "local" {
		c.Entra = nil
		l := c.Local
		if l == nil || l.Users == "" || l.Audience == "" || !l.Signing.valid() || !l.Verify.Valid() {
			return c, sdkconfig.Invalid("local", "local mode requires users, audience, signing and verification settings")
		}
		sdkconfig.Resolve(dir, &l.Users, &l.SigningKey, &l.Verify.PublicKey)
		if l.Issuer == c.Internal.Issuer || l.SigningKey == c.Internal.SigningKey || l.SigningKey == c.TLS.Key {
			return c, sdkconfig.Invalid("local_signer", "distinct issuers and signing keys required")
		}
	} else {
		c.Local = nil
		e := c.Entra
		if e == nil || e.Tenant == "" || e.Application == "" || e.Scope == "" || strings.ContainsAny(e.Scope, " \t\r\n") {
			return c, sdkconfig.Invalid("entra", "entra mode requires tenant, application and one delegated scope")
		}
		if o := e.OAuth; o != nil {
			if err := o.ValidateClients(); err != nil {
				return c, sdkconfig.Invalid("entra_oauth", err.Error())
			}
			if !validHTTPSBaseURL(o.PublicURL) || o.ClientSecretFile == "" || o.StateKeyFile == "" {
				return c, sdkconfig.Invalid("entra_oauth", "entra oauth requires https publicURL, clientSecretFile and stateKeyFile")
			}
			if o.IssuerURL == "" {
				o.IssuerURL = o.PublicURL
			} else if !validHTTPSBaseURL(o.IssuerURL) {
				return c, sdkconfig.Invalid("entra_oauth", "entra oauth issuerURL must be a valid https base URL")
			}
			for _, origin := range o.AllowedBrowserOrigins {
				if !validHTTPSBaseURL(origin) {
					return c, sdkconfig.Invalid("entra_oauth", "invalid browser origin")
				}
			}
			for _, u := range o.AllowedRedirectURIs {
				if !validAllowedRedirectURI(u) {
					return c, sdkconfig.Invalid("entra_oauth", "invalid allowedRedirectURI")
				}
			}
			sdkconfig.Resolve(dir, &o.ClientSecretFile, &o.StateKeyFile)
		}
	}
	return c, nil
}
