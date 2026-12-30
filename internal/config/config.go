// Package config validates Gateway startup settings.
package config

import (
	"errors"
	"example.com/mcp-gateway/internal/routes"
	"flag"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

type Signing struct {
	Issuer, Kid string
	Audience    string `yaml:"audience,omitempty"`
	SigningKey  string `yaml:"signingKey"`
}

func (s Signing) valid() bool { return s.Issuer != "" && s.Kid != "" && s.SigningKey != "" }

type Local struct {
	Users               string
	Signing             `yaml:",inline"`
	Verify              Verification
	MaxConcurrentLogins int `yaml:"maxConcurrentLogins,omitempty"`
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
	OAuth                      *EntraOAuth    `yaml:"oauth"`
	MaxKeyAge                  *time.Duration `yaml:"maxKeyAge,omitempty"`
}

func (e Entra) EffectiveMaxKeyAge() time.Duration {
	if e.MaxKeyAge != nil && *e.MaxKeyAge > 0 {
		return *e.MaxKeyAge
	}
	return DefaultEntraMaxKeyAge
}

// Circuit holds optional per-target or global circuit-breaker settings.
// Nil fields inherit the global setting or default; explicit zero or negative
// values are rejected during validation.
type Circuit struct {
	ConsecutiveFailures *int           `yaml:"consecutiveFailures,omitempty"`
	FailureRatio        *float64       `yaml:"failureRatio,omitempty"`
	MinRequests         *int           `yaml:"minRequests,omitempty"`
	Window              *time.Duration `yaml:"window,omitempty"`
	OpenDuration        *time.Duration `yaml:"openDuration,omitempty"`
	HalfOpenProbes      *int           `yaml:"halfOpenProbes,omitempty"`
}

// RetryBudget holds optional sliding-window retry budget settings.
type RetryBudget struct {
	Ratio      *float64       `yaml:"ratio,omitempty"`
	MinRetries *int           `yaml:"minRetries,omitempty"`
	Window     *time.Duration `yaml:"window,omitempty"`
}

// Resilience holds optional Gateway-wide resilience defaults.
type Resilience struct {
	MaxInflightRequests   *int         `yaml:"maxInflightRequests,omitempty"`
	MaxConcurrentRequests *int         `yaml:"maxConcurrentRequests,omitempty"`
	Circuit               *Circuit     `yaml:"circuit,omitempty"`
	RetryBudget           *RetryBudget `yaml:"retryBudget,omitempty"`
}

// TargetResilience holds optional per-target resilience overrides.
type TargetResilience struct {
	MaxConcurrentRequests *int         `yaml:"maxConcurrentRequests,omitempty"`
	Circuit               *Circuit     `yaml:"circuit,omitempty"`
	RetryBudget           *RetryBudget `yaml:"retryBudget,omitempty"`
}

// EffectiveCircuit holds resolved, non-zero circuit-breaker settings.
type EffectiveCircuit struct {
	ConsecutiveFailures int
	FailureRatio        float64
	MinRequests         int
	Window              time.Duration
	OpenDuration        time.Duration
	HalfOpenProbes      int
}

// EffectiveRetryBudget holds resolved retry-budget settings.
type EffectiveRetryBudget struct {
	Ratio      float64
	MinRetries int
	Window     time.Duration
}

// EffectiveTargetResilience holds resolved resilience settings for one target.
type EffectiveTargetResilience struct {
	MaxConcurrentRequests int
	Circuit               EffectiveCircuit
	RetryBudget           EffectiveRetryBudget
}

type Target struct {
	Protocols      Protocols `yaml:"protocols,omitempty"`
	Address        string    `yaml:"address,omitempty"`
	OpenAPI        string    `yaml:"openapi,omitempty"`
	MCP            string    `yaml:"mcp,omitempty"`
	ApprovedDigest string    `yaml:"approvedDigest,omitempty"`
	Audience       string    `yaml:"audience,omitempty"`
	Anonymous      bool      `yaml:"anonymous,omitempty"`
	// ServerName pins the service's DNS identity for loopback demos.
	ServerName  string            `yaml:"serverName,omitempty"`
	RESTTimeout *time.Duration    `yaml:"restTimeout,omitempty"`
	MCPTimeout  *time.Duration    `yaml:"mcpTimeout,omitempty"`
	Resilience  *TargetResilience `yaml:"resilience,omitempty"`
}

const (
	DefaultMCPPageSize                = 64
	MaxMCPPageSize                    = 256
	DefaultRESTTimeout                = 20 * time.Second
	DefaultMCPTimeout                 = 15 * time.Second
	MaxForwardTimeout                 = 300 * time.Second
	DefaultCatalogMaxStale            = 10 * time.Minute
	DefaultDrainDelay                 = 15 * time.Second
	DefaultShutdownTimeout            = 20 * time.Second
	DefaultEntraMaxKeyAge             = 24 * time.Hour
	MinEntraMaxKeyAge                 = 15 * time.Minute
	DefaultMaxInflightRequests        = 512
	DefaultMaxConcurrentRequests      = 128
	DefaultCircuitConsecutiveFailures = 5
	DefaultCircuitFailureRatio        = 0.5
	DefaultCircuitMinRequests         = 20
	DefaultCircuitWindow              = 10 * time.Second
	DefaultCircuitOpenDuration        = 30 * time.Second
	DefaultCircuitHalfOpenProbes      = 1
	DefaultRetryBudgetRatio           = 0.2
	DefaultRetryBudgetMinRetries      = 10
	DefaultRetryBudgetWindow          = 10 * time.Second

	LocalAuthEnvVar   = "MCP_GATEWAY_LOCAL_AUTH"
	LocalAuthDevValue = "development"
)

func DefaultMaxConcurrentLogins() int {
	return min(4, max(2, runtime.GOMAXPROCS(0)))
}

func Int(v int) *int                          { return &v }
func Float64(v float64) *float64              { return &v }
func Duration(d time.Duration) *time.Duration { return &d }

type Gateway struct {
	Server            `yaml:",inline"`
	Mode              string                              `yaml:"-"`
	SettingsFile      string                              `yaml:"-"`
	Routes            string                              `yaml:"routes,omitempty"`
	ToolGroupSettings map[string]routes.ToolGroupSettings `yaml:"toolGroupSettings,omitempty"`
	Internal          Signing
	Targets           map[string]Target
	Local             *Local
	Entra             *Entra
	DiscoveryInterval time.Duration  `yaml:"discoveryInterval"`
	CatalogMaxStale   time.Duration  `yaml:"catalogMaxStale,omitempty"`
	RESTTimeout       time.Duration  `yaml:"restTimeout,omitempty"`
	MCPPageSize       int            `yaml:"mcpPageSize,omitempty"`
	Resilience        *Resilience    `yaml:"resilience,omitempty"`
	DrainDelay        *time.Duration `yaml:"drainDelay,omitempty"`
	ShutdownTimeout   *time.Duration `yaml:"shutdownTimeout,omitempty"`
	TrustedProxyHops  int            `yaml:"trustedProxyHops,omitempty"`
}

func (c Gateway) EffectiveMaxInflightRequests() int {
	if c.Resilience != nil && c.Resilience.MaxInflightRequests != nil && *c.Resilience.MaxInflightRequests > 0 {
		return *c.Resilience.MaxInflightRequests
	}
	return DefaultMaxInflightRequests
}

func applyCircuit(dst *EffectiveCircuit, src *Circuit) {
	if src == nil {
		return
	}
	if src.ConsecutiveFailures != nil {
		dst.ConsecutiveFailures = *src.ConsecutiveFailures
	}
	if src.FailureRatio != nil {
		dst.FailureRatio = *src.FailureRatio
	}
	if src.MinRequests != nil {
		dst.MinRequests = *src.MinRequests
	}
	if src.Window != nil {
		dst.Window = *src.Window
	}
	if src.OpenDuration != nil {
		dst.OpenDuration = *src.OpenDuration
	}
	if src.HalfOpenProbes != nil {
		dst.HalfOpenProbes = *src.HalfOpenProbes
	}
}

func applyRetryBudget(dst *EffectiveRetryBudget, src *RetryBudget) {
	if src == nil {
		return
	}
	if src.Ratio != nil {
		dst.Ratio = *src.Ratio
	}
	if src.MinRetries != nil {
		dst.MinRetries = *src.MinRetries
	}
	if src.Window != nil {
		dst.Window = *src.Window
	}
}

func (c Gateway) EffectiveTargetResilience(name string) EffectiveTargetResilience {
	eff := EffectiveTargetResilience{
		MaxConcurrentRequests: DefaultMaxConcurrentRequests,
		Circuit: EffectiveCircuit{
			ConsecutiveFailures: DefaultCircuitConsecutiveFailures,
			FailureRatio:        DefaultCircuitFailureRatio,
			MinRequests:         DefaultCircuitMinRequests,
			Window:              DefaultCircuitWindow,
			OpenDuration:        DefaultCircuitOpenDuration,
			HalfOpenProbes:      DefaultCircuitHalfOpenProbes,
		},
		RetryBudget: EffectiveRetryBudget{
			Ratio:      DefaultRetryBudgetRatio,
			MinRetries: DefaultRetryBudgetMinRetries,
			Window:     DefaultRetryBudgetWindow,
		},
	}
	if c.Resilience != nil {
		if c.Resilience.MaxConcurrentRequests != nil {
			eff.MaxConcurrentRequests = *c.Resilience.MaxConcurrentRequests
		}
		applyCircuit(&eff.Circuit, c.Resilience.Circuit)
		applyRetryBudget(&eff.RetryBudget, c.Resilience.RetryBudget)
	}
	if t, ok := c.Targets[name]; ok && t.Resilience != nil {
		if t.Resilience.MaxConcurrentRequests != nil {
			eff.MaxConcurrentRequests = *t.Resilience.MaxConcurrentRequests
		}
		applyCircuit(&eff.Circuit, t.Resilience.Circuit)
		applyRetryBudget(&eff.RetryBudget, t.Resilience.RetryBudget)
	}
	return eff
}

func (c Gateway) EffectiveRESTTimeout(name string) time.Duration {
	if t, ok := c.Targets[name]; ok && t.RESTTimeout != nil && *t.RESTTimeout > 0 {
		return *t.RESTTimeout
	}
	if c.RESTTimeout > 0 {
		return c.RESTTimeout
	}
	return DefaultRESTTimeout
}

func (c Gateway) EffectiveMCPTimeout(name string) time.Duration {
	if t, ok := c.Targets[name]; ok && t.MCPTimeout != nil && *t.MCPTimeout > 0 {
		return *t.MCPTimeout
	}
	return DefaultMCPTimeout
}

func (c Gateway) MaxEffectiveForwardTimeout() time.Duration {
	maxD := c.RESTTimeout
	if maxD <= 0 {
		maxD = DefaultRESTTimeout
	}
	if DefaultMCPTimeout > maxD {
		maxD = DefaultMCPTimeout
	}
	for name := range c.Targets {
		if d := c.EffectiveRESTTimeout(name); d > maxD {
			maxD = d
		}
		if d := c.EffectiveMCPTimeout(name); d > maxD {
			maxD = d
		}
	}
	return maxD
}

func (c Gateway) EffectiveDrainDelay() time.Duration {
	if c.DrainDelay != nil && *c.DrainDelay > 0 {
		return *c.DrainDelay
	}
	return DefaultDrainDelay
}

func (c Gateway) EffectiveShutdownTimeout() time.Duration {
	if c.ShutdownTimeout != nil && *c.ShutdownTimeout > 0 {
		return *c.ShutdownTimeout
	}
	return DefaultShutdownTimeout
}

func validateCircuit(component string, c *Circuit) error {
	if c == nil {
		return nil
	}
	if c.ConsecutiveFailures != nil && *c.ConsecutiveFailures <= 0 {
		return Invalid(component, "consecutiveFailures must be positive")
	}
	if c.FailureRatio != nil && (*c.FailureRatio <= 0 || *c.FailureRatio > 1) {
		return Invalid(component, "failureRatio must be in (0, 1]")
	}
	if c.MinRequests != nil && *c.MinRequests <= 0 {
		return Invalid(component, "minRequests must be positive")
	}
	if c.Window != nil && *c.Window <= 0 {
		return Invalid(component, "window must be positive")
	}
	if c.OpenDuration != nil && *c.OpenDuration <= 0 {
		return Invalid(component, "openDuration must be positive")
	}
	if c.HalfOpenProbes != nil && *c.HalfOpenProbes <= 0 {
		return Invalid(component, "halfOpenProbes must be positive")
	}
	return nil
}

func validateRetryBudget(component string, b *RetryBudget) error {
	if b == nil {
		return nil
	}
	if b.Ratio != nil && (*b.Ratio <= 0 || *b.Ratio > 1) {
		return Invalid(component, "retryBudget ratio must be in (0, 1]")
	}
	if b.MinRetries != nil && *b.MinRetries <= 0 {
		return Invalid(component, "retryBudget minRetries must be positive")
	}
	if b.Window != nil && *b.Window <= 0 {
		return Invalid(component, "retryBudget window must be positive")
	}
	return nil
}

func validateForwardDeadline(component string, d *time.Duration) error {
	if d == nil {
		return nil
	}
	if *d <= 0 || *d > MaxForwardTimeout {
		return Invalid(component, "forwarding deadline must be between 1ns and 300s")
	}
	return nil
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
		return c, Invalid("auth-mode", "usage: gateway --auth-mode=local|entra [--config=FILE]")
	}
	if c.Mode == "local" && os.Getenv(LocalAuthEnvVar) != LocalAuthDevValue {
		return c, Invalid("auth-mode", "local auth mode requires "+LocalAuthEnvVar+"="+LocalAuthDevValue)
	}
	if err := Read(*path, &c); err != nil {
		return c, err
	}
	c.SettingsFile = *path
	if c.Mode == "local" {
		c.Entra = nil
	} else {
		c.Local = nil
	}
	return c.validateSettings()
}

// validateSettings checks an already decoded file without opening credential
// files. Startup selects one active profile. An offline approval review
// validates every supplied profile without enabling local authentication.
func (c Gateway) validateSettings() (Gateway, error) {
	dir := filepath.Dir(c.SettingsFile)
	if err := c.Server.Validate(dir); err != nil {
		return c, err
	}
	switch {
	case c.Routes != "" && c.ToolGroupSettings != nil:
		return c, Invalid("routes", "file mode must keep group settings in the route file")
	case !c.Internal.valid():
		return c, Invalid("internal_signer", "internal signing settings required")
	case len(c.Targets) == 0:
		return c, Invalid("targets", "trusted targets required")
	case c.DiscoveryInterval < 0:
		return c, Invalid("discoveryInterval", "invalid discovery interval")
	case c.CatalogMaxStale < 0:
		return c, Invalid("catalogMaxStale", "invalid catalog max stale")
	case c.RESTTimeout < 0 || c.RESTTimeout > MaxForwardTimeout:
		return c, Invalid("restTimeout", "invalid REST timeout")
	case c.MCPPageSize < 0 || c.MCPPageSize > MaxMCPPageSize:
		return c, Invalid("mcpPageSize", "invalid MCP page size")
	case c.DrainDelay != nil && *c.DrainDelay <= 0:
		return c, Invalid("drainDelay", "drainDelay must be positive")
	case c.ShutdownTimeout != nil && *c.ShutdownTimeout <= 0:
		return c, Invalid("shutdownTimeout", "shutdownTimeout must be positive")
	case c.TrustedProxyHops < 0:
		return c, Invalid("trustedProxyHops", "trustedProxyHops must be non-negative")
	}
	if c.Resilience != nil {
		if c.Resilience.MaxInflightRequests != nil && *c.Resilience.MaxInflightRequests <= 0 {
			return c, Invalid("resilience", "maxInflightRequests must be positive")
		}
		if c.Resilience.MaxConcurrentRequests != nil && *c.Resilience.MaxConcurrentRequests <= 0 {
			return c, Invalid("resilience", "maxConcurrentRequests must be positive")
		}
		if err := validateCircuit("resilience", c.Resilience.Circuit); err != nil {
			return c, err
		}
		if err := validateRetryBudget("resilience", c.Resilience.RetryBudget); err != nil {
			return c, err
		}
	}
	if c.CatalogMaxStale == 0 {
		c.CatalogMaxStale = DefaultCatalogMaxStale
	}
	if c.RESTTimeout == 0 {
		c.RESTTimeout = DefaultRESTTimeout
	}
	if c.MCPPageSize == 0 {
		c.MCPPageSize = DefaultMCPPageSize
	}
	Resolve(dir, &c.Routes, &c.Internal.SigningKey)
	if c.Internal.SigningKey == c.TLS.Key {
		return c, Invalid("internal_signer", "separate TLS and signing keys required")
	}
	if err := c.resolvePublication(); err != nil {
		return c, err
	}
	for name, t := range c.Targets {
		if name == "" {
			return c, Invalid("targets", "target name required")
		}
		if err := validateForwardDeadline("targets", t.RESTTimeout); err != nil {
			return c, err
		}
		if err := validateForwardDeadline("targets", t.MCPTimeout); err != nil {
			return c, err
		}
		if t.Resilience != nil {
			if t.Resilience.MaxConcurrentRequests != nil && *t.Resilience.MaxConcurrentRequests <= 0 {
				return c, Invalid("targets", "target maxConcurrentRequests must be positive")
			}
			if err := validateCircuit("targets", t.Resilience.Circuit); err != nil {
				return c, err
			}
			if err := validateRetryBudget("targets", t.Resilience.RetryBudget); err != nil {
				return c, err
			}
		}
		if !t.Anonymous && strings.TrimSpace(t.Audience) == "" {
			return c, Invalid("targets", "target audience required")
		}
	}
	if c.Mode == "local" || c.Local != nil {
		l := c.Local
		if l == nil || l.Users == "" || l.Audience == "" || !l.Signing.valid() || !l.Verify.Valid() || l.MaxConcurrentLogins < 0 {
			return c, Invalid("local", "local mode requires users, audience, signing and verification settings")
		}
		if l.MaxConcurrentLogins == 0 {
			l.MaxConcurrentLogins = DefaultMaxConcurrentLogins()
		}
		Resolve(dir, &l.Users, &l.SigningKey, &l.Verify.PublicKey)
		if l.Issuer == c.Internal.Issuer || l.SigningKey == c.Internal.SigningKey || l.SigningKey == c.TLS.Key {
			return c, Invalid("local_signer", "distinct issuers and signing keys required")
		}
	}
	if c.Mode == "entra" || c.Entra != nil {
		e := c.Entra
		if e == nil || e.Tenant == "" || e.Application == "" || e.Scope == "" || strings.ContainsAny(e.Scope, " \t\r\n") {
			return c, Invalid("entra", "entra mode requires tenant, application and one delegated scope")
		}
		if e.MaxKeyAge != nil && *e.MaxKeyAge < MinEntraMaxKeyAge {
			return c, Invalid("entra", "maxKeyAge must be at least 15m")
		}
		if o := e.OAuth; o != nil {
			if err := o.ValidateClients(); err != nil {
				return c, Invalid("entra_oauth", err.Error())
			}
			if !validHTTPSBaseURL(o.PublicURL) || o.ClientSecretFile == "" || o.StateKeyFile == "" {
				return c, Invalid("entra_oauth", "entra oauth requires https publicURL, clientSecretFile and stateKeyFile")
			}
			if o.IssuerURL == "" {
				o.IssuerURL = o.PublicURL
			} else if !validHTTPSBaseURL(o.IssuerURL) {
				return c, Invalid("entra_oauth", "entra oauth issuerURL must be a valid https base URL")
			}
			for _, origin := range o.AllowedBrowserOrigins {
				if !validHTTPSBaseURL(origin) {
					return c, Invalid("entra_oauth", "invalid browser origin")
				}
			}
			for _, u := range o.AllowedRedirectURIs {
				if !validAllowedRedirectURI(u) {
					return c, Invalid("entra_oauth", "invalid allowedRedirectURI")
				}
			}
			Resolve(dir, &o.ClientSecretFile, &o.StateKeyFile)
		}
	}
	return c, nil
}
