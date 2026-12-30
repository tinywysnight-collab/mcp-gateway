package config

import (
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"example.com/mcp-gateway/internal/routes"
	"go.yaml.in/yaml/v3"
)

// Protocols preserves the declared list length. The YAML decoder would
// otherwise drop null entries when populating a []string.
type Protocols []string

func (p *Protocols) UnmarshalYAML(n *yaml.Node) error {
	var values []string
	if n.Kind != yaml.SequenceNode || n.Decode(&values) != nil || len(values) != len(n.Content) {
		return Invalid("targets", "expected a list of protocols")
	}
	*p = values
	return nil
}

var (
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	serviceLabel  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(host), ".") {
		if !serviceLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validDiscoveryPath(p string) bool {
	return p == "" || (strings.HasPrefix(p, "/") && path.Clean(p) == p && p != "/metrics" && p != "/" && !strings.ContainsAny(p, "?#%\\{}") && strings.IndexFunc(p, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0)
}

func validAudience(value string) bool {
	return strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == '*' }) < 0
}

// Resolve only operator-supplied trust and destination settings. A missing
// digest is useful for review but never authorizes publication.
func (c *Gateway) resolvePublication() error {
	if !validAudience(c.Internal.Audience) {
		return Invalid("internal_signer", "invalid shared audience")
	}
	for group, settings := range c.ToolGroupSettings {
		if !routes.ValidGroupName(group) || settings.Auth != "" && settings.Auth != "required" && settings.Auth != "none" {
			return Invalid("toolGroupSettings", "invalid group name or auth mode")
		}
	}
	for name, t := range c.Targets {
		if !validAudience(t.Audience) {
			return Invalid("targets", "invalid audience")
		}
		if t.Anonymous && t.Audience != "" {
			return Invalid("targets", "anonymous target must not set audience")
		}
		if !t.Anonymous && t.Audience == "" {
			t.Audience = c.Internal.Audience
		}
		if c.Routes != "" {
			if t.Protocols != nil || t.Address != "" || t.OpenAPI != "" || t.MCP != "" || t.ApprovedDigest != "" {
				return Invalid("routes", "cannot mix route files with discovered publication")
			}
			c.Targets[name] = t
			continue
		}
		if !serviceLabel.MatchString(name) || t.ApprovedDigest != "" && !digestPattern.MatchString(t.ApprovedDigest) {
			return Invalid("targets", "expected a service name and optional sha256 approval")
		}
		if !t.Anonymous && t.Audience == "" {
			t.Audience = name + "-api"
		}
		if t.Address == "" {
			t.Address = name + ".business.svc.cluster.local:8443"
		}
		host, port, err := net.SplitHostPort(t.Address)
		n, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || !validHost(host) || portErr != nil || n == 0 || t.ServerName != "" && !validHost(t.ServerName) {
			return Invalid("targets", "invalid service host, port or server name")
		}
		if t.ServerName == "" {
			t.ServerName = host
		}
		rest, mcp := slices.Contains(t.Protocols, "rest"), slices.Contains(t.Protocols, "mcp")
		if (!rest && !mcp) || (rest && mcp && len(t.Protocols) != 2) || (rest != mcp && len(t.Protocols) != 1) || !rest && t.OpenAPI != "" || !mcp && t.MCP != "" || t.Anonymous && rest {
			return Invalid("targets", "declare each supported protocol once, anonymous targets require MCP only")
		}
		slices.Sort(t.Protocols)
		if rest && t.OpenAPI == "" {
			t.OpenAPI = "/openapi.json"
		}
		if mcp && t.MCP == "" {
			t.MCP = "/mcp"
		}
		if !validDiscoveryPath(t.OpenAPI) || !validDiscoveryPath(t.MCP) || t.OpenAPI == t.MCP {
			return Invalid("targets", "invalid discovery path")
		}
		c.Targets[name] = t
	}
	return nil
}

// ApprovalRevision validates the complete settings file, but the public
// identifier covers only the reviewed target names and their approvals.
func (c Gateway) ApprovalRevision() (string, error) {
	if c.Routes != "" || (c.Local == nil && c.Entra == nil) {
		return "", Invalid("targets", "expected complete settings-based Gateway configuration")
	}
	validated, err := c.validateSettings()
	if err != nil {
		return "", err
	}
	return routes.ApprovalRevision(validated.DiscoveryServices()), nil
}

// DiscoveryServices contains the endpoints, never service-supplied grants.
func (c Gateway) DiscoveryServices() map[string]routes.Service {
	out := make(map[string]routes.Service, len(c.Targets))
	for name, t := range c.Targets {
		out[name] = routes.Service{Address: t.Address, OpenAPI: t.OpenAPI, MCP: t.MCP, Anonymous: t.Anonymous, ApprovedDigest: t.ApprovedDigest}
	}
	return out
}
